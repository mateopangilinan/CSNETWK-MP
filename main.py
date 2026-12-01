# Start one player, read terminal commands and coordinate application phases.
# Peer owns the local session state: identity, inbox, hand, boards and incidents.
# Its run() method explains the whole session from lobby agreement to GAME_END;
# receive() validates phase order and routes messages to network/game functions.
# Input commands and automatic demo choices live here, as do abort/leave handling.
# Gameplay calculations live in game.py; UDP/probes live in network.py and wire
# definitions live in protocol.py. Run directly: python main.py --room demo --name Mateo --verbose
import argparse
import asyncio
import hashlib
import json
import secrets
import socket
import sys
import threading
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path

if __package__:
    from . import game, network
    from .game import Catalog, Game, SessionEnded, setup
    from .network import Timers, Trace, Mesh, Lobby, Consensus
    from .protocol import Kind, RELIABLE, canonical, HEADER, MAX_DATAGRAM, chat_chunks, ordinal, room_id
else:
    import game
    import network
    from game import Catalog, Game, SessionEnded, setup
    from network import Timers, Trace, Mesh, Lobby, Consensus
    from protocol import Kind, RELIABLE, canonical, HEADER, MAX_DATAGRAM, chat_chunks, ordinal, room_id


# Session state and phase orchestration for one ordinary, equally trusted peer.
class Peer:

    # Prepare the local player state and connect Mesh callbacks to this Peer. Keep public
    # board state separate from private selections, received barrier evidence, resource
    # negotiations and disconnection incidents.
    def __init__(self, args, timers, sink=print):
        self.args = args
        self.timers = timers
        self.trace = Trace(args.name, args.verbose, sink)
        self.mesh = Mesh(room_id(args.room), self.trace, timers, self.receive, self.malformed,
                         self.channel_failed, args.loss, args.duplicate, args.reorder, args.fault_seed)
        self.catalog = Catalog()
        # Session identity is unknown until the lobby finishes. The manifest keeps
        # names/endpoints for all participants; live records the current survivors.
        self.identity = None  # Assigned only after unanimous lobby agreement.
        self.manifest = {}
        self.live = set()
        self.game = None
        self.view = None  # Pre-turn snapshot: simultaneous builds use the same prior state.
        # Separate protocol evidence from player input. A network event wakes a
        # barrier; a choice event wakes the human prompt without blocking sockets.
        self.age = 1
        self.turn = 0
        self.inbox = defaultdict(dict)  # (message kind, Age, turn) -> {sender: payload}.
        self.event = asyncio.Event()  # Wake network/barrier waiters when new evidence arrives.
        self.choice_event = asyncio.Event()  # Wake choose() when a valid human command arrives.
        self.choice = None
        self.hand = []
        self.hands = {}  # Internal deterministic reconstruction; UI prints only self.hand.
        self.pass_sources = {}
        self.missed_commits = set()  # (peer, age, turn) closed without a commit.
        self.skipped_choice = None
        self.last_pass = None
        self.remainder_options = {}
        # Failure tracking ties corroborations to one incident. Outstanding PINGs
        # keep their own tokens/Futures so unrelated PONGs cannot satisfy a probe.
        self.consensus = Consensus()
        self.probes = set()
        self.pings = {}
        self.latest_ping = 0
        # Resource negotiation is turn-local: remember received/sent offers and
        # purchased quantities, then clear them before the next turn snapshot.
        self.offers = {}
        self.sent_offers = {}
        self.bought = defaultdict(Counter)  # Per-buyer purchases for flexible-source validation.
        self.queried = set()
        self.deferred = []
        self.latest_turn = {}
        self.timeout_actions = set()
        self.channel_reports = defaultdict(set)
        # Background tasks and completion flags make shutdown bounded and ensure
        # GAME_END is counted as one logical announcement, even when ARQ retries it.
        self.tasks = set()  # Track background heartbeats/probes so shutdown can cancel them.
        self.finished = asyncio.Event()  # Wakes the heartbeat when the session ends.
        self.aborted = False
        self.sent_game_end = 0
        self.score_disputes = set()
        self.score_disclosures = {}
        self.score_challengers = set()
        self.disclosed_score = False
        self.lobby = None
        self.final_result = None
        self.errors = []
        self.chat_received = []
        self.message_counts = Counter()


    # Update the phase used by validation and packet tracing, then print a normal progress
    # event. This reports a state transition but does not itself send a network message.
    def phase(self, phase):
        self.trace.phase = phase
        self.trace.event(f'PHASE {phase} age={self.age} turn={self.turn}')


    def task(self, coroutine):
        # Retain tasks while running and remove finished tasks from the shutdown set.
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task


    def emit(self, kind, payload):
        # Count one logical broadcast even though Mesh sends N-1 separate datagrams.
        self.message_counts[kind.name] += 1
        self.mesh.broadcast(kind, payload, self.live)
        if kind not in {Kind.ERROR, Kind.DISCONNECT, Kind.GROUP_MESSAGE}:
            # Our own game message also counts toward the same barrier as remote messages.
            self.store(self.identity, kind, payload)


    # Store one payload per sender and protocol step. A conflicting second value triggers
    # an error; an accepted value wakes any coroutine waiting for this exact barrier.
    def store(self, peer, kind, payload):
        # Setup and scoring messages omit Age and turn, so their keys use zeroes.
        key = kind, payload.get('age', 0), payload.get('turn', 0)
        existing = self.inbox[key].get(peer)
        if existing is not None and existing != payload:
            # A sender cannot publish two different values for the same protocol step.
            self.error(peer, 'MALFORMED_MESSAGE', f'Conflicting duplicate {kind.name}')
            return
        self.inbox[key][peer] = payload
        self.event.set()


    def seat(self, peer):
        # Before seating exists, use the documented peer-ID-minus-one error convention.
        if self.game:
            return self.game.boards[peer].seat
        else:
            return max(0, peer-1)


    # Translate the seat used in RFC error payloads back into a manifest peer ID. Before
    # ring assignment, use the documented provisional convention; do not assume a final
    # seat always equals peer ID minus one.
    def from_seat(self, seat):
        if self.game:
            for peer, board in self.game.boards.items():
                if board.seat == seat:
                    return peer
            return None
        if seat+1 in self.live:
            return seat+1
        else:
            return None


    def error(self, peer, code, detail, incident=None):
        # Limit UTF-8 bytes so even detailed error reports stay within the datagram cap.
        full_detail = str(detail)
        detail = full_detail.encode('utf-8')[:700].decode('utf-8', errors='ignore')
        payload = dict(code=code, offending_peer=self.seat(peer), detail=detail)
        if incident:
            payload['incident_id'] = incident
        # JSON escaping can multiply the encoded size of quotes and control characters.
        while len(canonical(payload))+HEADER.size > MAX_DATAGRAM:
            payload['detail'] = payload['detail'][:-1]
        self.errors.append(payload)
        # Keep the full diagnostic in the console even if the wire version was shortened.
        diagnostic = payload.copy()
        diagnostic['detail'] = full_detail
        self.trace.event(f'ERROR local {json.dumps(diagnostic, ensure_ascii=False)}')
        if self.identity:
            self.emit(Kind.ERROR, payload)
        return payload


    def malformed(self, peer, detail):
        self.error(peer, 'MALFORMED_MESSAGE', detail)


    def channel_failed(self, peer):
        # Record ONLY our directed failure; other live peers must corroborate their own.
        if peer not in self.live:
            return
        self.channel_reports[peer].add(self.identity)
        self.error(peer, 'TIMEOUT', 'CHANNEL_FAILED: permanent outbound ARQ retry exhaustion')
        self.check_channel_consensus(peer)


    # Compare collected independent channel-failure reports with every live peer other
    # than the accused. Remove the accused only if the complete reporter set is present.
    def check_channel_consensus(self, peer):
        if peer in self.live and self.live-{peer} <= self.channel_reports[peer]:
            self.drop(peer, 'TIMEOUT', 'every remaining peer reported its own permanent channel failure')


    def drop(self, peer, reason, detail):
        # Call only after justified evidence, not merely because one private request failed.
        if peer not in self.live:
            return
        self.live.remove(peer)
        if self.game:
            # Game.neighbors skips removed peers without changing original seat numbers.
            self.game.live.discard(peer)
        self.trace.event(f'DISCONNECTED peer={peer} seat={self.seat(peer)} reason={reason}: {detail}')
        if peer == self.identity:
            self.abort('Local seat was disconnected: '+detail, reason)
            return
        # USER_QUIT and QUORUM_LOST identify the sender. Only the peer that is
        # leaving sends those reasons. Survivors may announce evidence-based drops.
        if reason in {'TIMEOUT', 'PROTOCOL_VIOLATION'}:
            self.emit(Kind.DISCONNECT, dict(reason=reason))
        self.event.set()
        if len(self.live) < 3:
            self.abort('Fewer than three live peers', 'QUORUM_LOST')
            return
        # A departure can remove the only outstanding reporter. Resolve each
        # newly unanimous decision against the remaining live participants.
        for accused, reporters in self.channel_reports.items():
            if accused in self.live and self.live-{accused} <= reporters:
                self.drop(accused, 'TIMEOUT', 'every remaining peer reported its own permanent channel failure')
                return
        for incident_id, incident in self.consensus.incidents.items():
            if incident.accused in self.live and self.live-{incident.accused} <= incident.reporters:
                self.drop(incident.accused, 'TIMEOUT', f'unanimous resource incident={incident_id}')
                return
        if (self.last_pass and self.trace.phase in {'DEALT', 'AGE_END'}
              and ordinal(*self.last_pass.key) >= ordinal(self.age, self.turn)-1):
            self.last_pass.refresh(self)


    # Mark the session aborted once, broadcast the appropriate best-effort leave reason
    # and wake pending waits. Waking both events allows shutdown even if the player was
    # paused at a card-selection prompt.
    def abort(self, detail, reason='PROTOCOL_VIOLATION'):
        if self.aborted:
            return
        self.aborted = True
        self.phase('ABORTED')
        self.trace.event(detail)
        if self.identity:
            self.emit(Kind.DISCONNECT, dict(reason=reason))
        self.event.set()
        self.choice_event.set()
        if self.last_pass:
            self.last_pass.changed.set()

    # Dispatch messages that have already passed the transport layer. Immediate replies
    # and incident probes are handled here; normal phase messages enter the inbox only
    # after their prerequisites and Age/turn are checked.
    def receive(self, peer, kind, payload):
        # Runs on the event loop. Never waits, never applies a game transaction.
        if kind == Kind.ERROR and payload.get('code') == 'SCORE_MISMATCH' and self.game:
            if self.handle_score_dispute(peer, payload):
                return
        if self.aborted or peer not in self.live:
            return
        try:
            # HELLO must be the first reliable message from this sender (§8.3).
            # Bare ACKs never reach this method, and PING/PONG remain independent.
            if kind in RELIABLE and kind != Kind.HELLO:
                if peer not in self.inbox.get((Kind.HELLO, 0, 0), {}):
                    self.error(peer, 'OUT_OF_PHASE', f'{kind.name} before HELLO')
                    return
            # Handle immediate replies/events here; phase transitions stay in run().
            if network.handle_liveness(self, peer, kind, payload):
                return
            if kind in {Kind.DIRECT_MESSAGE, Kind.GROUP_MESSAGE}:
                self.chat_received.append((peer, kind.name, payload['text']))
                self.trace.event(f'{kind.name} from peer {peer}: {payload["text"]}')
                return  # Chat is displayed but never stored as barrier or public-log evidence.
            if kind in {Kind.HELLO, Kind.HELLO_ACK}:
                # Discovery accepts HELLO only during setup and sends a reliable
                # HELLO_ACK. That reply is separate from the transport's bare ACK.
                if self.trace.phase not in {'INIT', 'DISCOVERING'}:
                    self.error(peer, 'OUT_OF_PHASE', f'{kind.name} after channel discovery')
                    return
                if kind == Kind.HELLO:
                    self.mesh.send(peer, Kind.HELLO_ACK, {})
            elif kind == Kind.SEED_COMMIT:
                # Seed traffic belongs to setup. A reveal requires the same sender's
                # prior commitment; a ring checkpoint requires its reveal first.
                if self.trace.phase not in {'DISCOVERING', 'SEEDING'}:
                    self.error(peer, 'OUT_OF_PHASE', 'SEED_COMMIT outside setup')
                    return
                # A discovered sender may finish setup before our other channels.
                # Require its HELLO_ACK, even while our own discovery barrier waits.
                if peer not in self.inbox[(Kind.HELLO_ACK, 0, 0)]:
                    self.error(peer, 'OUT_OF_PHASE', 'SEED_COMMIT before channel discovery completed')
                    return
            elif kind == Kind.SEED_REVEAL:
                if peer not in self.inbox[(Kind.SEED_COMMIT, 0, 0)] or self.trace.phase not in {'DISCOVERING', 'SEEDING'}:
                    self.error(peer, 'OUT_OF_PHASE', 'SEED_REVEAL without a commitment / outside setup')
                    return
            elif kind == Kind.RING_CONFIRM:
                if peer not in self.inbox[(Kind.SEED_REVEAL, 0, 0)] or self.trace.phase not in {'DISCOVERING', 'SEEDING'}:
                    self.error(peer, 'OUT_OF_PHASE', 'RING_CONFIRM outside setup')
                    return
            elif kind in {Kind.CARD_COMMIT, Kind.CARD_REVEAL, Kind.ACTION_ANNOUNCE, Kind.HAND_PASS}:
                n = ordinal(payload['age'], payload['turn'])
                current = ordinal(self.age, self.turn)
                if kind == Kind.HAND_PASS and n == current-1 and self.last_pass:
                    if self.last_pass.key == (payload['age'], payload['turn']) and peer in self.last_pass.ring:
                        # A replacement copy can cross the next turn's commitment.
                        self.store(peer, kind, payload)
                        if self.identity in self.inbox[(Kind.CARD_REVEAL, self.age, self.turn)]:
                            self.last_pass.check_senders(self)
                        return
                # A fast peer may be one turn ahead while we finish receiving its last pass.
                if self.trace.phase not in {'SEEDING', 'DEALT', 'AGE_END'} or not current <= n <= current+1:
                    self.error(peer, 'OUT_OF_PHASE', f'{kind.name} for {payload["age"]}/{payload["turn"]}; local {self.age}/{self.turn}')
                    return
                if kind == Kind.CARD_COMMIT:
                    # The sender must have completed setup and published its prior
                    # turn action. Channel ordering lets us check those prerequisites.
                    if peer not in self.inbox[(Kind.RING_CONFIRM, 0, 0)]:
                        self.error(peer, 'OUT_OF_PHASE', 'CARD_COMMIT before RING_CONFIRM')
                        return
                    if n > 1:
                        previous_age = (n-2)//6+1
                        previous_turn = (n-2)%6+1
                        if (peer not in self.inbox[(Kind.ACTION_ANNOUNCE, previous_age, previous_turn)]
                                and (peer, previous_age, previous_turn) not in self.missed_commits):
                            self.error(peer, 'OUT_OF_PHASE', 'CARD_COMMIT before previous public action')
                            return
                        if payload['turn'] == 1 and peer not in self.inbox[(Kind.AGE_END, previous_age, 0)]:
                            self.error(peer, 'OUT_OF_PHASE', 'CARD_COMMIT before previous Age checkpoint')
                            return
                    self.latest_turn[peer] = n
                else:
                    # Keep each turn's messages in their required logical order:
                    # commit precedes reveal, reveal precedes action, action precedes pass.
                    prerequisite = {Kind.CARD_REVEAL: Kind.CARD_COMMIT,
                                    Kind.ACTION_ANNOUNCE: Kind.CARD_REVEAL,
                                    Kind.HAND_PASS: Kind.ACTION_ANNOUNCE}[kind]
                    if peer not in self.inbox[(prerequisite, payload['age'], payload['turn'])]:
                        self.error(peer, 'OUT_OF_PHASE', f'{kind.name} before {prerequisite.name}')
                        return
                    if kind == Kind.HAND_PASS:
                        source = self.pass_sources.get((payload['age'], payload['turn']))
                        if source in self.live and peer != source and not (
                                self.last_pass and self.last_pass.key == (payload['age'], payload['turn'])
                                and peer in self.last_pass.ring):
                            self.error(peer, 'MALFORMED_MESSAGE', 'HAND_PASS addressed to the wrong ring neighbor')
                            return
                    elif kind == Kind.ACTION_ANNOUNCE and n == current and self.view is not None:
                        # Validate payments immediately against the frozen pre-turn board.
                        # Slightly early next-turn messages are checked when that round applies.
                        self.view.validate_action(peer, payload['age'], payload)
            elif kind in {Kind.RESOURCE_QUERY, Kind.RESOURCE_OFFER, Kind.RESOURCE_BUY}:
                n = self.latest_turn.get(peer, 0)
                current = ordinal(self.age, self.turn)
                if n == current + 1 and kind == Kind.RESOURCE_QUERY:
                    # Resource messages lack Age/turn fields; channel order supplies context.
                    # Delay next-turn queries until our matching public snapshot is ready.
                    self.deferred.append((peer, kind, payload, n))
                    return
                if self.trace.phase != 'DEALT' or self.view is None or peer not in self.view.neighbors(self.identity):
                    self.error(peer, 'OUT_OF_PHASE', f'{kind.name} outside neighboring draft resolution')
                    return
                if kind in {Kind.RESOURCE_QUERY, Kind.RESOURCE_BUY}:
                    reveal = self.inbox[(Kind.CARD_REVEAL, self.age, self.turn)].get(peer)
                    if not reveal or reveal['action'] not in {'BUILD', 'WONDER_STAGE'}:
                        self.error(peer, 'OUT_OF_PHASE', f'{kind.name} without a matching build/stage reveal')
                        return
                game.resource_receive(self, peer, kind, payload)
                return
            elif kind == Kind.AGE_END:
                # These end-stage messages may arrive while a slightly slower peer
                # finishes the last turn. Require that sender's final public action
                # before accepting its checkpoint, even if we are already at turn six.
                if self.game is None or payload['age'] != self.age or self.turn != 6 or self.trace.phase not in {'DEALT', 'AGE_END'}:
                    self.error(peer, 'OUT_OF_PHASE', 'AGE_END before turn six / wrong Age')
                    return
                if (peer not in self.inbox[(Kind.ACTION_ANNOUNCE, self.age, 6)]
                        and (peer, self.age, 6) not in self.missed_commits):
                    self.error(peer, 'OUT_OF_PHASE', 'AGE_END before final public action')
                    return
            elif kind == Kind.SCORE_REPORT:
                # Final scoring follows this sender's Age III military checkpoint.
                if self.game is None or self.age != 3 or self.turn != 6 or self.trace.phase not in {'DEALT', 'AGE_END', 'SCORING'}:
                    self.error(peer, 'OUT_OF_PHASE', 'SCORE_REPORT before final turn')
                    return
                if peer not in self.inbox[(Kind.AGE_END, 3, 0)]:
                    self.error(peer, 'OUT_OF_PHASE', 'SCORE_REPORT before final Age checkpoint')
                    return
            elif kind == Kind.GAME_END:
                # A final ranking cannot take the place of this sender's score report.
                if self.trace.phase not in {'SCORING', 'DONE'}:
                    self.error(peer, 'OUT_OF_PHASE', 'GAME_END before scoring')
                    return
                if peer not in self.inbox[(Kind.SCORE_REPORT, 0, 0)]:
                    self.error(peer, 'OUT_OF_PHASE', 'GAME_END before SCORE_REPORT')
                    return
            self.store(peer, kind, payload)
        except (KeyError, ValueError, TypeError) as e:
            self.error(peer, 'MALFORMED_MESSAGE', f'{kind.name}: {e}')


    # Wait for the required message type from every currently required live peer. New
    # inbox evidence wakes the wait; the deadline returns the available messages and
    # applies the caller-selected timeout policy.
    async def barrier(self, kind, timeout, age=0, turn=0, mode='drop', expected=None):
        # A barrier waits for this exact message from each required currently-live peer.
        key = kind, age, turn
        deadline = time.monotonic()+timeout
        while True:
            if self.aborted:
                raise SessionEnded('Session aborted')
            if expected is None:
                target = self.live
            else:
                target = self.live & expected
            found = target & self.inbox[key].keys()
            if found == target:
                return {p: self.inbox[key][p] for p in sorted(target)}
            self.event.clear()
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                missing = set(target)-found
                for p in sorted(missing):
                    if p not in self.live:
                        continue  # A previous removal may already have resolved another incident.
                    self.error(p, 'TIMEOUT', f'{kind.name} barrier age={age} turn={turn}')
                    if mode == 'drop':
                        self.drop(p, 'TIMEOUT', f'public {kind.name} barrier miss')
                        if self.aborted:
                            raise SessionEnded(f'Session ended during {kind.name}')
                if mode == 'wait':
                    # The RFC gives no eviction deadline for this barrier.
                    # Continue until its messages arrive or justified liveness
                    # evidence changes the live set.
                    deadline = time.monotonic()+timeout
                    continue
                return {p: self.inbox[key][p] for p in sorted(found) if p in self.live}
            try:
                # Yield to UDP handlers while waiting; never block with a socket recv loop.
                await asyncio.wait_for(self.event.wait(), remaining)
            except asyncio.TimeoutError:
                pass


    # Execute the session phases in order: lobby, HELLO discovery, shared seed, three
    # Ages, then score agreement. Every await leaves the event loop free to receive
    # packets; finally closes tasks and sockets on every exit path.
    async def run(self):
        try:
            # Setup: open one game socket, agree on the lobby roster, then HELLO every peer.
            _, port = await self.mesh.open(self.args.bind_host, self.args.game_port, self.args.lobby_port)
            self.lobby = Lobby(self.mesh, self.args.name, self.args.advertise_host, port,
                               self.args.lobby_port, self.args.broadcast, self.timers)
            self.identity, self.manifest = await self.lobby.seek()
            self.live = set(self.manifest)
            self.phase('INIT')
            self.mesh.establish(self.identity, self.manifest)
            self.phase('DISCOVERING')
            for p in self.live-{self.identity}:
                self.mesh.send(p, Kind.HELLO, {})
            self.mesh.replay_early()
            self.store(self.identity, Kind.HELLO_ACK, {})
            await self.barrier(Kind.HELLO_ACK, self.timers.join_timeout)
            if self.aborted:
                raise SessionEnded('Discovery quorum lost')
            # Keep lobby listener through seed setup to repair a lost final ACK.
            self.phase('SEEDING')
            # Commit before revealing: nobody can choose their nonce after seeing others'.
            nonce = secrets.token_bytes(32)
            self.emit(Kind.SEED_COMMIT, dict(commitment=hashlib.sha256(nonce).hexdigest()))
            commits = await self.barrier(Kind.SEED_COMMIT, self.timers.seed_timeout)
            self.emit(Kind.SEED_REVEAL, dict(nonce=nonce.hex()))
            reveals = await self.barrier(Kind.SEED_REVEAL, self.timers.seed_timeout)
            for p in sorted(self.live):
                if p not in self.live:
                    continue
                value = bytes.fromhex(reveals[p]['nonce'])
                self.verify_seed(p, value, commits[p]['commitment'])
                if self.aborted:
                    raise SessionEnded('Seed quorum lost')
            nonces = {p: bytes.fromhex(reveals[p]['nonce']) for p in self.live}
            self.seed, ring, assignments, self.guilds, self.decks = setup(self.catalog, nonces, self.args.both_sides)
            self.game = Game(self.catalog, ring, assignments)
            self.emit(Kind.RING_CONFIRM, assignments[self.identity])
            confirmations = await self.barrier(Kind.RING_CONFIRM, self.timers.seed_timeout, mode='wait')
            for p, confirmation in confirmations.items():
                self.verify_checkpoint(p, Kind.RING_CONFIRM, confirmation, assignments[p])
            if self.aborted:
                raise SessionEnded('Ring mismatch')
            self.lobby.close()
            self.task(network.heartbeat(self))
            self.trace.event(f'Shared seed={self.seed.hex()} ring={ring} guilds={self.guilds}')
            self.trace.event(f'Your Wonder: {assignments[self.identity]}')
            if self.args.bot_chat:
                self.emit(Kind.GROUP_MESSAGE, dict(text=f'Hello from {self.args.name}'))
                self.mesh.send(min(self.live-{self.identity}), Kind.DIRECT_MESSAGE, dict(text='Reliable private chat demo'))
            for age in (1, 2, 3):
                self.age = age
                self.last_pass = None
                # Everyone slices the same deck locally; no peer transmits initial hands.
                self.hands = {}
                for player in ring:
                    start = self.game.boards[player].seat * 7
                    self.hands[player] = self.decks[age][start:start+7]
                for turn in range(1, 7):
                    self.turn = turn
                    await game.draft_turn(self)
                self.phase('AGE_END')
                # AGE_END is a public checkpoint; shield comparisons are computed locally.
                self.emit(Kind.AGE_END, dict(age=age, shields=self.game.shields(self.identity)))
                ends = await self.barrier(Kind.AGE_END, self.timers.turn_timeout, age, mode='wait')
                self.last_pass.check_senders(self)
                for p, end in ends.items():
                    self.verify_checkpoint(p, Kind.AGE_END, end, dict(age=age, shields=self.game.shields(p)))
                if self.aborted:
                    raise SessionEnded('Military mismatch')
                self.game.military(age)
            self.phase('SCORING')
            # Cross-check every category for every peer before emitting our one GAME_END.
            expected_scores = {p: self.game.score(p) for p in self.live}
            self.emit(Kind.SCORE_REPORT, expected_scores[self.identity])
            reports = await self.barrier(Kind.SCORE_REPORT, self.timers.score_timeout)
            for p, report in reports.items():
                expected = expected_scores[p]
                self.verify_checkpoint(p, Kind.SCORE_REPORT, report, expected)
            await self.await_score_disclosures()
            if self.aborted:
                raise SessionEnded('Score mismatch')
            # Section 11.3 removes a mismatching score reporter. Record only the
            # surviving reports, using the scores frozen before collection began.
            reports = {peer: report for peer, report in reports.items() if peer in self.live}
            self.game.record_scores(reports, expected_scores)
            self.final_result = self.game.final(expected_scores)
            self.emit(Kind.GAME_END, self.final_result)
            self.sent_game_end += 1
            ends = await self.barrier(Kind.GAME_END, self.timers.score_timeout, mode='wait')
            for p, end in ends.items():
                if any(end.get(k) != v for k,v in self.final_result.items()):
                    self.error(p, 'SCORE_MISMATCH', 'GAME_END disagrees with independently computed final ranking')
                    self.abort('Final consensus mismatch')
            if self.aborted:
                raise SessionEnded('Final ranking mismatch')
            self.phase('DONE')
            self.trace.event(f'GAME COMPLETE {json.dumps(self.final_result)} public_log_sha256={self.game.digest()}')
            return self.final_result
        except (SessionEnded, RuntimeError) as e:
            self.trace.event(str(e))
            if self.trace.phase != 'IDLE':
                self.abort(str(e))
            return None
        finally:
            # This cleanup also runs for normal completion, timeout exits and aborts.
            self.finished.set()
            # Keep the socket until queued GAME_END and ERROR sends are ACKed.
            await self.mesh.drain(self.timers.score_timeout)
            # The last receiver must still be around to re-ACK a dropped final ACK.
            # A measured protocol grace period is required; it is not a turn barrier.
            if self.final_result and not self.aborted:
                grace = self.timers.ack_delay
                for retry in range(self.timers.retry_max):
                    retry_timeout = self.timers.rto_init * 2**retry
                    grace += min(retry_timeout, self.timers.rto_max)
                await asyncio.sleep(grace)
            for task in list(self.tasks):
                task.cancel()
            if self.tasks:
                await asyncio.gather(*self.tasks, return_exceptions=True)
            if self.lobby:
                self.lobby.close()
            self.write_result()
            self.mesh.close()


    def verify_seed(self, peer, value, commitment):
        # This mismatch is public evidence, unlike a directed resource-trading timeout.
        if hashlib.sha256(value).hexdigest() != commitment:
            self.error(peer, 'COMMITMENT_MISMATCH', 'SEED_REVEAL does not match SEED_COMMIT')
            self.drop(peer, 'PROTOCOL_VIOLATION', 'broadcast seed reveal hash mismatch')
            return False
        return True


    # Compare an incoming ring, military or score checkpoint with locally computed
    # expected fields. On disagreement, broadcast the specific error with details and stop
    # unsafe state advancement.
    def verify_checkpoint(self, peer, kind, received, expected):
        # Check actual fields, not arrival order or a remote peer's claimed authority.
        # Stop comparing as soon as one required field disagrees.
        matches = True
        for field, value in expected.items():
            if received.get(field) != value:
                matches = False
                break
        if matches:
            return True
        if kind == Kind.RING_CONFIRM:
            code = 'RING_MISMATCH'
        elif kind == Kind.AGE_END:
            code = 'AGE_MISMATCH'
        else:
            code = 'SCORE_MISMATCH'
        detail = f'{kind.name} expected={expected}; received={received}'
        if kind == Kind.SCORE_REPORT:
            detail += f'; built={self.game.boards[peer].built}'
        self.error(peer, code, detail)
        if kind == Kind.SCORE_REPORT:
            self.score_disputes.add(peer)
            self.drop(peer, 'PROTOCOL_VIOLATION', 'SCORE_REPORT disagrees with public board')
            return False
        self.abort(f'{kind.name} mismatch; supporting detail logged; cannot safely advance')
        return False


    def handle_score_dispute(self, peer, payload):
        # The disputed scorer can reply after its seat has left the ranking.
        if self.trace.phase not in {'SCORING', 'DONE', 'ABORTED'} or peer not in self.game.boards:
            return False
        accused = self.from_seat(payload['offending_peer'])
        detail = payload['detail']
        if accused == peer and detail.startswith('built='):
            try:
                cards = json.loads(detail[6:])
                if not isinstance(cards, list):
                    raise ValueError()
                for entry in cards:
                    if not isinstance(entry, list) or len(entry) != 2:
                        raise ValueError()
                    age, name = entry
                    if type(age) != int or not isinstance(name, str) or (age, name) not in self.catalog.cards:
                        raise ValueError()
            except (ValueError, RecursionError):
                self.trace.event(f'Invalid score disclosure from peer {peer}')
                return True
            self.score_disclosures[peer] = cards
            self.trace.event(f'Score disclosure from peer {peer}: {cards}')
            self.event.set()
            return True
        if accused == self.identity and peer in self.live and not detail.startswith('GAME_END'):
            if not self.disclosed_score:
                self.disclosed_score = True
                built = canonical(self.game.boards[self.identity].built).decode('utf-8')
                self.error(self.identity, 'SCORE_MISMATCH', 'built='+built)
            self.score_challengers.add(peer)
            if self.live - {self.identity} <= self.score_challengers:
                self.abort('Every other live scorer disputed this score; built cards disclosed')
        return False


    async def await_score_disclosures(self):
        deadline = time.monotonic()+self.timers.score_timeout
        while self.score_disputes - self.score_disclosures.keys() and not self.aborted:
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), deadline-time.monotonic())
            except asyncio.TimeoutError:
                self.abort('Disputed scorer did not disclose its built cards before the scoring deadline')


    async def choose(self):
        if self.args.bot:
            if self.args.bot_delay:
                try:
                    await asyncio.wait_for(self.choice_event.wait(), self.args.bot_delay)
                except asyncio.TimeoutError:
                    pass
                if self.aborted:
                    raise SessionEnded('Session aborted during selection')
                if self.skipped_choice == (self.age, self.turn):
                    return None
            # A test helper, never a special network role. Vary deterministic priorities.
            def rank(choice):
                name, action = choice
                c = self.catalog.card(self.age, name)
                priorities = {'BROWN': 3, 'GREY': 2, 'GREEN': 5,
                              'BLUE': 4, 'YELLOW': 4, 'RED': 4, 'PURPLE': 6}
                if self.age == 1:
                    priorities['BROWN'] = 7
                    priorities['GREY'] = 6
                value = priorities[c['color']]
                if action == 'WONDER_STAGE':
                    if self.turn % 2 == 0:
                        value = 5.5
                    else:
                        value = 2
                elif action == 'DISCARD':
                    value = -2
                noise = hashlib.sha256(f'{self.identity}/{self.age}/{self.turn}/{name}/{action}'.encode()).digest()[0]/255
                return value+noise, name, action
            return max(game.legal_choices(self), key=rank)
        self.trace.event('Choose: build <number or exact name>, wonder <number or name>, discard <number or name>')
        self.show_hand()
        # Waiting for terminal input still leaves the event loop free for ACKs and trading.
        await self.choice_event.wait()
        if self.aborted:
            raise SessionEnded('Session aborted during selection')
        return self.choice


    # Display only this player current hand, each printed effect and the currently
    # affordable build/stage payments. This explains available commands without revealing
    # other players reconstructed hands.
    def show_hand(self):
        # Any held card can fund the same next stage, so calculate its cost once.
        stage = self.view.payment(self.identity, self.age, wonder=True)
        for index, name in enumerate(self.hand, 1):
            options = []
            build = self.view.payment(self.identity, self.age, name)
            for action, payment in [('BUILD', build), ('WONDER_STAGE', stage)]:
                if payment:
                    options.append(f'{action}: {payment.coins} coins, buys={payment.buys}')
            self.trace.event(f'{index}. {name} | {self.catalog.card(self.age, name)["effect"]} | {"; ".join(options)}; DISCARD: +3 coins')


    # Interpret one terminal command on the event-loop thread. Validate selections locally
    # before waking choose(), route chat over established channels, or show public status
    # without advancing any game barrier.
    def command(self, line):
        # Called on the event loop by the input thread below, so state updates are serialized.
        command, _, text = line.strip().partition(' ')
        command = command.lower()
        try:
            if command == 'verbose':
                if text not in {'on', 'off'}:
                    raise ValueError('Use verbose on|off')
                self.trace.verbose = text == 'on'
                self.trace.event(f'Verbose {text}')
            elif command in {'quit', 'leave'}:
                if self.identity:
                    self.abort('User quit', 'USER_QUIT')
                elif self.lobby:
                    self.lobby.cancelled = True
                    self.lobby.event.set()
            elif command in {'build', 'wonder', 'discard'}:
                if self.trace.phase != 'DEALT' or not self.hand or self.choice is not None:
                    raise ValueError('No pending card selection')
                if text.isdigit() and 1 <= int(text) <= len(self.hand):
                    name = self.hand[int(text)-1]
                else:
                    name = text
                action = {'build': 'BUILD', 'wonder': 'WONDER_STAGE', 'discard': 'DISCARD'}[command]
                if (name, action) not in game.legal_choices(self):
                    raise ValueError('Card not in hand, duplicate structure, unavailable resources, insufficient coins, or Wonder complete')
                self.choice = name, action
                self.choice_event.set()
            elif command in {'say', 'dm'}:
                # Chat uses established channels, with no game-state or scoring meaning.
                if not self.identity or self.trace.phase in {'DONE', 'ABORTED'}:
                    raise ValueError('Chat needs an active manifest session')
                if command == 'say':
                    for chunk in chat_chunks(text):
                        self.emit(Kind.GROUP_MESSAGE, dict(text=chunk))
                else:
                    recipient, _, body = text.partition(' ')
                    recipient = int(recipient)
                    if recipient == self.identity or recipient not in self.live:
                        raise ValueError('DM recipient must be another live peer ID')
                    for chunk in chat_chunks(body):
                        self.mesh.send(recipient, Kind.DIRECT_MESSAGE, dict(text=chunk))
            elif command == 'hand':
                if self.view and self.hand:
                    self.show_hand()
            elif command == 'board':
                if self.game:
                    for p, b in self.game.boards.items():
                        self.trace.event(f'peer={p} seat={b.seat} {b.wonder}/{b.side} stages={b.stages} coins={b.coins} built={b.built}')
            elif command == 'scores':
                if self.game:
                    for p in sorted(self.live):
                        self.trace.event(f'peer={p} {self.game.score(p)}')
            elif command == 'status':
                self.trace.event(f'phase={self.trace.phase} peer={self.identity} live={sorted(self.live)} age={self.age} turn={self.turn}')
                for p, info in self.manifest.items():
                    self.trace.event(f'peer={p} name={info["display_name"]} endpoint={info["host"]}:{info["port"]}')
                if self.game:
                    self.trace.event(f'seat={self.seat(self.identity)} left,right={self.game.neighbors(self.identity)}')
            else:
                self.trace.event('Commands: status, hand, board, scores, build/wonder/discard <card>, dm <peer> <text>, say <text>, verbose on|off, quit')
        except (ValueError, KeyError, IndexError) as e:
            self.trace.event(f'Command rejected: {e}')


    # Write optional development evidence after the session: completion state, final
    # scores, logical message counts, errors and the public-log digest. These JSON results
    # are outputs and never runtime inputs.
    def write_result(self):
        # Optional OUTPUT only. No JSON result/config file is needed to start or play.
        if not self.args.result:
            return
        if self.game:
            log_hash = self.game.digest()
            public_log = self.game.log
        else:
            log_hash = None
            public_log = []
        result = dict(phase=self.trace.phase, peer=self.identity, final=self.final_result,
                      game_end_count=self.sent_game_end, public_log_sha256=log_hash,
                      public_log=public_log, errors=self.errors,
                      chat_received=self.chat_received, message_counts=dict(self.message_counts))
        target = Path(self.args.result)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')


# Startup arguments, terminal input and process exit status.

def local_ip():
    # Route lookup only; connect() on a UDP socket sends no datagram.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(('192.0.2.1', 9))
            return s.getsockname()[0]
        except OSError:
            return socket.gethostbyname(socket.gethostname())



# Declare startup arguments for a normal peer and optional test helpers. Parsing defines
# names and types here; configure() performs cross-field checks and constructs the final
# timers.
def parser():
    # These options configure this ordinary peer; there is no host/server option.
    p = argparse.ArgumentParser(description='7WD v1: independent peer, UDP lobby and full mesh')
    p.add_argument('--room', required=True, help='same human-entered room code at every peer')
    p.add_argument('--name', required=True)
    p.add_argument('--verbose', action='store_true', help='print every sent/received UDP datagram')
    p.add_argument('--bind-host', default='0.0.0.0')
    p.add_argument('--advertise-host', help='reachable IPv4 address of this peer; default detected interface')
    p.add_argument('--game-port', type=int, default=0, help='unique game UDP port; 0 chooses an ephemeral port')
    p.add_argument('--lobby-port', type=int, default=7777)
    p.add_argument('--broadcast', default='255.255.255.255')
    p.add_argument('--both-sides', action='store_true', help='all peers must use identical setting (default A only)')
    p.add_argument('--timer', action='append', default=[], metavar='NAME=SECONDS', help='override a Timers field (retry_max is integer)')
    p.add_argument('--bot', action='store_true', help='automated selection for testing; same protocol as human peers')
    p.add_argument('--bot-chat', action='store_true', help='send DM and group chat after setup for testing')
    p.add_argument('--bot-delay', type=float, default=0, help='test-only selection delay, in seconds')
    p.add_argument('--fast', action='store_true', help='short test timers; use with bots')
    p.add_argument('--loss', type=float, default=0, help='test-only outbound datagram loss probability')
    p.add_argument('--duplicate', type=float, default=0, help='test-only duplicate probability')
    p.add_argument('--reorder', type=float, default=0, help='test-only delayed datagram probability')
    p.add_argument('--fault-seed', type=int, default=0)
    p.add_argument('--result', help='write a local JSON result and public log for verification')
    return p



# Validate player identity, endpoint settings, fault probabilities and timer overrides
# before opening sockets. Choose the advertised interface and apply defaults or fast-test
# settings, then return validated Timers.
def configure(args):
    # Reject bad local input before joining a room or sending any UDP traffic.
    if not args.room or not args.name:
        raise ValueError('room and name cannot be empty')
    if len(args.name.encode('utf-8')) > 80:
        raise ValueError('display name must be <=80 UTF-8 bytes')
    if not 0 <= args.bot_delay <= 60:
        raise ValueError('bot-delay must be between 0 and 60 seconds')
    for attr in ('loss', 'duplicate', 'reorder'):
        if not 0 <= getattr(args, attr) < 1:
            raise ValueError(f'{attr} must be >=0 and <1')
    if not 0 <= args.game_port <= 65535 or not 1 <= args.lobby_port <= 65535:
        raise ValueError('invalid UDP port')
    if args.game_port == args.lobby_port:
        raise ValueError('game and lobby traffic require different UDP ports')
    if not args.advertise_host:
        if args.bind_host == '0.0.0.0':
            args.advertise_host = local_ip()
        else:
            args.advertise_host = args.bind_host
    socket.inet_aton(args.advertise_host)
    values = asdict(Timers())
    if args.fast:
        # Fast timers are for automated tests; humans generally need longer turns.
        values.update(rto_init=.04, rto_max=.16, retry_max=10, ack_delay=.01,
                      join_timeout=5, seed_timeout=5, turn_timeout=5, score_timeout=5,
                      resource_timeout=.5, lobby_announce=.15, lobby_stale=3,
                      lobby_quiet=.6, lobby_timeout=10, heartbeat=.5)
    for setting in args.timer:
        # Repeated --timer name=value arguments replace only the named defaults.
        key, separator, value = setting.partition('=')
        if not separator or key not in values:
            raise ValueError(f'Unknown timer {setting}; available: {", ".join(values)}')
        if key == 'retry_max':
            values[key] = int(value)
        else:
            values[key] = float(value)
    return Timers(**values)



async def main_async(args, timers):
    peer = Peer(args, timers)
    loop = asyncio.get_running_loop()

    def input_loop():
        # stdin may block, so read it on a separate thread, never the network loop.
        for line in sys.stdin:
            if loop.is_closed():
                return
            loop.call_soon_threadsafe(peer.command, line)

    if not args.bot:
        # Daemon threads do not keep Python alive after the game has finished.
        threading.Thread(target=input_loop, daemon=True).start()
    result = await peer.run()
    if result:
        return 0
    else:
        return 1



# Parse arguments, start the async session and translate expected local startup errors
# into readable CLI failures. Keyboard interruption returns its conventional exit code.
def main():
    p = parser()
    args = p.parse_args()
    try:
        timers = configure(args)
        # asyncio handles UDP callbacks and timers while the player considers a move.
        return asyncio.run(main_async(args, timers))
    except (ValueError, OSError) as e:
        p.error(str(e))
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
