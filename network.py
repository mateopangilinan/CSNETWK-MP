# Own UDP delivery, lobby agreement, packet traces and liveness checks.
# Timers defines the common timeout settings. Trace prints actual datagrams.
# Channel implements per-peer ARQ; Mesh multiplexes channels on one game socket.
# Lobby derives the agreed manifest without a host. Consensus counts independent
# failure reports, and the final functions run PING/PONG and incident probes.
# Functions receiving app operate on the local session owned by main.Peer;
# they never select cards or calculate a player score.
import asyncio
import datetime
import json
import math
import random
import secrets
import socket
import sys
import time
from collections import deque
from dataclasses import dataclass, field

# Relative imports support tests; direct imports support python main.py here.
if __package__:
    from .protocol import ACK, RETRANSMIT, RELIABLE, Kind, Packet, WireError, LOBBY, DIRECTED, ordinal, participants_hash
else:
    from protocol import ACK, RETRANSMIT, RELIABLE, Kind, Packet, WireError, LOBBY, DIRECTED, ordinal, participants_hash


# Timer settings

@dataclass(frozen=True)
class Timers:
    # All time values are seconds; retry_max is the number of timeout events.
    # frozen=True prevents a running channel from accidentally changing defaults.
    # Reliable-delivery settings control ACK timing, retransmission backoff and
    # the number of timeouts allowed before one sending channel permanently fails.
    ack_delay: float = .05
    rto_init: float = .2
    rto_max: float = 3.2
    retry_max: int = 6
    # Collection budgets bound how long a peer waits for setup, a turn-related
    # message, a resource offer or final score evidence from other players.
    join_timeout: float = 10
    seed_timeout: float = 10
    turn_timeout: float = 8
    resource_timeout: float = 5
    score_timeout: float = 10
    # Lobby timers control presence frequency, stale entries, roster stability
    # and the maximum search/final-proposal window before returning to IDLE.
    lobby_announce: float = 2
    lobby_stale: float = 6
    lobby_quiet: float = 3
    lobby_timeout: float = 120
    # Heartbeat pacing is separate from resource probes and reliable ARQ retries.
    heartbeat: float = 2

    def __post_init__(self):
        # NaN/infinity/zero could make timers loop forever or expire immediately.
        for name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"timer {name} must be positive")
        if type(self.retry_max) is not int or self.rto_max < self.rto_init:
            raise ValueError("retry_max must be integer; rto_max must be >= rto_init")


# Readable packet logging

class Trace:
    def __init__(self, name, verbose=False, sink=print):
        self.name = name
        self.verbose = verbose
        self.sink = sink
        self.phase = "IDLE"

    def event(self, text):
        # Game/UI events remain visible even when detailed packet logging is off.
        self.sink(f"[{self.name}] {text}")

    def datagram(self, direction, data, endpoint, channel=None):
        if not self.verbose:
            return
        # Decode for readability without modifying the bytes sent/received by Mesh.
        stamp = datetime.datetime.now().astimezone().isoformat(timespec='milliseconds')
        try:
            p = Packet.decode(data)
            if p.bare_ack:
                label = "BARE_ACK"
            else:
                label = p.kind.name
            if p.kind in DIRECTED:
                mode = "directed"
            else:
                mode = "broadcast"
            if p.kind in LOBBY:
                mode = "lobby broadcast"
            flags = f"ACK={int(bool(p.flags & ACK))},RETRANSMIT={int(bool(p.flags & RETRANSMIT))}"
            if channel is None:
                timing = ""
            else:
                timing = f" rtt={channel.rtt!s} rto={channel.rto:.3f}s"
            # seq/ack/flags and RTT/RTO make transport behavior explainable in a demo.
            detail = (f"{label} {mode} session={p.session.hex()[:12]} peer={p.sender} "
                      f"seq={p.seq} ack={p.ack} flags=[{flags}] bytes={len(data)}{timing} "
                      f"payload={json.dumps(p.payload, ensure_ascii=False)}")
        except ValueError as e:
            # Invalid datagrams are still shown; the logger must not hide malformed input.
            detail = f"MALFORMED bytes={len(data)} error={e} hex={data[:64].hex()}"
        self.sink(f"{stamp} [{self.name}] {direction} {endpoint[0]}:{endpoint[1]} phase={self.phase} {detail}")


# Windows socket preparation

def configure_udp(sock):
    if sys.platform != 'win32':
        return
    # ctypes is part of Python's standard library; no extra Windows package is used.
    import ctypes
    from ctypes import wintypes
    ws2 = ctypes.WinDLL('Ws2_32.dll', use_last_error=True)
    ioctl = ws2.WSAIoctl
    # Tell ctypes the exact argument widths, including the pointer-sized socket handle.
    ioctl.argtypes = [ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                      ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                      ctypes.c_void_p, ctypes.c_void_p]
    ioctl.restype = ctypes.c_int
    flag = wintypes.BOOL(False)
    returned = wintypes.DWORD()
    # SIO_UDP_CONNRESET = _WSAIOW(IOC_VENDOR, 12), mswsock.h.
    # https://learn.microsoft.com/windows/win32/winsock/winsock-ioctls#sio_udp_connreset
    # Disable only these OS notifications; protocol ACK/retry checks still detect failure.
    if ioctl(sock.fileno(), 0x9800000C, ctypes.byref(flag), ctypes.sizeof(flag),
             None, 0, ctypes.byref(returned), None, None) != 0:
        error = ws2.WSAGetLastError()
        raise OSError(error, 'Could not disable Windows UDP connection-reset notifications')


# Independent failure evidence

@dataclass
class Incident:
    # Each incident names one accused peer and counts distinct independent reporters.
    accused: int
    reporters: set = field(default_factory=set)



class Consensus:
    def __init__(self):
        # Separate incident IDs prevent old accusations from completing a new vote.
        self.incidents = {}
        self.turn_misses = {}

    def report(self, incident_id, accused, reporter, live):
        # An outsider or the accused cannot supply an independent corroboration.
        if reporter not in live or accused not in live or reporter == accused:
            return False
        incident = self.incidents.setdefault(incident_id, Incident(accused))
        if incident.accused != accused:
            return False
        # A set prevents retransmitted reports from being counted more than once.
        incident.reporters.add(reporter)
        # Everyone except the accused must report; a majority is insufficient.
        return live-{accused} <= incident.reporters

    def turn_barrier(self, peer, present):
        # A successful turn breaks the streak of missed CARD_COMMIT barriers.
        if present:
            self.turn_misses[peer] = 0
        else:
            self.turn_misses[peer] = self.turn_misses.get(peer, 0)+1
        return self.turn_misses[peer] >= 2


# UDP channels and socket

@dataclass
class Pending:
    # One reliable message stays here until its ACK arrives or retries are exhausted.
    kind: Kind
    payload: dict
    seq: int
    future: asyncio.Future
    deadline: float = 0
    timeouts: int = 0



class Channel:
    # Keep sending and receiving state for this one remote endpoint. Sequence counters,
    # pending sends, reorder buffers and retry timers belong to this channel, so another
    # peer has independent progress and failure state.
    def __init__(self, mesh, peer, endpoint):
        self.mesh = mesh
        self.peer = peer
        self.endpoint = endpoint
        self.next_seq = 1  # Next reliable sequence number WE send to this peer.
        self.consumed = 0  # Highest contiguous reliable sequence received FROM it.
        self.pending = None
        self.queue = deque()
        self.buffer = {}  # Hold future arrivals until all earlier messages arrive.
        self.rto = mesh.timers.rto_init
        self.rtt = None
        self.failed = False

    # Create a delivery Future and queue the reliable message. A failed channel returns
    # False immediately; otherwise pump() starts the next send when the stop-and-wait slot
    # is free.
    def send(self, kind, payload):
        # A Future lets game logic wait for delivery without blocking other channels.
        future = asyncio.get_running_loop().create_future()
        # Resolve with False on failure to avoid unhandled Future exceptions.
        if self.failed:
            future.set_result(False)
            return future
        if len(self.queue) >= 128:
            raise WireError('channel send queue is full')
        self.queue.append((kind, payload, future))
        self.pump()
        return future

    # Remove one queued message only when no earlier send is awaiting acknowledgment.
    # Assign its sequence once and keep the Pending object for every retry of this same
    # logical message.
    def pump(self):
        # Stop-and-wait: only one reliable message is in flight on this channel.
        # Other peers have their own Channel objects and can continue independently.
        if self.failed or self.pending or not self.queue:
            return
        kind, payload, future = self.queue.popleft()
        self.pending = Pending(kind, payload, self.next_seq, future)
        self.next_seq += 1
        self.transmit()

    # Build a packet from the existing Pending message and the highest inbound sequence
    # consumed. Add ACK/retransmit flags when appropriate, send the bytes, and start this
    # attempt deadline using the current RTO.
    def transmit(self, retry=False):
        p = self.pending
        # Piggyback our cumulative ACK, and preserve p.seq when resending a message.
        flags = 0
        if self.consumed:
            flags |= ACK
        if retry:
            flags |= RETRANSMIT
        packet = Packet(p.kind, self.mesh.session, self.mesh.peer, p.seq, self.consumed, flags, p.payload)
        self.mesh.raw(packet.encode(), self.endpoint, self)
        p.deadline = self.mesh.clock()+self.rto

    # Compare the clock with the pending deadline. Before the limit, retry with a longer
    # timeout; at the limit, fail queued deliveries and report this channel failure
    # without declaring global player disconnection.
    def tick(self):
        p = self.pending
        if p is None or self.failed or self.mesh.clock() < p.deadline:
            return
        p.timeouts += 1
        if p.timeouts >= self.mesh.timers.retry_max:
            # This sending direction is permanently failed, not automatically the peer.
            self.failed = True
            if not p.future.done():
                p.future.set_result(False)
            self.pending = None
            while self.queue:
                future = self.queue.popleft()[2]
                if not future.done():
                    future.set_result(False)
            self.mesh.trace.event(f'CHANNEL FAILED permanently peer={self.peer}; no global eviction; HAND_PASS may stall (RFC 12.4)')
            self.mesh.on_failure(self.peer)
            return
        self.rto = min(self.rto*2, self.mesh.timers.rto_max)  # Bounded exponential backoff.
        self.transmit(True)

    def ack(self):
        # The RFC gives no ACK type. HELLO + ACK + zero payload is our pinned form.
        self.mesh.raw(Packet(Kind.HELLO, self.mesh.session, self.mesh.peer,
                             0, self.consumed, ACK, None).encode(), self.endpoint, self)

    # First consume any ACK for our outgoing traffic. Then separate bare ACKs, unreliable
    # messages, duplicates and new reliable data. Buffer future sequences and release only
    # the next contiguous messages to Peer.
    def receive(self, packet):
        # An incoming message may ACK our outgoing message AND carry new game data.
        if packet.flags & ACK:
            p = self.pending
            if packet.ack >= self.next_seq:
                self.mesh.on_malformed(self.peer, 'ACK acknowledges an unsent sequence')
                return
            if p and packet.ack >= p.seq:
                if not p.future.done():
                    p.future.set_result(True)
                self.pending = None
                self.rto = self.mesh.timers.rto_init
                self.pump()
        if packet.bare_ack:
            # Bare transport ACKs never reach the game's HELLO/barrier handlers.
            return
        if packet.kind not in RELIABLE:
            # Heartbeats and best-effort disconnects do not consume reliable sequences.
            if packet.seq != 0:
                self.mesh.on_malformed(self.peer, 'unreliable messages use sequence 0 in this profile')
                return
            self.mesh.deliver(self.peer, packet.kind, packet.payload)
            return
        if packet.seq == 0:
            self.mesh.on_malformed(self.peer, 'reliable messages require a positive sequence')
            return
        if packet.seq <= self.consumed:
            # Re-ACK duplicates: the original ACK may have been lost on the network.
            self.ack()
            return
        if packet.seq > self.consumed+4:
            self.mesh.on_malformed(self.peer, 'receive window exceeded')
            return
        self.buffer.setdefault(packet.seq, packet)
        # Deliver only consecutive messages, even if the sender uses a window of four.
        while self.consumed+1 in self.buffer:
            self.consumed += 1
            p = self.buffer.pop(self.consumed)
            self.mesh.deliver(self.peer, p.kind, p.payload)
        # Immediate cumulative ACK satisfies T_ACK_DELAY and reduces UI latency.
        self.ack()



class Datagram(asyncio.DatagramProtocol):
    # asyncio calls these methods when this UDP socket opens or receives a datagram.
    def __init__(self, callback, error=None):
        self.callback = callback
        self.error = error

    # Forward one whole UDP datagram and its source endpoint to the registered receiver.
    # Packet validation and peer routing happen in Mesh, not inside this socket adapter.
    def datagram_received(self, data, addr):
        self.callback(data, addr)

    def error_received(self, exc):
        # UDP ICMP errors are not proof of global failure; ARQ owns failure state.
        if self.error:
            self.error(f'UDP socket notification: {exc}; no global eviction')



class Mesh:
    def __init__(self, session, trace, timers, deliver, malformed, failure,
                 loss=0, duplicate=0, reorder=0, fault_seed=0, clock=time.monotonic):
        self.session = session
        self.trace = trace
        self.timers = timers
        self.deliver = deliver
        self.on_malformed = malformed
        self.on_failure = failure
        self.clock = clock
        self.peer = None
        self.channels = {}  # Remote manifest peer ID -> independent reliable channel.
        self.transport = None
        self.lobby = None
        self.early = deque(maxlen=128)  # HELLO can arrive before our lobby fully closes.
        self.loss = loss
        self.duplicate = duplicate
        self.reorder = reorder
        self.rng = random.Random(fault_seed)
        self.timer_handle = None
        self.delayed = set()
        self.closed = False

    async def open(self, bind_host, game_port, lobby_port=None):
        # This is the peer's ONE game UDP socket; all channel traffic shares it.
        if game_port == lobby_port:
            raise ValueError('game and lobby traffic require different UDP ports')
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((bind_host, game_port))
            if sock.getsockname()[1] == lobby_port:
                # Hold the colliding ephemeral port until the OS selects another.
                with sock:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.bind((bind_host, 0))
            configure_udp(sock)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.setblocking(False)
            self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: Datagram(self.receive, self.trace.event), sock=sock)
        except BaseException:
            sock.close()
            raise
        self._tick()
        return self.transport.get_extra_info('sockname')

    # Build reliable channels from the locally agreed manifest. Each remote advertised
    # game endpoint gets its own Channel, while the local peer does not create a channel
    # to itself.
    def establish(self, peer, manifest):
        # A manifest is independently derived by the lobby; no server supplies it.
        self.peer = peer
        self.channels = {}
        for player, details in manifest.items():
            if player != peer:
                endpoint = (details['host'], details['port'])
                self.channels[player] = Channel(self, player, endpoint)

    def replay_early(self):
        # Process saved packets only after HELLO has been queued on our channels.
        early = list(self.early)
        self.early.clear()
        for data, addr in early:
            self.receive(data, addr, logged=True)

    def _tick(self):
        if self.closed:
            return
        for channel in self.channels.values():
            channel.tick()
        # Schedule another timer check without blocking input or packet reception.
        self.timer_handle = asyncio.get_running_loop().call_later(min(.02, self.timers.rto_init/4), self._tick)

    # Centralize actual sends so verbose tracing and optional packet-fault injection cover
    # every datagram, including retries and ACKs. Delayed sends use scheduled callbacks
    # and are cancelled when the mesh closes.
    def raw(self, data, endpoint, channel=None):
        if self.closed:
            return
        # All datagram sends pass here, so verbose mode covers ACKs and retries too.
        self.trace.datagram('SEND', data, endpoint, channel)
        # These test-only faults are disabled in ordinary play (probabilities are 0).
        if self.rng.random() < self.loss:
            if self.trace.verbose:
                self.trace.event('FAULT dropped outbound datagram after logging')
            return

        def send():
            if not self.closed:
                self.transport.sendto(data, endpoint)

        if self.rng.random() < self.reorder:
            # Deterministic fault injector, not a game synchronization delay.
            def delayed_send():
                self.delayed.discard(handle)
                send()
            handle = asyncio.get_running_loop().call_later(self.timers.rto_init*.7, delayed_send)
            self.delayed.add(handle)
        else:
            send()
        if self.rng.random() < self.duplicate:
            self.trace.datagram('SEND duplicate-injection', data, endpoint, channel)
            send()

    # Trace incoming bytes, validate packet framing and reject other room IDs. Route lobby
    # messages separately; save early HELLO traffic until the manifest exists, then
    # require both sender ID and endpoint to match a known channel.
    def receive(self, data, addr, logged=False):
        # Use both manifest identity and advertised endpoint to select the channel.
        known = None
        for channel in self.channels.values():
            if channel.endpoint == addr:
                known = channel
                break
        if not logged:
            self.trace.datagram('RECV', data, addr, known)
        try:
            packet = Packet.decode(data)
        except WireError as e:
            if known:
                self.on_malformed(known.peer, str(e))
            return
        if packet.session != self.session:
            # Other rooms share the same broadcast port; their packets are unrelated.
            return
        if packet.kind in LOBBY:
            # Lobby packets use the sentinel ID and bypass manifest-peer ARQ entirely.
            if self.lobby:
                self.lobby.receive(packet, addr)
            return
        if self.peer is None:
            self.early.append((data, addr))
            return
        channel = self.channels.get(packet.sender)
        if channel is None or channel.endpoint != addr:
            # No reflection to unauthenticated endpoints / incorrect identities.
            return
        channel.receive(packet)

    def send(self, peer, kind, payload):
        channel = self.channels[peer]
        # Validate before queuing so malformed UI input cannot poison ARQ.
        if kind in RELIABLE:
            # The channel assigns the real sequence when this message reaches the front.
            Packet(kind, self.session, self.peer, 1, payload=payload).encode()
            return channel.send(kind, payload)
        data = Packet(kind, self.session, self.peer, payload=payload).encode()
        if not channel.failed:
            self.raw(data, channel.endpoint, channel)

    def broadcast(self, kind, payload, live=None):
        # A game broadcast is N-1 unicasts, each with its own sequence and ACK state.
        deliveries = []
        for peer in self.channels:
            if live is None or peer in live:
                deliveries.append(self.send(peer, kind, payload))
        return deliveries

    # Collect outstanding delivery Futures and wait for them for a bounded time. This
    # gives final reliable messages a chance to finish without making shutdown wait
    # forever for an absent peer.
    async def drain(self, timeout):
        # Allow queued reliable messages to settle before closing the shared socket.
        futures = []
        for channel in self.channels.values():
            if channel.pending:
                futures.append(channel.pending.future)
            for kind, payload, future in channel.queue:
                futures.append(future)
        if futures:
            await asyncio.wait(futures, timeout=timeout)

    def close(self):
        # Cancel scheduled work so no delayed send tries to use a closed transport.
        self.closed = True
        if self.timer_handle:
            self.timer_handle.cancel()
        for handle in self.delayed:
            handle.cancel()
        if self.transport:
            self.transport.close()


# Broadcast lobby

class Lobby:
    # Create a random pre-session identity and advertise this player game endpoint. Start
    # the roster with ourselves and track presence timestamps, proposed roster agreement
    # and wake-up events independently of game ARQ.
    def __init__(self, mesh, name, host, port, lobby_port, broadcast, timers):
        self.mesh = mesh
        self.trace = mesh.trace
        self.timers = timers
        self.id = secrets.token_hex(16)  # Random 128-bit lobby ID, not a seat/peer ID.
        self.me = dict(lobby_peer_id=self.id, display_name=name, host=host, port=port)
        self.broadcast = (broadcast, lobby_port)
        self.lobby_port = lobby_port
        self.roster = {self.id: self.me}
        self.seen = {self.id: time.monotonic()}  # Last presence time, for stale pruning.
        self.endpoints = {self.id: (host, port)}
        self.lobby_sources = {self.id: (host, port)}
        self.changed = time.monotonic()
        self.acks = set()  # One matching roster ACK is needed from EVERY participant.
        self.proposed = None
        self.event = asyncio.Event()
        self.transport = None
        self.agreed = False
        self.cancelled = False
        self.last_vote = 0
        self.last_presence = 0

    # Bind the shared broadcast receive port with address reuse, then register the lobby
    # with Mesh. The already-open unique game socket is used for sends, allowing
    # recipients to attribute votes and ACKs.
    async def open(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        configure_udp(sock)
        # Multiple local peers must all receive broadcasts on the same lobby port.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setblocking(False)
        sock.bind(('', self.lobby_port))
        self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Datagram(self.mesh.receive, self.trace.event), sock=sock)
        self.mesh.lobby = self

    def send(self, kind, payload):
        # Send FROM the unique advertised game socket, TO shared lobby port.
        # This supplies ACK provenance without extending the JSON schemas.
        self.mesh.raw(Packet(kind, self.mesh.session, 65535, payload=payload).encode(), self.broadcast)

    def invalidate(self):
        # A changed roster cancels agreement about the previous participant list.
        self.changed = time.monotonic()
        self.acks.clear()
        self.proposed = None
        self.event.set()

    # A presence identifies both its lobby sender and its advertised HELLO address.
    # Only the former is needed to attribute a vote from a shared lobby port.
    def receive(self, packet, addr):
        kind, p = packet.kind, packet.payload
        senders = {player for player in self.roster
                   if addr in (self.lobby_sources[player], self.endpoints[player])}
        if kind == Kind.LOBBY_PRESENCE and not self.agreed:
            identity = p['lobby_peer_id']
            endpoint = (p['host'], p['port'])
            if p['port'] == self.lobby_port:
                self.trace.event('Ignoring presence advertising the reserved lobby port for game traffic')
                return
            for other, known in self.endpoints.items():
                if other != identity and known == endpoint:
                    return
            if self.roster.get(identity) != p or self.lobby_sources.get(identity) != addr:
                if identity not in self.roster and len(self.roster) >= 7:
                    self.trace.event('Lobby full: choose another room code')
                    return
                self.roster[identity] = dict(p)
                self.endpoints[identity] = endpoint
                self.lobby_sources[identity] = addr
                self.invalidate()
                self.trace.event(f'Lobby roster: {len(self.roster)} player(s)')
            self.seen[identity] = time.monotonic()
        elif kind == Kind.LOBBY_LEAVE and not self.agreed:
            identity = p['lobby_peer_id']
            if identity in senders and identity != self.id:
                self.roster.pop(identity, None)
                self.seen.pop(identity, None)
                self.endpoints.pop(identity, None)
                self.lobby_sources.pop(identity, None)
                self.invalidate()
        elif kind == Kind.LOBBY_START_VOTE:
            if senders and p['participants'] == sorted(self.roster):
                # A vote proposes a roster, not a leader; only an identical view is ACKed.
                self.proposed = sorted(self.roster)
                self.acks.add(self.id)
                self.send(Kind.LOBBY_START_ACK, dict(participants_hash=participants_hash(self.proposed)))
                self.event.set()
        elif kind == Kind.LOBBY_START_ACK:
            if self.proposed is not None and len(senders) == 1 and p['participants_hash'] == participants_hash(self.proposed):
                # A single datagram can acknowledge at most one identifiable peer.
                self.acks.update(senders)
                self.event.set()

    # Repeat presence announcements, prune stale entries and propose only an eligible
    # settled roster. Derive IDs when everyone agrees, or send leave and return to IDLE
    # when the bounded search fails.
    async def seek(self):
        await self.open()
        start = time.monotonic()
        forced = False
        self.trace.phase = 'LOBBY_SEARCHING'
        self.trace.event(f'Searching via broadcast {self.broadcast}; room session={self.mesh.session.hex()}')
        while not self.cancelled:
            now = time.monotonic()
            self.seen[self.id] = now
            for identity in list(self.roster):
                # Periodic presence repairs packet loss; silence eventually removes an entry.
                if identity != self.id and now-self.seen[identity] >= self.timers.lobby_stale:
                    del self.roster[identity]
                    self.endpoints.pop(identity, None)
                    self.lobby_sources.pop(identity, None)
                    self.seen.pop(identity, None)
                    self.invalidate()
            if now-self.last_presence >= self.timers.lobby_announce:
                self.send(Kind.LOBBY_PRESENCE, self.me)
                self.last_presence = now
            count = len(self.roster)
            if now-start >= self.timers.lobby_timeout:
                # The deadline permits ONE forced final proposal, never an endless retry.
                if not forced:
                    if count < 3:
                        break
                    forced = True
                    self.propose()
                    self.trace.event('Lobby deadline: one forced final proposal')
                elif now-start >= 2*self.timers.lobby_timeout:
                    break
            if 3 <= count <= 7 and now-self.changed >= self.timers.lobby_quiet and not forced and now-self.last_vote >= self.timers.lobby_quiet:
                self.propose()
            if self.proposed and set(self.proposed) == self.acks:
                self.agreed = True
                # Everyone sorts the same random IDs, so manifest IDs agree without a host.
                manifest = {}
                for player, lobby_id in enumerate(self.proposed, 1):
                    manifest[player] = self.roster[lobby_id].copy()
                peer = self.proposed.index(self.id)+1
                self.trace.event(f'Lobby unanimous; independently derived manifest; I am peer {peer}')
                # Keep answering re-proposals through setup to repair a lost final ACK.
                return peer, manifest
            self.event.clear()
            try:
                # Wake on new lobby input or the next timed gossip/deadline check.
                await asyncio.wait_for(self.event.wait(), min(self.timers.lobby_announce,
                                       self.timers.lobby_quiet, self.timers.lobby_timeout)/4)
            except asyncio.TimeoutError:
                pass
        self.send(Kind.LOBBY_LEAVE, dict(lobby_peer_id=self.id))
        self.trace.phase = 'IDLE'
        raise RuntimeError('Lobby ended without unanimous agreement / enough players')

    def propose(self):
        # Repeating a proposal/ACK repairs loss without using pre-manifest ARQ.
        proposed = sorted(self.roster)
        if self.proposed != proposed:
            self.acks.clear()
        self.proposed = proposed
        self.acks.add(self.id)
        self.send(Kind.LOBBY_START_VOTE, dict(participants=proposed))
        self.last_vote = time.monotonic()

    def close(self):
        if self.transport:
            self.transport.close()
        self.mesh.lobby = None



# Create a unique token and a Future, send an unreliable PING and await the matching
# PONG for a bounded time. Always remove the outstanding probe entry afterward so
# stale replies cannot complete it later.
async def ping(app, peer, timeout):
    # Unique monotonic tokens prevent an old PONG from answering a newer probe.
    app.latest_ping = max(app.latest_ping+1, time.monotonic_ns()//1_000_000)
    token = app.latest_ping
    future = asyncio.get_running_loop().create_future()
    app.pings[peer, token] = (time.monotonic(), future)
    app.mesh.send(peer, Kind.PING, dict(sent_at_ms=token))
    try:
        return await asyncio.wait_for(future, timeout)
    except asyncio.TimeoutError:
        return False
    finally:
        app.pings.pop((peer, token), None)



# Periodically probe all other live peers concurrently and wait between rounds.
# Heartbeats measure responsiveness and RTT; this loop does not unilaterally evict a
# peer after a missing reply.
async def heartbeat(app):
    # A missing heartbeat alone does not disconnect someone; incidents require evidence.
    while not app.finished.is_set():
        peers = app.live-{app.identity}
        if peers:
            # Start every probe together so a silent player cannot delay the others.
            probes = []
            for peer in peers:
                probes.append(ping(app, peer, app.timers.heartbeat))
            await asyncio.gather(*probes)
        try:
            await asyncio.wait_for(app.finished.wait(), app.timers.heartbeat)
        except asyncio.TimeoutError:
            pass



# Independently test the accused using up to two timed PING attempts. An answer
# cancels corroboration; two unanswered attempts allow this peer to echo the original
# incident ID and count its own evidence.
RESOURCE_CORROBORATION = 'Independent PING test failed twice for private resource incident'


async def corroborate(app, incident, accused):
    # Probe twice independently; one valid answer prevents this peer's corroboration.
    for _ in range(2):
        if accused not in app.live or await ping(app, accused, app.timers.resource_timeout):
            app.trace.event(f'Incident {incident}: peer {accused} answered / already left; no corroboration')
            return
    if app.aborted or accused not in app.live:
        return
    app.error(accused, 'TIMEOUT', RESOURCE_CORROBORATION, incident)
    if app.consensus.report(incident, accused, app.identity, app.live):
        app.drop(accused, 'TIMEOUT', f'unanimous independently probed resource incident={incident}')



def report_resource_timeout(app, accused):
    # The buyer starts one 64-bit incident ID that all corroborating peers must echo.
    incident = secrets.token_hex(8)
    app.probes.add(incident)
    app.timeout_actions.add((app.identity, ordinal(app.age, app.turn)))
    app.consensus.report(incident, accused, app.identity, app.live)
    app.error(accused, 'TIMEOUT', 'RESOURCE_QUERY received no offer after two bounded attempts', incident)


# Return True only for a handled liveness/error/leave message. main.Peer keeps
# chat and game-phase dispatch, so these messages never satisfy a turn barrier.
def handle_liveness(app, peer, kind, payload):
    if kind == Kind.PING:
        # PING carries a sender-local token. Echo it immediately without
        # putting the message into a turn inbox or waiting for player input.
        app.mesh.send(peer, Kind.PONG, dict(echo_sent_at_ms=payload['sent_at_ms']))
        return True
    if kind == Kind.PONG:
        token = payload['echo_sent_at_ms']
        ping = app.pings.pop((peer, token), None)
        if ping:
            # Only a PONG matching our outstanding token completes this probe.
            started, future = ping
            channel = app.mesh.channels[peer]
            channel.rtt = time.monotonic()-started
            if channel.pending is None and not channel.failed:
                channel.rto = min(app.timers.rto_max, max(.01, 2*channel.rtt))
            if not future.done():
                future.set_result(True)
        return True
    if kind == Kind.ERROR:
        # Error reports are public diagnostic/evidence messages. Resolve
        # their seat to a peer, then distinguish private-incident consensus
        # from permanent channel-failure reports before taking any action.
        app.trace.event(f'ERROR received peer={peer}: {json.dumps(payload, ensure_ascii=False)}')
        accused = app.from_seat(payload['offending_peer'])
        if accused is None:
            return True
        if (payload['code'] == 'TIMEOUT' and accused == app.identity and app.trace.phase == 'DEALT'
                and payload['detail'] == f'CARD_COMMIT barrier age={app.age} turn={app.turn}'
                and app.identity not in app.inbox[(Kind.CARD_COMMIT, app.age, app.turn)]):
            app.skipped_choice = (app.age, app.turn)
            app.choice_event.set()
        if payload['code'] == 'TIMEOUT' and 'incident_id' in payload:
            # Private timeout reports trigger independent probes, never blind voting.
            incident = payload['incident_id']
            # A witness's failed PING corroborates the buyer's report. It gives
            # the witness no grounds to change its own committed action.
            if payload['detail'] != RESOURCE_CORROBORATION:
                app.timeout_actions.add((peer, app.latest_turn.get(peer, ordinal(app.age, app.turn))))
            complete = app.consensus.report(incident, accused, peer, app.live)
            if complete:
                app.drop(accused, 'TIMEOUT', f'unanimous independent corroboration incident={incident}')
            elif app.identity != accused and incident not in app.probes:
                app.probes.add(incident)
                app.task(corroborate(app, incident, accused))
        elif payload['code'] == 'TIMEOUT' and payload['detail'].startswith('CHANNEL_FAILED:'):
            app.channel_reports[accused].add(peer)
            app.check_channel_consensus(accused)
        return True
    if kind == Kind.DISCONNECT:
        # A voluntary quit identifies its own sender. Failure markers lack
        # a target field, so third-party removal must use verified evidence.
        if payload['reason'] in {'USER_QUIT', 'QUORUM_LOST'}:
            app.drop(peer, payload['reason'], 'sender ended its own participation')
        else:
            # No target field exists; a marker cannot evict its healthy sender.
            app.trace.event(f'DISCONNECT marker from {peer}: {payload["reason"]}; decisions use verified evidence')
        return True
    return False
