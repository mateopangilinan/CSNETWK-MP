# Encode/decode 7WD packets and validate all 25 message payloads.
# Declare all 25 message types, delivery classifications and shared enums.
# Encode/decode the 32-byte network-order header and UTF-8 JSON payload.
# Validate required fields, sizes, numbers and framing; ignore extension fields.
# Provide the agreed hashing/serialization helpers and safe chat splitting.
# The network layer uses Packet here rather than packing headers itself.
import hashlib
import ipaddress
import json
import re
import struct
from dataclasses import dataclass
from enum import IntEnum


class Kind(IntEnum):
    # These numeric values are fixed by RFC 8.1, not chosen by an individual peer.
    # 1-4 find and agree on lobby membership before manifest peer IDs exist.
    LOBBY_PRESENCE = 1
    LOBBY_LEAVE = 2
    LOBBY_START_VOTE = 3
    LOBBY_START_ACK = 4
    HELLO = 5
    HELLO_ACK = 6
    SEED_COMMIT = 7
    SEED_REVEAL = 8
    RING_CONFIRM = 9
    # Draft actions, private hand passing and neighbor resource negotiations.
    CARD_COMMIT = 10
    CARD_REVEAL = 11
    ACTION_ANNOUNCE = 12
    HAND_PASS = 13
    RESOURCE_QUERY = 14
    RESOURCE_OFFER = 15
    RESOURCE_BUY = 16
    AGE_END = 17
    # End checkpoints, diagnostics, liveness and chat share the game socket.
    SCORE_REPORT = 18
    GAME_END = 19
    ERROR = 20
    PING = 21
    PONG = 22
    DISCONNECT = 23
    DIRECT_MESSAGE = 24
    GROUP_MESSAGE = 25


# Delivery classification controls ARQ and dispatch; chat is reliable game-channel data.
LOBBY = frozenset(Kind(i) for i in range(1, 5))
UNRELIABLE = LOBBY | {Kind.PING, Kind.PONG, Kind.DISCONNECT}
DIRECTED = {Kind.HELLO, Kind.HELLO_ACK, Kind.HAND_PASS, Kind.RESOURCE_QUERY,
            Kind.RESOURCE_OFFER, Kind.RESOURCE_BUY, Kind.PING, Kind.PONG, Kind.DIRECT_MESSAGE}
RELIABLE = frozenset(Kind) - UNRELIABLE
RESOURCES = ("WOOD", "ORE", "CLAY", "STONE", "GLASS", "PAPYRUS", "TEXTILE")
ACTIONS = {"BUILD", "WONDER_STAGE", "DISCARD"}
# Error/reason spellings must match other clients exactly; they are wire values.
ERRORS = {"COMMITMENT_MISMATCH", "RING_MISMATCH", "AGE_MISMATCH", "SCORE_MISMATCH",
          "MALFORMED_MESSAGE", "OUT_OF_PHASE", "TIMEOUT"}
REASONS = {"USER_QUIT", "QUORUM_LOST", "PROTOCOL_VIOLATION", "TIMEOUT"}
CATEGORIES = ("military", "treasury", "wonder", "civilian", "scientific", "commercial", "guilds")
# ! means network byte order; B=1 byte, H=2 bytes, I=4 bytes, 16s=session bytes.
# Layout: version/type/flags/reserved, session, sender, length, sequence, cumulative ACK.
HEADER = struct.Struct("!BBBB16sHHII")
ACK, RETRANSMIT = 1, 2
MAX_DATAGRAM = 1200


class WireError(ValueError):
    pass


def canonical(value):
    # Stable JSON bytes are essential when different peers hash the same logical data.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def room_id(room):
    # Use the same first 16 SHA256 bytes during both lobby and game traffic.
    return hashlib.sha256(room.encode("utf-8")).digest()[:16]


# Serialize the already-sorted participant list using the shared compact JSON form, then
# hash its bytes. Peers compare this digest to confirm that they agreed on the same roster
# contents.
def participants_hash(participants):
    return hashlib.sha256(canonical(participants)).hexdigest()


def chat_chunks(text):
    # Split ONLY chat, without new on-wire fields, respecting escaped JSON size.
    if not isinstance(text, str):
        raise WireError('chat text must be a string')
    chunks = []
    current = ''
    for char in text:
        candidate = current+char
        # Escaped JSON may be longer than the original UTF-8 chat text.
        if len(candidate.encode('utf-8')) > 1000 or len(canonical({'text': candidate}))+32 > MAX_DATAGRAM:
            chunks.append(current)
            current = char
        else:
            current = candidate
    return chunks+[current]


def reject_nonfinite(value):
    # Python's JSON reader accepts NaN and Infinity by default. Neither is valid on the wire.
    raise ValueError(f'nonfinite JSON number: {value}')


def unique_object(pairs):
    # Reject duplicate JSON keys rather than letting two parsers interpret them differently.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def card_commit(card, action, nonce):
    # Hash the exact card name, action and RAW nonce bytes, per our documented encoding.
    return hashlib.sha256(card.encode("utf-8") + action.encode("ascii") + bytes.fromhex(nonce)).hexdigest()


def integer(v, lo=0, hi=2**32-1):
    # bool is a Python int subclass, but true/false are not valid protocol integer values.
    return type(v) is int and lo <= v <= hi


# Require exactly the expected number of lowercase hexadecimal characters. This is used
# for nonces, commitments and identifiers, preventing different spellings or byte lengths
# from being accepted.
def hexstr(v, n):
    return isinstance(v, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", v) is not None


# Check required payload fields for the specific message type before game logic sees them.
# Helper checks enforce JSON types and bounds; message-specific branches enforce
# conditional fields and legal enum values.
def validate(kind, p):
    # Validate known fields, ignoring extension fields as mandated by 8.3.
    if not isinstance(p, dict):
        raise WireError("payload must be a JSON object")

    def need(key, valid):
        # Shared helper makes required-field validation consistent across all 25 types.
        if key not in p or not valid:
            raise WireError(f"{kind.name}: invalid or missing {key}")

    def number(key, lo=0, hi=2**32-1):
        need(key, integer(p.get(key), lo, hi))

    def text(key):
        value = p.get(key)
        need(key, isinstance(value, str) and bool(value) and len(value.encode('utf-8')) <= 1000)

    if kind == Kind.LOBBY_PRESENCE:
        # Presence introduces a random lobby identity and a reachable game endpoint.
        # Reject non-IPv4 addresses and ports outside the usable UDP range.
        need("lobby_peer_id", hexstr(p.get("lobby_peer_id"), 32))
        text("display_name")
        text("host")
        try:
            ipaddress.IPv4Address(p["host"])
        except ValueError as e:
            raise WireError("host must be IPv4") from e
        number("port", 1, 65535)
    elif kind == Kind.LOBBY_LEAVE:
        # Leaving names the pre-manifest lobby identity to remove from the roster.
        need("lobby_peer_id", hexstr(p.get("lobby_peer_id"), 32))
    elif kind == Kind.LOBBY_START_VOTE:
        # A proposal must contain 3-7 distinct lowercase identities already sorted
        # into their canonical order, so hashing and later ID assignment agree.
        participants = p.get("participants")
        need("participants", isinstance(participants, list) and 3 <= len(participants) <= 7)
        for participant in participants:
            need("participants", hexstr(participant, 32))
        need("participants", participants == sorted(set(participants)))
    elif kind == Kind.LOBBY_START_ACK:
        # The ACK names a whole roster by its SHA256 digest, not by repeating it.
        need("participants_hash", hexstr(p.get("participants_hash"), 64))
    elif kind == Kind.SEED_COMMIT:
        # Require a full SHA256 commitment; the later reveal must carry 32 nonce bytes.
        need("commitment", hexstr(p.get("commitment"), 64))
    elif kind == Kind.SEED_REVEAL:
        need("nonce", hexstr(p.get("nonce"), 64))
    elif kind == Kind.RING_CONFIRM:
        number("seat", 0, 6)
        text("wonder_board")
        need("wonder_side", p.get("wonder_side") in ("A", "B"))
    elif kind in {Kind.CARD_COMMIT, Kind.CARD_REVEAL, Kind.ACTION_ANNOUNCE, Kind.HAND_PASS}:
        # Turn-scoped messages must identify the Age and the turn they belong to.
        number("age", 1, 3)
        number("turn", 1, 6)
        if kind == Kind.CARD_COMMIT:
            need("commitment", hexstr(p.get("commitment"), 64))
        elif kind == Kind.HAND_PASS:
            # Ordinary turns shrink a seven-card hand by one card. Turn six passes
            # nothing because the second card is set aside rather than passed onward.
            cards = p.get("cards")
            need("cards", isinstance(cards, list) and len(cards) <= 7)
            for card in cards:
                need("cards", isinstance(card, str) and bool(card))
            if p["turn"] == 6:
                expected_cards = 0
            else:
                expected_cards = 7-p["turn"]
            if len(p["cards"]) != expected_cards:
                raise WireError("incorrect remaining hand length")
        else:
            action = p.get("action")
            need("action", isinstance(action, str) and action in ACTIONS)
            if kind == Kind.CARD_REVEAL:
                # Reveals always expose action/nonce, but only BUILD exposes card_id.
                need("nonce", hexstr(p.get("nonce"), 64))
                if p["action"] == "BUILD":
                    text("card_id")
            elif p["action"] == "BUILD":
                # A public build must identify the structure and describe payment.
                # Each purchased resource names a seller seat and positive quantity.
                text("card_id")
                payment = p.get("cost_paid")
                need("cost_paid", isinstance(payment, dict))
                if not integer(payment.get("coins")) or not isinstance(payment.get("resources_bought"), list):
                    raise WireError("invalid cost_paid")
                for purchase in payment["resources_bought"]:
                    if not isinstance(purchase, dict):
                        raise WireError("invalid resources_bought")
                    if not integer(purchase.get("from_seat"), 0, 6):
                        raise WireError("invalid resources_bought")
                    if purchase.get("resource") not in RESOURCES or not integer(purchase.get("qty"), 1, 7):
                        raise WireError("invalid resources_bought")
            elif p["action"] == "WONDER_STAGE":
                # A Wonder action identifies the next stage, not the tucked card.
                number("stage_index", 1, 4)
    elif kind in {Kind.RESOURCE_QUERY, Kind.RESOURCE_OFFER, Kind.RESOURCE_BUY}:
        # Negotiate one named resource. Offers allow zero availability, while actual
        # queries/purchases require positive quantities and prices of one or two coins.
        resource = p.get("resource")
        need("resource", isinstance(resource, str) and resource in RESOURCES)
        if kind == Kind.RESOURCE_OFFER:
            number("qty_available", 0, 7)
            number("price_per_unit", 1, 2)
        else:
            number("qty", 1, 7)
            if kind == Kind.RESOURCE_BUY:
                number("coins", 1, 14)
    elif kind == Kind.AGE_END:
        # The checkpoint reports the completed Age and total public shield production.
        number("age", 1, 3)
        number("shields", 0, 100)
    elif kind == Kind.SCORE_REPORT:
        # Require every category and total. Negative military losses make the military
        # and total fields signed; the other categories cannot be negative.
        for c in CATEGORIES + ("total",):
            # Military and total CAN be negative despite 8.2's unsigned wording.
            if c in {"military", "total"}:
                minimum = -100
            else:
                minimum = 0
            number(c, minimum, 10000)
    elif kind == Kind.GAME_END:
        # Final rankings contain one entry per live seat. Check the row shapes and
        # reject duplicate seats before comparing the ranking with local results.
        number("winner_seat", 0, 6)
        scores = p.get("final_scores")
        need("final_scores", isinstance(scores, list) and 3 <= len(scores) <= 7)
        seats = set()
        for score in scores:
            if not isinstance(score, dict):
                raise WireError("invalid final_scores entry")
            if not integer(score.get("seat"), 0, 6):
                raise WireError("invalid final_scores entry")
            if not integer(score.get("total"), -100, 10000) or not integer(score.get("coins"), 0, 10000):
                raise WireError("invalid final_scores entry")
            if score["seat"] in seats:
                raise WireError("duplicate final seat")
            seats.add(score["seat"])
    elif kind == Kind.ERROR:
        # Every error names a code, offending seat and explanatory detail. A resource
        # timeout can additionally carry one incident ID for independent corroboration.
        code = p.get("code")
        need("code", isinstance(code, str) and code in ERRORS)
        number("offending_peer", 0, 6)
        text("detail")
        if "incident_id" in p:
            if p["code"] != "TIMEOUT" or not hexstr(p["incident_id"], 16):
                raise WireError("invalid incident_id")
    elif kind == Kind.PING:
        # PING/PONG tokens are nonnegative integer values copied without alteration.
        number("sent_at_ms", 0, 2**63-1)
    elif kind == Kind.PONG:
        number("echo_sent_at_ms", 0, 2**63-1)
    elif kind == Kind.DISCONNECT:
        # The reason enum distinguishes voluntary exits from protocol/quorum failures.
        reason = p.get("reason")
        need("reason", isinstance(reason, str) and reason in REASONS)
    elif kind in {Kind.DIRECT_MESSAGE, Kind.GROUP_MESSAGE}:
        # Measure chat in encoded bytes: a Unicode character can take several bytes.
        value = p.get("text")
        need("text", isinstance(value, str) and len(value.encode('utf-8')) <= 1000)


# Base payload fields for each wire type. Optional action-specific fields are
# selected below after validation, so extensions never enter the public game log.
PAYLOAD_FIELDS = {
    Kind.LOBBY_PRESENCE: ('lobby_peer_id', 'display_name', 'host', 'port'),
    Kind.LOBBY_LEAVE: ('lobby_peer_id',),
    Kind.LOBBY_START_VOTE: ('participants',),
    Kind.LOBBY_START_ACK: ('participants_hash',),
    Kind.HELLO: (),
    Kind.HELLO_ACK: (),
    Kind.SEED_COMMIT: ('commitment',),
    Kind.SEED_REVEAL: ('nonce',),
    Kind.RING_CONFIRM: ('seat', 'wonder_board', 'wonder_side'),
    Kind.CARD_COMMIT: ('age', 'turn', 'commitment'),
    Kind.CARD_REVEAL: ('age', 'turn', 'action', 'nonce'),
    Kind.ACTION_ANNOUNCE: ('age', 'turn', 'action'),
    Kind.HAND_PASS: ('age', 'turn', 'cards'),
    Kind.RESOURCE_QUERY: ('resource', 'qty'),
    Kind.RESOURCE_OFFER: ('resource', 'qty_available', 'price_per_unit'),
    Kind.RESOURCE_BUY: ('resource', 'qty', 'coins'),
    Kind.AGE_END: ('age', 'shields'),
    Kind.SCORE_REPORT: CATEGORIES + ('total',),
    Kind.GAME_END: ('winner_seat', 'final_scores'),
    Kind.ERROR: ('code', 'offending_peer', 'detail', 'incident_id'),
    Kind.PING: ('sent_at_ms',),
    Kind.PONG: ('echo_sent_at_ms',),
    Kind.DISCONNECT: ('reason',),
    Kind.DIRECT_MESSAGE: ('text',),
    Kind.GROUP_MESSAGE: ('text',),
}


def known_payload(kind, p):
    # Keep the base fields, then add the fields that this action exposes publicly.
    fields = PAYLOAD_FIELDS[kind]
    if kind == Kind.CARD_REVEAL:
        if p.get('action') == 'BUILD':
            fields += ('card_id',)
    elif kind == Kind.ACTION_ANNOUNCE:
        if p.get('action') == 'BUILD':
            fields += ('card_id', 'cost_paid')
        elif p.get('action') == 'WONDER_STAGE':
            fields += ('stage_index',)
    result = {}
    for field in fields:
        if field in p:
            result[field] = p[field]
    if kind == Kind.ACTION_ANNOUNCE and p['action']=='BUILD':
        purchases = []
        for item in p['cost_paid']['resources_bought']:
            purchases.append(dict(from_seat=item['from_seat'], resource=item['resource'], qty=item['qty']))
        result['cost_paid'] = dict(coins=p['cost_paid']['coins'], resources_bought=purchases)
    if kind == Kind.GAME_END:
        scores = []
        for item in p['final_scores']:
            scores.append(dict(seat=item['seat'], total=item['total'], coins=item['coins']))
        result['final_scores'] = sorted(scores, key=lambda row: row['seat'])
    return result


@dataclass(frozen=True)
class Packet:
    kind: Kind
    session: bytes
    sender: int
    seq: int = 0
    ack: int = 0
    flags: int = 0
    payload: dict | None = None

    # Recognize an ACK-flagged packet with no JSON body as a transport acknowledgment. An
    # ordinary game message may also carry the ACK flag, but still has a payload and must
    # be delivered.
    @property
    def bare_ack(self):
        return bool(self.flags & ACK) and self.payload is None

    # Validate local header values and payload fields, encode UTF-8 JSON, and measure
    # actual bytes. Enforce the 1200-byte ceiling before packing the fixed binary header
    # and appending its body.
    def encode(self):
        # Sender IDs 1..7 belong to the manifest; 65535 is the pre-manifest lobby sentinel.
        if len(self.session) != 16 or not (integer(self.sender, 1, 7) or self.sender == 65535):
            raise WireError("invalid header identity")
        if self.sender == 65535 and self.kind not in LOBBY:
            raise WireError("sentinel only allowed for lobby")
        if self.kind in LOBBY and self.sender != 65535:
            raise WireError("lobby requires sentinel")
        if not integer(self.seq) or not integer(self.ack):
            raise WireError("sequence out of range")
        if self.bare_ack:
            # A bare ACK has no JSON body and does not consume a reliable sequence.
            if self.kind not in RELIABLE or self.seq != 0:
                raise WireError('bare ACK requires a reliable type and sequence 0')
            body = b""
        else:
            validate(self.kind, self.payload)
            body = canonical(self.payload)
        if HEADER.size + len(body) > MAX_DATAGRAM:
            raise WireError("datagram exceeds 1200 bytes; shorten payload")
        # Length counts UTF-8 BYTES; reserved flags/byte are always zero when sending.
        return HEADER.pack(1, int(self.kind), self.flags & 3, 0, self.session,
                           self.sender, len(body), self.seq, self.ack) + body

    # Reject invalid datagram size, header version, sender identity or payload length
    # before parsing JSON. Handle a bare ACK separately; otherwise validate the decoded
    # object and discard unknown fields.
    @classmethod
    def decode(cls, data):
        # Check framing before unpacking/parsing so short or oversized UDP input is safe.
        if not HEADER.size <= len(data) <= MAX_DATAGRAM:
            raise WireError("datagram size outside 32..1200")
        version, kind, flags, _, session, sender, length, seq, ack = HEADER.unpack_from(data)
        if version != 1 or length != len(data)-HEADER.size or not (1 <= sender <= 7 or sender == 65535):
            raise WireError("invalid version, payload length, or sender")
        try:
            kind = Kind(kind)
        except ValueError as e:
            raise WireError("unknown message type") from e
        if (kind in LOBBY) != (sender == 65535):
            raise WireError("incorrect lobby sentinel")
        if not length and flags & ACK:
            if kind not in RELIABLE or seq != 0:
                raise WireError('invalid bare ACK')
            payload = None
        else:
            try:
                # JSON remains the required WIRE format even though stored card data is Python.
                payload = json.loads(data[HEADER.size:].decode('utf-8'), object_pairs_hook=unique_object,
                                     parse_constant=reject_nonfinite)
            except (ValueError, UnicodeError, RecursionError) as e:
                raise WireError("invalid UTF-8/JSON") from e
            try:
                validate(kind, payload)
            except (TypeError, KeyError, UnicodeError) as e:
                raise WireError("invalid field type") from e
            payload = known_payload(kind, payload)
        return cls(kind, session, sender, seq, ack, flags, payload)


# Convert an Age/turn pair to a comparable protocol step number.
def ordinal(age, turn):
    # Flatten Age/turn into a comparable number (1..18 during normal play).
    return (age-1)*6+turn
