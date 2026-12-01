# 7 Wonders Draft Protocol

CSNETWK Machine Project implementing RFC 7WD-1 in Python.

## Members

- Joaquin Acosta
- Samuel Belvis
- Lerwin Cheng
- Mateo Pangilinan

## Overview

The application supports 3-7 independent peers playing a three-Age card-drafting game over UDP. Peers discover each other through a broadcast lobby, establish a full mesh, derive the shared seed and deal independently, and cross-check public actions and final scores.

## Build and run

### Requirements

- Python 3.11 or later.
- All players on the same broadcast-domain LAN.
- Firewall permission for Python to send and receive UDP traffic.

The application uses the Python standard library. Compilation and external package installation are unnecessary.

Keep these runtime files together.

| File | Purpose |
| --- | --- |
| `main.py` | Startup, terminal commands and session phases |
| `protocol.py` | Packet header, JSON payloads and validation |
| `network.py` | UDP sockets, reliability, lobby and liveness |
| `game.py` | Drafting, trading, military and scoring |
| `card_data.py` | Referenced card and Wonder data |

Open a terminal in the project folder and check Python.

```powershell
python --version
python main.py --help
```

On Windows, `py -3` can replace `python` when the Python launcher is installed.

### Start four players

Open four terminals in the project folder and run one command in each.

```powershell
python main.py --room csnetwk-demo --name "Joaquin Acosta" --verbose
python main.py --room csnetwk-demo --name "Samuel Belvis" --verbose
python main.py --room csnetwk-demo --name "Lerwin Cheng" --verbose
python main.py --room csnetwk-demo --name "Mateo Pangilinan" --verbose
```

For separate computers, copy the project to each computer and run the corresponding command. All players must use the same room code. The session starts automatically after the roster settles and every participant acknowledges it.

The lobby uses UDP port 7777 by default. Each peer uses a separate game port, assigned automatically unless specified.

To select a reachable LAN address and game port, replace the example address with that computer's IPv4 address.

```powershell
python main.py --room csnetwk-demo --name "Mateo Pangilinan" --verbose --advertise-host 192.168.1.104 --game-port 7804
```

Game and lobby ports must differ. All peers should use the same Wonder-side setting. Add `--both-sides` on every peer to enable seeded A/B assignments. The default uses Side A.

### Verbose mode

Add `--verbose` when launching a peer. Logs show sent and received datagrams, message types, endpoints, peer IDs, sequence and ACK numbers, flags, payloads, and available RTT/RTO measurements.

Toggle logging during a session with these terminal commands.

```text
verbose on
verbose off
```

### Playing

Card numbers in the hand display start at 1.

| Command | Purpose |
| --- | --- |
| `status` | Show phase, live peers and endpoints |
| `hand` | Show your hand and payable actions |
| `build 1` | Build the selected structure |
| `wonder 1` | Use the selected card for the next Wonder stage |
| `discard 1` | Discard the selected card for three coins |
| `board` | Inspect public boards |
| `scores` | Show locally computed scores |
| `say <text>` | Broadcast chat |
| `dm <peer ID> <text>` | Send private chat |
| `quit` or `leave` | Leave the lobby or session |

Build, Wonder and discard commands also accept an exact card name. Trading runs automatically after a payable action is committed. Chat does not advance game barriers or enter the public log.

The RFC default turn timeout is eight seconds. For a slower human demonstration, apply the same optional override on all peers.

```powershell
python main.py --room csnetwk-demo --name Joaquin --verbose --timer turn_timeout=60
```

## Testing

Run the unit and integration tests.

```powershell
python -B -m unittest discover -s tests -v
```

Run the full verification suite.

```powershell
python -B tools/verify.py
```

The latest verified run passed 100 tests and 17 complete UDP games across 3-7 players. The suite exercises loss, duplication, reordering, crashes, resource-timeout consensus, all 25 message types, matching public logs and final scores.

Each full run saves a timestamped report, peer logs and results under `outputs/verification/`. The last verified report is `outputs/verification/20261201-170834/report.json`.

## Work distribution matrix

Checkmarks indicate proposed task assignments for team confirmation.

| Task / Feature | Joaquin Acosta | Samuel Belvis | Lerwin Cheng | Mateo Pangilinan |
| --- | :---: | :---: | :---: | :---: |
| UDP socket handling, message framing, and per-peer channel management | ✓ | | | |
| Lobby Phase, presence gossip, roster convergence and session formation | | ✓ | | |
| Randomness Ceremony and Ring/Wonder/Guild derivation through commit-reveal | | ✓ | | |
| Draft Turn engine, commit-reveal, hand passing, all Ages and turns | | | ✓ | |
| Resource Trading logic | | | ✓ | |
| Military Resolution and End-of-Game scoring consensus | | | | ✓ |
| Peer disconnection consensus and error handling | ✓ | | | |
| Message serialisation/deserialisation for all message types | ✓ | | | |
| Verbose mode, message logging and toggle on/off | | | | ✓ |
| Testing and interoperability | ✓ | ✓ | ✓ | ✓ |
| README, documentation and AI disclosure | | | | ✓ |

## AI usage disclosure

OpenAI ChatGPT was used to explain the specifications.

## Known limitations and RFC choices

- **Zero-payment builds.** Sections 7.8 and 7.11 require a satisfied chain predecessor for every zero-payment BUILD. Printed-free cards, own production and Olympia A's printed allowance cannot bypass that requirement.
- **Turn-six unused card.** Section 7.8 silently sets aside the final card, including for Babylon B. It produces no rewards, reveal or extra action. HAND_PASS is empty.
- **Halikarnassus.** The RFC provides no message for choosing a discarded card. The implementation derives the first eligible card by name and Age and records the effect locally.
- **Stage payments.** Wonder-stage announcements contain no payment allocation, so peers derive the same cheapest valid allocation.
- **First missed commit.** Retry the same turn's commit collection once before disconnecting a peer. A local selection timeout commits a normal discard during that retry; hands and live seats are not skipped.
- **Scoring gaps.** Expected scores are frozen on entry to SCORING. Complete points-and-coins ties use the lowest original seat. A copied Scientists Guild adds its incremental score to Guilds. Military and total accept negative values for defeat penalties.
- **Network reachability.** Discovery requires a shared broadcast domain. NAT, wireless client isolation and firewalls can prevent discovery.
- **Permanent channel failure.** A failed directed channel can stall a hand pass while other channels remain healthy, as described in sections 6.3 and 12.4.
- **Security.** The shared seed makes other hands reconstructible by a modified client. UDP messages lack cryptographic sender authentication, and coin balances have no independent escrow.
- **Interoperability.** Implementations must agree on the details left open by the RFC, including byte order, ACK-only encoding, hashing, shuffle PRNG, lobby ACK attribution and error-detail conventions.
- **Testing environment.** Verification used independent processes on one Windows computer. Separate-device LAN operation and interoperability with a separately written client remain unverified.

## References

- [Supplied RFC 7WD-1](docs/RFC_7WD-1.txt)
- [Implementation profile and RFC gap resolutions](docs/rfc-profile.md)
- [Testing instructions and coverage](docs/testing.md)
