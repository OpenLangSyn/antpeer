# AntPeer Baseline

**Version:** 3.0.0
**Last updated:** 2026-03-30

## Overview

Pure C++17 peer library for Antheos bus communication. Four components: Bus
(transport abstraction), Server (service endpoint), Client (service consumer),
FrameExtractor (protocol-correct frame extraction from byte streams).
Static library (`libantpeer.a`). Namespace `antpeer`.

Rewritten from C11 (AP-04). Ported to C++ APIs (AP-05): internally uses
`membus::Bus`, `sockbus::Bus`, `antheos::Context` and stateless frame builders.
No C API usage. No trace dependency.

## Components

### Bus (`antpeer.hpp` — abstract base class)

Abstract base class `Bus` with virtual methods. Two implementations:

| Backend | Factory | Notes |
|---------|---------|-------|
| MemBus | `antpeer::membus_open(name, size)` | POSIX shm, stale detection via /proc/*/maps |
| SockBus | `antpeer::sockbus_open(name)` | TCP sockets, creates broker if needed (tolerates EEXIST, EADDRINUSE, EADDRNOTAVAIL on create — connects as client to existing broker) |

Virtual operations: `write`, `read`, `reopen`, `is_open`, `name`.
Factories return `std::unique_ptr<Bus>`. Throw `std::system_error` on failure.

### Server (`antpeer::Server` — Pimpl)

Service endpoint. Init with `init(bus, oid, did, iid, service_name)`, run poll
loop with `run()`. IID is caller-provided (assigned by IDReg at design time).
No unsolicited OFFER broadcast at init — services are discovered via Q→O→A only.

Two handler modes:
- **Request handler** (`on_request`): receives SID + command. Auto-finishes
  session on return.
- **Session handler** (`on_session`): receives SID + MID + body. Manages
  reply/finish manually.

Notification handler:
- **Notify handler** (`on_notify`): receives N-verb broadcast event body.
  Optional — N-verbs are silently dropped if no handler is registered.

Threaded dispatch (opt-in):
- `set_dispatch_threads(n)` — when n > 0, request callbacks run on a worker pool
  instead of inline in the poll loop. Workers queue replies back; the poll loop
  drains them (all `ctx_` access stays single-threaded). Default n=0: inline.
  Must be called before `run()`.

Outbound: `reply()`, `notify()`, `broadcast()`, `finish()`, `offer_additional()`,
`send_verify(bid)` (registers name for Q-handler response, no broadcast).

Identity callbacks:
- **Accept callback** (`on_accept`): fires when a peer sends Accept. Receives
  peer BID. Server auto-sends Verify to learn peer's OID:DID:IID.
- **Verify callback** (`on_verify`): fires when Verify response arrives with
  3 identity words (OID, DID, IID). Receives `PeerIdentity` struct.

Auth (Level 2, Z-verb):
- `require_auth(path)` — loads trusted keys from config file. After V exchange,
  server auto-sends Z-challenge (random nonce). Peer must sign with Ed25519 key
  matching a trusted key for that OID.
- **Auth callback** (`on_auth`): fires after Z-response is verified. Receives
  `PeerIdentity` and `bool authenticated`.
- If auth fails or key is unknown, server sends `!X AUTH_FAILED`.
- Without `require_auth()`: Z exchange is skipped (backward compatible).

Relay Auth (multi-hop Z-verb):
- `add_route(target_bid, path, my_index)` — register a relay path to a remote peer.
  When auth is required and a route exists, server sends `relay_auth_challenge` (Z-verb
  wrapped in Relay frame with PATH + index) instead of direct Z-challenge.
- Server's `on_relay` callback processes relayed Z-responses from remote peers.

Identity lookup:
- `peer_identity(bid)` — returns cached `PeerIdentity*` for a BID (nullptr if unknown).
- `peer_bid_for_session(sid)` — resolves SID to peer BID via explicit `O:<BID>`
  ownership header sent by the client in the first K-verb of each session.

Handles bus-level verbs automatically: E (establish→conflict detection),
C (conflict→BID retry), P (ping→ack), Q (query→offer),
A (accept→track peer + auto-verify), V (verify→respond with identity / receive identity),
F (finish→cleanup), L (locate→respond),
U (resume→respond or reject expired), X (exception→log + notify handler).

### PeerIdentity (`antpeer::PeerIdentity` — value type)

Resolved peer identity from Verify protocol:
- `bid` — peer's ephemeral Bus Identifier
- `oid` — Organization ID (registry-defined)
- `did` — Device/type ID (origin-defined)
- `iid` — Instance ID (origin-defined)
- `verified()` — returns true if OID is non-empty

### Client (`antpeer::Client` — Pimpl)

Service consumer. Init with `init(bus, oid, did, iid)`. IID is caller-provided
(assigned by IDReg at design time). Discovers services, maintains persistent sessions.

Auth (Level 2):
- `set_auth_key(path)` — loads Ed25519 private key from file. Client auto-responds
  to Z-challenges by signing the nonce and sending a Z-response.
- Without `set_auth_key()`: Z-challenges are ignored (will fail auth).

Relay Auth (multi-hop Z-verb):
- `set_route(path, my_index)` — register relay path for multi-hop auth responses.
  When a relayed Z-challenge arrives (via `on_relay`), client signs and responds via
  `relay_auth_response` using the configured route.

Key operations:
- `discover(service, timeout_ms)` — Q→O→A handshake
- `call(command, timeout_ms, reply, reply_max)` — K-verb RPC, returns bytes / 0 / -1
- `call(command, timeout_ms)` → `std::string` overload
- `fire(command)` — send without waiting
- `ensure_connected(timeout_ms)` — reconnect if needed
- `reconnect()` — full bus reopen + re-establish

Session recovery: on timeout, transitions to SUSPENDED. Recovery tries
session resume (locate + resume) then falls back to rediscovery.

Required peer mode: if `set_required(true)` and peer is unrecoverable,
calls shutdown callback. Without required, returns 0 (timeout) gracefully.

### FrameExtractor (`antpeer::FrameExtractor` — Pimpl)

Protocol-correct Antheos frame extractor for unframed byte streams.
Extracts complete frames (head + optional BLOB tail) from raw bytes — the
kind produced by `Bus::read()` on MemBus (unframed shared memory).

Uses `antheos::Parser` for head parsing (SOM/words/EOM) and BLOB word
detection, then counts tail bytes directly (bypasses parser's 4KB tail
buffer — supports arbitrarily large tails).

Key operations:
- `on_frame(cb)` — register callback for complete frames
- `feed(data, len)` — feed raw bytes (may emit zero or more frames)
- `reset()` — discard partial state
- `total_frames()` / `parse_errors()` — lifetime counters

BLOB tail size decoding supports all Antheos radix formats: binary, octal,
decimal, hex, and base-32.

## Internal Design

- **Error handling:** Exceptions for lifecycle (bus open, construction),
  return codes for operations (call, reply, discover).
- **IID:** Caller-provided string, passed through to `antheos::Context`.
  Assigned by IDReg at design time (permanent, stable across restarts).
- **BID Establish/Conflict (§9.1):** Full protocol implementation. BIDs start
  at `BID_MIN_LEN` (2 chars) and grow only on collision. During init, the peer
  sends Establish, pumps the bus for 50ms, and retries with a longer BID if a
  Conflict is received. Sends BID_OVERFLOW exception and aborts if BID_MAX_LEN
  (16) is exceeded. Established peers respond to incoming Establish messages for
  their BID with Conflict frames. Self-echo on shared-memory buses is handled via
  a `bid_established` flag — Conflict responses are only sent after establishment.
- **BID generation:** `antheos::id::bid_generate()` with `/dev/urandom`
  entropy. Default length `BID_MIN_LEN` (2 chars, base-32 = 1024 candidates).
- **Antheos Exceptions (§13):** Both Server and Client send spec-defined
  exception frames on error conditions. Server sends `BID_OVERFLOW` (establish
  failure), `SESSION_EXPIRED` (resume for timed-out session), `SESSION_NOT_FOUND`
  (resume for unknown SID). Client sends `BID_OVERFLOW` (establish failure),
  `SERVICE_UNKNOWN` (discovery timeout and required-peer recovery failure).
  Server handles incoming exceptions via 'X' handler (logs to stderr, forwards
  to notify handler if registered). Client logs incoming exceptions to stderr.
- **Antheos integration:** `antheos::Context` with lambda callbacks (no
  static trampolines). Stateless builders (`antheos::session::call`,
  `antheos::bus::exception`, etc.) for Client RPC and Server event responses.
- **Bus backends:** `std::optional<membus::Bus>` / `std::optional<sockbus::Bus>`
  with RAII lifecycle. Exception-to-return-code translation at Bus interface.
- **Session tracking:** `std::vector` bounded by MAX_SESSIONS/MAX_PEERS limits,
  swap-and-pop removal. Sufficient for expected workloads.
- **Threading:** Server `run()` uses `std::atomic<bool>` for stop signal.
  Threaded dispatch (opt-in): work queue dispatches request callbacks to a
  worker pool; response queue drains back on the poll loop. All `ctx_` and bus
  read access stays on the poll thread. `reply()` detects worker context via
  `thread_local` flag and routes to response queue instead of `ctx_` directly.
  Client uses `std::mutex` + `std::condition_variable` for response wait.
  Bus-level `write()` is thread-safe (MemBus process-shared mutex).
- **Timeouts:** `std::chrono::steady_clock` + deadline comparison.
- **Pimpl:** Server and Client use `struct Impl` with `std::unique_ptr<Impl>`.

## Dependencies

| Library | What For |
|---------|----------|
| libantheos | Antheos protocol codec |
| libmembus | Shared memory transport |
| libsockbus | TCP socket transport |
| libpthread | std::mutex, std::thread |
| librt | Shared memory (POSIX) |
| libssl, libcrypto | Ed25519 auth (OpenSSL 3.0 EVP API) |

## Tests

87 unit tests in `tests/unit_test.cpp` + 48 in `tests/test_ed25519.cpp`. Bus/Server/Client/Identity/Auth tests use MemBus transport.
Identity tests cover: PeerIdentity struct, accept callback, verify round-trip,
server-to-server verify, unverified peer lookup, SID→peer resolution, multiple
peers verify, explicit send_verify.
FrameExtractor tests construct raw Antheos wire bytes directly.

| Category | Tests | Coverage |
|----------|-------|----------|
| Bus | 10 | open/close, write/read, reopen, read-empty, empty name, zero size, factory throws, large I/O, multi-write, reopen name preservation |
| Server | 18 | create/destroy, init, establish, stop, broadcast, handler+reply, session handler, default state, bad args, double destroy, unknown SID reply/finish/notify, offer_additional, bid before init, expiry, multi-broadcast, empty event |
| Client | 20 | create/destroy, init, discover, timeout, fire, close, notify, multi-call, required-shutdown, default state, bad args, double destroy, call/fire not connected, null command, discover timeout/empty service, state transitions, peer_bid before discover |
| FrameExtractor | 15 | create/destroy, simple frame, BLOB tail, tail with SOM/EOM bytes, multiple frames, partial feed, partial feed with tail, garbage before SOM, large tail (8KB, exceeds parser limit), multiple BLOB words, reset, no callback, tail then next frame, hex radix BLOB, move semantics |
| Integration | 6 | finish handler, multi-client, large payload, empty command, small reply buffer truncation, null reply buffer |
| Misc | 1 | IID caller-provided passthrough |
| Identity | 8 | PeerIdentity struct, accept callback, verify roundtrip, server-to-server verify, unverified peer, SID→peer resolution, multiple peers verify, explicit send_verify |
| Threaded Dispatch | 4 | basic echo, concurrent 3-client, slow handler, stop during active workers |
| Auth (Z-verb) | 3 | auth success (full challenge-response), wrong key rejection, no-auth backward compat |
| Relay Auth | 2 | route API (add_route/set_route), relay auth success (full relay Z challenge-response) |
| Ed25519 (separate) | 48 | keygen, sign/verify, nonce, key I/O, trusted key store, hex utils, challenge-response flow |

## Build

```bash
make              # libantpeer.a
make test         # build + run 87+48 unit tests
sudo make install # /usr/local/lib + /usr/local/include
make clean
```

Flags: `-std=c++17 -Wall -Wextra -Werror -O2 -fPIC`
Links: `-lantheos -lmembus -lsockbus -lssl -lcrypto -lpthread -lrt`

## Build Artifacts

```
build/libantpeer.a    — Static library
build/unit_test        — Test binary
```

## Install Locations

```
/usr/local/lib/libantpeer.a
/usr/local/include/antpeer.hpp
/usr/local/include/Ed25519Utils.hpp
```

## Key Files

| What | Where |
|------|-------|
| Public header | include/antpeer.hpp |
| Ed25519 header | include/Ed25519Utils.hpp |
| Implementation | src/antpeer.cpp |
| Ed25519 impl | src/Ed25519Utils.cpp |
| Tests | tests/unit_test.cpp (85) |
| Ed25519 tests | tests/test_ed25519.cpp (48) |
| Baseline | docs/baseline/antpeer.md |
| Backlog | BACKLOG.md |
