# Changelog

## v3.1.0 — 2026-04-03

Open-source release under MIT license.

- MIT license (was proprietary)
- SPDX-License-Identifier headers in all source files
- README, CONTRIBUTING.md, CHANGELOG
- 135 tests (87 unit + 48 crypto)

## v3.0.0 — 2026-03-30

Multi-bus-hop Z-verb relay authentication.

- Route struct and add_route()/set_route() for multi-hop relay paths
- Relay Z-challenge/response handling in Server and Client
- MESSAGE (~) word encoder in libantheos
- 87 + 48 tests

## Pre-release History

| Date | Change |
|------|--------|
| 2026-03-30 | AP-11: Ed25519 auth (Z-verb). Ed25519Utils crypto primitives, require_auth(), set_auth_key(). 85+48 tests. |
| 2026-03-30 | AP-10: Threaded dispatch. set_dispatch_threads(n) worker pool. 82 tests. |
| 2026-03-28 | AP-09: Antheos exceptions. SESSION_NOT_FOUND, SERVICE_UNKNOWN, Server X handler. |
| 2026-03-28 | AP-08: Establish/Conflict protocol (BID collision handling). |
| 2026-03-27 | AP-07: Remove OFFER broadcast — demand-driven discovery only. |
| 2026-03-27 | AP-06: FrameExtractor with BLOB tail support. |
| 2026-03-27 | AP-05: Port to C++ APIs (membus::Bus, sockbus::Bus, antheos::Context). |
| 2026-03-27 | AP-04: C++17 rewrite from C11. |
| 2026-03-16 | AP-03: Purity audit + depth test suite 21→55. |
| 2026-03-16 | AP-02: Migrate all services from antserver. |
| 2026-03-15 | AP-01: Initial C11 port from antserver. |
