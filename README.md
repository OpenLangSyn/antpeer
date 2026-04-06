# libantpeer

C++17 peer library for [Antheos](https://github.com/OpenLangSyn/antheos) bus communication.

Transport abstraction, service endpoints, service consumers, and Ed25519 authentication.
Built on [libantheos](https://github.com/OpenLangSyn/antheos),
[libmembus](https://github.com/OpenLangSyn/membus), and
[libsockbus](https://github.com/OpenLangSyn/sockbus).

## Build

```bash
make              # Build libantpeer.a + libantpeer.so
make test         # Build and run all 135 tests (87 + 48)
make install      # Install to /usr/local (sudo required)
make clean        # Remove build artifacts
```

Requires: `g++` with C++17, Linux, OpenSSL 3.0,
[libantheos](https://github.com/OpenLangSyn/antheos),
[libmembus](https://github.com/OpenLangSyn/membus),
[libsockbus](https://github.com/OpenLangSyn/sockbus).

## API

Two public headers: `#include <antpeer.hpp>` and `#include <Ed25519Utils.hpp>`

```cpp
// Transport
auto bus = antpeer::membus_open("my_bus");     // Shared memory
auto bus = antpeer::sockbus_open("host:9000"); // TCP socket

// Server (service endpoint)
antpeer::Server srv(std::move(bus), "OID", "DID", "SVC");
srv.on_request([](auto& ctx) { ctx.reply("response"); });
srv.on_session([](auto& ctx) { /* session messages */ });
srv.require_auth("/path/to/trusted_keys");     // Ed25519 auth
srv.run();                                      // Poll loop

// Client (service consumer)
antpeer::Client cli(std::move(bus), "OID", "DID");
cli.discover("TARGET_SVC");                     // Find service
auto n = cli.call("verb payload", buf, sizeof(buf), 5000); // RPC
cli.set_auth_key("/path/to/private.key");       // Ed25519 auth
```

## Features

- **Transport abstraction**: Shared memory (membus) and TCP (sockbus) via `Bus` base class.
- **Server**: Request/session/notify handlers, threaded dispatch, session expiry.
- **Client**: Discover/call/fire operations, auto-reconnect with session recovery.
- **Ed25519 auth**: Direct and multi-hop relay authentication (Z-verb, Level 2).
- **FrameExtractor**: Protocol-correct Antheos frame extraction from byte streams.
- **Pimpl**: Stable ABI, no implementation details in public headers.

See the [Antheos Protocol Spec](https://github.com/OpenLangSyn/antheos/blob/main/docs/ANTHEOS_PROTOCOL_SPEC.md) for the wire protocol.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for coding standards and how to contribute.

## License

MIT License — see [LICENSE](LICENSE).
