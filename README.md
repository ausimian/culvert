# tls-stream

An independent Lean 4 library for asynchronous TLS clients and STARTTLS. It uses OpenSSL over Lean’s standard TCP transport and runs network I/O on Lean’s existing libuv event loop.

## Build

The project pins Lean **4.37.0-rc2**, which provides explicit TCP socket close. Install [elan](https://github.com/leanprover/elan), a C compiler, `pkg-config`, and OpenSSL **3.5 or later** with development headers. Use the OpenSSL 3.5 LTS series for new deployments.

On Debian 13, install `build-essential pkg-config libssl-dev libzstd-dev zlib1g-dev ca-certificates`. On macOS, install the Homebrew packages and build the library.

```sh
brew install pkgconf openssl@3
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
lake build
```

Lake builds the C shim as a shared library and propagates it through the Lean library target. For custom OpenSSL installations, set `PKG_CONFIG_PATH` or supply both `TLS_STREAM_OPENSSL_CFLAGS` and `TLS_STREAM_OPENSSL_LIBS` as newline-separated compiler and linker arguments. On Linux, use position-independent `libssl.a` and `libcrypto.a` from your system OpenSSL installation. The shim keeps those definitions private because Lean exports bundled crypto symbols of its own. Custom linker overrides on Linux must include the two archive paths. The shim compiles with warnings enabled but not fatal. Set `TLS_STREAM_WERROR=1` to treat them as errors, as CI does. Run executables with `lake exe` or `lake env` so the loader can find the shim. For standalone deployment, put the shim and its OpenSSL dependencies on the platform’s library search path.

## Use as a dependency

Pin the same toolchain in your project. Add the Lake dependency with a revision your GitHub account can access.

```lean
require «tls-stream» from git "https://github.com/ausimian/tls-stream.git" @ "feat/client-tls"
```

Use a commit SHA in place of the branch to pin the source.

```lean
import TLS
open Std.Async

def exchange (address : Std.Net.SocketAddress) (payload : ByteArray) :
    Async (Option ByteArray) := do
  let tls ← TLS.Socket.connect address { peer := .dns "example.org" }
  try
    tls.send payload
    tls.recv? 4096
  finally
    tls.close
```

The transport address and certificate identity are independent. Use `.dns` for DNS identity and SNI, or `.ip` for an IP subject alternative name. `TLS.Socket.connectHost host port settings` resolves the address and uses the original hostname for both DNS identity and SNI. It takes a `TLS.ClientSettings`, which holds the trust store and timeouts but no peer identity, so `TLS.Socket.connectHost "example.org" 443` needs no further configuration. To reuse a `TLS.ClientConfig`, pass `config.toClientSettings`. The default trust store is OpenSSL’s CA file and directory, including `SSL_CERT_FILE` and `SSL_CERT_DIR` if set. Use `.pemFile` for an application-specific CA bundle. TLS 1.2 is the minimum version.

The client reuses OpenSSL contexts for regular CA bundles. System trust uses the cache when OpenSSL loads a CA bundle file. New connections pick up bundle replacements and changes to file metadata. Replace bundles atomically to ensure that updates are detected on filesystems with coarse timestamp resolution. For a system CA directory, rebuild its hashed entries when updating certificates so that directory metadata changes and new connections reload the store.

Import `TLS.Http` for a `Std.Http.Transport (TLS.Stream α)` instance. The instance supplies encrypted stream I/O to the standard HTTP machinery. Use `TLS.Transport` to provide a custom reliable byte transport with explicit close.

## STARTTLS

Use `TLS.Connection.connect` for a library-owned connection. Send the protocol’s upgrade request and validate the complete plaintext acknowledgment before calling `connection.upgrade config readAhead`. The managed handle rejects upgrade while plaintext operations are outstanding and rejects new plaintext operations once upgrade begins. Either the connection or the resulting TLS stream can close the underlying TCP socket.

With an existing `Std.Async.TCP.Socket.Client`, call `TLS.Socket.upgrade tcp config readAhead` after the same protocol steps. Finish all plaintext I/O first and relinquish other aliases. Pass any bytes already read after the plaintext boundary as `readAhead`, up to 64 KiB. Upgrade takes ownership and closes the transport on failure. After successful upgrade, use the TLS stream for all I/O.

## Stream behavior

- `recv?` returns up to the requested positive size. Decrypted data can come in smaller chunks. `none` means the peer sent an authenticated `close_notify`. An abrupt TCP EOF raises an I/O error.
- One receive or receive selection can be outstanding at a time, alongside a write. A second concurrent receive or selection raises an I/O error and leaves the first in place. A `recvSelector` can be reused across selections. If another selector wins, any decrypted bytes remain available for a later receive.
- `sendAll` queues up to eight calls in submission order and returns when the underlying transport accepts their ciphertext. A full queue raises an I/O error.
- `shutdown` sends and waits for `close_notify`, then shuts down the transport’s write side. Concurrent calls share one shutdown, its deadline and its result. A peer can send final application data during shutdown. Read that data concurrently if the protocol permits it, since the stream holds at most one decrypted TLS record. Call `close` when finished.
- `close` aborts pending I/O and is safe to repeat. Connect, handshake, and shutdown have configurable deadlines. Connect and upgrade also accept an optional `Std.CancellationContext`. Close aborts an outstanding send or receive.
- The initial release implements client sessions, including use over custom transports. Server-side credentials and TLS accept are follow-on work.

## Test

```sh
lake test
```

The test driver builds the library, `tls-tests`, and `engineTest`, then runs the loopback suite and the downstream test. To run selected loopback cases, name them after `--`, as in `lake test -- echo tls12`. The `engine` case runs the in-memory engine test. CI runs `TLS_STREAM_WERROR=1 TLS_TEST_SANITIZE=1 lake test`.

The loopback suite generates disposable certificates. It tests TLS 1.2 and 1.3, authentication, fragmented records, full-duplex transfer, direct and upgraded sockets, selectors, deadlines, and cleanup. It also runs the `engineTest` target, which drives two OpenSSL endpoints over memory BIOs. Lake builds that native test with the library’s OpenSSL flags. Set `TLS_TEST_SANITIZE=1` to build it with AddressSanitizer and UndefinedBehaviorSanitizer. The downstream test builds a separate Lake package and invokes the shim both during elaboration and in a native executable. It builds the shim without `TLS_STREAM_WERROR`, as a dependent would.

## Lint

```sh
lake lint TLS TLS.Http
```

The library builds with `linter.missingDocs` enabled, so non-private definitions, types, classes, constructors, and fields need docstrings. The linter does not check instances or theorems. `lake lint` runs Lake’s builtin linters over the named modules and their imports and fails on any warning they report. Without arguments it covers only `TLS`, which does not import `TLS.Http`. CI runs it after the tests.
