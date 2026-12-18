# Culvert

Culvert is an independent Lean 4 library for asynchronous TLS clients and STARTTLS. It uses OpenSSL over Lean’s standard TCP transport and runs network I/O on Lean’s existing libuv event loop.

## Build

The project pins Lean **4.37.1**, which provides explicit TCP socket close. Install [elan](https://github.com/leanprover/elan), a C compiler, `pkg-config`, and OpenSSL **3.5 or later** with development headers. CI tests the OpenSSL 3.5 LTS series and OpenSSL 4.x. Use the 3.5 LTS series for new deployments.

On Debian 13, install `build-essential pkg-config libssl-dev libzstd-dev zlib1g-dev ca-certificates`. On macOS, install the Homebrew packages and build the library. To build against OpenSSL 4, use `openssl@4` in place of `openssl@3`.

```sh
brew install pkgconf openssl@3
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
lake build
```

Lake builds the C shim as a shared library and propagates it through the Lean library target. For custom OpenSSL installations, set `PKG_CONFIG_PATH` or supply both `CULVERT_OPENSSL_CFLAGS` and `CULVERT_OPENSSL_LIBS` as newline-separated compiler and linker arguments. On Linux, use position-independent `libssl.a` and `libcrypto.a` from your system OpenSSL installation. The shim keeps those definitions private because Lean exports bundled crypto symbols of its own. Custom linker overrides on Linux must include the two archive paths. Lake rebuilds the shim when the contents of a header it includes change, using `cc -M` with the compile flags to list them. If that fails, as Apple Clang does for a universal build with several `-arch` flags, Lake warns and recompiles the shim on every build. The shim compiles with warnings enabled but not fatal. Set `CULVERT_WERROR=1` to treat them as errors, as CI does. An executable records the shim's absolute build path, as the shim's install name on macOS and its soname on Linux, so it runs directly while the shim stays there. If the build directory moves, rebuild so that the shim and executables record the new path. For standalone deployment on macOS, put the shim and its OpenSSL dependencies on the library search path. On Linux, the loader looks for the shim only at the recorded path, so `LD_LIBRARY_PATH` does not find a moved copy. Keep the shim at that path, preload it with `LD_PRELOAD`, or run `patchelf --replace-needed <recorded path> libculvert_shim.so <executable>` and put the shim on the library search path.

## Use as a dependency

Pin the same toolchain in your project. Add the Lake dependency with a revision your GitHub account can access.

```lean
require culvert from git "https://github.com/ausimian/culvert.git" @ "main"
```

Use a commit SHA in place of `main` to pin the source.

```lean
import Culvert
open Std.Async

def exchange (address : Std.Net.SocketAddress) (payload : ByteArray) :
    Async (Option ByteArray) := do
  let tls ← Culvert.Socket.connect address { server := .verify (.dns "example.org") }
  try
    tls.send payload
    tls.recv? 4096
  finally
    tls.close
```

A `Culvert.ClientConfig` says how the server must authenticate in its `server` field. `.verify peer trust` checks the server’s certificate chain against `trust` and the certificate’s identity against `peer`. The transport address and certificate identity are independent. Use `.dns` for DNS identity and SNI, or `.ip` for an IP subject alternative name. `Culvert.Socket.connectHost host port trust settings` resolves the address and uses the original hostname for both DNS identity and SNI. It takes a trust store and a `Culvert.ClientSettings`, which holds the timeouts but no server authentication, so `Culvert.Socket.connectHost "example.org" 443` needs no further configuration. To reuse a `Culvert.ClientConfig`’s settings, pass `config.toClientSettings`. The default trust store, `.system`, is OpenSSL’s CA file and directory, including `SSL_CERT_FILE` and `SSL_CERT_DIR` if set. Use `.pemFile` for an application-specific CA bundle. TLS 1.2 is the minimum version.

For a server whose certificate the application already holds, such as a device’s self-signed certificate from a pairing record, use `.pinned certificate` with the certificate’s PEM or DER bytes. The server must present exactly that certificate. The pin replaces chain verification, so the certificate may be self-signed, but it must be within its validity period. No name is checked or sent via SNI, and a certificate that the pinned one issued is rejected. A mismatch raises `Culvert.Error.verification 50`.

To authenticate the client too, set `credential` in the settings to a `Culvert.ClientCredential`: the client’s certificate in PEM, optionally followed by intermediates, and its unencrypted PEM private key. The client presents it only if the server asks for one, and it works with either kind of server authentication. A credential that cannot be parsed, an encrypted key or a key that does not match the certificate raises `Culvert.Error.invalidArgument` before the handshake begins. `Socket.connect` rejects an empty certificate or key before it connects, but parses the credential only after the TCP connection is open. `repr` shows the certificate’s size and never the key.

The client reuses OpenSSL contexts for regular CA bundles. System trust uses the cache when OpenSSL loads a CA bundle file. New connections pick up bundle replacements and changes to file metadata. Replace bundles atomically to ensure that updates are detected on filesystems with coarse timestamp resolution. For a system CA directory, rebuild its hashed entries when updating certificates so that directory metadata changes and new connections reload the store.

The library uses the Lean module system, and a dependent can be a plain file or a `module`. Its public API is everything that `Culvert` and `Culvert.Http` export. The declarations in `Culvert.Internal` are private to the library, so a dependent cannot name them, even by importing an internal module directly.

Import `Culvert.Http` for a `Std.Http.Transport (Culvert.Stream α)` instance. The instance supplies encrypted stream I/O to the standard HTTP machinery. Use `Culvert.Transport` to provide a custom reliable byte transport with explicit close.

## STARTTLS

Use `Culvert.Connection.connect` for a library-owned connection. Send the protocol’s upgrade request and validate the complete plaintext acknowledgment before calling `connection.upgrade config readAhead`. The managed handle rejects upgrade while plaintext operations are outstanding and rejects new plaintext operations once upgrade begins. Either the connection or the resulting TLS stream can close the underlying TCP socket.

With an existing `Std.Async.TCP.Socket.Client`, call `Culvert.Socket.upgrade tcp config readAhead` after the same protocol steps. Finish all plaintext I/O first and relinquish other aliases. Pass any bytes already read after the plaintext boundary as `readAhead`, up to 64 KiB. Upgrade takes ownership and closes the transport on failure. After successful upgrade, use the TLS stream for all I/O.

## Handshake only

Some protocols require a TLS handshake but then carry plaintext on the same connection. For these, `Culvert.handshakeOnly transport config readAhead` completes the handshake, authenticating the server as `config` requires, and returns the transport along with any bytes that arrived after the handshake. Those bytes come before anything the transport delivers next. The handshake negotiates at most TLS 1.2, because a TLS 1.3 server can send records such as session tickets after its handshake. The session ends without a close_notify. On failure, deadline expiry or cancellation the transport is closed, as with upgrade. On success the transport belongs to the caller again.

## Stream behavior

- `recv?` returns up to the requested positive size. Decrypted data can come in smaller chunks. `none` means the peer sent an authenticated `close_notify`. An abrupt TCP EOF raises `Culvert.Error.truncated`.
- One receive or receive selection can be outstanding at a time, alongside a write. A second concurrent receive or selection raises `Culvert.Error.receiveBusy` and leaves the first in place. A `recvSelector` can be reused across selections. If another selector wins, any decrypted bytes remain available for a later receive.
- `sendAll` queues up to eight calls in submission order and returns when the underlying transport accepts their ciphertext. A full queue raises `Culvert.Error.sendQueueFull`.
- `shutdown` sends and waits for `close_notify`, then shuts down the transport’s write side. Concurrent calls share one shutdown, its deadline and its result. A peer can send final application data during shutdown. Read that data concurrently if the protocol permits it, since the stream holds at most one decrypted TLS record. Call `close` when finished.
- `close` aborts pending I/O and is safe to repeat. Connect, handshake, and shutdown have configurable deadlines. Connect and upgrade also accept an optional `Std.CancellationContext`. Close aborts an outstanding send or receive.
- The initial release implements client sessions, including use over custom transports. Server-side credentials and TLS accept are follow-on work.

## Errors

Operations run in `IO` and `Async`, so failures are raised as `IO.Error`. Failures raised by the library itself carry a `Culvert.Error`. Recover it with `Culvert.Error.ofIOError?` and match on it instead of on the message text.

```lean
def describe (error : IO.Error) : String :=
  match Culvert.Error.ofIOError? error with
  | some (.timeout op) => s!"{op.describe} timed out"
  | some (.verification code _) => s!"certificate rejected (X509_V_ERR {code})"
  | some .closed => "closed"
  | some other => other.message
  | none => s!"transport error: {error}"
```

The kinds are `timeout` and `cancelled` (with the operation: connect, DNS lookup, handshake or shutdown), `closed`, `receiveBusy`, `sendQueueFull`, `writeClosed`, `invalidState` for a `Connection` in the wrong phase, `invalidArgument`, `trustStore`, `noAddresses`, `verification` (with OpenSSL’s `X509_V_ERR_*` code), `protocol`, `peerClosed`, `truncated` and `internal`. The constructors’ documentation says when each is raised. OpenSSL’s error text is kept in the `detail` field where there is one.

The error is an `IO.userError` whose text is the human-readable message followed by a tag, as in `TLS handshake timed out [Culvert.Error.timeout .handshake]`. `ofIOError?` accepts only the exact text that `Culvert.Error.toIOError` produces, so it still works after an error is rewrapped as `IO.userError (toString error)`. Errors from the transport, such as a refused or reset TCP connection, are passed through unchanged and decode to `none`. A failed stream keeps its first error: a receive after a shutdown timeout raises `timeout .shutdown`, and one after a transport failure raises that transport error.

## Test

```sh
lake test
```

The test driver, the `culvert-test-driver` executable in `Tests/Driver.lean`, needs the library, `culvert-tests`, and `engineTest`. Lake builds them with the options given to `lake test`, then the driver runs the loopback suite and the downstream test. So `lake test --no-build` runs the suite against the existing build and fails if any of it is missing or out of date. To run selected loopback cases, name them after `--`, as in `lake test -- echo tls12`. The `engine` case runs the in-memory engine test. CI runs `CULVERT_WERROR=1 CULVERT_TEST_SANITIZE=1 lake test` on Debian trixie with its OpenSSL 3.5, and on macOS with Homebrew's `openssl@3` (3.5) and `openssl@4`. The engine test prints the OpenSSL version of its headers and library and fails if their major versions differ. CI also sets `CULVERT_TEST_OPENSSL_MAJOR` to the major version each job expects, so that a job cannot silently test another OpenSSL.

The loopback suite generates disposable certificates. It tests TLS 1.2 and 1.3, authentication, fragmented records, full-duplex transfer, direct and upgraded sockets, selectors, deadlines, and cleanup. It also runs the `engineTest` target, which drives two OpenSSL endpoints over memory BIOs. Lake builds that native test with the library’s OpenSSL flags. Set `CULVERT_TEST_SANITIZE=1` to build it with AddressSanitizer and UndefinedBehaviorSanitizer. The downstream test builds a separate Lake package and invokes the shim both during elaboration and in a native executable. That package requires a temporary copy of this one. When this package is the top of a git checkout, the copy holds the files git lists, including uncommitted changes and untracked files that are not ignored. Otherwise it holds every file outside `.lake` and `.git`. The downstream package builds the library and the shim from scratch in its own directory, with its own Lake cache and without `CULVERT_WERROR`, as a dependent would. It never writes to this checkout's `.lake`, and fails if this package's `.lake` changes while it runs. The driver cannot see the options given to `lake test`, so `lake test --no-build` still runs the downstream test, and that test compiles its own copy of the library. `--no-build` applies only to this package's build.

## Lint

```sh
lake lint
```

The library builds with `linter.missingDocs` enabled, so public definitions, types, classes, constructors, and fields need docstrings. The declarations in `Culvert.Internal` are private, so the linter does not require them to have docstrings. It does not check instances or theorems either. `lake lint` runs the package’s lint driver, which lists every module the `Culvert` library’s globs select and runs Lake’s builtin linters over all of them. It fails on any warning they report. Lake’s builtin lint covers only the modules it is given and their public imports, so the driver names each module, and a new module is checked even if nothing imports it. To lint particular modules, name them with `lake lint --builtin-only Culvert.Http`. The driver runs a separate `lake lint`, so it does not see Lake options given before `--`, such as `--no-build` or `--linters`. Pass lint options after `lake lint --`, as in `lake lint -- --linters=-linter.unusedVariables`, or give them with `--builtin-only` and the modules to lint. CI runs `lake lint` after the tests.
