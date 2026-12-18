# Culvert — asynchronous TLS streams for Lean 4

**Design proposal · 9 December 2026**

## 1. Objective

Provide standalone TLS-over-TCP networking for Lean 4, including in-place protocol upgrades (STARTTLS), without creating a second socket event loop. Use OpenSSL for TLS and Lean's existing asynchronous networking for transport.

Applications should be able to open a secure connection directly, upgrade an already connected TCP socket, use the resulting stream without HTTP, or optionally pass it to Lean's standard HTTP connection machinery.

This is an implementation design, not an existing or compiler-tested library. All TLS declarations below are proposed. Standard library names have been checked against the published Lean API documentation; the implementation should pin and test a specific Lean release.

### Goals and non-goals

- Native integration with `Std.Async.Async` and `Std.Async.Selector`.
- Client-side TLS first, including explicit upgrade and direct TLS; server-side TLS as a follow-on.
- A backend-neutral byte-stream interface and optional HTTP integration.
- Authenticated TLS by default, bounded buffering, reliable cleanup and nonblocking network waits.
- No direct socket descriptor extraction, additional native networking thread, custom cryptography, HTTP implementation, DTLS, or QUIC in the initial release.

## 2. Naming and package structure

Repository: **culvert**. Lake package: **`culvert`**. Library target, root module and public namespace: **`Culvert`**.

Module names are global across a Lake workspace, so a generic root such as `TLS` would make imports ambiguous for any project that also depends on another package providing it, and the dependent could not work around that. A distinctive name avoids the clash for both modules and declarations. A culvert is an enclosed channel that carries a stream, as the library encloses an existing byte stream. TLS is the protocol, OpenSSL is an implementation detail. The project name deliberately avoids implying official adoption or endorsement by Lean. Describe it as an independent third-party Lean 4 library. Avoid adding third-party declarations to the `Std` or `Lean` namespaces. `Culvert.Socket` is the convenient TCP-specific type and `Culvert.Stream α` the general TLS wrapper. When the project was renamed, Reservoir and GitHub had no Lean package, module or namespace named `Culvert`.

```text
culvert/
├── lakefile.lean
├── lean-toolchain
├── README.md
├── LICENSE
├── Culvert.lean
├── Culvert/
│   ├── Config.lean
│   ├── Error.lean
│   ├── Transport.lean
│   ├── Stream.lean
│   ├── Socket.lean
│   ├── Http.lean
│   └── Internal/
│       ├── OpenSSL.lean
│       ├── Engine.lean
│       ├── Async.lean
│       └── Driver.lean
├── native/
│   ├── culvert_shim.c
│   └── culvert_shim.h
└── Tests/
    ├── Engine.lean
    ├── Stream.lean
    ├── StartTLS.lean
    └── Http.lean
```

Root import `Culvert` exports the public core but does not import `Culvert.Http`. Consumers wanting the standard HTTP adapter import it explicitly.

The library uses the Lean module system. Everything in `Culvert.Internal` is private, and the public modules reach it through private `import all`. A dependent therefore cannot name an internal declaration, even if it imports an internal module directly. Only a module of its own that uses `import all` on an internal module could.

### How Lean packages work

Lean uses **Lake**, its build and dependency manager, and normally **elan** to select the compiler toolchain. A package is a build/dependency unit, a library target groups Lean modules, and imports refer to module names rather than package names. Namespaces are independent of all three (although matching them is conventional).

A minimal starting configuration in `lakefile.lean`:

```lean
import Lake
open Lake DSL

package culvert where
  version := v!"0.1.0"

@[default_target]
lean_lib Culvert
```

This declares only the Lean portion; it deliberately does not pretend to build the C shim. Use a programmable Lake configuration to compile the shim against Lean's headers and OpenSSL, attach the native object/library to the Lean library's linking configuration, and propagate its OpenSSL link requirements to downstream consumers. See the Lake manual's target and native-link configuration and the Lean FFI examples. Test native executable linking and interactive evaluation/imports; consider `precompileModules` where appropriate.

Require OpenSSL 3.5 or later, recommend the 3.5 LTS family, and test both 3.5 and 4.x in CI. Discover compiler/link flags via `pkg-config` or an explicit configuration override. Avoid assuming that `-lssl -lcrypto` alone is sufficient on every installation. Document system development dependencies and support Linux and macOS first. OpenSSL must receive security updates; do not vendor an unmaintained binary.

The `lean-toolchain` file specifies an exact supported Lean toolchain (e.g. a release tag once chosen); `lake-manifest.json` records resolved dependencies. Use `lake build` to build, `lake exe <target>` to run a configured executable, and `lake update` to resolve changed dependencies. Begin with a git repository; Reservoir publication is optional.

Example downstream `lakefile.lean` fragment (replace the URL and revision with actual published values):

```lean
require culvert from git "<repository-url>" @ "<release-tag>"
```

Then in a Lean source file:

```lean
import Culvert
-- Optional:
import Culvert.Http
```

No dependency on mathlib is required.

## 3. Canonical standard library names

| Role | Fully qualified existing Lean type |
|---|---|
| Connected TCP socket | `Std.Async.TCP.Socket.Client` |
| Listening TCP socket | `Std.Async.TCP.Socket.Server` |
| Network address | `Std.Net.SocketAddress` |
| Asynchronous effect | `Std.Async.Async α` |
| Event selector | `Std.Async.Selector α` |
| Selector registration waiter | `Std.Async.Waiter α` |
| Event multiplexing | `Std.Async.Selectable.one` |
| Byte buffer | `ByteArray` |
| Optional result | `Option α` |
| Size argument | `UInt64` |
| I/O errors | `IO.Error` |
| Promise and task | `IO.Promise α`, `Task α` |
| Optional HTTP adapter | `Std.Http.Transport α` |

The TCP module is `Std.Async.TCP`. The connection API includes `Client.mk : IO Client`, `Client.connect : Client → Std.Net.SocketAddress → Std.Async.Async Unit`, `send`, `sendAll`, `recv?`, `recvSelector`, and `shutdown`, plus `Std.Async.TCP.Socket.Client.close : Std.Async.TCP.Socket.Client → IO Unit` in the current API documentation. Connect, send and receive are asynchronous; shutdown closes the write half, whereas close aborts pending operations and prevents subsequent use. Repeated close is harmless; in-flight writes may have been only partly transmitted. Pin a Lean release exposing this close API and confirm its semantics in integration tests. Multiple simultaneous reads, including mixing a normal read with a selector, are not supported on one TCP connection.

Lean's TCP implementation already uses libuv and asynchronous promises. A promise is a useful representation of a pending operation; do not spin or allocate a blocking worker merely to wait for socket input.

## 4. Architecture

```mermaid
flowchart TD
    App["Application (SMTP, IMAP, custom protocol)"] --> Culvert["Culvert.Stream / Culvert.Socket"]
    HTTP["Optional Std.Http.Transport adapter"] --> Culvert
    Culvert --> Driver["Lean async session driver"]
    Driver --> Engine["OpenSSL TLS engine (C FFI)"]
    Engine --> BIO["BIO pair: encrypted input/output"]
    Driver <--> BIO
    Driver <--> TCP["Std.Async.TCP.Socket.Client"]
    TCP <--> UV["Lean's existing libuv event loop"]
```

OpenSSL owns protocol state, certificate verification, key management and encryption. It does not own the network descriptor. A bounded BIO pair provides a bidirectional memory interface: one end is attached to the OpenSSL SSL object, and the Lean driver feeds incoming ciphertext and drains outgoing ciphertext through the other end.

The Lean driver owns scheduling, TCP reads and writes, buffering, cancellation, lifecycle and selection. There is no need to run OpenSSL's own socket reactor or poll/select loop. The libuv event loop remains the only network reactor in this design.

This is a sans-I/O TLS engine in the practical sense: no direct network access by the engine. It is not a pure function or formal model; OpenSSL retains mutable state and uses native resources and cryptographic randomness.

## 5. Proposed public API

Keep the core independent of HTTP by introducing a small transport class in `Culvert.Transport`. It needs a meaningful termination operation; implement the TCP adapter using the explicit standard-library close API. The ownership implications of a raw socket upgrade are discussed in section 8.

Public type/signature sketch (not a compilable module):

```lean
import Std.Async.TCP

namespace Culvert

class Transport (α : Type) where
  recv? : α → UInt64 → Std.Async.Async (Option ByteArray)
  sendAll : α → Array ByteArray → Std.Async.Async Unit
  shutdown : α → Std.Async.Async Unit
  close : α → IO Unit

instance : Transport Std.Async.TCP.Socket.Client where
  recv? := Std.Async.TCP.Socket.Client.recv?
  sendAll := Std.Async.TCP.Socket.Client.sendAll
  shutdown := Std.Async.TCP.Socket.Client.shutdown
  close := Std.Async.TCP.Socket.Client.close

-- Opaque handles in the eventual implementation:
-- ServerAuth (peer identity and trust store), ClientSettings (timeouts),
-- ClientConfig (ClientSettings plus ServerAuth), Stream (α : Type)

abbrev Socket := Stream Std.Async.TCP.Socket.Client

-- Generic upgrade: completes and validates the handshake.
-- Stream.upgrade [Transport α]
--   (transport : α) (config : ClientConfig)
--   (initialCiphertext : ByteArray := ByteArray.empty) :
--   Std.Async.Async (Stream α)

-- Direct connection:
-- Socket.connect (addr : Std.Net.SocketAddress)
--   (config : ClientConfig) : Std.Async.Async Socket

-- Upgrade of a connected standard TCP socket:
-- Socket.upgrade (tcp : Std.Async.TCP.Socket.Client)
--   (config : ClientConfig)
--   (initialCiphertext : ByteArray := ByteArray.empty) :
--   Std.Async.Async Socket

-- Stream.send (s : Stream α) (data : ByteArray) :
--   Std.Async.Async Unit
-- Stream.sendAll (s : Stream α) (data : Array ByteArray) :
--   Std.Async.Async Unit
-- Stream.recv? (s : Stream α) (size : UInt64) :
--   Std.Async.Async (Option ByteArray)
-- Stream.recvSelector (s : Stream α) (size : UInt64) :
--   Std.Async.Selector (Option ByteArray)
-- Stream.shutdown (s : Stream α) : Std.Async.Async Unit
-- Stream.close (s : Stream α) : IO Unit

end Culvert
```

The stream captures its underlying transport implementation at construction (alternatively put `[Transport α]` on operations). Use namespace functions and dot notation, not public raw OpenSSL handles. Socket-specific forwarding functions may be supplied if needed for convenient dot notation.

`recv?` returns up to the requested length, with `none` meaning authenticated clean EOF, never merely “not ready.” Reject zero-size receives or document them explicitly. `sendAll` preserves order and resolves after its ciphertext is accepted by the underlying transport, not after an acknowledgement from the peer. Report failures through `IO.Error` at the Async boundary, since `Std.Http.Transport` and the rest of `Std.Async` work in `IO`. Each failure the library raises is a `Culvert.Error` (see Errors below), encoded in that `IO.Error` so that callers can recover it. `shutdown` is an asynchronous TLS shutdown operation; `close` is a prompt, idempotent abort/cleanup request rather than an unbounded wait.

### Direct connection

```lean
def sendSecure (addr : Std.Net.SocketAddress)
    (config : Culvert.ClientConfig) (payload : ByteArray) :
    Std.Async.Async Unit := do
  let tls ← Culvert.Socket.connect addr config
  try
    tls.send payload
    tls.shutdown
  finally
    tls.close
```

### Upgrade a connected TCP socket

```lean
def startTls (tcp : Std.Async.TCP.Socket.Client)
    (config : Culvert.ClientConfig)
    (initialCiphertext : ByteArray) :
    Std.Async.Async Culvert.Socket := do
  Culvert.Socket.upgrade tcp config initialCiphertext
```

Before this call, the application sends the plaintext protocol's upgrade request, parses and validates the complete success response, stops plaintext I/O, and passes any bytes beyond the plaintext boundary as initial ciphertext. There is no generic STARTTLS command: SMTP, IMAP, LDAP and PostgreSQL negotiate upgrades differently. After the call, all access is through the TLS handle. Direct TLS is just TCP connect followed by upgrade with an empty prefix. If connection establishment or handshake fails, close any socket already allocated before propagating the original error.

Optional hostname convenience: `Std.Async.DNS.getAddrInfo` resolves a host/service asynchronously to `Array Std.Net.IPAddr`. `Culvert.Socket.connectHost (host : String) (port : UInt16) (trust : Culvert.TrustStore := .system) (settings : Culvert.ClientSettings := {}) : Std.Async.Async Culvert.Socket` uses this result, constructs `Std.Net.SocketAddress` values with the requested port, and tries addresses under a bounded deadline (cleaning up failed connections). Preserve the original hostname as the expected peer identity and DNS SNI name, not the resolved IP address. The settings deliberately carry no server authentication, so a caller cannot supply a peer identity that the hostname would silently replace. This needs no new native DNS binding.

### Errors

`Culvert.Error` in `Culvert.Error` names every failure the library raises: `timeout` and `cancelled` carry the `Culvert.Operation` (connect, DNS lookup, handshake or shutdown), followed by `closed`, `receiveBusy`, `sendQueueFull`, `writeClosed`, `invalidState`, `invalidArgument`, `trustStore`, `noAddresses`, `verification` (OpenSSL’s `X509_V_ERR_*` code and text), `protocol` (the operation and OpenSSL’s error queue), `peerClosed`, `truncated` and `internal`.

`IO.Error` is a closed inductive, so the error travels as `IO.userError` with a stable encoding: the message, then a tag holding the constructor and its non-text fields, as in `TLS handshake failed: hostname mismatch: … [Culvert.Error.verification 62]`. `Culvert.Error.toIOError` encodes and `Culvert.Error.ofIOError? : IO.Error → Option Culvert.Error` decodes. Decoding takes the last tag, rebuilds the candidate error from the tag and the text before it, and accepts it only if it re-encodes to exactly the input. Text fields come last in a message, so they need no escaping. The decoder therefore never matches prose, rewording a message changes the encoder and decoder together, and the encoding survives `IO.userError ∘ toString`, which `Std.Http` uses to rewrap errors. Transport errors are not wrapped and decode to `none`.

The native shim classifies its own failures. It raises `IO.Error.otherError` with a failure kind in the low byte of the code and, for verification failures, the `SSL_get_verify_result` code above it. A failed SSL operation is classified as verification when the verify result is set, and as truncation when OpenSSL reports an unexpected EOF. `Culvert.Error.truncated` is reserved for EOF after the handshake; during the handshake it is a handshake failure. `Culvert.Internal.Engine` converts these errors into `Culvert.Error` at the FFI boundary, so the public encoding has a single implementation in Lean.

Mapping onto other `IO.Error` constructors such as `timeExpired` or `resourceBusy` was rejected: transport errors use them too, so a TCP timeout could not be told apart from a TLS one, the operation and verification code would be lost, and `toString` would add an error code to every message. Raising errors in `EIO Culvert.Error` was also rejected because the `Transport` methods and `Std.Http.Transport` are in `IO`.

## 6. Optional HTTP interoperability

Lean's standard library already provides `Std.Http.Transport` and an instance for `Std.Async.TCP.Socket.Client`. Its public methods accept the very same Async and Selector types. The optional adapter in `Culvert.Http` would be:

```lean
import Culvert
import Std.Http.Transport

instance {α : Type} : Std.Http.Transport (Culvert.Stream α) where
  recv := Culvert.Stream.recv?
  sendAll := Culvert.Stream.sendAll
  recvSelector := Culvert.Stream.recvSelector
  close := Culvert.Stream.close
```

This sketch assumes the stream captures its transport dictionary. Adjust instance constraints accordingly if it does not.

The standard HTTP package is a low-level HTTP/1.1 server implementation; this instance does not automatically implement a full HTTPS client or TLS listener. Server TLS requires credentials, handshake/accept orchestration and wiring into the HTTP server's connection handling. Standalone TLS users need not import HTTP at all.

## 7. TLS engine and concurrency

### Native shim

Use an opaque Lean external object for an OpenSSL session (SSL_CTX lifetime, SSL object and external BIO endpoint). Keep native entrypoints narrow:

| Operation | Responsibility |
|---|---|
| create | Configure SSL context/session, mode and BIO pair |
| handshakeStep | Advance SSL_do_handshake |
| feedCiphertext | Copy as much incoming ciphertext as BIO accepts |
| drainCiphertext | Extract pending encrypted records |
| readStep | Attempt SSL_read_ex into bounded plaintext |
| writeStep | Attempt SSL_write_ex, tracking accepted plaintext |
| shutdownStep | Advance SSL_shutdown |
| dispose | Free native resources exactly once; later calls on the handle fail as closed |

Return normalized status variants such as progress, wantRead, wantWrite, cleanEof, and failure, with counts/data where applicable. A zero return from SSL_shutdown needs its own interpretation according to the chosen OpenSSL version; don't assume it is a fatal error.

Clear the thread-local OpenSSL error queue before each SSL I/O operation. Perform the operation, call SSL_get_error where needed, and capture/clear the error details **in the same native invocation and on the same OS thread**. Never separate these into two asynchronous Lean calls.

Use normal Lean FFI reference-counting rules, explicitly describe owned and borrowed arguments, keep external-object finalization short and nonblocking, and handle BIO reference ownership correctly. The finalizer is a safety net, not the normal shutdown path.

### Session driver

Use one logical owner (an asynchronous state machine/actor) for each session. Keep one in-flight underlying read, ordered writes, bounded plaintext/ciphertext buffers, pending application operations, and one terminal state. No OS thread is assigned permanently to a TLS stream.

A driver iteration:

1. Dispatch eligible application requests, transport events or cancellation.
2. Feed queued ciphertext into the BIO where there is capacity.
3. Advance an eligible OpenSSL operation; interpret its exact retry status.
4. Drain all pending outbound ciphertext and arrange asynchronous underlying sends, regardless of the SSL operation's return status.
5. Resolve completed application requests only after their contracts are satisfied.
6. If no progress is possible, suspend on relevant input, write completion, queued work or cancellation; do not busy-spin.

Both reads and writes can need input or produce output. Always drain outbound data before suspending for additional input; failing to do so during a handshake can deadlock both peers. Keep partial feed/drain offsets and retry SSL_write_ex with the required same data and length unless an explicitly supported mode permits otherwise. Preserve operation-specific retry restrictions: in particular, a write stalled on WANT_WRITE must be retried before another SSL I/O operation that could interfere.

Avoid holding a mutex across a network wait: a blocked read could otherwise prevent an application write or close. Use explicit scheduling and retry state; do not treat a single mutex around each FFI call as a sufficient full-duplex algorithm. Limit each driver burst to prevent monopolizing pool workers.

Lean asynchronous continuations need not maintain OS-thread affinity. Sequential SSL use from different workers is compatible with ordinary TLS session operation provided there is no overlapping use of the SSL object, native lifetime is correct, and the error-queue rule above is obeyed. No custom native thread means no special cross-thread callbacks from foreign code.

### Receive selectors

Expose the selector over **decrypted application data**, not ciphertext readability. There may be plaintext already buffered even if the TCP socket is not readable.

The canonical `Std.Async.Selector` contract includes `tryFn`, `registerFn` and `unregisterFn`. For `Selector (Option ByteArray)`, the polling result has two optional layers: outer none means not ready, inner none means EOF.

- Poll consumes plaintext only when returning an immediately ready value.
- Registration uses `Std.Async.Waiter.race` to arbitrate competing selectors. Consume buffered plaintext only after the waiter wins, otherwise retain it.
- Cleanup unregisters the exact waiter, handles races with registration and completion, and does not accidentally cancel unrelated requests.
- Deliver terminal errors appropriately; never convert errors into EOF.

For v1, allow at most one outstanding application receive or receive selection per session, matching the underlying TCP convention; allow a read and write to be outstanding concurrently. Keeping a bounded decrypted buffer lets selector cancellation preserve bytes already read from the transport.

## 8. Upgrade ownership and cleanup

Lean does not invalidate aliases simply because a value is passed to an upgrade function. However, the current standard TCP API provides `Std.Async.TCP.Socket.Client.close : Client → IO Unit`. It aborts pending operations, makes later operations fail, and is idempotent; in-flight writes may be only partially transmitted. This is distinct from `Client.shutdown`, which shuts down the write half asynchronously. The TCP adapter must call explicit close directly rather than relying on finalization or a potentially no-op HTTP transport close. Require a pinned Lean toolchain supporting this API.

**Raw upgrade contract:** after a validated upgrade acknowledgement, callers must stop all direct use of the TCP socket, ensure that no pending read/selector/write remains, relinquish all other aliases, and transfer any already-read TLS bytes. A failed handshake makes the connection unusable; never fall back to plaintext.

A raw socket extension cannot enforce the exclusive-use contract retroactively while the TLS connection is open. An external alias could still inject plaintext, consume ciphertext or close the connection. Explicit TCP close nevertheless allows the TLS wrapper to terminate the underlying socket even if aliases remain; those aliases can no longer perform socket I/O after close. This is a socket-level termination guarantee, not a guarantee that libuv has reclaimed every resource synchronously when the call returns.

On any failed or cancelled handshake, abort the TCP socket via `Transport.close`, settle pending operations and release the TLS engine safely. Never return the raw socket for plaintext reuse after negotiation has begun.

**Recommended managed path:** provide an additional library-owned connection handle with private TCP state and synchronized phases:

```text
Plain → Upgrading → Secure → Closing → Closed
           └──────────────→ Failed
```

Every plaintext operation checks the phase and participates in quiescence. Upgrading invalidates the old managed operations. The managed handle protects the upgrade boundary, not the availability of socket closure: the TCP adapter already supplies explicit abort through `Client.close`. Ensure generic transports provide equivalent termination semantics and verify the chosen Lean version in CI.

On close, atomically mark the session closing, reject new requests, invoke the underlying transport's explicit close to interrupt pending I/O, settle pending application requests exactly once, unregister selectors and stop driving the engine. Release native session state only after any FFI call completes; ignore late transport completions safely. Repeated close is harmless. Keep the abort path independent of waiting for peer close_notify or blocked writes.

Graceful TLS shutdown is different: send TLS close_notify, flush it, handle peer close_notify according to policy and then shut down the underlying write side. Follow this with explicit close when no further peer input is needed. Bound handshake/shutdown with timeouts and abort on timeout or fatal error. Distinguish authenticated end-of-stream from unexpected transport termination (possible truncation).

## 9. Security defaults

- Enable peer certificate chain verification using an appropriate, configurable trust store.
- Require an expected DNS hostname or IP identity in client configuration. Use SSL_set1_host (or the appropriate IP verification API for supported versions), and set SNI for DNS hosts. Check configuration and handshake results.
- Do not offer silent certificate-validation bypass or downgrade. Minimum TLS 1.2; prefer TLS 1.3.
- Separate transport address (possibly an IP) from expected peer identity.
- Use bounded buffers, deadlines and explicit cancellation; do not log application plaintext, private keys or session secrets.
- Reject unexpected transport EOF unless a narrowly documented policy justifies a different behavior. Do not turn TLS alerts or failures into a clean EOF.
- ALPN, session resumption and platform trust-store integration can be layered onto the configuration as needed. Client certificates, certificate pinning and a handshake-only mode that returns the transport for plaintext now exist. Early data is out of scope.

## 10. Implementation and testing roadmap

| Milestone | Deliverables / acceptance |
|---|---|
| 1. Build and native engine | Pin Lean and OpenSSL versions; downstream Lake/FFI smoke test. Connect two BIO-backed TLS engines in memory, authenticate a generated test CA; check errors and cleanup. |
| 2. Async transport | Direct client handshake over standard TCP; loopback echo; fragmented records; large writes, full-duplex traffic, bounded queues and no busy loops. |
| 3. Upgrade | Loopback STARTTLS protocol over the same TCP connection, parser read-ahead, invalid upgrade response, outstanding I/O and failed-handshake cases. Verify exclusive upgrade ownership, explicit abort on failure and invalidation of socket aliases after close. |
| 4. Selectors and cancellation | Compete against timer/other selector; losing receive never drops bytes; cancel during handshake/read/write and exercise close races, pending read/write failure, post-close errors and idempotence. |
| 5. HTTP and release | Compile the optional instance against the pinned Std version; server handshake/accept integration as a separate deliverable; downstream build docs, Linux/macOS CI and package publication. |

Also test wrong hostname, untrusted and expired certificates, incomplete records, abrupt EOF, clean alerts, timeouts, slow peer, write retry, repeated close, leaked descriptors under load, concurrent calls, and error-queue isolation across worker threads. Native tests should run under sanitizer tooling where supported.

## 11. References

Canonical API and runtime documentation (online, not a version pin):

- [Std.Async.TCP](https://lean-lang.org/doc/api/Std/Async/TCP.html) (including Client.close)
- [Std.Async.DNS](https://lean-lang.org/doc/api/Std/Async/DNS.html)
- [Std.Async.Select](https://lean-lang.org/doc/api/Std/Async/Select.html)
- [Lean asynchronous programming and selection protocol](https://lean-lang.org/doc/reference/latest/IO/Async/)
- [Std.Http.Transport](https://lean-lang.org/doc/api/Std/Http/Transport.html)
- [Std.Http overview](https://lean-lang.org/doc/api/Std/Http.html)
- [Lake package/build documentation](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/)
- [Lean foreign function interface](https://lean-lang.org/doc/reference/latest/Run-Time-Code/Foreign-Function-Interface/)
- [Reservoir package registry](https://reservoir.lean-lang.org/)
- [OpenSSL BIO pair](https://docs.openssl.org/3.5/man3/BIO_new_bio_pair/)
- [OpenSSL BIO attachment and ownership](https://docs.openssl.org/master/man3/SSL_set_bio/)
- [OpenSSL SSL_get_error and retry semantics](https://docs.openssl.org/3.5/man3/SSL_get_error/)
- [OpenSSL nonblocking TLS client guide](https://docs.openssl.org/3.5/man7/ossl-guide-tls-client-non-block/)
- [OpenSSL expected peer hostname](https://docs.openssl.org/3.5/man3/SSL_set1_host/)

**Recommendation:** Start with the native memory-BIO engine and two in-memory endpoints. Then build the asynchronous driver and TCP adapter, before adding STARTTLS and selection. Keep HTTP optional and do not commit to a second event loop unless careful profiling or a future OpenSSL feature gives a concrete reason.
