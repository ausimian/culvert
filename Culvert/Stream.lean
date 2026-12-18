module

public import Culvert.Config
public import Culvert.Transport
public import Std.Async.Select
public import Std.Sync.CancellationContext
-- Private imports keep `Culvert.Internal` out of the public API.
import all Culvert.Internal.Driver

public section

namespace Culvert

open Std.Async

/-- A client TLS stream. The wrapper owns its transport until explicitly closed. -/
structure Stream (α : Type) where
  private mk ::
  private session : Internal.Session α

namespace Stream

variable {α : Type}

/-- Take ownership of a connected byte transport and authenticate the peer. On any
failure the transport is closed. Stop all raw I/O before calling this function. A rejected
certificate raises `Culvert.Error.verification`, and an expired handshake deadline raises
`Culvert.Error.timeout .handshake`. -/
-- Lean cannot yet specialize a public function on code from a private import.
@[nospecialize] def upgrade [Transport α] (transport : α) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async (Stream α) :=
  Stream.mk <$> Internal.Session.openSession transport config initialCiphertext cancel

/-- Send a sequence of buffers in order. Resolves after the ciphertext is sent
through the underlying transport. Up to eight calls may be queued at once: another raises
`Culvert.Error.sendQueueFull`, and a call after `shutdown` begins raises
`Culvert.Error.writeClosed`. -/
def sendAll (stream : Stream α) (data : Array ByteArray) : Async Unit :=
  stream.session.sendAll data

/-- Send one buffer. Equivalent to `sendAll #[data]`. -/
def send (stream : Stream α) (data : ByteArray) : Async Unit :=
  stream.sendAll #[data]

/-- Receive up to `size` decrypted bytes. `none` means authenticated EOF. A zero size
raises `Culvert.Error.invalidArgument`, a second outstanding receive or selection raises
`Culvert.Error.receiveBusy`, and EOF without close_notify raises `Culvert.Error.truncated`. -/
def recv? (stream : Stream α) (size : UInt64) : Async (Option ByteArray) :=
  stream.session.recv size

/-- Select on decrypted input. A selection that would be a second outstanding receive
raises `Culvert.Error.receiveBusy` without disturbing the first. Losing a selection leaves any decrypted
bytes available to the next receive. -/
def recvSelector (stream : Stream α) (size : UInt64) : Selector (Option ByteArray) :=
  stream.session.recvSelector size

/-- Exchange TLS close_notify alerts and shut down the transport's write side. Concurrent
calls share one shutdown, its deadline and its result. On expiry they raise
`Culvert.Error.timeout .shutdown`, and so do later operations on the aborted stream. -/
def shutdown (stream : Stream α) : Async Unit := stream.session.shutdown

/-- Abort outstanding operations and close the underlying transport. Idempotent. Pending
and later operations raise `Culvert.Error.closed`. -/
def close (stream : Stream α) : IO Unit := stream.session.close

end Stream

/-- Complete a TLS handshake over `transport`, authenticating the server as `config` requires,
then return the transport for plaintext along with any bytes that arrived after the
handshake, which come before anything the transport delivers next. This is for peers that
require a TLS handshake but then speak plaintext on the same connection.

The handshake negotiates at most TLS 1.2, since a TLS 1.3 server can send records, such as
session tickets, after its handshake completes. The session ends without a close_notify.
Failures, deadlines and cancellation behave as in `Stream.upgrade`, which closes the
transport; once this returns, the transport is the caller's to close. -/
-- Lean cannot yet specialize a public function on code from a private import.
@[nospecialize] def handshakeOnly {α : Type} [Transport α] (transport : α) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async (α × ByteArray) := do
  let session ← Internal.Session.openSession transport config initialCiphertext cancel
    (release := true)
  return (transport, ← session.released)

/-- The stream for a session that `Session.openSession` returned. For `Connection`, which
opens its session directly so that `close` can reach it during the handshake. -/
private def Internal.Session.toStream {α : Type} (session : Internal.Session α) : Stream α := ⟨session⟩

end Culvert
