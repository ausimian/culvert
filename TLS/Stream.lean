import TLS.Internal.Driver

namespace TLS

open Std.Async

/-- A client TLS stream. The wrapper owns its transport until explicitly closed. -/
structure Stream (α : Type) where
  private mk ::
  private session : Internal.Session α

namespace Stream

/-- Take ownership of a connected byte transport and authenticate the peer. On any
failure the transport is closed. Stop all raw I/O before calling this function. -/
def upgrade [Transport α] (transport : α) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async (Stream α) :=
  Stream.mk <$> Internal.Session.openSession transport config initialCiphertext cancel

/-- Send a sequence of buffers in order. Resolves after the ciphertext is sent
through the underlying transport. Up to eight calls may be queued at once. -/
def sendAll (stream : Stream α) (data : Array ByteArray) : Async Unit :=
  stream.session.sendAll data

/-- Send one buffer. Equivalent to `sendAll #[data]`. -/
def send (stream : Stream α) (data : ByteArray) : Async Unit :=
  stream.sendAll #[data]

/-- Receive up to `size` decrypted bytes. `none` means authenticated EOF. A
zero size or a second outstanding receive/selection raises an I/O error. -/
def recv? (stream : Stream α) (size : UInt64) : Async (Option ByteArray) :=
  stream.session.recv size

/-- Select on decrypted input. A selection that would be a second outstanding receive
raises an I/O error without disturbing the first. Losing a selection leaves any decrypted
bytes available to the next receive. -/
def recvSelector (stream : Stream α) (size : UInt64) : Selector (Option ByteArray) :=
  stream.session.recvSelector size

/-- Exchange TLS close_notify alerts and shut down the transport's write side. Concurrent
calls share one shutdown, its deadline and its result. -/
def shutdown (stream : Stream α) : Async Unit := stream.session.shutdown

/-- Abort outstanding operations and close the underlying transport. Idempotent. -/
def close (stream : Stream α) : IO Unit := stream.session.close

end Stream
end TLS
