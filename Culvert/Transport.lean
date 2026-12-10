module

public import Std.Async.TCP

public section

namespace Culvert

open Std.Async

/-- A reliable, ordered byte transport. It supports one read and one write in flight.

A successful read returns nonempty bytes up to the requested limit, or `none` at EOF.
`close` is idempotent and promptly interrupts outstanding operations. -/
class Transport (α : Type) where
  /-- Read up to the given number of bytes, or `none` at EOF. The TLS stream asks for at
  most 16384 bytes and treats an empty or larger chunk as an error. -/
  recv? : α → UInt64 → Async (Option ByteArray)
  /-- Write all of the buffers in order, resolving once the transport has accepted them. -/
  sendAll : α → Array ByteArray → Async Unit
  /-- Shut down the write side after the final ciphertext, leaving reads open. -/
  shutdown : α → Async Unit
  /-- Release the transport and interrupt outstanding operations. Must be idempotent. The
  TLS stream ignores errors from `close` when it cleans up after a failure. -/
  close : α → IO Unit

instance : Transport TCP.Socket.Client where
  recv? := TCP.Socket.Client.recv?
  sendAll := TCP.Socket.Client.sendAll
  shutdown := TCP.Socket.Client.shutdown
  close := TCP.Socket.Client.close

end Culvert
