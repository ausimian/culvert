import Std.Async.TCP

namespace TLS

open Std.Async

/-- A reliable, ordered byte transport. It supports one read and one write in flight.

A successful read returns nonempty bytes up to the requested limit, or `none` at EOF.
`close` is idempotent and promptly interrupts outstanding operations. -/
class Transport (α : Type) where
  recv? : α → UInt64 → Async (Option ByteArray)
  sendAll : α → Array ByteArray → Async Unit
  shutdown : α → Async Unit
  close : α → IO Unit

instance : Transport TCP.Socket.Client where
  recv? := TCP.Socket.Client.recv?
  sendAll := TCP.Socket.Client.sendAll
  shutdown := TCP.Socket.Client.shutdown
  close := TCP.Socket.Client.close

end TLS
