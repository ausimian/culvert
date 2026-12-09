import TLS.Internal.Async
import TLS.Socket

namespace TLS

open Std.Async

private inductive Phase where
  | plain (active : Nat)
  | upgrading
  | secure (socket : Socket)
  | closed

/-- A managed TCP connection for applications negotiating STARTTLS. The raw socket
is private, and plain operations cannot start once upgrade takes ownership. -/
structure Connection where
  private mk ::
  private tcp : TCP.Socket.Client
  private phase : Std.Mutex Phase

namespace Connection

private def atomic (s : Connection) (action : Std.AtomicT Phase IO α) : IO α :=
  s.phase.atomically action

/-- Open a TCP connection in plaintext mode. The connect deadline `timeoutMs` must be
positive. -/
def connect (addr : Std.Net.SocketAddress) (timeoutMs : UInt32 := 10000)
    (cancel : Option Std.CancellationContext := none) : Async Connection := do
  let tcp ← Socket.connectTCP addr timeoutMs cancel
  return ⟨tcp, ← Std.Mutex.new (.plain 0)⟩

private def withPlain (s : Connection) (action : Async α) : Async α := do
  let enter : IO Unit := s.atomic do
    match ← get with
    | .plain active => set (Phase.plain (active + 1))
    | .closed => throw Error.closed.toIOError
    | _ => throw (Error.invalidState "connection is no longer in plaintext mode").toIOError
  enter
  try
    action
  finally
    let leave : IO Unit := s.atomic do
      if let .plain active ← get then set (Phase.plain (active - 1))
    leave

/-- Receive up to `size` plaintext bytes, or `none` at EOF. Raises
`TLS.Error.invalidState` once upgrade has begun, or `TLS.Error.closed` once the connection
is closed. -/
def recv? (s : Connection) (size : UInt64) : Async (Option ByteArray) :=
  s.withPlain (s.tcp.recv? size)

/-- Send plaintext buffers in order. Raises `TLS.Error.invalidState` once upgrade has
begun, or `TLS.Error.closed` once the connection is closed. -/
def sendAll (s : Connection) (data : Array ByteArray) : Async Unit :=
  s.withPlain (s.tcp.sendAll data)

/-- Send one plaintext buffer. Equivalent to `sendAll #[data]`. -/
def send (s : Connection) (data : ByteArray) : Async Unit := s.sendAll #[data]

/-- Upgrade once plaintext operations have quiesced. On an active plaintext operation, or
after an upgrade, the attempt raises `TLS.Error.invalidState` before ownership changes. If
the connection is closed before or during the upgrade, it raises `TLS.Error.closed`, unless
the handshake had already failed with another `TLS.Error`. -/
def upgrade (s : Connection) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async Socket := do
  let beginUpgrade : IO Unit := s.atomic do
    match ← get with
    | .plain 0 => set Phase.upgrading
    | .plain _ => throw (Error.invalidState "upgrade requires quiescent plaintext I/O").toIOError
    | .closed => throw Error.closed.toIOError
    | _ => throw (Error.invalidState "connection cannot be upgraded in its current phase").toIOError
  beginUpgrade
  let socket ← try
    Socket.upgrade s.tcp config initialCiphertext cancel
  catch error =>
    let markClosed : IO Bool := s.atomic do
      let closed := (← get) matches .closed
      set Phase.closed
      return closed
    -- A concurrent `close` interrupts the handshake with a transport error, so report the
    -- close instead. Keep a TLS failure, such as a rejected certificate, that came first.
    if (← markClosed) && (Error.ofIOError? error).isNone then throw Error.closed.toIOError
    throw error
  let commit : IO Bool := s.atomic do
    if let .upgrading ← get then
      set (Phase.secure socket)
      return true
    return false
  let committed ← commit
  unless committed do
    Internal.closeQuietly socket.close
    throw Error.closed.toIOError
  return socket

/-- Close the current plaintext or TLS connection, interrupting pending I/O. -/
def close (s : Connection) : IO Unit := do
  let phase ← s.atomic do
    let st ← get
    set Phase.closed
    return st
  match phase with
  | .closed => pure ()
  | .secure socket => socket.close
  | .plain _ | .upgrading => s.tcp.close

end Connection
end TLS
