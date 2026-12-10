module

public import Culvert.Socket
-- Private imports keep `Culvert.Internal` and the stream's constructor out of the public API.
import all Culvert.Stream
import all Culvert.Internal.Async
import all Culvert.Internal.Driver

public section

namespace Culvert

open Std.Async

private inductive Phase where
  | plain (active : Nat)
  /-- `session` is the handshake's session once it exists, so `close` can settle it. -/
  | upgrading (session : Option (Internal.Session TCP.Socket.Client))
  | secure (socket : Socket)
  | closed

/-- A managed TCP connection for applications negotiating STARTTLS. The raw socket
is private, and plain operations cannot start once upgrade takes ownership. -/
structure Connection where
  private mk ::
  private tcp : TCP.Socket.Client
  private phase : Std.Mutex Phase

namespace Connection

private def atomic {α : Type} (s : Connection) (action : Std.AtomicT Phase IO α) : IO α :=
  s.phase.atomically action

/-- Open a TCP connection in plaintext mode. The connect deadline `timeoutMs` must be
positive. -/
def connect (addr : Std.Net.SocketAddress) (timeoutMs : UInt32 := 10000)
    (cancel : Option Std.CancellationContext := none) : Async Connection := do
  let tcp ← Socket.connectTCP addr timeoutMs cancel
  return ⟨tcp, ← Std.Mutex.new (.plain 0)⟩

private def withPlain {α : Type} (s : Connection) (action : Async α) : Async α := do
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
`Culvert.Error.invalidState` once upgrade has begun, or `Culvert.Error.closed` once the connection
is closed. -/
def recv? (s : Connection) (size : UInt64) : Async (Option ByteArray) :=
  s.withPlain (s.tcp.recv? size)

/-- Send plaintext buffers in order. Raises `Culvert.Error.invalidState` once upgrade has
begun, or `Culvert.Error.closed` once the connection is closed. -/
def sendAll (s : Connection) (data : Array ByteArray) : Async Unit :=
  s.withPlain (s.tcp.sendAll data)

/-- Send one plaintext buffer. Equivalent to `sendAll #[data]`. -/
def send (s : Connection) (data : ByteArray) : Async Unit := s.sendAll #[data]

/-- The upgrade behind `Connection.upgrade`, with a test seam for its handshake. -/
private def upgradeWith (s : Connection) (config : ClientConfig) (initialCiphertext : ByteArray)
    (cancel : Option Std.CancellationContext) (probe : Internal.HandshakeProbe) :
    Async Socket := do
  let beginUpgrade : IO Unit := s.atomic do
    match ← get with
    | .plain 0 => set (Phase.upgrading none)
    | .plain _ => throw (Error.invalidState "upgrade requires quiescent plaintext I/O").toIOError
    | .closed => throw Error.closed.toIOError
    | _ => throw (Error.invalidState "connection cannot be upgraded in its current phase").toIOError
  beginUpgrade
  -- Publish the session before its first I/O, so a concurrent `close` settles its handshake
  -- directly. A close that came first has only closed the socket, so report it here.
  let attach (session : Internal.Session TCP.Socket.Client) : IO Unit := s.atomic do
    match ← get with
    | .upgrading _ => set (Phase.upgrading (some session))
    | _ => throw Error.closed.toIOError
  let session ← try
    Internal.Session.openSession s.tcp config initialCiphertext cancel (attach := attach)
      (handshakeProbe := probe)
  catch error =>
    let markClosed : IO Unit := s.atomic (set Phase.closed)
    markClosed
    throw error
  let socket := session.toStream
  let commit : IO Bool := s.atomic do
    if let .upgrading _ ← get then
      set (Phase.secure socket)
      return true
    return false
  let committed ← commit
  unless committed do
    Internal.closeQuietly socket.close
    throw Error.closed.toIOError
  return socket

/-- Upgrade once plaintext operations have quiesced. On an active plaintext operation, or
after an upgrade, the attempt raises `Culvert.Error.invalidState` before ownership changes, and
on a closed connection it raises `Culvert.Error.closed`.

During the handshake, the first of its completion, its failure, the expiry or cancellation
of its deadline, and a `close` decides the result. So a `close` that comes first raises
`Culvert.Error.closed`, and a failure or expiry that comes first is raised even if `close`
follows before `upgrade` returns. A `close` after the handshake succeeds but before
`upgrade` returns also raises `Culvert.Error.closed`, because the socket is then closed. -/
def upgrade (s : Connection) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async Socket :=
  s.upgradeWith config initialCiphertext cancel {}

/-- Close the current plaintext or TLS connection, interrupting pending I/O. A close during
`upgrade` settles its handshake, unless the handshake has already ended. -/
def close (s : Connection) : IO Unit := do
  -- Settle a pending handshake in the step that publishes the close, so another `close`
  -- cannot return while the handshake could still end another way.
  let finish ← s.atomic do
    let st ← get
    set Phase.closed
    match st with
    | .closed => return pure ()
    | .secure socket => return socket.close
    | .upgrading (some session) => session.beginClose
    | .plain _ | .upgrading none => return s.tcp.close
  finish

end Connection

/-- `Connection.upgrade` with a test seam for its handshake. Only tests should call this. -/
private def Internal.upgradeConnection (s : Connection) (config : ClientConfig)
    (probe : Internal.HandshakeProbe) : Async Socket :=
  s.upgradeWith config ByteArray.empty none probe

end Culvert
