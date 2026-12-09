import TLS.Internal.Engine
import TLS.Transport
import Std.Async.Timer
import Std.Sync.CancellationContext
import Std.Sync.Mutex

namespace TLS.Internal

open Std.Async

/-- A one-shot promise carrying an operation's result or error. -/
abbrev Reply (α : Type) := IO.Promise (Except IO.Error α)

/-- Start `action` as a detached background task. -/
def fork (action : Async Unit) : Async Unit := background (t := AsyncTask) action

/-- Run `action` and resolve `reply` with its result or error. -/
def complete (action : Async α) (reply : Reply α) : Async Unit := do
  let result ← try
    pure (.ok (← action))
  catch error =>
    pure (.error error)
  reply.resolve result

/-- Wait for `reply`, returning its result or rethrowing its error. -/
def awaitReply (reply : Reply α) : Async α :=
  Async.ofPromise (pure reply)

/-- Race an operation that can be explicitly aborted by its caller. -/
def awaitDeadline (reply : Reply α) (ms : UInt32) (operation : String)
    (cancel : Option Std.CancellationContext := none) : Async α := do
  let timer ← Sleep.mk (Int.ofNat ms.toNat |> Std.Time.Millisecond.Offset.ofInt)
  let completion : Selector (Except IO.Error α) := {
    tryFn := do
      if ← reply.isResolved then await reply.result? else pure none
    registerFn := fun waiter => BaseIO.chainTask reply.result? fun
      | none => pure ()
      | some result => waiter.race (pure ()) fun promise => promise.resolve (.ok result)
    unregisterFn := pure ()
  }
  let mut options : Array (Selectable (Except IO.Error α)) := #[
    ⟨completion, pure⟩,
    ⟨timer.selector, fun _ => pure (.error (.userError s!"TLS {operation} timed out"))⟩]
  if let some ctx := cancel then
    options := options.push ⟨ctx.doneSelector, fun _ =>
      pure (.error (.userError s!"TLS {operation} cancelled"))⟩
  try
    Async.ofExcept (← Selectable.one options)
  finally
    timer.stop

private def closedError : IO.Error := .userError "TLS stream is closed"
private def readBusy : IO.Error := .userError "TLS stream already has an outstanding receive"
private def badSize : IO.Error := .userError "TLS receive size must be positive"

/-- Reject a zero timeout for `operation`. -/
def validateTimeout (ms : UInt32) (operation : String) : IO Unit :=
  if ms == 0 then throw (.userError s!"TLS {operation} timeout must be positive") else pure ()

/-- Run a close action, ignoring any error it raises. -/
def closeQuietly (action : IO Unit) : IO Unit :=
  try action catch _ => pure ()

private inductive Receiver where
  | direct (size : Nat) (reply : Reply (Option ByteArray))
  | select (size : Nat) (id : Nat) (waiter : Waiter (Option ByteArray))

private def Receiver.fail (r : Receiver) (error : IO.Error) : BaseIO Unit :=
  match r with
  | .direct _ reply => reply.resolve (.error error)
  | .select _ _ waiter => waiter.race (pure ()) fun reply => reply.resolve (.error error)

private structure WriteRequest where
  data : Array ByteArray
  reply : Reply Unit

private structure Shared where
  revision : Nat := 0
  running : Bool := false
  terminal : Option IO.Error := none
  handshake : Option (Reply Unit)
  shutdown : Option (Reply Unit) := none
  writeClosed : Bool := false
  readEof : Bool := false
  plain : ByteArray := ByteArray.empty
  reader : Option Receiver := none
  writes : Array WriteRequest := #[]
  recvResult : Option (Except IO.Error (Option ByteArray)) := none
  sendResult : Option (Except IO.Error Unit) := none

private def Shared.take (s : Shared) (size : Nat) :
    Option (Option ByteArray) × Shared :=
  if s.plain.isEmpty then
    (if s.readEof then some none else none, s)
  else
    let n := min size s.plain.size
    (some (some (s.plain.extract 0 n)), { s with plain := s.plain.extract n s.plain.size })

private def Shared.deliver (s : Shared) : BaseIO Shared := do
  match s.reader with
  | none => return s
  | some (.direct size reply) =>
    match s.take size with
    | (none, _) => return s
    | (some data, next) =>
      reply.resolve (.ok data)
      return { next with reader := none }
  | some (.select size _ waiter) =>
    if ← waiter.checkFinished then
      return { s with reader := none }
    if s.plain.isEmpty && !s.readEof then
      return s
    waiter.race (pure { s with reader := none }) fun reply => do
      let (data, next) := s.take size
      reply.resolve (.ok (data.getD none))
      return { next with reader := none }

private inductive Retry where
  | ready
  | input (generation : Nat)
  | output (generation : Nat)
  deriving Inhabited

private inductive Phase where
  | handshake
  | handshakeFlush
  | open
  | notify
  | peerNotify
  | finishNotify
  | shutdownFlush
  | halfClosed
  deriving Inhabited

private structure Machine where
  phase : Phase := .handshake
  control : Retry := .ready
  read : Retry := .ready
  write : Retry := .ready
  input : ByteArray := ByteArray.empty
  inputOffset : Nat := 0
  inputEOF : Bool := false
  inputGen : Nat := 0
  outputGen : Nat := 0
  reading : Bool := false
  sending : Bool := false
  writeIndex : Nat := 0
  writeOffset : Nat := 0
  preferRead : Bool := true

private def Retry.canRun (r : Retry) (m : Machine) : Bool :=
  match r with
  | .ready => true
  | .input gen => gen != m.inputGen
  | .output gen => gen != m.outputGen

private def Retry.needsInput (r : Retry) (m : Machine) : Bool :=
  match r with
  | .input gen => gen == m.inputGen
  | _ => false

private def Retry.blocksOtherIO (r : Retry) : Bool :=
  match r with
  | .output _ => true
  | _ => false

/-- Each run has exclusive access to the engine until it parks. Only bounded mailboxes
are shared with application tasks and transport continuations. -/
structure Session (α : Type) where
  private mk ::
  private transport : α
  private ops : Transport α
  private engine : Engine.Handle
  private shared : Std.Mutex Shared
  private machine : IO.Ref Machine
  private shutdownTimeout : UInt32

private def Session.activate (s : Session α) : BaseIO Bool := s.shared.atomically do
  let st ← get
  if st.running || st.terminal.isSome then return false
  set { st with running := true }
  return true

private def Session.change (s : Session α) (f : Shared → BaseIO Shared) : BaseIO Unit :=
  s.shared.atomically do
    let st ← get
    if st.terminal.isNone then
      let next ← f st
      set { next with revision := st.revision + 1 }

private def Session.abort (s : Session α) (error : IO.Error) (owner : Bool := false) : IO Unit := do
  let decision ← s.shared.atomically do
    let st ← get
    if st.terminal.isSome then return none
    set ({ revision := st.revision + 1, terminal := some error, handshake := none } : Shared)
    return some st
  if let some st := decision then
    try
      s.ops.close s.transport
    finally
      if owner || !st.running then Engine.dispose s.engine
      if let some reply := st.handshake then reply.resolve (.error error)
      if let some reply := st.shutdown then reply.resolve (.error error)
      if let some reader := st.reader then reader.fail error
      for request in st.writes do request.reply.resolve (.error error)
  else if owner then
    Engine.dispose s.engine

private def Session.publishRead (s : Session α) (data : Option ByteArray) : BaseIO Unit :=
  s.change fun st => do
    let st := match data with
      | some bytes => { st with plain := bytes }
      | none => { st with readEof := true }
    st.deliver

private def retry (m : Machine) (step : Engine.Step) : IO Retry :=
  match step with
  | .wantRead =>
    if m.inputEOF then throw (.userError "TLS transport ended without close_notify")
    else pure (.input m.inputGen)
  | .wantWrite => pure (.output m.outputGen)
  | _ => throw (.userError "TLS engine returned an unexpected operation result")

private def Session.controlStep (s : Session α) (m : Machine) : IO Machine := do
  match m.phase with
  | .handshake =>
    match ← Engine.handshake s.engine with
    | .done .. => return { m with phase := .handshakeFlush }
    | .cleanEof => throw (.userError "TLS peer closed during handshake")
    | step => return { m with control := ← retry m step }
  | _ =>
    match ← Engine.shutdown s.engine with
    | .done .. =>
      s.publishRead none
      return { m with phase := .shutdownFlush }
    | .shutdownSent =>
      return { m with phase := .peerNotify, control := .ready }
    | .cleanEof =>
      s.publishRead none
      return { m with phase := .finishNotify, control := .ready }
    | step => return { m with control := ← retry m step }

private def Session.readStep (s : Session α) (m : Machine) : IO Machine := do
  match ← Engine.read s.engine with
  | .done _ data =>
    s.publishRead (some data)
    return { m with read := .ready, preferRead := false }
  | .cleanEof =>
    s.publishRead none
    return { m with read := .ready, preferRead := false }
  | step =>
    return { m with read := ← retry m step, preferRead := false }

private def Session.writeStep (s : Session α) (m : Machine) (data : ByteArray) : IO Machine := do
  match ← Engine.write s.engine data m.writeOffset with
  | .done n _ =>
    let offset := m.writeOffset + n
    if offset == data.size then
      return { m with write := .ready, writeOffset := 0, writeIndex := m.writeIndex + 1,
                      preferRead := true }
    return { m with write := .ready, writeOffset := offset, preferRead := true }
  | .cleanEof => throw (.userError "TLS peer closed during write")
  | step => return { m with write := ← retry m step, preferRead := true }

private def Session.finishHandshake (s : Session α) : BaseIO Unit :=
  s.change fun st => do
    if let some reply := st.handshake then reply.resolve (.ok ())
    return { st with handshake := none }

private def Session.finishWrite (s : Session α) : BaseIO Unit :=
  s.change fun st => do
    if let some request := st.writes[0]? then request.reply.resolve (.ok ())
    return { st with writes := st.writes.extract 1 st.writes.size }

private def Session.finishShutdown (s : Session α) : BaseIO Unit :=
  s.change fun st => do
    if let some reply := st.shutdown then reply.resolve (.ok ())
    return { st with shutdown := none, writeClosed := true }

private def Session.snapshot (s : Session α) : BaseIO Shared := s.shared.atomically do
  let st ← get
  set { st with recvResult := none, sendResult := none }
  return st

private def Session.park (s : Session α) (revision : Nat) : BaseIO Bool :=
  s.shared.atomically do
    let st ← get
    if st.revision != revision then return false
    set { st with running := false }
    return true

private def Session.receiveResult (s : Session α) (m : Machine)
    (result : Except IO.Error (Option ByteArray)) : IO Machine := do
  match ← (match result with
    | .ok data => pure data
    | .error error => throw error : IO _) with
  | none =>
    Engine.endInput s.engine
    return { m with reading := false, inputEOF := true, inputGen := m.inputGen + 1 }
  | some bytes =>
    if bytes.isEmpty || bytes.size > 16384 then
      throw (.userError "TLS transport returned an invalid ciphertext chunk")
    return { m with reading := false, input := bytes, inputOffset := 0 }

private def Session.feed (s : Session α) (m : Machine) : IO Machine := do
  if m.input.isEmpty then return m
  let count ← Engine.feed s.engine m.input m.inputOffset
  if count == 0 then return m
  let offset := m.inputOffset + count
  if offset == m.input.size then
    return { m with input := ByteArray.empty, inputOffset := 0, inputGen := m.inputGen + 1 }
  return { m with inputOffset := offset, inputGen := m.inputGen + 1 }

private def Session.advance (s : Session α) (st : Shared) (m : Machine)
    (halfClose : Async Unit) : Async (Option Machine) := do
  match m.phase with
  | .handshake | .notify | .finishNotify =>
    if m.control.canRun m then return some (← s.controlStep m)
    return none
  | .handshakeFlush =>
    if m.sending then return none
    s.finishHandshake
    return some { m with phase := .open }
  | .shutdownFlush =>
    if m.sending then return none
    halfClose
    s.finishShutdown
    return some { m with phase := .halfClosed }
  | .peerNotify =>
    if st.readEof then return some { m with phase := .finishNotify, control := .ready }
    if st.plain.isEmpty && m.read.canRun m then return some (← s.readStep m)
    return none
  | .halfClosed => return none
  | .open =>
    let write := st.writes[0]?
    let data := write.bind (·.data[m.writeIndex]?)
    if let some bytes := data then
      if bytes.isEmpty then return some { m with writeIndex := m.writeIndex + 1 }
    else if write.isSome && !m.sending then
      s.finishWrite
      return some { m with writeIndex := 0, writeOffset := 0 }
    if write.isNone && st.shutdown.isSome && !m.read.blocksOtherIO then
      return some { m with phase := .notify, control := .ready }
    -- WANT_WRITE must retry the same operation. While an encrypted send is pending,
    -- reads can otherwise continue to make progress under TCP backpressure.
    let canRead := !st.readEof && st.plain.isEmpty &&
      (st.reader.isSome || m.read.blocksOtherIO) && m.read.canRun m && !m.write.blocksOtherIO
    let canWrite := m.write.canRun m && !m.read.blocksOtherIO &&
      (!m.sending || m.write.blocksOtherIO)
    if canRead && (m.preferRead || !canWrite || data.isNone) then
      return some (← s.readStep m)
    if canWrite then
      if let some bytes := data then return some (← s.writeStep m bytes)
    return none

private def Machine.needsInput (m : Machine) : Bool :=
  if m.reading || m.inputEOF || !m.input.isEmpty then false
  else match m.phase with
  | .handshake | .notify | .finishNotify => m.control.needsInput m
  | .open | .peerNotify => m.read.needsInput m || m.write.needsInput m
  | _ => false

private partial def Session.drive (s : Session α) : Async Unit := do
  -- Completion callbacks carry only one result per direction and never call OpenSSL.
  let post (f : Shared → BaseIO Shared) : Async Unit := do
    s.change f
    if ← s.activate then s.drive
  try
    let mut m ← s.machine.get
    let mut burst := 0
    repeat
      let st ← s.snapshot
      if st.terminal.isSome then
        Engine.dispose s.engine
        return
      if let some result := st.recvResult then m ← s.receiveResult m result
      if let some result := st.sendResult then
        Async.ofExcept result
        m := { m with sending := false }
      m ← s.feed m
      if !m.sending then
        let ciphertext ← Engine.drain s.engine
        if !ciphertext.isEmpty then
          fork do
            let outcome ← try
              s.ops.sendAll s.transport #[ciphertext]
              pure (.ok ())
            catch error => pure (.error error)
            post fun st => pure { st with sendResult := some outcome }
          m := { m with sending := true, outputGen := m.outputGen + 1 }
      if m.needsInput then
        fork do
          let outcome ← try
            pure (.ok (← s.ops.recv? s.transport 16384))
          catch error => pure (.error error)
          post fun st => pure { st with recvResult := some outcome }
        m := { m with reading := true }
      if let some next ← s.advance st m (s.ops.shutdown s.transport) then
        m := next
        burst := burst + 1
        if burst == 64 then
          sleep 1
          burst := 0
      else
        s.machine.set m
        if ← s.park st.revision then return
  catch error =>
    closeQuietly (s.abort error (owner := true))

private def Session.kick (s : Session α) : Async Unit := do
  if ← s.activate then fork s.drive

/-- Start a session over `transport` and wait for the handshake within the configured
deadline, which starts after the native session is created. `initialCiphertext`, at most
65536 bytes, is processed before anything read from the transport. On any failure it
closes the transport, ignoring errors from `close`. -/
def Session.openSession [ops : Transport α] (transport : α) (config : ClientConfig)
    (initialCiphertext : ByteArray) (cancel : Option Std.CancellationContext) : Async (Session α) := do
  let (s, reply) ← try
    validateTimeout config.handshakeTimeoutMs "handshake"
    validateTimeout config.shutdownTimeoutMs "shutdown"
    if initialCiphertext.size > 65536 then
      throw (.userError "TLS read-ahead exceeds 65536 bytes")
    if let some ctx := cancel then
      if ← ctx.isCancelled then throw (.userError "TLS handshake cancelled")
    let reply ← IO.Promise.new
    let shared ← Std.Mutex.new { handshake := some reply }
    let machine ← IO.mkRef { input := initialCiphertext }
    let engine ← Engine.create config
    pure (Session.mk transport ops engine shared machine config.shutdownTimeoutMs, reply)
  catch error =>
    closeQuietly (ops.close transport)
    throw error
  try
    s.kick
    awaitDeadline reply config.handshakeTimeoutMs "handshake" cancel
    return s
  catch error =>
    closeQuietly (s.abort error)
    throw error

/-- Queue buffers for encryption and wait until their ciphertext has been sent. Fails if
the session has ended, shutdown has begun or completed, or eight writes are queued. -/
def Session.sendAll (s : Session α) (data : Array ByteArray) : Async Unit := do
  let reply ← IO.Promise.new
  s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.writeClosed || st.shutdown.isSome then throw (.userError "TLS write side is closing")
    if st.writes.size >= 8 then throw (.userError "TLS send queue is full")
    set { st with writes := st.writes.push ⟨data, reply⟩, revision := st.revision + 1 }
  s.kick
  awaitReply reply

/-- Wait for up to `size` plaintext bytes, or `none` after the peer's close_notify. Fails
for a zero size or while another receive or selection is outstanding. -/
def Session.recv (s : Session α) (size : UInt64) : Async (Option ByteArray) := do
  if size == 0 then throw badSize
  let reply ← IO.Promise.new
  s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.reader.isSome then throw readBusy
    let st ← { st with reader := some (.direct size.toNat reply) }.deliver
    set { st with revision := st.revision + 1 }
  s.kick
  awaitReply reply

private def Session.poll (s : Session α) (size : UInt64) : Async (Option (Option ByteArray)) := do
  if size == 0 then throw badSize
  let value ← s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.reader.isSome then throw readBusy
    let (value, next) := st.take size.toNat
    if value.isSome then set { next with revision := st.revision + 1 }
    return value
  if value.isSome then s.kick
  return value

private def Session.register (s : Session α) (size : UInt64)
    (id : Nat) (waiter : Waiter (Option ByteArray)) : Async Unit := do
  if size == 0 then throw badSize
  s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if ← waiter.checkFinished then return
    if st.reader.isSome then throw readBusy
    let st ← { st with reader := some (.select size.toNat id waiter) }.deliver
    set { st with revision := st.revision + 1 }
  s.kick

private def Session.unregister (s : Session α) (id : Nat) : Async Unit := do
  let clear : BaseIO Unit := s.shared.atomically do
    let st ← get
    if let some (.select _ current _) := st.reader then
      if current == id then
        set { st with reader := none, revision := st.revision + 1 }
  return ← clear

/-- The next receive selector identity, so cleanup only clears its own receiver. -/
initialize selectorIds : IO.Ref Nat ← IO.mkRef 0

-- Std's pure Selector constructor has a parameterless cleanup callback. Give each
-- constructed selector an identity, so cleanup cannot remove a different receiver.
@[noinline] private unsafe def mkRecvSelector (s : Session α) (size : UInt64) :
    Selector (Option ByteArray) := unsafeBaseIO do
  let id ← selectorIds.modifyGet fun n => (n, n + 1)
  return {
    tryFn := s.poll size
    registerFn := s.register size id
    unregisterFn := s.unregister id
  }

private instance : Nonempty (Selector (Option ByteArray)) :=
  ⟨⟨pure none, fun _ => pure (), pure ()⟩⟩

/-- A selector for up to `size` plaintext bytes. Its cleanup clears the session's reader
only if that reader was registered under this selector's identity. -/
@[implemented_by mkRecvSelector]
opaque Session.recvSelector (s : Session α) (size : UInt64) : Selector (Option ByteArray)

/-- Send close_notify, wait for the peer's, then shut down the transport's write side
within the shutdown deadline. Concurrent calls wait on the same shutdown, each under its
own deadline, and calls after it completes return at once. Failure or timeout aborts the
session. -/
def Session.shutdown (s : Session α) : Async Unit := do
  let pending ← s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.writeClosed then return none
    if let some reply := st.shutdown then return some reply
    let reply ← IO.Promise.new
    set { st with shutdown := some reply, revision := st.revision + 1 }
    return some reply
  if let some reply := pending then
    try
      s.kick
      awaitDeadline reply s.shutdownTimeout "shutdown"
    catch error =>
      closeQuietly (s.abort error)
      throw error

/-- Abort the session: close the transport and fail pending operations. Idempotent. -/
def Session.close (s : Session α) : IO Unit := s.abort closedError

end TLS.Internal
