module

-- Everything here is private to the library, whose modules use `import all` to reach it.

import all Culvert.Internal.Async
import all Culvert.Internal.Engine
import Culvert.Transport
import Std.Sync.CancellationContext
import Std.Sync.Mutex

namespace Culvert.Internal

open Std.Async

private def closedError : IO.Error := Error.closed.toIOError
private def readBusy : IO.Error := Error.receiveBusy.toIOError
private def badSize : IO.Error := (Error.invalidArgument "receive size must be positive").toIOError

private inductive Receiver where
  | direct (size : Nat) (reply : Reply (Option ByteArray))
  | select (size : Nat) (waiter : Waiter (Option ByteArray))

private def Receiver.fail (r : Receiver) (error : IO.Error) : BaseIO Unit :=
  match r with
  | .direct _ reply => reply.resolve (.error error)
  | .select _ waiter => waiter.race (pure ()) fun reply => reply.resolve (.error error)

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
  plainOffset : Nat := 0
  reader : Option Receiver := none
  writes : Array WriteRequest := #[]
  recvResult : Option (Except IO.Error (Option ByteArray)) := none
  sendResult : Option (Except IO.Error Unit) := none
  /-- For a session opened to release its transport after the handshake, the input that
  arrived after the handshake, once the transport has been released. -/
  released : Option ByteArray := none

private def Shared.plainEmpty (s : Shared) : Bool :=
  s.plainOffset >= s.plain.size

private def Shared.take (s : Shared) (size : Nat) :
    Option (Option ByteArray) × Shared :=
  if s.plainEmpty then
    (if s.readEof then some none else none, s)
  else if s.plainOffset == 0 && size >= s.plain.size then
    (some (some s.plain), { s with plain := ByteArray.empty, plainOffset := 0 })
  else
    let n := min size (s.plain.size - s.plainOffset)
    let endOffset := s.plainOffset + n
    let chunk := s.plain.extract s.plainOffset endOffset
    let next :=
      if endOffset == s.plain.size then
        { s with plain := ByteArray.empty, plainOffset := 0 }
      else
        { s with plainOffset := endOffset }
    (some (some chunk), next)

private def Shared.pruneReader (s : Shared) : BaseIO Shared := do
  if let some (.select _ waiter) := s.reader then
    if ← waiter.checkFinished then
      return { s with reader := none }
  return s

private def Shared.deliver (s : Shared) : BaseIO Shared := do
  let s ← s.pruneReader
  match s.reader with
  | none => return s
  | some (.direct size reply) =>
    match s.take size with
    | (none, _) => return s
    | (some data, next) =>
      reply.resolve (.ok data)
      return { next with reader := none }
  | some (.select size waiter) =>
    if s.plainEmpty && !s.readEof then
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

/-- Test hooks for `Session.shutdown`, so a test can order a shutdown's expiry against its
completion and see when a second call joins it. The defaults are the production
behaviour: the watchdog waits on the real deadline and nothing is observed. Only tests
should pass anything else. -/
structure ShutdownProbe where
  /-- The watchdog's wait: wait for the pending shutdown's reply for up to the given
  milliseconds and throw if that time passes first. When it throws, the watchdog aborts
  the session unless the shutdown has completed. -/
  wait : Reply Unit → UInt32 → Async Unit := fun reply ms => awaitDeadline reply ms .shutdown
  /-- Run by a `shutdown` call once it has joined a shutdown that was already pending. -/
  joined : BaseIO Unit := pure ()
  /-- Run when the watchdog is done, after any abort it made. -/
  finished : BaseIO Unit := pure ()

/-- Test hooks for the handshake in `Session.openSession`, so a test can order the
handshake's expiry against its completion, a transport failure or a concurrent close. The
defaults are the production behaviour. Only tests should pass anything else. -/
structure HandshakeProbe where
  /-- Wait for the handshake's reply within the given milliseconds and cancellation context.
  When it throws, the session is aborted with that error unless its handshake has already
  ended, and the reply then holds whichever outcome came first. -/
  wait : Reply Unit → UInt32 → Option Std.CancellationContext → Async Unit :=
    fun reply ms cancel => awaitDeadline reply ms .handshake cancel
  /-- Run after `wait` and any abort it caused, before the handshake's result is read. -/
  settled : Async Unit := pure ()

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
  private probe : ShutdownProbe
  /-- Whether to release the transport once the handshake completes, rather than carry
  application data over TLS. -/
  private release : Bool

variable {α : Type}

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

/-- Commit `error` as the session's result unless it has already ended or `guard` rejects
its state, and return the rest of the abort: closing the transport and failing pending
operations. Checking `guard` under the same lock as the commit makes the two one decision. -/
private def Session.commitAbort (s : Session α) (error : IO.Error) (owner : Bool := false)
    (guard : Shared → Bool := fun _ => true) : BaseIO (IO Unit) := do
  let decision ← s.shared.atomically do
    let st ← get
    if st.terminal.isSome || !guard st then return none
    set ({ revision := st.revision + 1, terminal := some error, handshake := none } : Shared)
    return some st
  return match decision with
  | some st => do
    try
      s.ops.close s.transport
    finally
      if owner || !st.running then Engine.dispose s.engine
      if let some reply := st.handshake then reply.resolve (.error error)
      if let some reply := st.shutdown then reply.resolve (.error error)
      if let some reader := st.reader then reader.fail error
      for request in st.writes do request.reply.resolve (.error error)
  | none => if owner then Engine.dispose s.engine else pure ()

/-- Abort the session unless it has already ended or `guard` rejects its state. -/
private def Session.abort (s : Session α) (error : IO.Error) (owner : Bool := false)
    (guard : Shared → Bool := fun _ => true) : IO Unit := do
  (← s.commitAbort error owner guard)

private def Session.publishRead (s : Session α) (data : Option ByteArray) : BaseIO Unit :=
  s.change fun st => do
    let st := match data with
      | some bytes => { st with plain := bytes, plainOffset := 0 }
      | none => { st with readEof := true }
    st.deliver

private def retry (m : Machine) (step : Engine.Step) : IO Retry :=
  match step with
  | .wantRead =>
    if m.inputEOF then
      -- Truncation only matters once application data can flow.
      let error := if m.phase matches .handshake then
        Error.protocol .handshake "transport ended without close_notify"
      else Error.truncated ""
      throw error.toIOError
    else pure (.input m.inputGen)
  | .wantWrite => pure (.output m.outputGen)
  | _ => throw (Error.internal "engine returned an unexpected operation result").toIOError

private def Session.controlStep (s : Session α) (m : Machine) : IO Machine := do
  match m.phase with
  | .handshake =>
    match ← Engine.handshake s.engine with
    | .done .. => return { m with phase := .handshakeFlush }
    | .cleanEof => throw (Error.peerClosed .handshake).toIOError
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
  | .cleanEof => throw (Error.peerClosed .write).toIOError
  | step => return { m with write := ← retry m step, preferRead := true }

private def Session.finishHandshake (s : Session α) : BaseIO Unit :=
  s.change fun st => do
    if let some reply := st.handshake then reply.resolve (.ok ())
    return { st with handshake := none }

/-- Settle the handshake by releasing the transport with `leftover`, the input that arrived
after the handshake. It decides under the session lock, so either the release or an abort
wins. An abort that comes first has closed the transport, and one that comes after finds
the session ended and leaves the transport open. Ending the session stops the driver, which
disposes of the engine without a close_notify. -/
private def Session.finishRelease (s : Session α) (leftover : ByteArray) : BaseIO Unit :=
  s.shared.atomically do
    let st ← get
    if st.terminal.isNone then
      if let some reply := st.handshake then reply.resolve (.ok ())
      set { st with terminal := some closedError, handshake := none, released := some leftover,
                    revision := st.revision + 1 }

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
  match ← EIO.ofExcept result with
  | none =>
    Engine.endInput s.engine
    return { m with reading := false, inputEOF := true, inputGen := m.inputGen + 1 }
  | some bytes =>
    if bytes.isEmpty || bytes.size > 16384 then
      throw (Error.internal "transport returned an invalid ciphertext chunk").toIOError
    return { m with reading := false, input := bytes, inputOffset := 0 }

private def Session.feed (s : Session α) (m : Machine) : IO Machine := do
  if m.input.isEmpty then return m
  let count ← Engine.feed s.engine m.input m.inputOffset
  if count == 0 then return m
  let offset := m.inputOffset + count
  if offset == m.input.size then
    return { m with input := ByteArray.empty, inputOffset := 0, inputGen := m.inputGen + 1 }
  return { m with inputOffset := offset, inputGen := m.inputGen + 1 }

/-- Skip up to `limit` consecutive empty buffers so empty chunks do not waste driver steps,
while keeping large all-empty batches bounded by the driver's burst and close checks. -/
private def skipEmpty (data : Array ByteArray) (index limit : Nat) : Nat :=
  match limit with
  | 0 => index
  | limit + 1 =>
    if h : index < data.size then
      if data[index].isEmpty then skipEmpty data (index + 1) limit else index
    else index

private def Session.advance (s : Session α) (st : Shared) (m : Machine)
    (halfClose : Async Unit) : Async (Option Machine) := do
  match m.phase with
  | .handshake | .notify | .finishNotify =>
    if m.control.canRun m then return some (← s.controlStep m)
    return none
  | .handshakeFlush =>
    if m.sending then return none
    if s.release then
      -- A read still in flight would take bytes that now belong to the caller.
      if m.reading then
        throw (Error.internal "a transport read was in flight at release").toIOError
      let unread ← Engine.takeInput s.engine
      s.finishRelease (unread ++ m.input.extract m.inputOffset m.input.size)
      return some m
    s.finishHandshake
    return some { m with phase := .open }
  | .shutdownFlush =>
    if m.sending then return none
    halfClose
    s.finishShutdown
    return some { m with phase := .halfClosed }
  | .peerNotify =>
    if st.readEof then return some { m with phase := .finishNotify, control := .ready }
    if st.plainEmpty && m.read.canRun m then return some (← s.readStep m)
    return none
  | .halfClosed => return none
  | .open =>
    let write := st.writes[0]?
    let m := match write with
      | some req => { m with writeIndex := skipEmpty req.data m.writeIndex 64 }
      | none => m
    let data := write.bind (·.data[m.writeIndex]?)
    if let some bytes := data then
      if bytes.isEmpty then return some m
    else if write.isSome && !m.sending then
      s.finishWrite
      return some { m with writeIndex := 0, writeOffset := 0 }
    if write.isNone && st.shutdown.isSome && !m.read.blocksOtherIO then
      return some { m with phase := .notify, control := .ready }
    -- WANT_WRITE must retry the same operation. While an encrypted send is pending,
    -- reads can otherwise continue to make progress under TCP backpressure.
    let canRead := !st.readEof && st.plainEmpty &&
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
          -- Yield the pool worker after a burst so other tasks stay scheduled.
          s.machine.set m
          fork s.drive
          return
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
closes the transport, ignoring errors from `close`.

The handshake has one result, settled under the session lock by whichever comes first:
completion, a failure, expiry or cancellation of the deadline, or `Session.close`. A later
outcome does not replace it. `attach` receives the session before any I/O, so its owner can
close it during the handshake; if `attach` throws, the session is aborted with that error.
`probe` and `handshakeProbe` are test seams; leave them at their defaults.

With `release`, the session negotiates at most TLS 1.2 and, once the handshake completes,
ends without a close_notify and leaves the transport open for the caller; `released` then
returns the input that arrived after the handshake. -/
def Session.openSession [ops : Transport α] (transport : α) (config : ClientConfig)
    (initialCiphertext : ByteArray) (cancel : Option Std.CancellationContext)
    (probe : ShutdownProbe := {}) (attach : Session α → IO Unit := fun _ => pure ())
    (handshakeProbe : HandshakeProbe := {}) (release : Bool := false) : Async (Session α) := do
  let (s, reply) ← try
    validateTimeout config.handshakeTimeoutMs .handshake
    validateTimeout config.shutdownTimeoutMs .shutdown
    Engine.validateConfig config
    if initialCiphertext.size > 65536 then
      throw (Error.invalidArgument "read-ahead exceeds 65536 bytes").toIOError
    if let some ctx := cancel then
      if ← ctx.isCancelled then throw (Error.cancelled .handshake).toIOError
    let reply ← IO.Promise.new
    let shared ← Std.Mutex.new { handshake := some reply }
    let machine ← IO.mkRef { input := initialCiphertext }
    let engine ← Engine.create config (limitTLS12 := release)
    pure (Session.mk transport ops engine shared machine config.shutdownTimeoutMs probe release,
      reply)
  catch error =>
    closeQuietly (ops.close transport)
    throw error
  try
    attach s
    s.kick
    -- Expiry and cancellation abort only while the handshake is pending, which
    -- `finishHandshake` and every abort end under the same lock. So the reply holds the
    -- first outcome, whichever branch of the wait noticed it.
    try handshakeProbe.wait reply config.handshakeTimeoutMs cancel
    catch error => closeQuietly (s.abort error (guard := (·.handshake.isSome)))
    handshakeProbe.settled
    awaitReply reply
    return s
  catch error =>
    closeQuietly (s.abort error)
    throw error

/-- The input that arrived after the handshake of a session opened with `release`, once
`openSession` has returned it. -/
def Session.released (s : Session α) : IO ByteArray := do
  let some leftover := (← s.shared.atomically get).released
    | throw (Error.internal "the session has not released its transport").toIOError
  return leftover

/-- Queue buffers for encryption and wait until their ciphertext has been sent. Fails if
the session has ended, shutdown has begun or completed, or eight writes are queued. -/
def Session.sendAll (s : Session α) (data : Array ByteArray) : Async Unit := do
  let reply ← IO.Promise.new
  s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.writeClosed || st.shutdown.isSome then throw Error.writeClosed.toIOError
    if st.writes.size >= 8 then throw Error.sendQueueFull.toIOError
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
    let st ← st.pruneReader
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
    let hadReader := st.reader.isSome
    let st ← st.pruneReader
    if st.reader.isSome then throw readBusy
    let (value, next) := st.take size.toNat
    if value.isSome || hadReader then
      set { next with revision := st.revision + 1 }
    return value
  if value.isSome then s.kick
  return value

private def Session.register (s : Session α) (size : UInt64)
    (waiter : Waiter (Option ByteArray)) : Async Unit := do
  if size == 0 then throw badSize
  s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if ← waiter.checkFinished then return
    let st ← st.pruneReader
    if st.reader.isSome then throw readBusy
    let st ← { st with reader := some (.select size.toNat waiter) }.deliver
    set { st with revision := st.revision + 1 }
  s.kick

-- Cleanup must not remove another selection's receiver. Selectable.one finishes a
-- selection's waiter before its cleanup, even when registration throws busy. It can
-- skip that only if the waiter's promise is dropped, which cannot happen while the
-- reader holds the waiter. So a receiver with an unfinished waiter is still live.
private def Session.unregister (s : Session α) : Async Unit := do
  let clear : BaseIO Unit := s.shared.atomically do
    let st ← get
    let hadReader := st.reader.isSome
    let st ← st.pruneReader
    if hadReader && st.reader.isNone then
      set { st with revision := st.revision + 1 }
  return ← clear

/-- A selector for up to `size` plaintext bytes. Its cleanup clears the session's reader
only once that reader's selection has finished, so selectors need no identity. -/
def Session.recvSelector (s : Session α) (size : UInt64) : Selector (Option ByteArray) where
  tryFn := s.poll size
  registerFn := s.register size
  unregisterFn := s.unregister

/-- Send close_notify, wait for the peer's, then shut down the transport's write side
within the shutdown deadline. Concurrent calls join the same shutdown and its deadline,
which starts at the first call, and calls after it completes return at once. Every caller
sees the same result: timeout or failure aborts the session, and once shutdown has
succeeded its deadline can no longer abort it. -/
def Session.shutdown (s : Session α) : Async Unit := do
  let pending ← s.shared.atomically (m := IO) do
    let st ← get
    if let some error := st.terminal then throw error
    if st.writeClosed then return none
    if let some reply := st.shutdown then return some (reply, none)
    let reply ← IO.Promise.new
    let deadline := (← IO.monoMsNow) + s.shutdownTimeout.toNat
    set { st with shutdown := some reply, revision := st.revision + 1 }
    return some (reply, some deadline)
  let some (reply, deadline?) := pending | return
  if let some deadline := deadline? then
    -- One deadline per shutdown. Timeout aborts only while the shutdown is pending, which
    -- `finishShutdown` ends under the same lock, so success and timeout cannot both win.
    let expire (error : IO.Error) : IO Unit :=
      closeQuietly (s.abort error (guard := (·.shutdown.isSome)))
    -- The deadline is fixed when the shutdown is installed, so a watchdog that starts late
    -- waits only for the time left rather than a fresh full timeout.
    let watchdog : Async Unit := do
      let remaining := deadline - (← IO.monoMsNow)
      try
        if remaining == 0 then throw (Error.timeout .shutdown).toIOError
        s.probe.wait reply remaining.toUInt32
      catch error => expire error
      s.probe.finished
    try fork watchdog
    catch error =>
      expire error
      throw error
  else
    s.probe.joined
  s.kick
  awaitReply reply

/-- Commit `Culvert.Error.closed` as the session's result, unless it has already ended, and
return the rest of `close` to run outside any lock the caller holds. The commit takes only
the session's lock. -/
def Session.beginClose (s : Session α) : BaseIO (IO Unit) := s.commitAbort closedError

/-- Abort the session: close the transport and fail pending operations. Idempotent. -/
def Session.close (s : Session α) : IO Unit := do (← s.beginClose)

end Culvert.Internal
