module

import Culvert.Http
-- `#guard` evaluates the error codec and config instances at compile time.
meta import Culvert.Config
meta import Culvert.Error
-- The tests use internal seams, which are private to the library.
import all Culvert.Connection
import all Culvert.Socket
import all Culvert.Internal.Async
import all Culvert.Internal.Driver
import all Culvert.Internal.Engine

open Std.Async

private def check (condition : Bool) (message : String) : Async Unit :=
  unless condition do throw (IO.userError message)

/-- Run `action`, which must fail. Use `expectError` when the failure is the library's. -/
private def expectFailure (action : Async α) : Async Unit := do
  let found ← try
    let _ ← action
    pure false
  catch _ => pure true
  check found "expected an I/O error"

/-- Run `action`, which must fail with a `Culvert.Error` satisfying `expected`. -/
private def expectError (action : Async α) (expected : Culvert.Error → Bool) : Async Unit := do
  let found ← try
    let _ ← action
    pure false
  catch error =>
    match Culvert.Error.ofIOError? error with
    | some tls => check (expected tls) s!"unexpected TLS error: {repr tls}"
    | none => throw (IO.userError s!"expected a Culvert.Error, got: {error}")
    pure true
  check found "expected an I/O error"

/-- `config` with its verified peer identity replaced by `peer`. -/
private def withPeer (config : Culvert.ClientConfig) (peer : Culvert.PeerIdentity) :
    Culvert.ClientConfig :=
  match config.server with
  | .verify _ trust => { config with server := .verify peer trust }
  | .pinned _ => config

/-- `config` with its trust store replaced by `trust`. -/
private def withTrust (config : Culvert.ClientConfig) (trust : Culvert.TrustStore) :
    Culvert.ClientConfig :=
  match config.server with
  | .verify peer _ => { config with server := .verify peer trust }
  | .pinned _ => config

/-- The trust store that `config` verifies the server against. -/
private def trustOf (config : Culvert.ClientConfig) : Culvert.TrustStore :=
  match config.server with
  | .verify _ trust => trust
  | .pinned _ => .system

-- X509_V_ERR_* codes from OpenSSL's x509_vfy.h.
private def certHasExpired := 10
private def unableToGetIssuerCertLocally := 20
private def hostnameMismatch := 62
private def applicationVerification := 50

/-- Whether an error is a certificate verification failure with the given code. -/
private def verification (code : Nat) : Culvert.Error → Bool
  | .verification c _ => c == code
  | _ => false

private def readExactly (recv : UInt64 → Async (Option ByteArray)) (size : Nat) :
    Async ByteArray := do
  let mut bytes := ByteArray.empty
  while bytes.size < size do
    let some data ← recv (size - bytes.size).toUInt64
      | throw (IO.userError "unexpected EOF")
    check (!data.isEmpty) "empty successful read"
    bytes := bytes ++ data
  return bytes

private def closeHandshake (tls : Culvert.Socket) : Async Unit := do
  tls.shutdown
  tls.shutdown
  check (← tls.recv? 1).isNone "expected authenticated EOF"

private def echo (tls : Culvert.Socket) : Async Unit := do
  let payload := "lean tls".toUTF8
  -- Empty-only batches finish without writing ciphertext or counting toward driver bursts.
  tls.sendAll (Array.replicate 100 ByteArray.empty)
  -- This also verifies that the optional adapter compiles and uses TLS.
  Std.Http.Transport.sendAll tls #[payload.extract 0 2, ByteArray.empty, payload.extract 2 8]
  let received ← readExactly (Std.Http.Transport.recv tls) payload.size
  check (received == payload) "echo contents differed"
  closeHandshake tls

private def selector (tls : Culvert.Socket) : Async Unit := do
  expectError (tls.recv? 0) (· matches .invalidArgument _)
  let timer ← Selector.sleep 25
  let result ← Selectable.one #[
    ⟨tls.recvSelector 3, fun _ => pure false⟩,
    ⟨timer, fun _ => pure true⟩]
  check result "expected timer to win"
  tls.send "message!".toUTF8
  let first ← Selectable.one #[⟨tls.recvSelector 3, pure⟩]
  check (first == some "mes".toUTF8) "selector consumed data after losing"
  check ((← readExactly tls.recv? 5) == "sage!".toUTF8) "selector dropped its remainder"
  closeHandshake tls

/-- Delegate to `inner`, pausing registration at `gate` so a test can order two
selections' registrations after both have polled. -/
private def gated (inner : Selector α) (entered gate registered : IO.Promise Unit) :
    Selector α where
  tryFn := inner.tryFn
  registerFn waiter := do
    entered.resolve ()
    await gate
    inner.registerFn waiter
    registered.resolve ()
  unregisterFn := inner.unregisterFn

private def selectorBusy (tls : Culvert.Socket) : Async Unit := do
  -- Identical calls in one body, which the compiler is free to merge into one value.
  let first := tls.recvSelector 3
  let second := tls.recvSelector 3
  let promises ← (List.range 6).mapM fun _ => IO.Promise.new
  let [entered₁, gate₁, registered₁, entered₂, gate₂, registered₂] := promises
    | throw (IO.userError "unreachable")
  let firstTask ← async (t := AsyncTask) <|
    Selectable.one #[⟨gated first entered₁ gate₁ registered₁, pure⟩]
  let secondTask ← async (t := AsyncTask) <|
    Selectable.one #[⟨gated second entered₂ gate₂ registered₂, pure⟩]
  -- Both selections have polled. The first registers; the second is rejected and its
  -- cleanup runs while the first is still waiting.
  await entered₁
  await entered₂
  gate₁.resolve ()
  await registered₁
  gate₂.resolve ()
  expectError (await secondTask) (· == .receiveBusy)
  -- The first selection's receiver must survive that cleanup, so a poll is still busy.
  expectError (Selectable.tryOne #[⟨tls.recvSelector 3, pure⟩]) (· == .receiveBusy)
  tls.send "message!".toUTF8
  check ((← await firstTask) == some "mes".toUTF8) "first selection received wrong data"
  check ((← readExactly tls.recv? 5) == "sage!".toUTF8) "selector dropped its remainder"
  closeHandshake tls

private def duplex (tls : Culvert.Socket) : Async Unit := do
  let count := 2 * 1024 * 1024
  let a := ByteArray.mk (Array.replicate count 65)
  let (b, _) ← Async.concurrently (readExactly tls.recv? count) (tls.send a)
  check (b == ByteArray.mk (Array.replicate count 66)) "duplex contents differed"
  closeHandshake tls

private def plaintextReply (recv : UInt64 → Async (Option ByteArray)) : Async Unit := do
  let expected := "220 Ready\r\n".toUTF8
  let received ← readExactly recv expected.size
  check (received == expected) "server rejected STARTTLS"

private def rawUpgrade (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (mode : String) : Async Unit := do
  let tcp ← TCP.Socket.Client.mk
  try
    tcp.connect addr
    tcp.send "STARTTLS\r\n".toUTF8
    if mode == "denied" then
      let reply ← readExactly tcp.recv? 11
      check (reply == "550 Denied\n".toUTF8) "expected the STARTTLS denial"
    else
      plaintextReply tcp.recv?
      if mode == "prefix" then
        let alert ← readExactly tcp.recv? 7
        expectError (Culvert.Socket.upgrade tcp config alert) (· matches .protocol .handshake _)
      else if mode == "upgrade-fail" then
        expectError (Culvert.Socket.upgrade tcp (withPeer config (.dns "other.test")))
          (verification hostnameMismatch)
      else
        let tls ← Culvert.Socket.upgrade tcp config
        try echo tls finally tls.close
      expectFailure (tcp.send "plaintext".toUTF8)
  finally
    tcp.close

private def managed (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig) : Async Unit := do
  let conn ← Culvert.Connection.connect addr
  try
    conn.send "STARTTLS\r\n".toUTF8
    plaintextReply conn.recv?
    let tls ← conn.upgrade config
    expectError (conn.send "plaintext".toUTF8) (· matches .invalidState _)
    expectError (conn.upgrade config) (· matches .invalidState _)
    echo tls
  finally
    conn.close

private def handshakeCancellation (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig) :
    Async Unit := do
  let ctx ← Std.CancellationContext.new
  background (t := AsyncTask) do
    sleep 50
    ctx.cancel .cancel
  -- Usually the handshake, but a slow connect is cancelled first.
  expectError (Culvert.Socket.connect addr config (some ctx)) (· matches .cancelled _)

/-- Closing a `Connection` while it upgrades raises `closed`, not the handshake's I/O error. -/
private def closeDuringUpgrade (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig) :
    Async Unit := do
  let conn ← Culvert.Connection.connect addr
  try
    let upgrade ← async (t := AsyncTask) (conn.upgrade config)
    sleep 50
    conn.close
    expectError (await upgrade) (· == .closed)
  finally
    conn.close

private def abortPending (tls : Culvert.Socket) : Async Unit := do
  let reader ← async (t := AsyncTask) (tls.recv? 1)
  sleep 20
  tls.close
  tls.close
  expectError (await reader) (· == .closed)
  expectError (tls.recv? 1) (· == .closed)
  expectError (tls.send "closed".toUTF8) (· == .closed)

private structure PausableTransport where
  tcp : TCP.Socket.Client
  paused : IO.Ref Bool
  started : IO.Promise Unit
  aborted : IO.Promise (Except IO.Error Unit)

private instance : Culvert.Transport PausableTransport where
  recv? t := t.tcp.recv?
  sendAll t data := do
    if ← t.paused.get then
      t.started.resolve ()
      Async.ofPromise (pure t.aborted)
    else
      t.tcp.sendAll data
  shutdown t := t.tcp.shutdown
  close t := do
    t.tcp.close
    t.aborted.resolve (.error (IO.userError "test transport closed"))

private def abortWrite (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig) : Async Unit := do
  let transport : PausableTransport :=
    ⟨← TCP.Socket.Client.mk, ← IO.mkRef false, ← IO.Promise.new, ← IO.Promise.new⟩
  try
    transport.tcp.connect addr
    let tls ← Culvert.Stream.upgrade transport config
    try
      transport.paused.set true
      let writer ← async (t := AsyncTask) (tls.send "blocked".toUTF8)
      await transport.started
      let reader ← async (t := AsyncTask) (tls.recv? 1)
      tls.close
      expectError (await writer) (· == .closed)
      expectError (await reader) (· == .closed)
      expectFailure (transport.tcp.send "closed".toUTF8)
    finally
      tls.close
  finally
    transport.tcp.close

/-- A transport whose write-side shutdown waits at `gate`, so a test can hold a TLS shutdown
after close_notify has been exchanged but before it completes. Closing it does not release
the gate, so the shutdown can still complete after an abort. -/
private structure GatedShutdown where
  tcp : TCP.Socket.Client
  entered : IO.Promise Unit
  gate : IO.Promise (Except IO.Error Unit)
  left : IO.Promise Unit
  closes : IO.Ref Nat

private instance : Culvert.Transport GatedShutdown where
  recv? t := t.tcp.recv?
  sendAll t data := t.tcp.sendAll data
  shutdown t := do
    t.entered.resolve ()
    try
      Async.ofPromise (pure t.gate)
      -- After an abort the socket is gone, but the write side still completes.
      if (← t.closes.get) == 0 then t.tcp.shutdown
    finally
      t.left.resolve ()
  close t := do
    t.closes.modify (· + 1)
    t.tcp.close

/-- A shutdown probe whose watchdog reports a timeout when the test fires it, whether or
not the shutdown has completed by then. -/
private structure Expiry where
  started : IO.Promise Unit
  fire : IO.Promise Unit
  joined : IO.Promise Unit
  finished : IO.Promise Unit

private def Expiry.probe (e : Expiry) : Culvert.Internal.ShutdownProbe where
  wait _ _ := do
    e.started.resolve ()
    await e.fire
    throw (Culvert.Error.timeout .shutdown).toIOError
  joined := e.joined.resolve ()
  finished := e.finished.resolve ()

/-- Wait for `checkpoint`, which the test reaches while every one of `tasks` is still held.
If a task ends first, it will never reach the checkpoint, so fail at once with its outcome
rather than hang. A checkpoint already reached takes priority, so a task that ends just
after it is reported by the test's next step instead. -/
private def reach (checkpoint : IO.Promise Unit) (name : String)
    (tasks : List (String × AsyncTask Unit)) : Async Unit := do
  let outcome : IO.Promise (Option (String × Except IO.Error Unit)) ← IO.Promise.new
  -- `result?`, not `await`: once a task ends, the checkpoint may be dropped unresolved.
  BaseIO.chainTask checkpoint.result? fun reached =>
    if reached.isSome then outcome.resolve none else pure ()
  for (label, task) in tasks do
    BaseIO.chainTask task fun result => outcome.resolve (some (label, result))
  -- The callbacks race each other, so check the checkpoint again once a task wins.
  if let some (label, result) ← await outcome then
    if ← checkpoint.isResolved then return
    let ended := match result with
      | .ok () => "succeeded"
      | .error error => s!"failed with '{error}'"
    throw (IO.userError s!"{label} {ended} before {name}")

/-- A selector that becomes ready once `ready` resolves. -/
private def promiseSelector (ready : IO.Promise Unit) : Selector Unit where
  tryFn := do
    if ← ready.isResolved then return some ()
    return none
  registerFn waiter :=
    BaseIO.chainTask ready.result? fun
      | none => pure ()
      | some () => waiter.race (pure ()) fun promise => promise.resolve (.ok ())
  unregisterFn := pure ()

/-- Delegate to `inner`, pausing `unregisterFn` at `unregisterGate` after `inner.registerFn` has
run. -/
private def gatedUnregister (inner : Selector α)
    (registered unregisterEntered unregisterGate : IO.Promise Unit) : Selector α where
  tryFn := inner.tryFn
  registerFn waiter := do
    inner.registerFn waiter
    registered.resolve ()
  unregisterFn := do
    unregisterEntered.resolve ()
    await unregisterGate
    inner.unregisterFn

/-- Register a `recvSelector`, let a competing selector win `Selectable.one` so its waiter is
marked finished, and pause its `unregisterFn` while `action` runs. -/
private def withStaleWaiter (tls : Culvert.Socket) (action : Async α) : Async α := do
  let registered ← IO.Promise.new
  let win ← IO.Promise.new
  let unregisterEntered ← IO.Promise.new
  let unregisterGate ← IO.Promise.new
  let task ← async (t := AsyncTask) <| Selectable.one #[
    ⟨gatedUnregister (tls.recvSelector 3) registered unregisterEntered unregisterGate,
      fun _ => pure false⟩,
    ⟨promiseSelector win, fun _ => pure true⟩]
  let watch : AsyncTask Unit ← async (t := AsyncTask) do discard <| await task
  let result ← try
    reach registered "the selector registered" [("losing selection", watch)]
    win.resolve ()
    reach unregisterEntered "unregisterFn started" [("losing selection", watch)]
    action
  finally
    win.resolve ()
    unregisterGate.resolve ()
  check (← await task) "expected competing selector to win"
  return result

/-- A losing selection whose `Waiter` is already finished must not cause `receiveBusy` in
`Session.poll`, `Session.register`, or `Session.recv` before its `unregisterFn` acquires the
session lock, and its delayed `unregisterFn` must not clear the replacement reader. -/
private def selectorStale (tls : Culvert.Socket) : Async Unit := do
  -- 1. `Session.poll` prunes a stale finished waiter rather than throwing `receiveBusy`.
  withStaleWaiter tls do
    let polled ← Selectable.tryOne #[⟨tls.recvSelector 3, pure⟩]
    check polled.isNone "expected empty poll after stale waiter"

  -- 2. `Session.register` (reached after `tryFn` already passed) prunes a stale finished waiter.
  let entered₂ ← IO.Promise.new
  let gate₂ ← IO.Promise.new
  let registered₂ ← IO.Promise.new
  let second ← async (t := AsyncTask) <|
    Selectable.one #[⟨gated (tls.recvSelector 3) entered₂ gate₂ registered₂, pure⟩]
  let watchSecond : AsyncTask Unit ← async (t := AsyncTask) do discard <| await second
  try
    reach entered₂ "the second selector polled" [("second selection", watchSecond)]
    withStaleWaiter tls do
      gate₂.resolve ()
      reach registered₂ "the second selector registered" [("second selection", watchSecond)]
  finally
    gate₂.resolve ()
  -- The losing selection's delayed `unregisterFn` has finished; `second` must still be active.
  expectError (Selectable.tryOne #[⟨tls.recvSelector 3, pure⟩]) (· == .receiveBusy)
  tls.send "mes".toUTF8
  check ((← await second) == some "mes".toUTF8) "second selection received wrong data"

  -- 3. `Session.recv` prunes a stale finished waiter synchronously when installing its reader.
  let recvTask ← withStaleWaiter tls do
    let recvTask ← (tls.recv? 5).toBaseIO
    if ← IO.hasFinished recvTask then discard <| await recvTask
    return recvTask
  -- The losing selection's delayed `unregisterFn` has finished; the direct recv must still be live.
  expectError (Selectable.tryOne #[⟨tls.recvSelector 5, pure⟩]) (· == .receiveBusy)
  tls.send "sage!".toUTF8
  check ((← await recvTask) == some "sage!".toUTF8) "direct recv received wrong data"
  closeHandshake tls

/-- Two concurrent shutdowns must agree however their success and expiry are ordered. Both
callers join one shutdown, held at the transport's half-close, before either outcome is
released. If success commits first, a later expiry must not abort: both succeed and the
transport stays open. If expiry commits first, a later half-close must not revive it: both
see the timeout and the transport is closed once. -/
private def sharedShutdown (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (expireFirst : Bool) : Async Unit := do
  let transport : GatedShutdown :=
    ⟨← TCP.Socket.Client.mk, ← IO.Promise.new, ← IO.Promise.new, ← IO.Promise.new, ← IO.mkRef 0⟩
  let expiry : Expiry := ⟨← IO.Promise.new, ← IO.Promise.new, ← IO.Promise.new, ← IO.Promise.new⟩
  try
    transport.tcp.connect addr
    let tls ← Culvert.Internal.Session.openSession transport config ByteArray.empty none expiry.probe
    try
      let first ← async (t := AsyncTask) tls.shutdown
      reach expiry.started "its watchdog started" [("first shutdown", first)]
      reach transport.entered "it reached the half-close" [("first shutdown", first)]
      let second ← async (t := AsyncTask) tls.shutdown
      reach expiry.joined "the second call joined it"
        [("first shutdown", first), ("second shutdown", second)]
      if expireFirst then
        expiry.fire.resolve ()
        await expiry.finished
        check ((← transport.closes.get) == 1) "expiry did not close the transport"
        transport.gate.resolve (.ok ())
        await transport.left
        expectError (await first) (· == .timeout .shutdown)
        expectError (await second) (· == .timeout .shutdown)
        expectError tls.shutdown (· == .timeout .shutdown)
        check ((← transport.closes.get) == 1) "expected one transport close"
      else
        transport.gate.resolve (.ok ())
        await first
        await second
        expiry.fire.resolve ()
        await expiry.finished
        check ((← transport.closes.get) == 0) "expiry after success closed the transport"
        tls.shutdown
        check (← tls.recv 1).isNone "expected authenticated EOF"
    finally
      tls.close
  finally
    -- Release anything a failed check left waiting.
    transport.gate.resolve (.ok ())
    expiry.fire.resolve ()
    transport.tcp.close

/-- A handshake probe that holds a `Connection` upgrade's outcome for the test. Its wait
signals `started`, with `observe` waits for the handshake to fail and signals `failed`, then
holds until `fire` and throws a handshake timeout, whether or not the handshake has ended
by then. Its `settled` hook, which runs after any abort the timeout made, signals `settled`
and holds until `release`. -/
private structure HandshakeGate where
  started : IO.Promise Unit
  failed : IO.Promise Unit
  fire : IO.Promise Unit
  settled : IO.Promise Unit
  release : IO.Promise Unit

private def HandshakeGate.new : BaseIO HandshakeGate := do
  return ⟨← IO.Promise.new, ← IO.Promise.new, ← IO.Promise.new, ← IO.Promise.new,
    ← IO.Promise.new⟩

private def HandshakeGate.probe (g : HandshakeGate) (observe : Bool) :
    Culvert.Internal.HandshakeProbe where
  wait reply _ _ := do
    g.started.resolve ()
    if observe then
      try Culvert.Internal.awaitReply reply catch _ => g.failed.resolve ()
    await g.fire
    throw (Culvert.Error.timeout .handshake).toIOError
  settled := do
    g.settled.resolve ()
    await g.release

/-- Run `action`, which must fail with an error from the transport, not a `Culvert.Error`. -/
private def expectTransportError (action : Async α) : Async Unit := do
  let found ← try
    let _ ← action
    pure false
  catch error =>
    check (Culvert.Error.ofIOError? error).isNone s!"expected a transport error, got: {error}"
    pure true
  check found "expected an I/O error"

/-- A `Connection.upgrade` reports whichever of `close`, the handshake's expiry and a
transport failure settles the handshake first, even when the other lands before `upgrade`
returns. In `upgrade-close-first` the close comes before expiry and must raise `closed`. In
`upgrade-expire-first` the expiry settles first, and a close before the result is read must
not replace the timeout. In `upgrade-reset` the peer resets the connection, and a close
after that must not hide the transport error. -/
private def upgradeRace (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (mode : String) : Async Unit := do
  let gate ← HandshakeGate.new
  unless mode == "upgrade-expire-first" do gate.release.resolve ()
  let conn ← Culvert.Connection.connect addr
  try
    let probe := gate.probe (mode == "upgrade-reset")
    let upgrade ← async (t := AsyncTask) do
      discard <| Culvert.Internal.upgradeConnection conn config probe
    let tasks := [("upgrade", upgrade)]
    reach gate.started "its handshake wait started" tasks
    match mode with
    | "upgrade-close-first" =>
      conn.close
      gate.fire.resolve ()
      expectError (await upgrade) (· == .closed)
    | "upgrade-expire-first" =>
      gate.fire.resolve ()
      reach gate.settled "the expiry settled the handshake" tasks
      conn.close
      gate.release.resolve ()
      expectError (await upgrade) (· == .timeout .handshake)
    | _ =>
      reach gate.failed "the peer's reset failed the handshake" tasks
      conn.close
      gate.fire.resolve ()
      expectTransportError (await upgrade)
  finally
    -- Release anything a failed check left waiting.
    gate.fire.resolve ()
    gate.release.resolve ()
    conn.close

-- Every error round-trips through `IO.Error`, including text fields that contain the tag
-- marker, separators or newlines, and survives rewrapping as `IO.userError (toString e)`.
private def samples : List Culvert.Error :=
  [.timeout .connect, .timeout .dnsLookup, .timeout .handshake, .timeout .shutdown,
   .cancelled .connect, .cancelled .dnsLookup, .cancelled .handshake, .closed, .receiveBusy,
   .sendQueueFull, .writeClosed, .invalidState "connection is no longer in plaintext mode",
   .invalidArgument "receive size must be positive", .invalidArgument "",
   .invalidArgument ": x", .trustStore "could not load certificate authorities: error:1",
   .noAddresses, .verification 62 "hostname mismatch: error:2", .verification 10 "",
   .protocol .handshake "", .protocol .read "error:3 [Culvert.Error.closed]",
   .protocol .write "two\nlines]", .peerClosed .handshake, .peerClosed .write,
   .truncated "", .truncated "a: b", .internal "engine returned an invalid status"]

#guard samples.all fun e => Culvert.Error.ofIOError? e.toIOError == some e
#guard samples.all fun e => Culvert.Error.ofIOError? (IO.userError (toString e.toIOError)) == some e
#guard (Culvert.Error.timeout .handshake).toString ==
  "TLS handshake timed out [Culvert.Error.timeout .handshake]"

-- Anything that is not exactly an encoded TLS error decodes to `none`.
#guard [IO.userError "connection timed out", IO.userError "TLS handshake timed out",
    IO.Error.timeExpired 60 "TLS handshake timed out", .unexpectedEof,
    IO.userError "TLS stream is closed [Culvert.Error.timeout .handshake]",
    IO.userError "TLS handshake timed out [Culvert.Error.timeout .handshake] ",
    IO.userError "context: TLS stream is closed [Culvert.Error.closed]",
    IO.userError "TLS handshake failed [Culvert.Error.verification x]",
    IO.userError "TLS handshake timed out [Culvert.Error.timeout handshake]"].all
  (Culvert.Error.ofIOError? · |>.isNone)

-- Public config types derive DecidableEq (hence BEq) and Inhabited.
#guard (default : Culvert.ClientSettings) == ({} : Culvert.ClientSettings)
#guard decide ((default : Culvert.ClientConfig) = { server := default })
#guard (Culvert.PeerIdentity.dns "a" != .ip "127.0.0.1")
#guard (Culvert.TrustStore.system != .pemFile "ca.pem")
#guard (Culvert.ServerAuth.pinned "a".toUTF8 != .pinned "b".toUTF8)
-- A pinned certificate is shown by its size.
#guard toString (repr (Culvert.ServerAuth.pinned (ByteArray.mk #[1, 2, 3]))) ==
  "Culvert.ServerAuth.pinned <3 bytes>"
-- A credential's private key is never shown, alone or in the settings that hold it.
#guard toString (repr ({ certificate := "abc".toUTF8, privateKey := "secret".toUTF8 } :
    Culvert.ClientCredential)) == "{ certificate := <3 bytes>, privateKey := <redacted> }"
private def secretCredential : Culvert.ClientCredential :=
  { certificate := "abc".toUTF8, privateKey := ByteArray.mk #[115, 101, 99] }
#guard ((toString (repr ({ credential := some secretCredential } : Culvert.ClientSettings))).splitOn
  "115, 101, 99").length == 1

-- connectHost authenticates its host, so it must not accept server authentication it would
-- ignore, whether in place of the trust store or of the settings.
#guard_msgs (drop info) in
#check_failure fun (config : Culvert.ClientConfig) =>
  Culvert.Socket.connectHost "localhost" 443 config
#guard_msgs (drop info) in
#check_failure fun (config : Culvert.ClientConfig) =>
  Culvert.Socket.connectHost "localhost" 443 .system config

/-- Identities that every supported OpenSSL rejects are invalid arguments. A DNS hostname
longer than 253 bytes exceeds RFC 1035's wire limit, and IP literals are not valid DNS names. -/
private def invalidIdentities (config : Culvert.ClientConfig) : Async Unit := do
  let label61 := String.ofList (List.replicate 61 'a')
  let label62 := String.ofList (List.replicate 62 'a')
  let label63 := String.ofList (List.replicate 63 'a')
  let label64 := String.ofList (List.replicate 64 'a')
  let dns253 := s!"{label63}.{label63}.{label63}.{label61}"
  let dns254 := s!"{label63}.{label63}.{label63}.{label62}"
  let dns256 := String.ofList (List.replicate 256 'a')
  let validPeers : List Culvert.PeerIdentity :=
    [.dns "localhost", .dns "example.org", .dns "a-1.b-2.example.org",
     .dns "123.example.org", .dns "0xdead.example.org", .dns "0x100.0xbeef",
     .dns "08.0x7f", .dns "0x", .dns "1.0x", .dns "0400.0.0.1", .dns label63, .dns dns253,
     .ip "0.0.0.0", .ip "127.0.0.1", .ip "255.255.255.255",
     .ip "::", .ip "::1", .ip "1::", .ip "2001:db8::1",
     .ip "::ffff:127.0.0.1", .ip "1:2:3:4:5:6:127.0.0.1",
     .ip "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
     .ip "1:2:3:4:5::127.0.0.1", .ip "0:0:0:0:0:0:0:0",
     .ip "1:2:3:4:5:6:7::", .ip "::2:3:4:5:6:7:8"]
  for peer in validPeers do
    Culvert.Internal.Engine.validatePeer peer
  let macosNumericPeers : List Culvert.PeerIdentity :=
    if System.Platform.isOSX then
      [.dns "08.0.0.1", .dns "0x.1", .dns "0x.0x.0x.1",
       .dns "0x100000000", .dns "0x10000000000000001.1"]
    else []
  let invalidPeers : List Culvert.PeerIdentity :=
    [.ip "", .ip "256.1.1.1", .ip "01.2.3.4", .ip "1.2.3", .ip "1.2.3.4.5",
     .ip "[::1]", .ip "fe80::1%en0", .ip "localhost", .ip ":::1", .ip "1:::2",
     .ip "1::2::3", .ip "1:2:3:4::5:6:7:8", .ip "1:2:3:4:5:6::127.0.0.1",
     .ip "127.0.0.1::", .ip "1:2:3:4:5:6:7", .ip "1:2:3:4:5:6:7:8:9",
     .ip "12345::1", .ip "00001::1", .ip (String.ofList (List.replicate 46 '.')),
     .dns "", .dns "127.0.0.1", .dns "01.2.3.4", .dns "0377.0.0.1",
     .dns "127.1", .dns "0x7f000001", .dns "0x7f.0.0.1", .dns "0X7F.1", .dns "::1",
     .dns "a..b", .dns ".a", .dns "a.", .dns "-a", .dns "a-",
     .dns label64, .dns dns254, .dns dns256, .dns "host_name", .dns "café.test", .dns "a\x00b"] ++
    macosNumericPeers
  for peer in invalidPeers do
    expectError (Culvert.Internal.Engine.create (withPeer config peer)) (· matches .invalidArgument _)
  let invalidPins : List ByteArray :=
    [ByteArray.empty, "not a certificate".toUTF8, ByteArray.mk #[0x30, 0x03, 0x02, 0x01],
     "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".toUTF8,
     "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".toUTF8]
  for pin in invalidPins do
    expectError (Culvert.Internal.Engine.create { config with server := .pinned pin })
      (· matches .invalidArgument _)

/-- Pre-I/O config validation in `Socket.connect` and `Socket.connectHost`, plus
`connectHost`'s address-loop error handling. None of the rejected calls may open a TCP
connection to the live single-accept listener at `addr`; the final fallback attempt does. -/
private def connectHostValidation (addr : Std.Net.SocketAddress) (port : UInt16)
    (config : Culvert.ClientConfig) : Async Unit := do
  let settings := config.toClientSettings
  let trust := trustOf config
  let cancelled ← Std.CancellationContext.new
  cancelled.cancel .cancel
  let badConfigs : List Culvert.ClientConfig :=
    [{ config with connectTimeoutMs := 0 },
     { config with handshakeTimeoutMs := 0 },
     { config with shutdownTimeoutMs := 0 },
     (withPeer config (.dns "")),
     (withPeer config (.dns "127.0.0.1")),
     (withPeer config (.dns "0x7f000001")),
     (withPeer config (.dns "bad..host")),
     (withPeer config (.ip "invalid")),
     (withPeer config (.ip "01.2.3.4")),
     (withTrust config (.pemFile "")),
     (withTrust config (.pemFile "ca\x00.pem")),
     { config with server := .pinned ByteArray.empty },
     { config with credential := some { secretCredential with certificate := ByteArray.empty } }]
  for bad in badConfigs do
    expectError (Culvert.Socket.connect addr bad) (· matches .invalidArgument _)
    expectError (Culvert.Socket.connect addr bad (some cancelled)) (· matches .invalidArgument _)

  let label62 := String.ofList (List.replicate 62 'a')
  let label63 := String.ofList (List.replicate 63 'a')
  let dns254 := s!"{label63}.{label63}.{label63}.{label62}"
  let badHosts : List String :=
    ["", "127.0.0.1", "0x7f000001", "0x7f.0.0.1", "::1", "bad..host", "-bad", "bad-",
     "example.org.", String.ofList (List.replicate 64 'a'), dns254,
     String.ofList (List.replicate 256 'a')] ++
    if System.Platform.isOSX then ["0x.1", "0x10000000000000001.1"] else []
  for host in badHosts do
    expectError (Culvert.Socket.connectHost host port trust settings) (· matches .invalidArgument _)
    expectError (Culvert.Socket.connectHost host port trust settings (some cancelled))
      (· matches .invalidArgument _)

  let badSettings : List Culvert.ClientSettings :=
    [{ settings with connectTimeoutMs := 0 },
     { settings with handshakeTimeoutMs := 0 },
     { settings with shutdownTimeoutMs := 0 }]
  let badTrust : List Culvert.TrustStore := [.pemFile "", .pemFile "ca\x00.pem"]
  for host in ["localhost", "nonexistent.invalid"] do
    for bad in badSettings do
      expectError (Culvert.Socket.connectHost host port trust bad) (· matches .invalidArgument _)
      expectError (Culvert.Socket.connectHost host port trust bad (some cancelled))
        (· matches .invalidArgument _)
    for bad in badTrust do
      expectError (Culvert.Socket.connectHost host port bad settings)
        (· matches .invalidArgument _)
      expectError (Culvert.Socket.connectHost host port bad settings (some cancelled))
        (· matches .invalidArgument _)

  let ip1 := Std.Net.IPAddr.v4 (Std.Net.IPv4Addr.ofParts 127 0 0 2)
  let ip2 := Std.Net.IPAddr.v4 (Std.Net.IPv4Addr.ofParts 127 0 0 1)

  -- Empty address list reports noAddresses.
  expectError (Culvert.Internal.connectAddresses #[] port config 1000 none
    (dial := fun _ _ _ => throw (IO.userError "should not dial"))
    (now := pure 0)) (· == .noAddresses)

  -- Timeout on the first address aborts immediately even when the clock is still before deadline.
  let attempts ← IO.mkRef 0
  expectError (Culvert.Internal.connectAddresses #[ip1, ip2] port config 1000 none
    (dial := fun _ _ _ => do
      let n ← attempts.modifyGet fun k => (k + 1, k + 1)
      if n == 1 then throw (Culvert.Error.timeout .connect).toIOError
      else throw (IO.userError "ECONNREFUSED"))
    (now := pure 999)) (· == .timeout .connect)
  check ((← attempts.get) == 1) "timeout on first address should not dial second address"

  -- Cancellation on the first address is preserved even when the deadline expires simultaneously.
  let attempts ← IO.mkRef 0
  let clock ← IO.mkRef 0
  let ctx ← Std.CancellationContext.new
  expectError (Culvert.Internal.connectAddresses #[ip1, ip2] port config 100 (some ctx)
    (dial := fun _ _ _ => do
      let n ← attempts.modifyGet fun k => (k + 1, k + 1)
      clock.set 100
      ctx.cancel .cancel
      if n == 1 then throw (Culvert.Error.cancelled .connect).toIOError
      else throw (IO.userError "ECONNREFUSED"))
    (now := clock.get)) (· == .cancelled .connect)
  check ((← attempts.get) == 1) "cancellation on first address should not dial second address"

  -- Transport failure followed by simultaneous expiry and cancellation reports cancellation.
  let attempts ← IO.mkRef 0
  let clock ← IO.mkRef 0
  let ctx ← Std.CancellationContext.new
  expectError (Culvert.Internal.connectAddresses #[ip1, ip2] port config 100 (some ctx)
    (dial := fun _ _ _ => do
      attempts.modify (· + 1)
      clock.set 100
      ctx.cancel .cancel
      throw (IO.userError "ECONNREFUSED"))
    (now := clock.get)) (· == .cancelled .connect)
  check ((← attempts.get) == 1) "cancellation after transport error should stop before second address"

  -- Transport failure followed by deadline expiry reports timeout before dialing next address.
  let attempts ← IO.mkRef 0
  let clock ← IO.mkRef 0
  expectError (Culvert.Internal.connectAddresses #[ip1, ip2] port config 100 none
    (dial := fun _ _ _ => do
      attempts.modify (· + 1)
      clock.set 100
      throw (IO.userError "ECONNREFUSED"))
    (now := clock.get)) (· == .timeout .connect)
  check ((← attempts.get) == 1) "expiry after transport error should stop before second address"

  -- Transport failure on the first address falls through to the second address and succeeds.
  let attempts ← IO.mkRef 0
  let tls ← Culvert.Internal.connectAddresses #[ip1, ip2] port config
    ((← IO.monoMsNow) + config.connectTimeoutMs.toNat) none
    (dial := fun target timeout cancel => do
      let n ← attempts.modifyGet fun k => (k + 1, k + 1)
      if n == 1 then throw (IO.userError "ECONNREFUSED")
      else Culvert.Socket.connectTCP target timeout cancel)
  try
    check ((← attempts.get) == 2) "expected fallback to second address"
    echo tls
  finally
    tls.close

/-- `Shared.take` serves full-buffer reads without slicing, advances `plainOffset` on partial
reads without trimming `plain`, resets both fields when exhausted, and drains buffered data
before reporting EOF. -/
private def sharedTake : Async Unit := do
  let empty : Culvert.Internal.Shared := { handshake := none }
  let (res, next) := empty.take 4
  check (res == none && next.plainEmpty) "empty Shared.take should yield none"
  let (res, next) := ({ empty with readEof := true }).take 4
  check (res == some none && next.plainEmpty) "empty EOF Shared.take should yield some none"

  let payload := "abcdef".toUTF8
  -- Full-buffer reads (exact and oversized) from offset 0 return the payload and clear state.
  for size in [payload.size, payload.size + 10] do
    let (res, next) := ({ empty with plain := payload }).take size
    check (res == some (some payload)) "full-buffer take returned wrong bytes"
    check (next.plain.isEmpty && next.plainOffset == 0) "full-buffer take did not clear buffer"

  -- Partial reads advance plainOffset in place until an oversized final read clears the buffer.
  let s0 : Culvert.Internal.Shared := { empty with plain := payload }
  let (r1, s1) := s0.take 2
  check (r1 == some (some "ab".toUTF8)) "first partial take returned wrong bytes"
  check (s1.plain.size == payload.size && s1.plainOffset == 2 && !s1.plainEmpty)
    "first partial take did not advance offset in place"
  let (r2, s2) := s1.take 3
  check (r2 == some (some "cde".toUTF8)) "second partial take returned wrong bytes"
  check (s2.plain.size == payload.size && s2.plainOffset == 5 && !s2.plainEmpty)
    "second partial take did not advance offset in place"
  let (r3, s3) := s2.take 10
  check (r3 == some (some "f".toUTF8)) "final partial take returned wrong bytes"
  check (s3.plain.isEmpty && s3.plainOffset == 0 && s3.plainEmpty)
    "final partial take did not release buffer"

  -- An exact final read from a non-zero offset also clears plain and plainOffset.
  let (rExact, sExact) := s1.take 4
  check (rExact == some (some "cdef".toUTF8)) "exact tail take returned wrong bytes"
  check (sExact.plain.isEmpty && sExact.plainOffset == 0) "exact tail take did not release buffer"

  -- EOF arriving while unread bytes remain still delivers the remainder before reporting EOF.
  let sEof : Culvert.Internal.Shared := { s1 with readEof := true }
  let (rRem, sRem) := sEof.take 4
  check (rRem == some (some "cdef".toUTF8)) "EOF with buffered tail dropped remainder"
  check (sRem.plain.isEmpty && sRem.plainOffset == 0) "EOF drain did not release buffer"
  let (rDone, _) := sRem.take 1
  check (rDone == some none) "expected EOF after draining buffered tail"

private def smallReads (tls : Culvert.Socket) : Async Unit := do
  let total := 16384
  let expected := ByteArray.mk (Array.ofFn (n := total) fun i => (i.val % 251).toUInt8)
  let mut received := ByteArray.emptyWithCapacity total
  for _ in [0:16] do
    let some chunk ← Selectable.one #[⟨tls.recvSelector 1, pure⟩]
      | throw (IO.userError "unexpected EOF during selector small read")
    check (chunk.size == 1) "expected 1-byte selector read"
    received := received ++ chunk
  while received.size < total do
    let some chunk ← tls.recv? 1
      | throw (IO.userError "unexpected EOF during 1-byte read")
    check (chunk.size == 1) "expected 1-byte recv"
    received := received ++ chunk
  check (received == expected) "incremental 1-byte read contents differed"
  tls.send "!".toUTF8
  let second := "second record".toUTF8
  let mut tail := ByteArray.empty
  while tail.size < second.size do
    let some chunk ← tls.recv? 16384
      | throw (IO.userError "unexpected EOF during second record")
    check (!chunk.isEmpty) "empty successful read"
    tail := tail ++ chunk
  check (tail == second) "second record after incremental reads differed"
  closeHandshake tls

/-- Engine calls on a disposed handle raise `Culvert.Error.closed` instead of using the freed
session. -/
private def disposedEngine (config : Culvert.ClientConfig) : Async Unit := do
  let engine ← Culvert.Internal.Engine.create config
  Culvert.Internal.Engine.dispose engine
  expectError (Culvert.Internal.Engine.handshake engine) (· == .closed)
  expectError (Culvert.Internal.Engine.write engine "x".toUTF8 0) (· == .closed)
  expectError (Culvert.Internal.Engine.feed engine "x".toUTF8 0) (· == .closed)
  expectError (Culvert.Internal.Engine.drain engine) (· == .closed)

/-- Connect with the server's certificate pinned. `Tests/peer.py` serves a self-signed
certificate with no usable name, except in `pinned-issued`, where the pin is the CA that
issued the server's certificate. -/
private def pinned (addr : Std.Net.SocketAddress) (caFile : String) (mode : String) :
    Async Unit := do
  let directory := (System.FilePath.mk caFile).parent.getD "."
  let pin ← IO.FS.readBinFile <| directory / match mode with
    | "pinned-der" => "device.der"
    | "pinned-mismatch" => "server.pem"
    | "pinned-issued" => "ca.pem"
    | "pinned-expired" => "device-expired.pem"
    | _ => "device.pem"
  let config : Culvert.ClientConfig := { server := .pinned pin }
  match mode with
  | "pinned-mismatch" | "pinned-issued" =>
    expectError (Culvert.Socket.connect addr config) (verification applicationVerification)
  | "pinned-expired" =>
    expectError (Culvert.Socket.connect addr config) (verification certHasExpired)
  | _ =>
    let tls ← Culvert.Socket.connect addr config
    try
      -- The pin overrode a verification error, so a later failure must not report one.
      if mode == "pinned-truncated" then expectError (tls.recv? 1) (· matches .truncated _)
      else echo tls
    finally
      tls.close

/-- The certificate and key in the files `certificate` and `key` beside `caFile`. -/
private def credentialFrom (caFile certificate key : String) : IO Culvert.ClientCredential := do
  let directory := (System.FilePath.mk caFile).parent.getD "."
  return { certificate := ← IO.FS.readBinFile (directory / certificate),
           privateKey := ← IO.FS.readBinFile (directory / key) }

/-- Connect to a server that requires a client certificate, which `Tests/peer.py` checks. -/
private def clientAuth (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (caFile : String) (mode : String) : Async Unit := do
  let credential ← if mode == "client-chain" then
      credentialFrom caFile "chained-bundle.pem" "chained.key"
    else credentialFrom caFile "client.pem" "client.key"
  let config := { config with credential := some credential }
  let config ← if mode == "client-cert-pinned" then
      let directory := (System.FilePath.mk caFile).parent.getD "."
      pure { config with server := .pinned (← IO.FS.readBinFile (directory / "device.pem")) }
    else pure config
  if mode == "client-cert-missing" then
    -- Under TLS 1.3 the server rejects the client after the client's handshake completes.
    let connectAndRead : Async (Option ByteArray) := do
      let tls ← Culvert.Socket.connect addr { config with credential := none }
      try tls.recv? 1 finally tls.close
    expectError connectAndRead (· matches .protocol _ _)
  else
    let tls ← Culvert.Socket.connect addr config
    try echo tls finally tls.close

/-- Complete a handshake with `Culvert.handshakeOnly`, then talk plaintext on the released
transport: the server's greeting, which may begin in the bytes left over from the handshake,
a reply and the server's farewell. In `handshake-only-leftover` the greeting arrives with the
server's last handshake flight, so it is all left over. In `handshake-only-rejected` the
server refuses the client, and the transport is closed. -/
private def handshakeOnly (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (caFile : String) (mode : String) : Async Unit := do
  let config ← if mode == "handshake-only-pinned" then
      let directory := (System.FilePath.mk caFile).parent.getD "."
      pure { config with server := .pinned (← IO.FS.readBinFile (directory / "device.pem")),
                         credential := some (← credentialFrom caFile "client.pem" "client.key") }
    else pure config
  let tcp ← TCP.Socket.Client.mk
  try
    tcp.connect addr
    if mode == "handshake-only-rejected" then
      expectError (Culvert.handshakeOnly tcp config) (· matches .protocol .handshake _)
      expectFailure (tcp.send "plaintext".toUTF8)
    else
      let (plain, leftover) ← Culvert.handshakeOnly tcp config
      let hello := "plain hello".toUTF8
      if mode == "handshake-only-leftover" then
        check (leftover == hello) s!"expected the greeting left over, got {leftover.size} bytes"
      check (leftover.size ≤ hello.size) "unexpected bytes after the handshake"
      let rest ← readExactly plain.recv? (hello.size - leftover.size)
      check (leftover ++ rest == hello) "plaintext after the handshake differed"
      plain.send "plain reply".toUTF8
      check ((← readExactly plain.recv? 3) == "bye".toUTF8) "expected the server's farewell"
  finally
    tcp.close

/-- A TCP transport that counts closes and half-closes. With `fillAfter` positive, once that
many sends have begun its next receive fills the whole requested size. -/
private structure Releasing where
  tcp : TCP.Socket.Client
  closes : IO.Ref Nat
  shutdowns : IO.Ref Nat
  sends : IO.Ref Nat
  fillAfter : Nat
  filled : IO.Ref Bool

private def Releasing.new (fillAfter : Nat := 0) : IO Releasing := do
  return ⟨← TCP.Socket.Client.mk, ← IO.mkRef 0, ← IO.mkRef 0, ← IO.mkRef 0, fillAfter,
    ← IO.mkRef false⟩

private instance : Culvert.Transport Releasing where
  recv? t size := do
    let some first ← t.tcp.recv? size | return none
    -- The server sends its last flight only after the client's, so the count is current.
    if t.fillAfter == 0 || (← t.sends.get) < t.fillAfter || (← t.filled.get) then
      return some first
    t.filled.set true
    let mut data := first
    while data.size < size.toNat do
      let some more ← t.tcp.recv? (size - data.size.toUInt64) | break
      data := data ++ more
    return some data
  sendAll t data := do
    t.sends.modify (· + 1)
    t.tcp.sendAll data
  shutdown t := do
    t.shutdowns.modify (· + 1)
    t.tcp.shutdown
  close t := do
    t.closes.modify (· + 1)
    t.tcp.close

/-- Release races and an oversized final read, through the driver with a test probe.
In `handshake-only-expire-after` the handshake deadline fires after the release has
settled the handshake: the release stands, nothing closes or half-closes the transport, and
no driver read is left to take the server's greeting. In `handshake-only-expire-before` it
fires first: the call times out and closes the transport once. In
`handshake-only-oversized` the server sends 200,000 bytes of plaintext with its last flight
and the transport fills that read, so most of the 16 KiB chunk is plaintext that must come
back, in order, before the rest. -/
private def releaseRace (addr : Std.Net.SocketAddress) (config : Culvert.ClientConfig)
    (mode : String) : Async Unit := do
  let oversized := mode == "handshake-only-oversized"
  let transport ← if oversized then Releasing.new 2 else Releasing.new
  let probe : Culvert.Internal.HandshakeProbe := {
    wait := fun reply _ _ => do
      if mode == "handshake-only-expire-after" then
        Culvert.Internal.awaitReply reply
      throw (Culvert.Error.timeout .handshake).toIOError }
  let probe := if oversized then {} else probe
  try
    transport.tcp.connect addr
    let opened := Culvert.Internal.Session.openSession transport config ByteArray.empty none
      (handshakeProbe := probe) (release := true)
    if mode == "handshake-only-expire-before" then
      expectError opened (· == .timeout .handshake)
      check ((← transport.closes.get) == 1) "expected one transport close"
      return
    let session ← opened
    let leftover ← session.released
    check ((← transport.closes.get) == 0 && (← transport.shutdowns.get) == 0)
      "the release closed or half-closed the transport"
    let expected := if oversized then
        ByteArray.mk ((Array.range 200000).map (fun i => (i % 251).toUInt8))
      else "plain hello".toUTF8
    if oversized then
      check (leftover.size > 8192) s!"expected a full chunk left over, got {leftover.size} bytes"
    check (leftover.size ≤ expected.size) "unexpected bytes after the handshake"
    let rest ← readExactly transport.tcp.recv? (expected.size - leftover.size)
    check (leftover ++ rest == expected) "plaintext after the handshake differed"
    transport.tcp.send "plain reply".toUTF8
    check ((← readExactly transport.tcp.recv? 3) == "bye".toUTF8)
      "expected the server's farewell"
  finally
    transport.tcp.close

/-- Credentials rejected before any I/O: empty, unparsable or encrypted parts, a key that
does not match its certificate, of the same type or another, and a malformed intermediate.
A valid one is accepted. -/
private def invalidCredentials (config : Culvert.ClientConfig) (caFile : String) :
    Async Unit := do
  let good ← credentialFrom caFile "client.pem" "client.key"
  let other ← credentialFrom caFile "chained.pem" "chained.key"
  -- An RSA key for the EC certificate: OpenSSL accepts it into another slot unless checked.
  let rsa ← credentialFrom caFile "server.pem" "server.key"
  let encrypted ← credentialFrom caFile "client.pem" "client-encrypted.key"
  let badPem := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".toUTF8
  let bad : List Culvert.ClientCredential :=
    [{ good with certificate := ByteArray.empty }, { good with privateKey := ByteArray.empty },
     { good with certificate := "not a certificate".toUTF8 },
     { good with privateKey := "not a key".toUTF8 },
     { good with certificate := badPem },
     { good with certificate := good.certificate ++ badPem },
     { good with privateKey := other.privateKey }, { good with privateKey := rsa.privateKey },
     encrypted]
  for credential in bad do
    expectError (Culvert.Internal.Engine.create { config with credential := some credential })
      (· matches .invalidArgument _)
  let engine ← Culvert.Internal.Engine.create { config with credential := some good }
  Culvert.Internal.Engine.dispose engine

private def runCase (mode : String) (port : UInt16) (caFile : String) : Async Unit := do
  let addr := Std.Net.SocketAddress.v4 ⟨Std.Net.IPv4Addr.ofParts 127 0 0 1, port⟩
  let config : Culvert.ClientConfig := { server := .verify (.dns "localhost") (.pemFile ⟨caFile⟩) }
  match mode with
  | "starttls" | "upgrade-fail" | "prefix" | "denied" => rawUpgrade addr config mode
  | "managed" => managed addr config
  | "cancel" => handshakeCancellation addr config
  | "close-upgrade" => closeDuringUpgrade addr config
  | "upgrade-close-first" | "upgrade-expire-first" | "upgrade-reset" =>
    upgradeRace addr config mode
  | "abort-write" => abortWrite addr config
  | "shutdown-shared" => sharedShutdown addr config false
  | "shutdown-shared-timeout" => sharedShutdown addr config true
  | "timeout" =>
    expectError (Culvert.Socket.connect addr { config with handshakeTimeoutMs := 75 })
      (· == .timeout .handshake)
  | "untrusted" =>
    expectError (Culvert.Socket.connect addr (withTrust config (.system)))
      (verification unableToGetIssuerCertLocally)
  | "handshake-eof" =>
    expectError (Culvert.Socket.connect addr config) (· matches .protocol .handshake _)
  | "expired" =>
    expectError (Culvert.Socket.connect addr config) (verification certHasExpired)
  | "wrong-host" =>
    expectError (Culvert.Socket.connect addr (withPeer config (.dns "other.test")))
      (verification hostnameMismatch)
  | "connect-validation" =>
    connectHostValidation addr port config
  | "pinned" | "pinned-der" | "pinned-mismatch" | "pinned-issued" | "pinned-expired"
  | "pinned-truncated" => pinned addr caFile mode
  | "client-cert" | "client-chain" | "client-cert-missing" | "client-cert-pinned" =>
    clientAuth addr config caFile mode
  | "handshake-only" | "handshake-only-pinned" | "handshake-only-leftover"
  | "handshake-only-rejected" => handshakeOnly addr config caFile mode
  | "handshake-only-expire-after" | "handshake-only-expire-before"
  | "handshake-only-oversized" => releaseRace addr config mode
  | _ =>
    if mode == "ip" then
      invalidIdentities config
      invalidCredentials config caFile
      disposedEngine config
      sharedTake
    -- connectHost takes no peer identity; the server must authenticate as the host.
    let tls ← if mode == "dns" then
        Culvert.Socket.connectHost "localhost" port (.pemFile ⟨caFile⟩)
      else Culvert.Socket.connect addr (if mode == "ip" then
        (withPeer config (.ip "127.0.0.1"))
      else if mode == "shutdown-timeout" then { config with shutdownTimeoutMs := 75 }
      else config)
    try
      match mode with
      | "echo" | "ip" | "dns" | "fragment" | "tls12" => echo tls
      | "selector" => selector tls
      | "selector-busy" => selectorBusy tls
      | "selector-stale" => selectorStale tls
      | "small-reads" => smallReads tls
      | "duplex" => duplex tls
      | "abort" => abortPending tls
      | "final-data" =>
        let (data, _) ← Async.concurrently (readExactly tls.recv? 5) tls.shutdown
        check (data == "final".toUTF8) "shutdown dropped peer application data"
        check (← tls.recv? 1).isNone "expected authenticated EOF"
      | "truncated" =>
        expectError (tls.recv? 1) (· matches .truncated _)
      | "shutdown-timeout" =>
        expectError tls.shutdown (· == .timeout .shutdown)
        -- A failed stream keeps its first error.
        expectError (tls.recv? 1) (· == .timeout .shutdown)
      | _ => throw (IO.userError s!"unknown test case {mode}")
    finally
      tls.close

public def main (args : List String) : IO Unit := do
  let [mode, port, caFile] := args | throw (IO.userError "expected MODE PORT CA_FILE")
  let some port := port.toNat? | throw (IO.userError "invalid port")
  (runCase mode port.toUInt16 caFile).block
