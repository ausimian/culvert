module

import Culvert.Http
-- `#guard` evaluates the error codec and config instances at compile time.
meta import Culvert.Config
meta import Culvert.Error
-- The tests use internal seams, which are private to the library.
import all Culvert.Connection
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

-- X509_V_ERR_* codes from OpenSSL's x509_vfy.h.
private def certHasExpired := 10
private def unableToGetIssuerCertLocally := 20
private def hostnameMismatch := 62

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
        expectError (Culvert.Socket.upgrade tcp { config with peer := .dns "other.test" })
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
#guard decide ((default : Culvert.ClientConfig) = { peer := default })
#guard (Culvert.PeerIdentity.dns "a" != .ip "127.0.0.1")
#guard (Culvert.TrustStore.system != .pemFile "ca.pem")

-- connectHost authenticates its host, so it must not accept a peer it would ignore.
#guard_msgs (drop info) in
#check_failure fun (config : Culvert.ClientConfig) =>
  Culvert.Socket.connectHost "localhost" 443 config

/-- Identities that every supported OpenSSL rejects are invalid arguments. A name longer
than 255 bytes is too long for SNI. -/
private def invalidIdentities (config : Culvert.ClientConfig) : Async Unit := do
  let peers : List Culvert.PeerIdentity :=
    [.ip "256.1.1.1", .ip "1.2.3", .ip "[::1]", .ip "localhost",
     .dns (String.ofList (List.replicate 256 'a'))]
  for peer in peers do
    expectError (Culvert.Internal.Engine.create { config with peer }) (· matches .invalidArgument _)

/-- Engine calls on a disposed handle raise `Culvert.Error.closed` instead of using the freed
session. -/
private def disposedEngine (config : Culvert.ClientConfig) : Async Unit := do
  let engine ← Culvert.Internal.Engine.create config
  Culvert.Internal.Engine.dispose engine
  expectError (Culvert.Internal.Engine.handshake engine) (· == .closed)
  expectError (Culvert.Internal.Engine.write engine "x".toUTF8 0) (· == .closed)
  expectError (Culvert.Internal.Engine.feed engine "x".toUTF8 0) (· == .closed)
  expectError (Culvert.Internal.Engine.drain engine) (· == .closed)

private def runCase (mode : String) (port : UInt16) (caFile : String) : Async Unit := do
  let addr := Std.Net.SocketAddress.v4 ⟨Std.Net.IPv4Addr.ofParts 127 0 0 1, port⟩
  let config : Culvert.ClientConfig := { peer := .dns "localhost", trust := .pemFile ⟨caFile⟩ }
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
    expectError (Culvert.Socket.connect addr { config with trust := .system })
      (verification unableToGetIssuerCertLocally)
  | "handshake-eof" =>
    expectError (Culvert.Socket.connect addr config) (· matches .protocol .handshake _)
  | "expired" =>
    expectError (Culvert.Socket.connect addr config) (verification certHasExpired)
  | "wrong-host" =>
    expectError (Culvert.Socket.connect addr { config with peer := .dns "other.test" })
      (verification hostnameMismatch)
  | _ =>
    if mode == "ip" then
      invalidIdentities config
      disposedEngine config
    -- connectHost takes no peer identity; the server must authenticate as the host.
    let tls ← if mode == "dns" then
        Culvert.Socket.connectHost "localhost" port { trust := .pemFile ⟨caFile⟩ }
      else Culvert.Socket.connect addr (if mode == "ip" then
        { config with peer := .ip "127.0.0.1" }
      else if mode == "shutdown-timeout" then { config with shutdownTimeoutMs := 75 }
      else config)
    try
      match mode with
      | "echo" | "ip" | "dns" | "fragment" | "tls12" => echo tls
      | "selector" => selector tls
      | "selector-busy" => selectorBusy tls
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
