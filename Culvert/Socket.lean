module

public import Culvert.Stream
public import Std.Async.DNS
-- Private imports keep `Culvert.Internal` out of the public API.
import all Culvert.Internal.Async
import all Culvert.Internal.Engine

public section

namespace Culvert

open Std.Async

/-- A TLS client stream over a TCP socket. -/
abbrev Socket := Stream TCP.Socket.Client

namespace Socket

/-- Validate configuration fields before performing any DNS resolution or TCP I/O. -/
private def validateConnectConfig (config : ClientConfig) : IO Unit := do
  Internal.validateTimeout config.connectTimeoutMs .connect
  Internal.validateTimeout config.handshakeTimeoutMs .handshake
  Internal.validateTimeout config.shutdownTimeoutMs .shutdown
  Internal.Engine.validateConfig config

/-- Upgrade TCP after the application finishes its plaintext negotiation. -/
def upgrade (tcp : TCP.Socket.Client) (config : ClientConfig)
    (initialCiphertext : ByteArray := ByteArray.empty)
    (cancel : Option Std.CancellationContext := none) : Async Socket :=
  Stream.upgrade tcp config initialCiphertext cancel

/-- Open a plain TCP connection to `addr` within `timeout` milliseconds, which must be
positive. The socket is closed if the connection fails, times out, or is cancelled. Expiry
raises `Culvert.Error.timeout .connect` and cancellation `Culvert.Error.cancelled .connect`; a
failed connect raises the transport's error. -/
def connectTCP (addr : Std.Net.SocketAddress) (timeout : UInt32)
    (cancel : Option Std.CancellationContext := none) : Async TCP.Socket.Client := do
  Internal.validateTimeout timeout .connect
  if let some ctx := cancel then
    if ← ctx.isCancelled then throw (Error.cancelled .connect).toIOError
  let tcp ← TCP.Socket.Client.mk
  try
    let reply ← IO.Promise.new
    Internal.fork (Internal.complete (tcp.connect addr) reply)
    Internal.awaitDeadline reply timeout .connect cancel
    return tcp
  catch error =>
    Internal.closeQuietly tcp.close
    throw error

/-- Connect to an address and authenticate the identity in the client config. -/
def connect (addr : Std.Net.SocketAddress) (config : ClientConfig)
    (cancel : Option Std.CancellationContext := none) : Async Socket := do
  validateConnectConfig config
  let tcp ← connectTCP addr config.connectTimeoutMs cancel
  upgrade tcp config ByteArray.empty cancel

/-- Try connecting to `addresses` within `deadline` and upgrade the first socket that
connects. Timeout and cancellation errors abort the loop immediately; transport errors
advance to the next address. -/
private def connectAddresses (addresses : Array Std.Net.IPAddr) (port : UInt16)
    (config : ClientConfig) (deadline : Nat) (cancel : Option Std.CancellationContext)
    (dial : Std.Net.SocketAddress → UInt32 → Option Std.CancellationContext →
      Async TCP.Socket.Client := fun addr timeout cancel => connectTCP addr timeout cancel)
    (now : BaseIO Nat := IO.monoMsNow) : Async Socket := do
  let mut last := Error.noAddresses.toIOError
  for ip in addresses do
    if let some ctx := cancel then
      if ← ctx.isCancelled then throw (Error.cancelled .connect).toIOError
    let remaining := deadline - (← now)
    if remaining == 0 then throw (Error.timeout .connect).toIOError
    let addr := match ip with
      | .v4 ip => Std.Net.SocketAddress.v4 ⟨ip, port⟩
      | .v6 ip => Std.Net.SocketAddress.v6 ⟨ip, port⟩
    let tcp ← try
      pure (some (← dial addr (min remaining (UInt32.size - 1)).toUInt32 cancel))
    catch error =>
      match Error.ofIOError? error with
      | some (.timeout _) | some (.cancelled _) => throw error
      | _ =>
        last := error
        pure none
    if let some tcp := tcp then
      return ← upgrade tcp config ByteArray.empty cancel
  throw last

/-- Resolve a hostname and try its TCP addresses within one connect deadline.
The server must present a certificate for `host` that chains to `trust`, and `host` is
also sent via SNI, so `settings` carries no server authentication. To reuse a
`ClientConfig`'s deadlines, pass `config.toClientSettings`. An update such as
`{ config with handshakeTimeoutMs := 5000 }` here also builds `ClientSettings`, so it
likewise ignores `config.server`. -/
def connectHost (host : String) (port : UInt16) (trust : TrustStore := .system)
    (settings : ClientSettings := {})
    (cancel : Option Std.CancellationContext := none) : Async Socket := do
  let config : ClientConfig := { settings with server := .verify (.dns host) trust }
  validateConnectConfig config
  if let some ctx := cancel then
    if ← ctx.isCancelled then throw (Error.cancelled .connect).toIOError
  let deadline := (← IO.monoMsNow) + config.connectTimeoutMs.toNat
  let reply ← IO.Promise.new
  Internal.fork (Internal.complete (DNS.getAddrInfo host (toString port)) reply)
  let addresses ← Internal.awaitDeadline reply config.connectTimeoutMs .dnsLookup cancel
  connectAddresses addresses port config deadline cancel

end Socket

/-- `Socket.connectHost`'s address loop with test seams for dialing and the clock. Only
tests should call this. -/
private def Internal.connectAddresses (addresses : Array Std.Net.IPAddr) (port : UInt16)
    (config : ClientConfig) (deadline : Nat) (cancel : Option Std.CancellationContext)
    (dial : Std.Net.SocketAddress → UInt32 → Option Std.CancellationContext →
      Async TCP.Socket.Client := fun addr timeout cancel => Socket.connectTCP addr timeout cancel)
    (now : BaseIO Nat := IO.monoMsNow) : Async Socket :=
  Socket.connectAddresses addresses port config deadline cancel dial now

end Culvert
