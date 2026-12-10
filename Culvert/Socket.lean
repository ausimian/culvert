module

public import Culvert.Stream
public import Std.Async.DNS
-- Private imports keep `Culvert.Internal` out of the public API.
import all Culvert.Internal.Async

public section

namespace Culvert

open Std.Async

/-- A TLS client stream over a TCP socket. -/
abbrev Socket := Stream TCP.Socket.Client

namespace Socket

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
  let tcp ← connectTCP addr config.connectTimeoutMs cancel
  upgrade tcp config ByteArray.empty cancel

/-- Resolve a hostname and try its TCP addresses within one connect deadline.
The server must authenticate as `host`, which is also sent via SNI, so `settings`
carries no peer identity. To reuse a `ClientConfig`, pass `config.toClientSettings`.
An update such as `{ config with trust := .system }` here also builds `ClientSettings`,
so it likewise ignores `config.peer`. -/
def connectHost (host : String) (port : UInt16) (settings : ClientSettings := {})
    (cancel : Option Std.CancellationContext := none) : Async Socket := do
  let config : ClientConfig := { settings with peer := .dns host }
  Internal.validateTimeout config.connectTimeoutMs .connect
  if let some ctx := cancel then
    if ← ctx.isCancelled then throw (Error.cancelled .connect).toIOError
  let deadline := (← IO.monoMsNow) + config.connectTimeoutMs.toNat
  let reply ← IO.Promise.new
  Internal.fork (Internal.complete (DNS.getAddrInfo host (toString port)) reply)
  let addresses ← Internal.awaitDeadline reply config.connectTimeoutMs .dnsLookup cancel
  let mut last := Error.noAddresses.toIOError
  for ip in addresses do
    let remaining := deadline - (← IO.monoMsNow)
    if remaining == 0 then throw (Error.timeout .connect).toIOError
    if let some ctx := cancel then
      if ← ctx.isCancelled then throw (Error.cancelled .connect).toIOError
    let addr := match ip with
      | .v4 ip => Std.Net.SocketAddress.v4 ⟨ip, port⟩
      | .v6 ip => Std.Net.SocketAddress.v6 ⟨ip, port⟩
    let tcp ← try
      pure (some (← connectTCP addr remaining.toUInt32 cancel))
    catch error =>
      last := error
      pure none
    if let some tcp := tcp then
      return ← upgrade tcp config ByteArray.empty cancel
  throw last

end Socket
end Culvert
