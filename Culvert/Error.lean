module

public section

namespace Culvert

/-- The operation that a `Culvert.Error` refers to. -/
inductive Operation where
  /-- Opening the TCP connection. -/
  | connect
  /-- Resolving a hostname in `Socket.connectHost`. -/
  | dnsLookup
  /-- The TLS handshake, including certificate verification. -/
  | handshake
  /-- Receiving and decrypting application data. -/
  | read
  /-- Encrypting and sending application data. -/
  | write
  /-- Exchanging close_notify alerts in `Stream.shutdown`. -/
  | shutdown
  deriving DecidableEq, Repr, Inhabited

namespace Operation

/-- The operation's name in error messages, such as `DNS lookup`. -/
def describe : Operation → String
  | .connect => "connect"
  | .dnsLookup => "DNS lookup"
  | .handshake => "handshake"
  | .read => "read"
  | .write => "write"
  | .shutdown => "shutdown"

private def name : Operation → String
  | .connect => "connect"
  | .dnsLookup => "dnsLookup"
  | .handshake => "handshake"
  | .read => "read"
  | .write => "write"
  | .shutdown => "shutdown"

private def ofName? : String → Option Operation
  | "connect" => some .connect
  | "dnsLookup" => some .dnsLookup
  | "handshake" => some .handshake
  | "read" => some .read
  | "write" => some .write
  | "shutdown" => some .shutdown
  | _ => none

private theorem ofName?_name (op : Operation) : ofName? op.name = some op := by
  cases op <;> rfl

end Operation

/-- A failure raised by this library. Operations run in `IO` and `Async`, so they raise an
`IO.Error`: convert with `toIOError`, and recover the structured error with `ofIOError?`.

Errors from the underlying transport, such as a refused TCP connection or a reset socket,
are not `Culvert.Error`s. They pass through unchanged, and `ofIOError?` returns `none` for them.
A stream that fails keeps its first error, so later operations on it raise the same error:
a receive after a shutdown timeout reports `timeout .shutdown`, and a receive after a
transport failure reports that transport error. -/
inductive Error where
  /-- The operation's deadline expired. The transport has been closed. -/
  | timeout (operation : Operation)
  /-- The caller's cancellation context was cancelled. The transport has been closed. -/
  | cancelled (operation : Operation)
  /-- The stream or connection was closed by `close`, or closed while it was upgrading. -/
  | closed
  /-- A receive or receive selection was already outstanding. The first one is unaffected. -/
  | receiveBusy
  /-- Eight sends were already queued. -/
  | sendQueueFull
  /-- A send was attempted after `shutdown` began. -/
  | writeClosed
  /-- A `Connection` operation is not allowed in the connection's current phase. -/
  | invalidState (detail : String)
  /-- An argument or configuration value was rejected before any I/O, such as a zero
  timeout, an invalid DNS name or IP address, or an empty CA file path. -/
  | invalidArgument (detail : String)
  /-- The trust store could not be loaded, such as a missing or malformed PEM file. -/
  | trustStore (detail : String)
  /-- DNS resolution succeeded but returned no addresses. -/
  | noAddresses
  /-- The server's certificate failed verification. `code` is OpenSSL's `X509_V_ERR_*`
  verification result, such as 10 for an expired certificate, 20 for an untrusted issuer
  or 62 for a hostname mismatch. `detail` starts with OpenSSL's description of `code`. -/
  | verification (code : Nat) (detail : String)
  /-- OpenSSL rejected the session during `operation`, for example after a fatal alert
  from the peer or a malformed record. `detail` holds OpenSSL's error queue, if any. -/
  | protocol (operation : Operation) (detail : String)
  /-- The peer sent close_notify where it is not allowed, during `operation`. -/
  | peerClosed (operation : Operation)
  /-- After the handshake, the transport reached EOF before the peer's close_notify, so data
  may have been truncated. An EOF during the handshake raises `protocol .handshake` instead.
  `detail` holds OpenSSL's error queue, if any. -/
  | truncated (detail : String)
  /-- An internal invariant failed, a native allocation failed, or the transport broke the
  `Culvert.Transport` contract. -/
  | internal (detail : String)
  deriving DecidableEq, Repr, Inhabited

namespace Error

private def withDetail (summary detail : String) : String :=
  if detail.isEmpty then summary else s!"{summary}: {detail}"

/-- The human-readable description, without the tag that `toIOError` appends. -/
def message : Error → String
  | .timeout op => s!"TLS {op.describe} timed out"
  | .cancelled op => s!"TLS {op.describe} cancelled"
  | .closed => "TLS stream is closed"
  | .receiveBusy => "TLS stream already has an outstanding receive"
  | .sendQueueFull => "TLS send queue is full"
  | .writeClosed => "TLS write side is closing"
  | .invalidState detail | .invalidArgument detail | .trustStore detail
  | .internal detail => s!"TLS {detail}"
  | .noAddresses => "TLS DNS lookup returned no addresses"
  | .verification _ detail => withDetail "TLS handshake failed" detail
  | .protocol op detail => withDetail s!"TLS {op.describe} failed" detail
  | .peerClosed op => s!"TLS peer closed during {op.describe}"
  | .truncated detail => withDetail "TLS transport ended without close_notify" detail

private def tag : Error → String
  | .timeout op => s!"timeout .{op.name}"
  | .cancelled op => s!"cancelled .{op.name}"
  | .closed => "closed"
  | .receiveBusy => "receiveBusy"
  | .sendQueueFull => "sendQueueFull"
  | .writeClosed => "writeClosed"
  | .invalidState _ => "invalidState"
  | .invalidArgument _ => "invalidArgument"
  | .trustStore _ => "trustStore"
  | .noAddresses => "noAddresses"
  | .verification code _ => s!"verification {code}"
  | .protocol op _ => s!"protocol .{op.name}"
  | .peerClosed op => s!"peerClosed .{op.name}"
  | .truncated _ => "truncated"
  | .internal _ => "internal"

private def marker : String := " [Culvert.Error."

/-- The text of the raised `IO.Error`: `message`, then a tag naming the constructor and its
non-text fields, as in `TLS handshake timed out [Culvert.Error.timeout .handshake]`. -/
protected def toString (e : Error) : String := s!"{e.message}{marker}{e.tag}]"

instance : ToString Error := ⟨Error.toString⟩

/-- The `IO.Error` that operations raise for `e`: an `IO.userError` whose text is
`toString e`. -/
def toIOError (e : Error) : IO.Error := .userError e.toString

/-- Candidates for a tag, as a function of the detail text. -/
private def ofTag? (tag : String) : Option (String → Error) :=
  match tag.splitOn " " with
  | ["closed"] => some fun _ => .closed
  | ["receiveBusy"] => some fun _ => .receiveBusy
  | ["sendQueueFull"] => some fun _ => .sendQueueFull
  | ["writeClosed"] => some fun _ => .writeClosed
  | ["invalidState"] => some .invalidState
  | ["invalidArgument"] => some .invalidArgument
  | ["trustStore"] => some .trustStore
  | ["noAddresses"] => some fun _ => .noAddresses
  | ["truncated"] => some .truncated
  | ["internal"] => some .internal
  | ["verification", code] => code.toNat?.map .verification
  | [kind, op] => do
    let op ← if op.startsWith "." then Operation.ofName? (op.drop 1).toString else none
    match kind with
    | "timeout" => some fun _ => .timeout op
    | "cancelled" => some fun _ => .cancelled op
    | "protocol" => some (.protocol op)
    | "peerClosed" => some fun _ => .peerClosed op
    | _ => none
  | _ => none

/-- Recover the `Culvert.Error` that this library raised as `error`. Returns `none` for any other
error, including transport errors that a TLS operation passed through.

Decoding is exact: it succeeds only when `error` is `IO.userError` with precisely the text
of `toIOError e` for some `e`, and then returns that `e`. So it does not match on prose, and
it still works after `IO.userError (toString error)`, which is how some callers rewrap
errors. Match on the result rather than on the message text, which may change.

The result identifies the encoding, not the layer that raised it. If a custom transport is
itself a TLS stream, its errors pass through the outer stream and also decode. -/
def ofIOError? : IO.Error → Option Error
  | .userError text => do
    let parts := text.splitOn marker
    let tag ← parts.getLast?
    guard (parts.length ≥ 2 && tag.endsWith "]")
    let build ← ofTag? (tag.dropEnd 1).toString
    let message := marker.intercalate parts.dropLast
    let summary := (build "").message
    -- Text fields come last in a message, so strip the summary to find them.
    let details := [message.dropPrefix? s!"{summary}: ", message.dropPrefix? summary]
    let candidates := build "" :: details.filterMap (·.map fun detail => build detail.toString)
    candidates.find? (·.toString == text)
  | _ => none

end Error
end Culvert
