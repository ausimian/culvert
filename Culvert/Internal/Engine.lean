module

-- Everything here is private to the library, whose modules use `import all` to reach it.

import Culvert.Config
import Culvert.Error
import all Culvert.Internal.OpenSSL

namespace Culvert.Internal.Engine

/-- A native TLS client session. -/
abbrev Handle := OpenSSL.Handle

/-- The outcome of one engine operation. -/
inductive Step where
  /-- The operation completed. A read yields `count` plaintext bytes in `data`, a write
  consumed `count` bytes, and a handshake or shutdown has finished. -/
  | done (count : Nat) (data : ByteArray)
  /-- More ciphertext from the peer is needed before the operation can be retried. -/
  | wantRead
  /-- Pending ciphertext must be drained before the operation can be retried. -/
  | wantWrite
  /-- The peer sent close_notify. -/
  | cleanEof
  /-- Shutdown sent close_notify and is waiting for the peer's. -/
  | shutdownSent

private def decode (r : OpenSSL.Result) : IO Step :=
  match r.status with
  | 0 => pure (.done r.count r.bytes)
  | 1 => pure .wantRead
  | 2 => pure .wantWrite
  | 3 => pure .cleanEof
  | 4 => pure .shutdownSent
  | _ => throw (Error.internal "engine returned an invalid status").toIOError

/-- Convert a shim failure into a `Culvert.Error`. The shim raises `IO.Error.otherError` with
its `tls_failure` kind in the low byte of the code and, for a verification failure, the
`X509_V_*` result above it. An unexpected EOF during the handshake is a handshake failure,
not a truncation, and a call on a disposed handle reports the session as closed. Other
errors pass through. -/
private def native {α : Type} (operation : Operation) (action : IO α) : IO α :=
  try action catch
    | .otherError code detail =>
      let code := code.toNat
      throw <| Error.toIOError <| match code % 256 with
        | 1 => .protocol operation detail
        | 2 => .verification (code / 256) detail
        | 3 => if operation == .handshake then .protocol operation detail else .truncated detail
        | 4 => .invalidArgument detail
        | 5 => .trustStore detail
        | 7 => .closed
        | _ => .internal detail
    | error => throw error

private def isAsciiDigit (c : Char) : Bool :=
  '0' ≤ c && c ≤ '9'

private def isAsciiHex (c : Char) : Bool :=
  isAsciiDigit c || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

private def isAsciiLabelChar (c : Char) : Bool :=
  isAsciiDigit c || ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') || c == '-'

/-- Whether `s` is a dotted-quad IPv4 address with no leading zeros. -/
private def isValidIPv4 (s : String) : Bool :=
  s.utf8ByteSize ≤ 15 &&
  match s.splitOn "." with
  | [a, b, c, d] =>
    [a, b, c, d].all fun octet =>
      !octet.isEmpty && octet.utf8ByteSize ≤ 3 && octet.all isAsciiDigit &&
      (octet.utf8ByteSize == 1 || !octet.startsWith "0") &&
      match octet.toNat? with
      | some n => n ≤ 255
      | none => false
  | _ => false

/-- Count the 16-bit groups in a `:`-separated IPv6 segment without `::`. When `allowIPv4Tail`
is set, a final dotted-quad IPv4 address counts as two groups. -/
private def countIPv6Groups (s : String) (allowIPv4Tail : Bool) : Option Nat :=
  if s.isEmpty then
    some 0
  else
    let parts := s.splitOn ":"
    let isHexGroup (g : String) : Bool :=
      !g.isEmpty && g.utf8ByteSize ≤ 4 && g.all isAsciiHex
    match parts.reverse with
    | [] => none
    | last :: rest =>
      if allowIPv4Tail && last.contains '.' then
        if isValidIPv4 last && rest.all isHexGroup then
          some (rest.length + 2)
        else
          none
      else if parts.all isHexGroup then
        some parts.length
      else
        none

/-- Whether `s` is a numeric IPv6 address without brackets or a zone identifier. -/
private def isValidIPv6 (s : String) : Bool :=
  s.utf8ByteSize ≤ 45 &&
  match s.splitOn "::" with
  | [single] => countIPv6Groups single true == some 8
  | [left, right] =>
    match countIPv6Groups left false, countIPv6Groups right true with
    | some l, some r => l + r < 8
    | _, _ => false
  | _ => false

/-- Whether `s` is a numeric IPv4 or IPv6 address without brackets or a zone identifier. -/
def isValidIP (s : String) : Bool :=
  isValidIPv4 s || isValidIPv6 s

/-- Whether `s` is an ASCII DNS hostname suitable for SNI (RFC 1035/1123/6066): 1 to 253
bytes, nonempty labels of 1 to 63 ASCII letters, digits, or interior hyphens, and not a
canonical IPv4 or IPv6 literal. -/
def isValidDNSName (s : String) : Bool :=
  !s.isEmpty && s.utf8ByteSize ≤ 253 &&
  !isValidIP s &&
  (s.splitOn ".").all fun label =>
    !label.isEmpty && label.utf8ByteSize ≤ 63 &&
    label.all isAsciiLabelChar &&
    !label.startsWith "-" && !label.endsWith "-"

/-- Validate `peer` syntax before any network I/O or native session setup. Rejects any
DNS name that the platform resolver treats as a numeric IP literal. -/
def validatePeer (peer : PeerIdentity) : IO Unit := do
  match peer with
  | .dns name =>
    if name.isEmpty then
      throw (Error.invalidArgument "DNS name is empty").toIOError
    else if name.utf8ByteSize > 253 then
      throw (Error.invalidArgument "DNS name is longer than 253 bytes").toIOError
    else if isValidIP name then
      throw (Error.invalidArgument "DNS name must not be an IP address").toIOError
    else if !isValidDNSName name then
      throw (Error.invalidArgument "invalid DNS name").toIOError
    else if ← OpenSSL.isNumericHost name then
      throw (Error.invalidArgument "DNS name must not be an IP address").toIOError
    else pure ()
  | .ip address =>
    if !isValidIP address then
      throw (Error.invalidArgument "invalid IP address").toIOError
    else pure ()

/-- Validate `trust` syntax without touching the filesystem, returning the PEM file path
(or `""` for the system trust store). -/
def validateTrust (trust : TrustStore) : IO String :=
  match trust with
  | .system => pure ""
  | .pemFile file =>
    let path := file.toString
    if path.isEmpty then
      throw (Error.invalidArgument "CA file path is empty").toIOError
    else if path.any (· == '\x00') then
      throw (Error.invalidArgument "CA file path contains a NUL byte").toIOError
    else
      pure path

/-- Validate `config` before any network I/O or native session setup, without touching the
filesystem. -/
def validateConfig (config : ClientConfig) : IO Unit := do
  match config.server with
  | .verify peer trust =>
    validatePeer peer
    discard <| validateTrust trust
  | .pinned certificate =>
    if certificate.isEmpty then
      throw (Error.invalidArgument "pinned certificate is empty").toIOError
  if let some credential := config.credential then
    if credential.certificate.isEmpty then
      throw (Error.invalidArgument "client certificate is empty").toIOError
    if credential.privateKey.isEmpty then
      throw (Error.invalidArgument "client private key is empty").toIOError

/-- Create a session that authenticates the server as `config` requires, at most TLS 1.2
when `limitTLS12` is set. Validates the configuration before invoking the native shim. -/
def create (config : ClientConfig) (limitTLS12 : Bool := false) : IO Handle := do
  validateConfig config
  let handle ← match config.server with
    | .verify peer trust =>
      let ca ← validateTrust trust
      let (name, ip) := match peer with
        | .dns name => (name, false)
        | .ip address => (address, true)
      native .handshake (OpenSSL.create name ip ca)
    | .pinned certificate => native .handshake (OpenSSL.createPinned certificate)
  try
    if let some credential := config.credential then
      native .handshake
        (OpenSSL.useCredential handle credential.certificate credential.privateKey)
    if limitTLS12 then native .handshake (OpenSSL.limitTLS12 handle)
  catch error =>
    OpenSSL.dispose handle
    throw error
  return handle

/-- Advance the client handshake. -/
def handshake (h : Handle) : IO Step := native .handshake (OpenSSL.handshake h) >>= decode

/-- Decrypt up to 16384 bytes of plaintext from the ciphertext fed so far. -/
def read (h : Handle) : IO Step := native .read (OpenSSL.read h) >>= decode

/-- Encrypt up to 16384 bytes of `data` from `offset`, which must be less than its size. -/
def write (h : Handle) (data : ByteArray) (offset : Nat) : IO Step :=
  native .write (OpenSSL.write h data offset.toUSize) >>= decode

/-- Send close_notify, or advance a shutdown already in progress. -/
def shutdown (h : Handle) : IO Step := native .shutdown (OpenSSL.shutdown h) >>= decode

/-- Pass ciphertext from `offset` to the session, returning how many bytes it accepted. -/
def feed (h : Handle) (data : ByteArray) (offset : Nat) : IO Nat :=
  native .read (OpenSSL.feed h data offset.toUSize)

/-- Take all ciphertext waiting to be sent to the peer. -/
def drain (h : Handle) : IO ByteArray := native .write (OpenSSL.drain h)

/-- Take the input fed to the session that it has not read. -/
def takeInput (h : Handle) : IO ByteArray := native .handshake (OpenSSL.takeInput h)

/-- Mark the end of incoming ciphertext after the transport reaches EOF. -/
def endInput (h : Handle) : IO Unit := native .read (OpenSSL.endInput h)

/-- Free the native session. It must not overlap another call on the handle. Later
operations on the handle raise `Culvert.Error.closed`, and a later `dispose` does nothing. -/
def dispose := OpenSSL.dispose

end Culvert.Internal.Engine
