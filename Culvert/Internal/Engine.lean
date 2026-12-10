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

/-- Create a session for the peer identity and trust store in `config`. A DNS identity
must be nonempty ASCII letters, digits, hyphens, and dots, and a PEM file path must be
nonempty. -/
def create (config : ClientConfig) : IO Handle := do
  let (name, ip) := match config.peer with
    | .dns name => (name, false)
    | .ip address => (address, true)
  if !ip && (name.isEmpty || !name.all (fun c =>
      c.toNat < 128 && (c.isAlphanum || c == '-' || c == '.'))) then
    throw (Error.invalidArgument "requires an ASCII DNS name").toIOError
  let ca ← match config.trust with
    | .system => pure ""
    | .pemFile file =>
      if file.toString.isEmpty then throw (Error.invalidArgument "CA file path is empty").toIOError
      else pure file.toString
  native .handshake (OpenSSL.create name ip ca)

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

/-- Mark the end of incoming ciphertext after the transport reaches EOF. -/
def endInput (h : Handle) : IO Unit := native .read (OpenSSL.endInput h)

/-- Free the native session. It must not overlap another call on the handle. Later
operations on the handle raise `Culvert.Error.closed`, and a later `dispose` does nothing. -/
def dispose := OpenSSL.dispose

end Culvert.Internal.Engine
