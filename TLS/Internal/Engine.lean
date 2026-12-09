import TLS.Config
import TLS.Internal.OpenSSL

namespace TLS.Internal.Engine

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
  | _ => throw (.userError "TLS engine returned an invalid status")

/-- Create a session for the peer identity and trust store in `config`. A DNS identity
must be nonempty ASCII letters, digits, hyphens, and dots, and a PEM file path must be
nonempty. -/
def create (config : ClientConfig) : IO Handle := do
  let (name, ip) := match config.peer with
    | .dns name => (name, false)
    | .ip address => (address, true)
  if !ip && (name.isEmpty || !name.toList.all (fun c =>
      c.toNat < 128 && (c.isAlphanum || c == '-' || c == '.'))) then
    throw (.userError "TLS requires an ASCII DNS name")
  let ca ← match config.trust with
    | .system => pure ""
    | .pemFile file =>
      if file.toString.isEmpty then throw (.userError "TLS CA file path is empty")
      else pure file.toString
  OpenSSL.create name ip ca

/-- Advance the client handshake. -/
def handshake (h : Handle) : IO Step := OpenSSL.handshake h >>= decode

/-- Decrypt up to 16384 bytes of plaintext from the ciphertext fed so far. -/
def read (h : Handle) : IO Step := OpenSSL.read h >>= decode

/-- Encrypt up to 16384 bytes of `data` from `offset`, which must be less than its size. -/
def write (h : Handle) (data : ByteArray) (offset : Nat) : IO Step :=
  OpenSSL.write h data offset.toUSize >>= decode

/-- Send close_notify, or advance a shutdown already in progress. -/
def shutdown (h : Handle) : IO Step := OpenSSL.shutdown h >>= decode

/-- Pass ciphertext from `offset` to the session, returning how many bytes it accepted. -/
def feed (h : Handle) (data : ByteArray) (offset : Nat) : IO Nat :=
  OpenSSL.feed h data offset.toUSize

/-- Take all ciphertext waiting to be sent to the peer. -/
def drain := OpenSSL.drain

/-- Mark the end of incoming ciphertext after the transport reaches EOF. -/
def endInput := OpenSSL.endInput

/-- Free the native session. It must not overlap another call on the handle, and no other
operation may use the handle afterwards. -/
def dispose := OpenSSL.dispose

end TLS.Internal.Engine
