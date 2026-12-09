import TLS.Config
import TLS.Internal.OpenSSL

namespace TLS.Internal.Engine

abbrev Handle := OpenSSL.Handle

inductive Step where
  | done (count : Nat) (data : ByteArray)
  | wantRead
  | wantWrite
  | cleanEof
  | shutdownSent

private def decode (r : OpenSSL.Result) : IO Step :=
  match r.status with
  | 0 => pure (.done r.count r.bytes)
  | 1 => pure .wantRead
  | 2 => pure .wantWrite
  | 3 => pure .cleanEof
  | 4 => pure .shutdownSent
  | _ => throw (.userError "TLS engine returned an invalid status")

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

def handshake (h : Handle) : IO Step := OpenSSL.handshake h >>= decode
def read (h : Handle) : IO Step := OpenSSL.read h >>= decode
def write (h : Handle) (data : ByteArray) (offset : Nat) : IO Step :=
  OpenSSL.write h data offset.toUSize >>= decode
def shutdown (h : Handle) : IO Step := OpenSSL.shutdown h >>= decode
def feed (h : Handle) (data : ByteArray) (offset : Nat) : IO Nat :=
  OpenSSL.feed h data offset.toUSize
def drain := OpenSSL.drain
def endInput := OpenSSL.endInput
def dispose := OpenSSL.dispose

end TLS.Internal.Engine
