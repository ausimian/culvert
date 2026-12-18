module

public section

namespace Culvert

/-- The certificate identity to authenticate, independently of the transport address. -/
inductive PeerIdentity where
  /-- An ASCII DNS name (use A-labels for internationalized names). Also sent via SNI. -/
  | dns (name : String)
  /-- A numeric IPv4 or IPv6 address without brackets or a zone identifier. -/
  | ip (address : String)
  deriving DecidableEq, Repr, Inhabited

/-- Trusted certificate authorities for client verification. -/
inductive TrustStore where
  /-- OpenSSL's default CA file/directory, including its standard environment overrides. -/
  | system
  /-- A PEM file containing trusted certificate authorities. Replaces default paths. -/
  | pemFile (path : System.FilePath)
  deriving DecidableEq, Repr, Inhabited

/-- How the client authenticates the server. -/
inductive ServerAuth where
  /-- Verify the server's certificate chain against `trust`, and check that the certificate
  names `peer`. A DNS name is also sent via SNI. -/
  | verify (peer : PeerIdentity) (trust : TrustStore := .system)
  /-- Accept only a server whose certificate is `certificate`, byte for byte, given as one
  certificate in PEM or DER. The pin replaces chain verification, so the certificate may be
  self-signed or have an untrusted issuer, but it must be within its validity period. No
  name is checked or sent via SNI. A certificate the pinned one issued is rejected. -/
  | pinned (certificate : ByteArray)
  deriving DecidableEq, Inhabited

/-- Shows a pinned certificate by its size, not its bytes. -/
instance : Repr ServerAuth where
  reprPrec auth prec := Repr.addAppParen (match auth with
    | .verify peer trust =>
      .text "Culvert.ServerAuth.verify " ++ reprArg peer ++ .text " " ++ reprArg trust
    | .pinned certificate =>
      .text s!"Culvert.ServerAuth.pinned <{certificate.size} bytes>") prec

/-- A certificate and private key that the client presents when the server requests one. -/
structure ClientCredential where
  /-- The client's certificate in PEM, optionally followed by intermediate certificates
  to send with it. -/
  certificate : ByteArray
  /-- The private key for `certificate`, in unencrypted PEM. -/
  privateKey : ByteArray
  deriving DecidableEq, Inhabited

/-- Shows the certificate by its size and redacts the private key. -/
instance : Repr ClientCredential where
  reprPrec credential _ :=
    .text s!"\{ certificate := <{credential.certificate.size} bytes>, privateKey := <redacted> }"

/-- TLS client settings other than server authentication: an optional client credential
and the deadlines. `Socket.connectHost` takes these and authenticates the hostname it
resolves. Timeouts must be positive. -/
structure ClientSettings where
  /-- The certificate and key to present if the server requests client authentication. -/
  credential : Option ClientCredential := none
  /-- The TCP connect deadline in milliseconds for `Socket.connect`. In
  `Socket.connectHost` it bounds DNS resolution and every address attempt together.
  Upgrading an existing transport ignores it. -/
  connectTimeoutMs : UInt32 := 10000
  /-- The TLS handshake deadline in milliseconds. It starts once the native session,
  including its trust store, is set up. On expiry the transport is closed. -/
  handshakeTimeoutMs : UInt32 := 10000
  /-- The deadline in milliseconds for `Stream.shutdown` to exchange close_notify
  alerts. It starts at the first call; concurrent calls share it, so they can wait less.
  On expiry the stream is aborted and its transport closed. -/
  shutdownTimeoutMs : UInt32 := 5000
  deriving DecidableEq, Repr, Inhabited

/-- Authenticated TLS client settings: the `ClientSettings` plus how to authenticate the
server. Fields of both can be given together, as in
`{ server := .verify (.dns "example.org"), handshakeTimeoutMs := 5000 }`. -/
structure ClientConfig extends ClientSettings where
  /-- How the server must authenticate. -/
  server : ServerAuth
  deriving DecidableEq, Repr, Inhabited

end Culvert
