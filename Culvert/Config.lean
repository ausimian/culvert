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
  deriving DecidableEq, Repr, Inhabited

/-- TLS client settings other than server authentication: the deadlines.
`Socket.connectHost` takes these and authenticates the hostname it resolves. Timeouts must
be positive. -/
structure ClientSettings where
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
