namespace TLS

/-- The certificate identity to authenticate, independently of the transport address. -/
inductive PeerIdentity where
  /-- An ASCII DNS name (use A-labels for internationalized names). Also sent via SNI. -/
  | dns (name : String)
  /-- A numeric IPv4 or IPv6 address without brackets or a zone identifier. -/
  | ip (address : String)
  deriving Inhabited, Repr

/-- Trusted certificate authorities for client verification. -/
inductive TrustStore where
  /-- OpenSSL's default CA file/directory, including its standard environment overrides. -/
  | system
  /-- A PEM file containing trusted certificate authorities. Replaces default paths. -/
  | pemFile (path : System.FilePath)
  deriving Inhabited, Repr

/-- Authenticated TLS client settings. Timeouts must be positive. -/
structure ClientConfig where
  peer : PeerIdentity
  trust : TrustStore := .system
  connectTimeoutMs : UInt32 := 10000
  handshakeTimeoutMs : UInt32 := 10000
  shutdownTimeoutMs : UInt32 := 5000
  deriving Repr

end TLS
