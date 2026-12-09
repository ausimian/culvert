namespace TLS.Internal.OpenSSL

opaque Session : NonemptyType
abbrev Handle := Session.type

/-- The native result uses three boxed fields, in this order. -/
structure Result where
  status : Nat
  count : Nat
  bytes : ByteArray

@[extern "tls_stream_create"]
opaque create (identity : @& String) (isIp : Bool) (caFile : @& String) : IO Handle

@[extern "tls_stream_handshake"]
opaque handshake (session : @& Handle) : IO Result

@[extern "tls_stream_read"]
opaque read (session : @& Handle) : IO Result

@[extern "tls_stream_write"]
opaque write (session : @& Handle) (bytes : @& ByteArray) (offset : USize) : IO Result

@[extern "tls_stream_shutdown"]
opaque shutdown (session : @& Handle) : IO Result

@[extern "tls_stream_feed"]
opaque feed (session : @& Handle) (bytes : @& ByteArray) (offset : USize) : IO Nat

@[extern "tls_stream_drain"]
opaque drain (session : @& Handle) : IO ByteArray

@[extern "tls_stream_end_input"]
opaque endInput (session : @& Handle) : IO Unit

@[extern "tls_stream_dispose"]
opaque dispose (session : @& Handle) : BaseIO Unit

end TLS.Internal.OpenSSL
