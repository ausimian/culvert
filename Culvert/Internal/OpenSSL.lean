module

-- Everything here is private to the library, whose modules use `import all` to reach it.

namespace Culvert.Internal.OpenSSL

/-- A native OpenSSL client session paired with an in-memory BIO for ciphertext. -/
opaque Session : NonemptyType
/-- A handle to a native session. Finalization frees it if `dispose` has not. -/
abbrev Handle := Session.type

/-- The native result uses three boxed fields, in this order. -/
structure Result where
  /-- The `tls_status` code: 0 done, 1 want read, 2 want write, 3 clean EOF, or
  4 close_notify sent. -/
  status : Nat
  /-- On success, the number of plaintext bytes a read produced or a write consumed. -/
  count : Nat
  /-- The plaintext produced by a successful read. Empty otherwise. -/
  bytes : ByteArray

/-- Whether the platform resolver treats `host` as a numeric IP literal (via `inet_aton`
or `getaddrinfo` with `AI_NUMERICHOST`), without performing any network lookup. -/
@[extern "culvert_is_numeric_host"]
opaque isNumericHost (host : @& String) : IO Bool

/-- Create a client session that verifies `identity` as an IP address when `isIp`
is set, and otherwise as a DNS name that is also sent via SNI. An empty `caFile`
selects the system trust store. -/
@[extern "culvert_create"]
opaque create (identity : @& String) (isIp : Bool) (caFile : @& String) : IO Handle

/-- Create a client session that accepts only a server certificate whose DER encoding
equals `certificate`, given as one certificate in PEM or DER. It uses no trust store, name
check or SNI. -/
@[extern "culvert_create_pinned"]
opaque createPinned (certificate : @& ByteArray) : IO Handle

/-- Present `certificate`, PEM optionally followed by intermediates, and its PEM
`privateKey` if the server requests a client certificate. Call before the handshake. -/
@[extern "culvert_use_credential"]
opaque useCredential (session : @& Handle) (certificate : @& ByteArray)
    (privateKey : @& ByteArray) : IO Unit

/-- Advance the client handshake. -/
@[extern "culvert_handshake"]
opaque handshake (session : @& Handle) : IO Result

/-- Decrypt up to 16384 bytes of plaintext from the ciphertext fed so far. -/
@[extern "culvert_read"]
opaque read (session : @& Handle) : IO Result

/-- Encrypt up to 16384 bytes of `bytes` starting at `offset`, which must be less than
its size. -/
@[extern "culvert_write"]
opaque write (session : @& Handle) (bytes : @& ByteArray) (offset : USize) : IO Result

/-- Send close_notify, or advance a shutdown already in progress. -/
@[extern "culvert_shutdown"]
opaque shutdown (session : @& Handle) : IO Result

/-- Pass ciphertext from `offset`, which must be less than the size of `bytes`, to the
session. Returns the number of bytes accepted, which is 0 when the BIO is full. -/
@[extern "culvert_feed"]
opaque feed (session : @& Handle) (bytes : @& ByteArray) (offset : USize) : IO Nat

/-- Take all ciphertext waiting to be sent to the peer. Empty if none is pending. -/
@[extern "culvert_drain"]
opaque drain (session : @& Handle) : IO ByteArray

/-- Mark the end of incoming ciphertext after the transport reaches EOF. -/
@[extern "culvert_end_input"]
opaque endInput (session : @& Handle) : IO Unit

/-- Limit the session to TLS 1.2 at most. Call before the handshake. -/
@[extern "culvert_limit_tls12"]
opaque limitTLS12 (session : @& Handle) : IO Unit

/-- Take the input fed to the session that it has not read. -/
@[extern "culvert_take_input"]
opaque takeInput (session : @& Handle) : IO ByteArray

/-- Free the native session immediately. Calls on one handle, including this one, must not
overlap. A later `dispose` does nothing, and any other later operation on the handle fails
with the shim's `TLS_FAIL_CLOSED` kind instead of using the freed session. -/
@[extern "culvert_dispose"]
opaque dispose (session : @& Handle) : BaseIO Unit

end Culvert.Internal.OpenSSL
