import TLS
import Std.Http.Transport

instance : Std.Http.Transport (TLS.Stream α) where
  recv := TLS.Stream.recv?
  sendAll := TLS.Stream.sendAll
  recvSelector := TLS.Stream.recvSelector
  close := TLS.Stream.close
