module

public import TLS
public import Std.Http.Transport

public section

instance : Std.Http.Transport (TLS.Stream α) where
  recv := TLS.Stream.recv?
  sendAll := TLS.Stream.sendAll
  recvSelector := TLS.Stream.recvSelector
  close := TLS.Stream.close
