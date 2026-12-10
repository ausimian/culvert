module

public import Culvert
public import Std.Http.Transport

public section

instance {α : Type} : Std.Http.Transport (Culvert.Stream α) where
  recv := Culvert.Stream.recv?
  sendAll := Culvert.Stream.sendAll
  recvSelector := Culvert.Stream.recvSelector
  close := Culvert.Stream.close
