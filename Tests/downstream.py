#!/usr/bin/env python3
"""Check native linking, #eval and API visibility from a separate Lake package."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="tls-stream-downstream-") as temp:
        directory = Path(temp)
        shutil.copyfile(root / "lean-toolchain", directory / "lean-toolchain")
        (directory / "lakefile.lean").write_text(
            "import Lake\nopen Lake DSL\npackage smoke\n"
            f"require «tls-stream» from {json.dumps(str(root), ensure_ascii=False)}\n"
            "lean_exe smoke where\n  root := `Main\n"
            "lean_lib Hidden where\n  roots := #[`Hidden, `HiddenModule]\n"
        )
        # `TLS.Internal` is private to the library. Neither a plain file nor a module can
        # reach it, even by importing an internal module directly.
        (directory / "Hidden.lean").write_text("""import TLS.Http
import TLS.Internal.Driver

example := @TLS.Stream.upgrade

/-- error: Unknown identifier `TLS.Internal.Session.openSession` -/
#guard_msgs in
#check TLS.Internal.Session.openSession

/-- error: Unknown identifier `TLS.Internal.fork` -/
#guard_msgs in
#check TLS.Internal.fork
""")
        (directory / "HiddenModule.lean").write_text("""module

import TLS
import TLS.Internal.Engine

example := @TLS.Stream.upgrade

/-- error: Unknown identifier `TLS.Internal.Engine.dispose` -/
#guard_msgs in
#check TLS.Internal.Engine.dispose

/-- error: Unknown identifier `TLS.Internal.OpenSSL.handshake` -/
#guard_msgs in
#check TLS.Internal.OpenSSL.handshake
""")
        (directory / "Main.lean").write_text("""import TLS.Http
open Std.Async

instance : TLS.Transport (IO.Ref Bool) where
  recv? := fun _ _ => pure none
  sendAll := fun _ _ => pure ()
  shutdown := fun _ => pure ()
  close := fun closed => closed.set true

def main : IO Unit := do
  let closed ← IO.mkRef false
  let verified ← try
    let socket ← (TLS.Stream.upgrade closed { peer := .ip "invalid IP" }).block
    socket.close
    pure false
  catch err =>
    match TLS.Error.ofIOError? err with
    | some (.invalidArgument _) => closed.get
    | _ => pure false
  unless verified do
    throw (IO.userError "expected native certificate identity rejection and transport cleanup")
  let missing ← try
    let socket ← (TLS.Stream.upgrade closed
      { peer := .dns "localhost", trust := .pemFile "/nonexistent/tls-stream-ca.pem" }).block
    socket.close
    pure false
  catch err =>
    pure (TLS.Error.ofIOError? err matches some (.trustStore _))
  unless missing do
    throw (IO.userError "expected a trust store error for a missing CA file")

#eval main
""")
        env = os.environ.copy()
        env.pop("LEAN_PATH", None)
        # Build the shim as a consumer would, even when called from a strict build.
        env.pop("TLS_STREAM_WERROR", None)
        subprocess.run(["lake", "build", "smoke", "Hidden"], check=True, cwd=directory, env=env)
        subprocess.run(["lake", "exe", "smoke"], check=True, cwd=directory, env=env)
    print("passed downstream elaboration, executable and hidden internals", flush=True)


if __name__ == "__main__":
    main()
