#!/usr/bin/env python3
"""Check native linking and #eval from a separate Lake package."""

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
        )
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
    pure ((toString err).contains "certificate identity" && (← closed.get))
  unless verified do
    throw (IO.userError "expected native certificate identity rejection and transport cleanup")

#eval main
""")
        env = os.environ.copy()
        env.pop("LEAN_PATH", None)
        # Build the shim as a consumer would, even when called from a strict build.
        env.pop("TLS_STREAM_WERROR", None)
        subprocess.run(["lake", "build", "smoke"], check=True, cwd=directory, env=env)
        subprocess.run(["lake", "exe", "smoke"], check=True, cwd=directory, env=env)
    print("passed downstream elaboration and executable", flush=True)


if __name__ == "__main__":
    main()
