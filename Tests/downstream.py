#!/usr/bin/env python3
"""Check native linking, #eval and API visibility from a separate Lake package.

The downstream package requires a copy of this package's sources, so that it
builds the library into its own directory, as a real dependent does, and never
touches this checkout's `.lake`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Never copied: Lake's build output and packages, and git's metadata.
SKIPPED = {".lake", ".git"}


def git_files(root):
    """List the files of the git checkout at `root`, or return `None`.

    Ignored files are skipped, but uncommitted edits and new untracked files
    are included. A checkout that merely contains `root` does not count: its
    ignore rules are not this package's.
    """
    def git(*args):
        return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True).stdout

    try:
        if Path(os.fsdecode(git("rev-parse", "--show-toplevel").strip())).resolve() != root:
            return None
        listed = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    except (OSError, subprocess.CalledProcessError):
        return None
    return [Path(os.fsdecode(name)) for name in listed.split(b"\0") if name]


def source_files(root):
    """List the package's files relative to `root`, as in the working tree.

    Uses git when `root` is a checkout. Otherwise, as for a source archive,
    takes every file outside `SKIPPED`.
    """
    files = git_files(root)
    if files is None:
        files = []
        for directory, subdirectories, names in os.walk(root):
            subdirectories[:] = [name for name in subdirectories if name not in SKIPPED]
            files += [(Path(directory) / name).relative_to(root) for name in names]
    # Tracked files deleted in the working tree are still listed.
    return [
        file for file in files
        if file.parts[0] not in SKIPPED and (root / file).is_file()
    ]


def copy_sources(root, destination):
    for file in source_files(root):
        (destination / file).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / file, destination / file)


def snapshot(directory):
    """Record the size and modification time of every file under `directory`."""
    files = {}
    for path in directory.rglob("*"):
        if path.is_file():
            stat = path.stat()
            files[path] = (stat.st_size, stat.st_mtime_ns)
    return files


def inside(path, directory):
    path = Path(path).resolve()
    return path == directory or directory in path.parents


def without(paths, directory):
    """Drop the entries of a search path that lie inside `directory`."""
    directory = directory.resolve()
    return os.pathsep.join(
        entry for entry in paths.split(os.pathsep)
        if entry and not inside(entry, directory)
    )


# The platform's shared library suffix, and the loader's search path variables.
if sys.platform == "darwin":
    SHARED = "dylib"
    LOADER_PATHS = ("DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH")
else:
    SHARED = "so"
    LOADER_PATHS = ("LD_LIBRARY_PATH",)

# Lean's shared libraries: `libleanshared` and its numbered parts, and the
# `_shared` libraries of the toolchain's packages, such as `libLake_shared`.
LEAN_LIBRARY = re.compile(
    r"lib(leanshared(_\d+)?|(Init|Std|Lean|Lake)_shared)\." + re.escape(SHARED)
)
SHIM = f"libculvert_shim.{SHARED}"


def lean_library(name):
    return LEAN_LIBRARY.fullmatch(name) is not None


def check_shim_dependencies(package):
    """Fail if the macOS shim loads any of Lean's shared libraries.

    The executable that loads the shim, or `lean` during elaboration, already
    provides the Lean runtime. A Lean library recorded here is found only
    through `@rpath` or the loader path, which `lake exe` sets up and a direct
    run does not.
    """
    shim = package / ".lake" / "build" / "lib" / SHIM
    if not shim.is_file():
        raise SystemExit(f"the downstream build did not produce {shim}")

    def otool(option):
        return subprocess.run(
            ["otool", option, shim], check=True, capture_output=True, text=True
        ).stdout.splitlines()[1:]

    # `-L` lists the library's own install name, as printed by `-D`, first.
    own = {line.strip() for line in otool("-D")}
    dependencies = [line.strip().split(" (compatibility")[0] for line in otool("-L")]
    # Other `@rpath` entries, such as a custom OpenSSL's, are left to the direct run.
    lean = [
        dependency for dependency in dependencies
        if dependency not in own and lean_library(Path(dependency).name)
    ]
    if lean:
        raise SystemExit(f"{shim} depends on Lean libraries: {', '.join(lean)}")


def run_directly(executable, directory, env):
    """Run `executable` without `lake exe` or Lean's libraries.

    Under `lake test`, the inherited search path includes the toolchain's
    libraries, so a shim that depends on them would still load. Other entries,
    such as a custom OpenSSL's, are kept.
    """
    env = env.copy()
    for name in LOADER_PATHS:
        if name in env:
            env[name] = os.pathsep.join(
                entry for entry in env[name].split(os.pathsep)
                if entry and not any(
                    lean_library(file.name) for file in Path(entry).glob(f"*.{SHARED}")
                )
            )
    subprocess.run([executable], check=True, cwd=directory, env=env)


def main():
    root = Path(__file__).resolve().parents[1]
    lake = root / ".lake"
    before = snapshot(lake)
    with tempfile.TemporaryDirectory(prefix="culvert-downstream-") as temp:
        package = Path(temp) / "culvert"
        copy_sources(root, package)
        directory = Path(temp) / "smoke"
        directory.mkdir()
        shutil.copyfile(root / "lean-toolchain", directory / "lean-toolchain")
        (directory / "lakefile.lean").write_text(
            "import Lake\nopen Lake DSL\npackage smoke\n"
            f"require culvert from {json.dumps(str(package), ensure_ascii=False)}\n"
            "lean_exe smoke where\n  root := `Main\n"
            "lean_lib Hidden where\n  roots := #[`Hidden, `HiddenModule]\n"
        )
        # `Culvert.Internal` is private to the library. Neither a plain file nor a module can
        # reach it, even by importing an internal module directly.
        (directory / "Hidden.lean").write_text("""import Culvert.Http
import Culvert.Internal.Driver

example := @Culvert.Stream.upgrade

/-- error: Unknown identifier `Culvert.Internal.Session.openSession` -/
#guard_msgs in
#check Culvert.Internal.Session.openSession

/-- error: Unknown identifier `Culvert.Internal.fork` -/
#guard_msgs in
#check Culvert.Internal.fork
""")
        (directory / "HiddenModule.lean").write_text("""module

import Culvert
import Culvert.Internal.Engine

example := @Culvert.Stream.upgrade

/-- error: Unknown identifier `Culvert.Internal.Engine.dispose` -/
#guard_msgs in
#check Culvert.Internal.Engine.dispose

/-- error: Unknown identifier `Culvert.Internal.OpenSSL.handshake` -/
#guard_msgs in
#check Culvert.Internal.OpenSSL.handshake
""")
        (directory / "Main.lean").write_text("""import Culvert.Http
open Std.Async

instance : Culvert.Transport (IO.Ref Bool) where
  recv? := fun _ _ => pure none
  sendAll := fun _ _ => pure ()
  shutdown := fun _ => pure ()
  close := fun closed => closed.set true

def main : IO Unit := do
  let closed ← IO.mkRef false
  let verified ← try
    let socket ← (Culvert.Stream.upgrade closed { server := .verify (.ip "invalid IP") }).block
    socket.close
    pure false
  catch err =>
    match Culvert.Error.ofIOError? err with
    | some (.invalidArgument _) => closed.get
    | _ => pure false
  unless verified do
    throw (IO.userError "expected native certificate identity rejection and transport cleanup")
  let missing ← try
    let socket ← (Culvert.Stream.upgrade closed
      { server := .verify (.dns "localhost") (.pemFile "/nonexistent/culvert-ca.pem") }).block
    socket.close
    pure false
  catch err =>
    pure (Culvert.Error.ofIOError? err matches some (.trustStore _))
  unless missing do
    throw (IO.userError "expected a trust store error for a missing CA file")

  -- The public API for lockdown-style sessions: pinning, a client credential and the
  -- handshake-only mode. A failed handshake-only call closes the transport.
  closed.set false
  let credential : Culvert.ClientCredential :=
    { certificate := "certificate".toUTF8, privateKey := "key".toUTF8 }
  let released ← try
    let _ ← (Culvert.handshakeOnly closed
      { server := .pinned "not a certificate".toUTF8, credential := some credential }).block
    pure false
  catch err =>
    match Culvert.Error.ofIOError? err with
    | some (.invalidArgument _) => closed.get
    | _ => pure false
  unless released do
    throw (IO.userError "expected handshakeOnly to reject the pin and close the transport")

#eval main
""")
        env = os.environ.copy()
        # Under `lake test`, these point at this checkout's build.
        env.pop("LEAN_PATH", None)
        env.pop("LEAN_SRC_PATH", None)
        for name in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            if name in env:
                env[name] = without(env[name], lake)
        # Use only the downstream workspace's own artifact cache, so that the
        # library, the shim and `#eval` are built afresh. Lake exports a shared
        # cache or this checkout's `.lake/cache`, and reads it by default.
        env["LAKE_CACHE_DIR"] = ""
        # Build the shim as a consumer would, even when called from a strict build.
        env.pop("CULVERT_WERROR", None)
        subprocess.run(["lake", "build", "smoke", "Hidden"], check=True, cwd=directory, env=env)
        if sys.platform == "darwin":
            check_shim_dependencies(package)
        if sys.platform == "darwin" or sys.platform.startswith("linux"):
            run_directly(directory / ".lake" / "build" / "bin" / "smoke", directory, env)
        else:
            subprocess.run(["lake", "exe", "smoke"], check=True, cwd=directory, env=env)
    if snapshot(lake) != before:
        raise SystemExit(f"the downstream build changed {lake}")
    print("passed downstream elaboration, executable and hidden internals", flush=True)


if __name__ == "__main__":
    main()
