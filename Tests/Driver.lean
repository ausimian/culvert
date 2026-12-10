/-!
The `lake test` driver. Lake builds this executable and the targets it
`needs` with the caller's build options, such as `--no-build`, then runs it
in the workspace's environment with the arguments after `lake test --`.
-/

/-- Run `cmd` in `dir` and return its exit code. -/
private def run (dir : System.FilePath) (cmd : String) (args : Array String) : IO UInt32 := do
  let child ← IO.Process.spawn { cmd, args, cwd := dir }
  child.wait

/--
Run the loopback suite and the engine test against the binaries beside this
one, then check the library from a separate downstream package. `args` select
loopback cases by name, as in `Tests/peer.py`. Stop at the first failing step
and return its exit code.
-/
def main (args : List String) : IO UInt32 := do
  -- Lake puts the test binaries in the package's `.lake/build/bin`.
  let bin := (← IO.appPath).parent.getD "."
  let root := bin / ".." / ".." / ".."
  unless ← (root / "Tests" / "peer.py").pathExists do
    throw <| IO.userError s!"expected the culvert package three levels above {bin}"
  let root ← IO.FS.realPath root
  let steps : Array (String × Array String) := #[
    ("python3", #["Tests/peer.py", "--engine", (bin / "culvert-engine-test").toString,
      (bin / "culvert-tests").toString] ++ args.toArray),
    ("python3", #["Tests/downstream.py"])]
  for (cmd, args) in steps do
    let code ← run root cmd args
    if code != 0 then return code
  return 0
