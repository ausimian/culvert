import Lake
open Lake DSL

package culvert where
  version := v!"0.1.0"

private def pkgConfigArgs (output : String) : Array String := Id.run do
  let mut args := #[]
  let mut current := ""
  let mut escaped := false
  for c in output.toList do
    if escaped then
      current := current.push c
      escaped := false
    else if c == '\\' then
      escaped := true
    else if c.isWhitespace then
      if !current.isEmpty then
        args := args.push current
        current := ""
    else
      current := current.push c
  if !current.isEmpty then args := args.push current
  return args

private def opensslFlags (kind override : String) : IO (Array String) := do
  if let some flags ← IO.getEnv override then
    return (flags.splitOn "\n").toArray.filter (!·.isEmpty)
  let flags ← IO.Process.run { cmd := "pkg-config", args := #[kind, "openssl >= 3.5"] }
  return pkgConfigArgs flags

input_file shimSource where
  path := "native" / "culvert_shim.c"

input_file engineSource where
  path := "Tests" / "engine.c"

-- Dependents compile the shim too, so a new compiler warning must not fail their builds.
private def warningFlags : IO (Array String) := do
  let werror := if (← IO.getEnv "CULVERT_WERROR") == some "1" then #["-Werror"] else #[]
  return #["-std=c11", "-Wall", "-Wextra"] ++ werror

/--
Trace the contents of every file the preprocessor reads for `source`, as
listed by `cc -M` with the compile arguments. The headers an object depends
on can change in place without changing its flags, for example when OpenSSL
is upgraded. Plain `-M` lists system headers too; `-MM` would miss an OpenSSL
installed under `/usr/include`.
-/
private def includedFilesTrace (source : System.FilePath) (args : Array String) :
    IO BuildTrace := do
  -- A private depfile, since the scan runs even when the object is current.
  let rules ← IO.FS.withTempFile fun _ depFile => do
    -- The scan's options come last, so they win over any in `args`.
    let out ← IO.Process.output {
      cmd := "cc", args := #[source.toString] ++ args ++ #["-M", "-MF", depFile.toString]
    }
    unless out.exitCode == 0 do
      throw <| IO.userError s!"`cc -M` exited with code {out.exitCode}:\n{out.stderr.trimAscii}"
    IO.FS.readFile depFile
  -- The first rule is `targets: files`, with backslash-newline continuations
  -- and spaces in paths escaped with a backslash. `-MP` adds an empty rule
  -- for each header after it.
  let lines := ((rules.replace "\\\r\n" " ").replace "\\\n" " ").splitOn "\n"
  let some files := lines.findSome? fun line =>
      let words := pkgConfigArgs line
      (words.findIdx? (·.endsWith ":")).map fun i => words.extract (i + 1) words.size
    | throw <| IO.userError s!"unexpected dependency rules:\n{rules}"
  let mut trace := BuildTrace.nil "included files"
  for file in files do
    trace := trace.mix (← BuildTrace.compute (System.FilePath.mk (file.replace "$$" "$")))
  return trace

/--
Trace the files `source` includes, as `includedFilesTrace` does. If the scan
fails for any reason, such as Apple Clang rejecting `-M` with several `-arch`
flags, warn and return a random trace instead. It never matches the trace
saved by an earlier build, so the object is recompiled every time rather than
reused with headers that may have changed. That compile runs with the real
flags, so errors from the headers, such as the shim's OpenSSL version check,
still fail the build.
-/
private def headerTrace (oFile source : System.FilePath) (args : Array String) :
    JobM BuildTrace := do
  -- Plain `IO`: Lake fails a job that logs an error, even if it is caught.
  match ← (includedFilesTrace source args).toBaseIO with
  | .ok trace => return trace
  | .error e =>
    logWarning s!"header tracking is disabled for {oFile}, so it is recompiled on every \
      build; could not list the headers of {source}: {e}"
    -- The modification time is far in the future so that `--old`, which falls
    -- back to comparing times when the hash misses, rebuilds the object too.
    return {
      caption := "header scan failed"
      hash := Hash.ofByteArray (← IO.getRandomBytes 8)
      mtime := { sec := 1 <<< 62, nsec := 0 }
    }

/-- Compile a C source that includes the shim header against OpenSSL and Lean. -/
private def buildShimO (oFile : System.FilePath) (source : Job System.FilePath)
    (flags : Array String) : FetchM (Job System.FilePath) := do
  let cflags ← opensslFlags "--cflags" "CULVERT_OPENSSL_CFLAGS"
  let includeDir ← getLeanIncludeDir
  let weakArgs := #["-I", includeDir.toString]
  let traceArgs := cflags ++ (← warningFlags) ++ flags
  let source ← source.mapM fun file => do
    addTrace (← headerTrace oFile file (weakArgs ++ traceArgs))
    return file
  -- The Lean include directory is a weak argument, so trace the toolchain instead.
  buildO oFile source weakArgs traceArgs (extraDepTrace := getLeanTrace)

target culvertShim pkg : System.FilePath := do
  -- Lake gives `buildO` targets no optimisation flags, so take them from the build type, as Lake
  -- does for the C it generates from Lean: `-O3 -DNDEBUG` in the default `release`. Not for the
  -- engine test, whose `assert`s must run.
  buildShimO (pkg.buildDir / "native" / "culvert_shim.o") (← shimSource.fetch)
    (pkg.buildType.leancArgs.push "-fPIC")

private def opensslLinkFlags : IO (Array String) := do
  unless System.Platform.isLinux do
    return ← opensslFlags "--libs" "CULVERT_OPENSSL_LIBS"
  let flags ← match ← IO.getEnv "CULVERT_OPENSSL_LIBS" with
    | some flags => pure ((flags.splitOn "\n").toArray.filter (!·.isEmpty))
    | none =>
      let dir ← IO.Process.run {
        cmd := "pkg-config", args := #["--variable=libdir", "openssl >= 3.5"]
      }
      let flags ← IO.Process.run {
        cmd := "pkg-config", args := #["--libs", "--static", "openssl >= 3.5"]
      }
      let dir := System.FilePath.mk dir.trimAscii.toString
      pure ((pkgConfigArgs flags).map fun arg =>
        match arg with
        | "-lssl" => (dir / "libssl.a").toString
        | "-lcrypto" => (dir / "libcrypto.a").toString
        | other => other)
  unless flags.any (·.endsWith "/libssl.a") && flags.any (·.endsWith "/libcrypto.a") do
    throw (IO.userError "CULVERT_OPENSSL_LIBS must specify libssl.a and libcrypto.a on Linux")
  return flags.push "-Wl,--exclude-libs,ALL"

/-- On Linux, make `job` depend on the static OpenSSL archives in the link flags. -/
private def traceOpensslArchives (job : Job α) (flags : Array String) : FetchM (Job α) := do
  let mut job := job
  unless System.Platform.isLinux do
    return job
  for flag in flags do
    if flag.endsWith "/libssl.a" || flag.endsWith "/libcrypto.a" then
      let archive ← inputFile ⟨flag⟩ false
      job := job.zipWith (fun value _ => value) archive
  return job

target culvertNative pkg : Dynlib := do
  let flags ← opensslLinkFlags
  -- Lean's runtime also exports crypto symbols. On ELF, the OpenSSL archives
  -- above supply local definitions so the loader cannot mix implementations.
  let obj ← traceOpensslArchives (← culvertShim.fetch) flags
  let name := "culvert_shim"
  let library := pkg.sharedLibDir / nameToSharedLib name
  if System.Platform.isLinux then
    -- The soname is the shim's absolute path. A dependent's executable records
    -- it as `DT_NEEDED`, so it loads the shim from there without
    -- `LD_LIBRARY_PATH`, as on macOS. The path is a traced argument, so a shim
    -- built or cached for another location is relinked rather than reused.
    -- `-Xlinker` passes the path intact even if it contains a comma.
    let soname ← if library.isAbsolute then pure library else (· / library) <$> IO.currentDir
    buildSharedLib name library #[obj] #[] #[]
      (flags ++ #["-Xlinker", "-soname", "-Xlinker", soname.toString]) (linker := "cc")
  else if System.Platform.isOSX then
    -- No Lean libraries: the executable or `lean` process that loads the shim
    -- provides the runtime, and the shim's references to it bind there. A
    -- recorded Lean library would only load under `lake exe` or `lake env`.
    buildSharedLib name library #[obj] #[] #[]
      (flags.push "-Wl,-undefined,dynamic_lookup") (linker := "cc")
  else
    buildLeanSharedLib name library #[obj] #[] #[] flags

@[default_target]
lean_lib Culvert where
  globs := #[.andSubmodules `Culvert]
  leanOptions := #[⟨`linter.missingDocs, true⟩, ⟨`autoImplicit, false⟩]
  precompileModules := true
  moreLinkLibs := #[culvertNative]

/--
The `lake lint` driver. It runs Lake's builtin linters over every module the
`Culvert` library's globs select. Naming each module matters: `lake lint` reports
only the modules a named module reaches through public imports, so a module
that no other module imports would otherwise go unchecked. Arguments after
`lake lint --` are passed to the builtin lint as options, such as
`--linters=-linter.unusedVariables`.
-/
@[lint_driver]
script lint (args) do
  let some pkg ← findPackageByName? `culvert
    | error "lint: cannot find the culvert package"
  let some lib := pkg.findLeanLib? `Culvert
    | error "lint: cannot find the Culvert library"
  let mods := (← lib.getModuleArray).map (·.name.toString) |>.qsort (· < ·)
  -- With no modules, `lake lint` would fall back to the default target roots.
  if mods.isEmpty then
    error "lint: the Culvert library's globs select no modules"
  -- On stderr, so that `--code-quality` output on stdout stays JSON.
  IO.eprintln s!"Linting {mods.size} modules: {", ".intercalate mods.toList}"
  -- `--builtin-only` skips this driver, so the child does not run it again.
  let child ← IO.Process.spawn {
    cmd := (← getLake).toString
    args := #["lint", "--builtin-only"] ++ mods ++ args.toArray
    cwd := pkg.dir
  }
  child.wait

lean_exe «culvert-tests» where
  root := `Tests.Main

/--
The in-memory engine test: `Tests/engine.c` linked against its own build of
the shim, with trust-store loads redirected to counters. Set
`CULVERT_TEST_SANITIZE=1` when building to enable ASan and UBSan.
-/
target engineTest pkg : System.FilePath := do
  let sanitize := if (← IO.getEnv "CULVERT_TEST_SANITIZE").any (!·.isEmpty)
    then #["-g", "-fsanitize=address,undefined"] else #[]
  let shim ← buildShimO (pkg.buildDir / "native" / "engine-shim.o") (← shimSource.fetch)
    (#["-pthread",
       "-DSSL_CTX_load_verify_locations=count_pem_load",
       "-DSSL_CTX_set_default_verify_paths=count_system_load"] ++ sanitize)
  let main ← buildShimO (pkg.buildDir / "native" / "engine.o") (← engineSource.fetch)
    (#["-pthread"] ++ sanitize)
  let flags ← opensslLinkFlags
  let objs ← traceOpensslArchives (main.zipWith (·, ·) shim) flags
  let leanLib ← getLeanLibDir
  let exe := pkg.binDir / "culvert-engine-test"
  let traceArgs := #["-pthread"] ++ sanitize ++ flags
  objs.mapM fun (main, shim) => do
    addLeanTrace
    addPlatformTrace
    addPureTrace traceArgs "traceArgs"
    let art ← buildArtifactUnlessUpToDate exe (ext := System.FilePath.exeExtension)
        (exe := true) (restore := true) do
      compileExe exe (#[main.toString, shim.toString] ++ traceArgs ++
        #[s!"-L{leanLib}", s!"-Wl,-rpath,{leanLib}", "-lleanshared"])
    return art.path

/--
The test driver, `Tests/Driver.lean`. Lake builds it and the targets in
`needs` with the options given to `lake test`, such as `--no-build`. It then
runs the loopback suite and the engine test, and checks the library from a
separate downstream package. Arguments after `lake test --` select loopback
cases by name, as in `Tests/peer.py`.
-/
@[test_driver]
lean_exe «culvert-test-driver» where
  root := `Tests.Driver
  needs := #[Culvert, «culvert-tests», engineTest]
