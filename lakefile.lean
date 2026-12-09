import Lake
open Lake DSL

package «tls-stream» where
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
  path := "native" / "tls_shim.c"

input_file shimHeader where
  path := "native" / "tls_shim.h"

target tlsShim pkg : System.FilePath := do
  let source ← shimSource.fetch
  let header ← shimHeader.fetch
  let flags ← opensslFlags "--cflags" "TLS_STREAM_OPENSSL_CFLAGS"
  let includeDir ← getLeanIncludeDir
  let sources := source.zipWith (fun c _ => c) header
  -- Dependents compile the shim too, so a new compiler warning must not fail their builds.
  let werror := if (← IO.getEnv "TLS_STREAM_WERROR") == some "1" then #["-Werror"] else #[]
  buildO (pkg.buildDir / "native" / "tls_shim.o") sources
    #["-I", includeDir.toString] (flags ++ #["-std=c11", "-fPIC", "-Wall", "-Wextra"] ++ werror)

private def opensslLinkFlags : IO (Array String) := do
  unless System.Platform.isLinux do
    return ← opensslFlags "--libs" "TLS_STREAM_OPENSSL_LIBS"
  let flags ← match ← IO.getEnv "TLS_STREAM_OPENSSL_LIBS" with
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
    throw (IO.userError "TLS_STREAM_OPENSSL_LIBS must specify libssl.a and libcrypto.a on Linux")
  return flags.push "-Wl,--exclude-libs,ALL"

target tlsNative pkg : Dynlib := do
  let mut obj ← tlsShim.fetch
  let flags ← opensslLinkFlags
  -- Lean's runtime also exports crypto symbols. On ELF, the OpenSSL archives
  -- above supply local definitions so the loader cannot mix implementations.
  if System.Platform.isLinux then
    for flag in flags do
      if flag.endsWith "/libssl.a" || flag.endsWith "/libcrypto.a" then
        let archive ← inputFile ⟨flag⟩ false
        obj := obj.zipWith (fun path _ => path) archive
  let name := "tls_stream_shim"
  let library := pkg.sharedLibDir / nameToSharedLib name
  if System.Platform.isLinux then
    buildSharedLib name library #[obj] #[] #[] flags (linker := "cc")
  else
    buildLeanSharedLib name library #[obj] #[] #[] flags

@[default_target]
lean_lib TLS where
  globs := #[.submodules `TLS, .one `TLS]
  precompileModules := true
  moreLinkLibs := #[tlsNative]

lean_exe «tls-tests» where
  root := `Tests.Main
