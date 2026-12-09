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
  buildO (pkg.buildDir / "native" / "tls_shim.o") sources
    #["-I", includeDir.toString] (flags ++ #["-std=c11", "-fPIC", "-Wall", "-Wextra", "-Werror"])

target tlsNative pkg : Dynlib := do
  let obj ← tlsShim.fetch
  let flags ← opensslFlags "--libs" "TLS_STREAM_OPENSSL_LIBS"
  let name := "tls_stream_shim"
  buildLeanSharedLib name (pkg.sharedLibDir / nameToSharedLib name) #[obj] #[] #[] flags

@[default_target]
lean_lib TLS where
  globs := #[.submodules `TLS, .one `TLS]
  precompileModules := true
  moreLinkLibs := #[tlsNative]

lean_exe «tls-tests» where
  root := `Tests.Main
