## The POSIX propagation helpers in `stackable_hooks/propagation` that the
## smoke test only checks for presence:
##
## * `injectionEnvVar` / `buildInjectionEnv` prepend the library to the
##   platform's injection variable and keep what the user already had;
## * `isSipProtected`, `rewriteSipPath` and `unrewriteSipPath` over every
##   protected prefix, a sandbox root with a trailing separator and a
##   Windows-style sandbox root (the path style of the root is preserved);
## * `sandboxToolsDir`, `prepareSandboxCopy` and an explicit `sandboxDir`
##   argument to `resolveSipReplacement`;
## * the per-library registry: nil nodes are ignored, an enabled node
##   without a path is not propagated, and `buildInjectionEnvFromRegistry`
##   lists enabled libraries newest first, followed by the existing value.

import std/[os, unittest]

import stackable_hooks/propagation

const expectedVar =
  when defined(macosx): "DYLD_INSERT_LIBRARIES"
  else: "LD_PRELOAD"

template withEnv(name, value: string; body: untyped) =
  ## Run `body` with `name` set to `value` (unset when `value` is empty),
  ## then restore the variable.
  let saved = getEnv(name)
  let wasSet = existsEnv(name)
  if value.len > 0: putEnv(name, value) else: delEnv(name)
  try:
    body
  finally:
    if wasSet: putEnv(name, saved) else: delEnv(name)

suite "injection environment variable":
  test "injectionEnvVar names the platform's injection variable":
    check injectionEnvVar() == expectedVar

  test "buildInjectionEnv is the library alone when the variable is unset":
    withEnv(expectedVar, ""):
      check buildInjectionEnv("/opt/shim/libshim.so") == "/opt/shim/libshim.so"

  test "buildInjectionEnv prepends the library to an existing value":
    withEnv(expectedVar, "/usr/lib/libuser.so"):
      check buildInjectionEnv("/opt/shim/libshim.so") ==
        "/opt/shim/libshim.so:/usr/lib/libuser.so"

suite "SIP path helpers":
  test "every protected prefix is recognised, and only on a whole component":
    for path in ["/bin/sh", "/sbin/ping", "/usr/bin/env", "/usr/sbin/sshd"]:
      checkpoint(path)
      check isSipProtected(path)
    for path in ["/binaries/tool", "/sbinx/tool", "/usr/local/bin/python3",
                 "/usr/binx/tool", "bin/sh", "/opt/bin/sh", ""]:
      checkpoint(path)
      check not isSipProtected(path)

  test "rewriteSipPath mirrors each protected prefix under the sandbox":
    const sandbox = "/opt/ct/sandbox-tools"
    check rewriteSipPath("/sbin/ping", sandbox) == sandbox & "/sbin/ping"
    check rewriteSipPath("/usr/bin/env", sandbox) == sandbox & "/usr/bin/env"
    check rewriteSipPath("/usr/sbin/sshd", sandbox) == sandbox & "/usr/sbin/sshd"

  test "rewriteSipPath leaves a path outside SIP unchanged":
    check rewriteSipPath("/usr/local/bin/python3", "/opt/ct/sandbox-tools") ==
      "/usr/local/bin/python3"

  test "rewriteSipPath does not double a trailing separator on the root":
    check rewriteSipPath("/bin/sh", "/opt/ct/sandbox-tools/") ==
      "/opt/ct/sandbox-tools/bin/sh"

  test "rewriteSipPath keeps a Windows-style sandbox root's separators":
    check rewriteSipPath("/usr/bin/env", r"C:\ct\sandbox") ==
      r"C:\ct\sandbox\usr\bin\env"
    check rewriteSipPath("/bin/sh", r"C:\ct\sandbox\") == r"C:\ct\sandbox\bin\sh"

  test "unrewriteSipPath inverts a Windows-style sandbox path":
    check unrewriteSipPath(r"C:\ct\sandbox\usr\bin\env", r"C:\ct\sandbox") ==
      "/usr/bin/env"
    check unrewriteSipPath(r"C:\ct\sandbox\bin\sh", r"C:\ct\sandbox\") ==
      "/bin/sh"
    check unrewriteSipPath(r"C:\ct\sandbox\tmp\scratch", r"C:\ct\sandbox") ==
      r"C:\ct\sandbox\tmp\scratch"

  test "rewriteSipPath and unrewriteSipPath round-trip every prefix":
    for path in ["/bin/sh", "/sbin/ping", "/usr/bin/env", "/usr/sbin/sshd"]:
      for root in ["/opt/sb", "/opt/sb/", r"D:\sb", r"D:\sb\"]:
        checkpoint(path & " under " & root)
        check unrewriteSipPath(rewriteSipPath(path, root), root) == path

suite "sandbox tools directory":
  test "sandboxToolsDir honours CT_SANDBOX_TOOLS_DIR":
    withEnv("CT_SANDBOX_TOOLS_DIR", "/srv/ct-tools"):
      check sandboxToolsDir() == "/srv/ct-tools"

  test "sandboxToolsDir defaults to ct-mcr-sandbox-tools in the temp dir":
    withEnv("CT_SANDBOX_TOOLS_DIR", ""):
      check sandboxToolsDir() == getTempDir() / "ct-mcr-sandbox-tools"

  when defined(posix):
    let work = getTempDir() / ("hooks-env-helpers-" & $getCurrentProcessId())

    test "prepareSandboxCopy copies a protected binary as an executable":
      removeDir(work)
      defer: removeDir(work)
      let copy = prepareSandboxCopy("/bin/sh", work / "sandbox")
      check copy == work / "sandbox" / "bin" / "sh"
      check fileExists(copy)
      check not symlinkExists(copy)
      check getFileSize(copy) == getFileSize("/bin/sh")
      let perms = getFilePermissions(copy)
      check {fpUserExec, fpGroupExec, fpOthersExec} <= perms

    test "prepareSandboxCopy returns an unprotected path untouched":
      removeDir(work)
      createDir(work)
      defer: removeDir(work)
      let tool = work / "tool"
      writeFile(tool, "#!/bin/sh\nexit 0\n")
      setFilePermissions(tool, {fpUserRead, fpUserWrite})
      check prepareSandboxCopy(tool, work / "sandbox") == tool
      check readFile(tool) == "#!/bin/sh\nexit 0\n"
      check getFilePermissions(tool) == {fpUserRead, fpUserWrite}
      check not dirExists(work / "sandbox")

    test "resolveSipReplacement prefers an explicit sandboxDir":
      removeDir(work)
      createDir(work / "explicit" / "bin")
      createDir(work / "env" / "bin")
      defer: removeDir(work)
      for root in ["explicit", "env"]:
        let tool = work / root / "bin" / "sh"
        writeFile(tool, "#!/bin/sh\nexit 0\n")
        setFilePermissions(tool, {fpUserRead, fpUserWrite, fpUserExec})
      withEnv("CT_SANDBOX_TOOLS_DIR", work / "env"):
        withEnv("STACKABLE_HOOKS_TOOLS_DIR", ""):
          check resolveSipReplacement("/bin/sh", work / "explicit") ==
            work / "explicit" / "bin" / "sh"
          check resolveSipReplacement("/bin/sh") == work / "env" / "bin" / "sh"

suite "propagation registry edges":
  test "nil nodes are ignored by every registry entry point":
    registerPropagationNode(nil)
    enableAutoPropagation(nil)
    disableAutoPropagation(nil)
    check not isAutoPropagationEnabled(nil)
    var count = 0
    for _ in propagationNodes(): inc count
    check count == 0

  test "the registry value is the existing value when nothing is enabled":
    withEnv(expectedVar, "/usr/lib/libuser.so"):
      check buildInjectionEnvFromRegistry() == "/usr/lib/libuser.so"
    withEnv(expectedVar, ""):
      check buildInjectionEnvFromRegistry() == ""

  test "an enabled node without a library path is not propagated":
    var pathless {.global.} = PropagationNode()
    registerPropagationNode(addr pathless)
    enableAutoPropagation(addr pathless)
    check isAutoPropagationEnabled(addr pathless)
    check enabledLibraryPaths().len == 0
    withEnv(expectedVar, ""):
      check buildInjectionEnvFromRegistry() == ""
    disableAutoPropagation(addr pathless)

  test "enabled libraries are listed newest first, then the existing value":
    var older {.global.} = PropagationNode(libraryPath: "/opt/a/liba.so")
    var newer {.global.} = PropagationNode(libraryPath: "/opt/b/libb.so")
    var off {.global.} = PropagationNode(libraryPath: "/opt/c/libc.so")
    registerPropagationNode(addr older)
    registerPropagationNode(addr off)
    registerPropagationNode(addr newer)
    enableAutoPropagation(addr older)
    enableAutoPropagation(addr newer)
    check enabledLibraryPaths() == @["/opt/b/libb.so", "/opt/a/liba.so"]
    withEnv(expectedVar, ""):
      check buildInjectionEnvFromRegistry() == "/opt/b/libb.so:/opt/a/liba.so"
    withEnv(expectedVar, "/usr/lib/libuser.so"):
      check buildInjectionEnvFromRegistry() ==
        "/opt/b/libb.so:/opt/a/liba.so:/usr/lib/libuser.so"
    disableAutoPropagation(addr newer)
    check enabledLibraryPaths() == @["/opt/a/liba.so"]
    withEnv(expectedVar, ""):
      check buildInjectionEnvFromRegistry() == "/opt/a/liba.so"
    disableAutoPropagation(addr older)
    check enabledLibraryPaths().len == 0
