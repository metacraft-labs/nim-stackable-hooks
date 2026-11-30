## The SIP-replacement check frees only memory its own allocator allocated.
##
## WHY. An injected shim may route every allocation of the code it is built
## from, this library's included, to a private heap: io-mon's macOS shim
## does, so that no hook allocates from libmalloc, whose zone locks a signal
## handler's interrupted thread may hold. Such a heap frees only its own
## blocks and stops the process on any other pointer. `expandFilename` frees
## the result of `realpath(path, NULL)`, which the C library allocated, so
## `isValidSipReplacement`, which the shim's exec hook calls, stopped every
## monitored exec that reached it (measured: SIGTRAP in the shim's heap, from
## `isValidSipReplacement` -> `expandFilename`, on macOS 26.5.1).
##
## WHAT IS GRADED. A small program, compiled with malloc, calloc, realloc and
## free renamed to a checking heap (`fixtures/foreign_free/checked_heap.c`),
## exactly as the shim renames them, calls `isValidSipReplacement` on a real
## executable reached through a symlink. It must exit 0 with the verdict
## `true`; a foreign free exits 86. A control frees libc's `realpath(NULL)`
## result through the same heap and must exit 86, so the check is live.
##
## Mocks: none; the checking heap stands in for the shim's private heap and
## enforces the same ownership rule. POSIX only (the check's canonical path
## comes from realpath(3) there); a no-op pass on Windows.

import std/[os, osproc, strutils, unittest]

const
  testsDir = currentSourcePath().parentDir()
  repoRoot = testsDir.parentDir()
  fixtureDir = testsDir / "fixtures" / "foreign_free"

proc build(source, outBin: string): tuple[output: string, exitCode: int] =
  let nim = findExe("nim")
  doAssert nim.len > 0, "nim is not on PATH"
  execCmdEx(quoteShellCommand([nim, "c", "--hints:off", "--warnings:off",
    "-d:useMalloc", "--path:" & (repoRoot / "src"),
    "--nimcache:" & (outBin & "-cache"),
    "--passC:-Dmalloc=checked_malloc -Dcalloc=checked_calloc " &
      "-Drealloc=checked_realloc -Dfree=checked_free",
    "-o:" & outBin, source]))

suite "the SIP-replacement check frees only its own memory":
  when defined(posix):
    let work = repoRoot / "build" / ("foreign-free-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    test "isValidSipReplacement through a symlink frees nothing libc allocated":
      let tool = work / "tool"
      writeFile(tool, "#!/bin/sh\nexit 0\n")
      setFilePermissions(tool, {fpUserRead, fpUserWrite, fpUserExec})
      createSymlink(tool, work / "tool-link")
      let bin = work / "sip_check"
      let built = build(fixtureDir / "sip_check.nim", bin)
      checkpoint(built.output)
      require built.exitCode == 0
      let run = execCmdEx(quoteShellCommand([bin, work]))
      checkpoint(run.output)
      check run.exitCode == 0
      check "verdict true" in run.output

    test "control: freeing libc's realpath(NULL) result is caught":
      let src = work / "control.nim"
      writeFile(src, """
{.compile: """ & "\"" & (fixtureDir / "checked_heap.c") & "\"" & """.}
proc realpath(p, r: cstring): cstring {.importc, header: "<stdlib.h>".}
proc c_free(p: pointer) {.importc: "free", header: "<stdlib.h>".}
c_free(realpath("/", nil))
echo "not caught"
""")
      let bin = work / "control"
      let built = build(src, bin)
      checkpoint(built.output)
      require built.exitCode == 0
      let run = execCmdEx(quoteShellCommand([bin]))
      checkpoint(run.output)
      check run.exitCode == 86
  else:
    test "POSIX only (no-op here)":
      check true
