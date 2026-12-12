## The hook-depth guard and the patch bookkeeping accept calls only from
## their own image.
##
## WHY. `stackable_linux_preload_enter_hook` raises the calling thread's hook
## depth, and the raw-syscall helpers reset or record the patch registry,
## restore patched code and install or remove the trap handler. They are
## code in every process the consumer's image is loaded into, so they check
## that their caller lies in that image's own executable segments; a call
## from anywhere else does nothing, and the consumer is told through
## `stackable_linux_on_foreign_call` if it defines one.
##
## HOW. A consumer library is built (`nim c --app:lib`) on the two modules.
## It defines `stackable_linux_on_foreign_call` (a counter) and exports
## small wrappers that call the helpers from inside the library. This test,
## a different image, calls the helpers directly through the library's
## handle:
##   * a foreign `stackable_linux_preload_enter_hook` leaves the depth at 0,
##     and the consumer is told once; the library's own wrapper raises it;
##   * (x86-64 and 32-bit ARM) a foreign
##     `stackable_linux_patch_registry_record` records nothing and returns -1;
##     the library's own wrapper records the address.
##
## Mocks: none. A real shared library and real calls.

when not defined(linux):
  {.error: "test_linux_foreign_caller_refused is Linux-only".}

import std/[dynlib, os, osproc, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir()

const librarySource = """
import stackable_hooks/platform/linux_preload
when defined(amd64) or defined(arm):
  import stackable_hooks/platform/linux_raw_syscalls

var foreignCalls {.exportc: "consumer_foreign_calls".}: cint = 0

proc stackable_linux_on_foreign_call() {.exportc, cdecl.} =
  inc foreignCalls

proc consumer_foreign_count(): cint {.exportc, dynlib, cdecl.} =
  foreignCalls

proc consumer_depth(): cint {.exportc, dynlib, cdecl.} =
  currentPreloadHookDepth()

proc consumer_enter() {.exportc, dynlib, cdecl.} =
  enterPreloadHook()

proc consumer_exit() {.exportc, dynlib, cdecl.} =
  exitPreloadHook()

when defined(amd64) or defined(arm):
  proc stackableRecord(address: culong): cint
    {.importc: "stackable_linux_patch_registry_record", cdecl.}
  proc stackableContains(address: culong): cint
    {.importc: "stackable_linux_patch_registry_contains", cdecl.}

  proc consumer_record(address: culong): cint {.exportc, dynlib, cdecl.} =
    stackableRecord(address)

  proc consumer_contains(address: culong): cint {.exportc, dynlib, cdecl.} =
    stackableContains(address)
"""

type
  VoidFn = proc () {.cdecl, gcsafe.}
  IntFn = proc (): cint {.cdecl, gcsafe.}
  RecordFn = proc (address: culong): cint {.cdecl, gcsafe.}

suite "Linux helpers refuse callers outside their image":
  let work = createTempDir("stackable-foreign-caller-", "")
  let source = work / "consumer.nim"
  let library = work / "libconsumer.so"
  writeFile(source, librarySource)
  let built = execCmdEx(quoteShellCommand([getCurrentCompilerExe(), "c",
    "--hints:off", "--warnings:off", "--app:lib", "--threads:on",
    "--path:" & (repoRoot / "src"), "--nimcache:" & (work / "cache"),
    "--out:" & library, source]))
  doAssert built.exitCode == 0, built.output
  let handle = loadLib(library)
  doAssert handle != nil, "cannot load " & library

  proc sym[T](name: string): T =
    let p = handle.symAddr(cstring(name))
    doAssert p != nil, name & " not found"
    cast[T](p)

  let depth = sym[IntFn]("consumer_depth")
  let foreignCount = sym[IntFn]("consumer_foreign_count")

  test "a foreign enter_hook leaves the depth alone and is reported":
    let enterHook = sym[VoidFn]("stackable_linux_preload_enter_hook")
    check depth() == 0
    enterHook()
    check depth() == 0
    check foreignCount() == 1

  test "control: the image's own call raises the depth":
    sym[VoidFn]("consumer_enter")()
    check depth() == 1
    sym[VoidFn]("consumer_exit")()
    check depth() == 0

  when defined(amd64) or defined(arm):
    test "a foreign registry record records nothing":
      let before = foreignCount()
      let record = sym[RecordFn]("stackable_linux_patch_registry_record")
      check record(0x1234'u) == -1
      check sym[RecordFn]("consumer_contains")(0x1234'u) == 0
      check foreignCount() == before + 1

    test "control: the image's own record is kept":
      check sym[RecordFn]("consumer_record")(0x5678'u) == 0
      check sym[RecordFn]("consumer_contains")(0x5678'u) == 1

  unloadLib(handle)
  removeDir(work)
