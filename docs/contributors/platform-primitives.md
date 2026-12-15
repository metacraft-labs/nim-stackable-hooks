# Stackable Hooks — Platform-Specific Primitives

This document details the low-level, platform-specific primitives exposed by the library.

## Linux Preload Primitives

`stackable_hooks/platform/linux_preload` exposes the mechanics needed by traditional Linux `LD_PRELOAD` shims without taking over consumer policy:

- `resolveNextSymbol` performs `dlsym(RTLD_NEXT, name)` while suppressing nested preload hook dispatch on the current thread.
- `enterPreloadHook`, `exitPreloadHook`, `preloadHooksAllowed`, and `currentPreloadHookDepth` provide a small TLS reentrancy gate for exported preload wrapper functions.

Consumers still own the exported wrapper symbols, target symbol set, hook-body dispatch, event recording, and completeness policy.

## Linux Raw-Syscall Primitives

`stackable_hooks/platform/linux_raw_syscalls` exposes low-level Linux helpers for consumers that need to close direct syscall bypasses. The substrate is implemented for **x86-64** and **32-bit ARM EABI (armhf / `armv7l`)**; `linuxRawSyscallSupported()` reports `lrsOk` on both and `lrsUnsupportedArchitecture` elsewhere. The two share one C ABI and struct contract, so consumers (io-mon) bind the same `stackable_linux_*` symbols unchanged. The architecture differences are internal to the module:

- **Syscall-site trap.** x86-64 overwrites `0f 05` byte 0 with `INT3` and handles **SIGTRAP**. ARM has no one-byte software breakpoint, and `bkpt` does not deliver a catchable signal without a ptracer, so ARM overwrites the whole `svc #0` with an **undefined instruction** (`udf`, equal width — 4 bytes in ARM state, 2 in Thumb) and handles **SIGILL**. `installLinuxSigtrapHandler` installs the architecture's trap signal.
- **Body patch.** x86-64 writes a 14-byte `ff 25` absolute jump; ARM writes an 8-byte `ldr pc,[pc,#-4]` + target word (A32, interworking).
- **Site scanner.** x86-64 is instruction-boundary aware via a length decoder; ARM scans word-aligned for `svc #0` (`0xef000000`). Automatic discovery of inline _Thumb_-state syscalls is out of scope (not boundary-sound without a decoder), though the `svc`->UDF patch itself supports an explicit Thumb site.
- **Code ranges, not mappings.** The decoder stays in sync only over bytes that are instructions, and an executable `PT_LOAD` routinely holds read-only data as well: LLVM BOLT emits `.rodata`, `.eh_frame` and `.gcc_except_table` into its `R E` segment (the upstream Rust 1.94.0 `librustc_driver` has PIC jump-table entries such as `fa 0f 05 fe` there), and GNU ld's `-z noseparate-code` does the same. `stackable_hooks/platform/linux_image_code_ranges` therefore reads the mapped image's ELF section table from the file named by the mapping (header, program headers and section headers only, through `pread`; the `/proc/self/maps` inode is checked against `fstat`) and returns the runtime ranges of its `SHF_EXECINSTR` sections inside the mapping. A consumer scans those ranges and nothing else; when the table cannot be read (`licrOpenFailed`, `licrIdentityMismatch`, `licrNoSectionHeaders`, ...) it must report the image as unscanned rather than fall back to sweeping the whole mapping. `parseLinuxMapsLine` exposes the `offset`, `device` and `inode` columns this needs.

- **Patch writes are serialised.** Every writer that makes code writable to patch it (the syscall-site patch and restore, the body-patch install and restore, the vDSO overlay, on every architecture) runs its `mprotect` RWX / write / `mprotect` R-X sequence under one lock, defined in `stackable_hooks/platform/linux_patch_write_lock`. Without it, two threads patching two sites on one page interleave so that one returns the page to `R-X` before the other writes, and that write faults. The lock is a word taken with atomics and raw system calls only. It is held with every asynchronous signal blocked, so a handler that patches cannot interrupt a transaction on its own thread; the synchronous fault and trap signals stay unblocked, because the kernel kills a process that raises one while it is blocked. The word sits on a page marked `MADV_WIPEONFORK` (Linux 4.14+; see [madvise(2)](https://man7.org/linux/man-pages/man2/madvise.2.html)), so a fork child taken while another thread held the lock starts with it free, while a `CLONE_VM` child shares it. On an older kernel the word holds the holder's process id, and a process that finds a different id there takes the lock over. The lock belongs to one loaded copy of the library: a process in which two copies both patch is not serialised across them. `tests/test_linux_patch_page_concurrency.nim` drives eight threads on one page, a fork child of a contended lock, and a patching signal handler.

The x86_64-specific helpers below (atomic-window classification, the INT3 clone-continuation trampoline, the original-call trampoline builder) are x86-64 only; io-mon does not use them on ARM.

The low-level Linux x86_64 helpers:

- `rawSyscall6` for internal forwarding without calling libc wrappers. It returns the kernel result directly (failed syscalls are negative errno values). Its C ABI entry (`stackable_linux_raw_syscall6`, and `stackable_linux_static_raw_syscall6` at the same address) is hand-written assembly on x86-64 and ARM, as the AArch64 `stackable_linux_aarch64_raw_syscall6` is, because callers forward `clone`, `clone3` and `vfork` through it: a `CLONE_VM` child with a new stack resumes after the syscall instruction with the parent's frame registers, so nothing between that instruction and the return may touch memory. Keep it that way; a C body compiled at -O0 stores its result into the parent's stack.
- `resolveDefaultSymbol`, `openLibraryNoLoad`, `resolveSymbolInHandle`, and `resolveSymbolChain` for consumer-controlled symbol resolver chains.
- `installAbsoluteJumpPatchTransaction`, `installAbsoluteJumpPatch`, `installNamedAbsoluteJumpPatch`, and `restoreAbsoluteJumpPatch` for explicit wrapper/body-patch installation.
- `locateLinuxVdsoImage`, `parseLinuxVdsoImageAt`, `resolveLinuxVdsoSymbol`, `installLinuxVdsoSymbolPatchTransaction`, and `installLinuxVdsoOverlayPatchTransaction` for vDSO image discovery and Elf parsing/patching.
- `measureOriginalCallTrampoline` and `buildOriginalCallTrampoline` for building original-call trampolines on Linux x86_64.
- `addrInLinuxExecutableSegment`, `clearLinuxPatchBook`, `linuxPatchBookContains`, and `recordLinuxPatchBookTarget` for validation and duplicate-target bookkeeping.
- `scanLinuxX8664SyscallBytes`, `visitLinuxX8664SyscallBytes`, `visitLinuxX8664SyscallMemory`, `visitLinuxExecutableMappingSyscalls`, `parseLinuxMapsLine`, and `enumerateLinuxExecutableMappings` for finding raw `0f 05` callsites.
- `linuxImageCodeRanges` and `linuxImageCodeRangesFromReader` (`platform/linux_image_code_ranges`) for the executable-section ranges of a file-backed mapping, so a consumer scans code and never data.
- `LinuxInt3CallsiteTable`, `addLinuxInt3Callsite`, `findLinuxInt3Callsite`, and `findLinuxInt3CallsiteForTrapRip` for signal-handler-based SIGTRAP dispatch.
- `installInt3SyscallPatchTransaction` and `restoreInt3SyscallPatch` for replacing byte 0 of `0f 05` with `INT3`.
- `captureLinuxX8664SyscallRegisters`, `writeLinuxX8664SyscallResult`, and `replayLinuxX8664SyscallRegisters` for register context extraction and replay.
- `isLinuxX8664DefaultCloneContinuationSyscall`, `isLinuxX8664CloneContinuationSyscall`, `computeLinuxX8664Int3ResumeRip`, and `computeLinuxX8664CloneContinuation` for clone/fork/vfork continuation calculation.
- `staticRawSyscall6`, `rtSigreturnRestorerAddress`, and `cloneContinuationTrampolineAddress` (plus matching neutral `stackable_linux_*` C ABI symbols) for static-runtime/no-libc consumers.
- `classifyLinuxX8664AtomicWindow`, `selectLinuxAtomicPatchStrategy`, `allocateLinuxNearTrampoline`, `freeLinuxNearTrampoline`, and `LinuxJitRangeRegistry` for bounded POSIX atomic/JIT patching.
- `installLinuxSigtrapHandler`, `chainLinuxSigtrap`, and `uninstallLinuxSigtrapHandler` for signal-handler installation/chaining.

## Windows Inline-Hook Primitives

`stackable_hooks/inline_hook/windows_inline_hook` exposes the Windows inline hook installer backed by `src/stackable_hooks/inline_hook/windows/`.

The default `inlineHookInstall`, `inlineHookInstallNoReturn`, and `inlineHookUninstall` entry points suspend other threads around patch writes.

The freeze succeeds only when every other thread of the process in the thread
snapshot is suspended or has confirmably exited: `OpenThread` reports that the
TID no longer names a thread, or the opened thread has an exit code or belongs
to another process. A thread that refuses suspension is re-checked for exit a
bounded number of times. Every other outcome fails the freeze: the snapshot or
its walk fails, a live thread cannot be opened or suspended, or there are more
live threads than the freeze holds (4096). The entry point, or
`inlineHookCommitTransaction`, then returns -4 before any patch byte changes,
with the threads it had suspended resumed and every handle it acquired closed.
`tests/test_windows_hook_freeze.nim` checks each case against real threads
through `inlineHookInstall`, `inlineHookUninstall` and
`inlineHookCommitTransaction`.

Suspension alone does not make a patch safe; the freeze also covers what a
suspended thread is doing and threads it did not see:

- **Relocation on install.** Before resuming, the freeze reads each suspended
  thread's context. A thread whose instruction pointer lies inside the bytes the
  patch overwrites is moved to the equivalent instruction of the trampoline's
  relocated copy, so it resumes executing whole instructions.
- **Relocation on uninstall.** A thread whose instruction pointer lies inside the
  trampoline's relocated copy is moved back to the equivalent instruction of the
  restored original bytes. Trampoline slots are never freed while the module is
  loaded, so a thread that has already passed through a trampoline never returns
  into freed memory.
- **Late threads.** A thread created after the snapshot by a peer that was not
  yet suspended is not covered by one snapshot. The freeze takes snapshots until
  one names no live thread it has not suspended, within the same 4096-thread
  bound, and fails with -4 otherwise.

Transactions prepare each distinct install page's writable-and-back transition
once before suspending peers. Windows protection changes apply to whole pages,
so hooks sharing a page reuse that preparation within the same transaction.
Later transactions prepare again. Actual patch writes retain their existing
protection changes, suspension, rollback and instruction-cache flushing.
The real Windows page-preparation test checks shared and crossing pages, target
and trampoline calls, resumed peers, restored bytes/protections and bounded
protection-call counts; no timing threshold substitutes for those checks.
The module also exposes unsafe no-suspend variants:

- `inlineHookInstallUnsafeNoSuspend`
- `inlineHookInstallNoReturnUnsafeNoSuspend`
- `inlineHookUninstallUnsafeNoSuspend`

These functions are mechanism-only helpers. The caller must ensure that no other thread can execute the target prologue while the bytes are being patched or restored.

## Windows Host-Side Injection Helper

`stackable_hooks/windows_injector` is an opt-in helper module providing host-side Windows process creation and DLL injection logic using the standard suspended creation + `CreateRemoteThread` + `LoadLibraryW` pattern.
It includes process handle-whitelisting via `STARTUPINFOEX` to prevent handle-leak deadlocks on parent-inherited resources.

`runWithMonitorShim` returns the root child's actual exit code when that child
exits. With stdout/stderr capture enabled, it preserves output buffered at that
point without waiting for surviving descendants to close inherited pipe writers.
Each drain consumes a bounded snapshot of available bytes, so a continuing
writer cannot postpone the next root-exit check indefinitely. This return
boundary does not assert that all descendants or their I/O capture have finished.

## Windows Entry-Point Park

`stackable_hooks/windows_entry_park` is the attach primitive the propagation
framework uses before it injects. It parks a `CREATE_SUSPENDED` child's **main
thread** at the child's image entry point — patch the entry with `EB FE`,
`ResumeThread`, poll `GetThreadContext` until the instruction pointer reaches
the entry, `SuspendThread` — so the Windows loader runs `LdrpInitializeProcess`
on that thread rather than on an injected remote thread.

Why it exists: the loader initialises a process on whichever thread reaches
`LdrInitializeThunk` first. A `CreateRemoteThread` into a never-run child
therefore runs every static import's `DLL_PROCESS_ATTACH` — `msys-2.0.dll`'s
included — on a thread that then exits, and an MSYS2/Cygwin child wedges at its
first `fork()`. This is a _thread_ problem, not an address-collision problem;
`research/msys-attach-2026-09/` carries the measurement that separates the two,
along with the two plausible alternatives (the initial debug breakpoint, a fixed
`Sleep`) that do not work.

Two properties callers depend on:

- **Suspend-count neutral.** The park resumes and re-suspends, so on return the
  thread is suspended exactly once, as it was passed in. The caller's own
  `ResumeThread` remains the single wakeup.
- **It runs the child's loader.** A caller who asked for `CREATE_SUSPENDED`
  themselves is entitled to a child that has executed nothing — Cygwin's `fork()`
  copies the parent's address space into exactly such a child — so the park must
  not be applied to one. `propagation_windows.autoPropagateCreateProcessW`
  decides this from the original creation flags and withholds the thread handle
  when the caller asked.

The park is x86-only (`EB FE`) and reports `epsUnsupported` on Windows/ARM64 and
for a 32-bit host looking at a 64-bit child; callers keep the legacy technique
there, and refuse fork-runtime children rather than wedge them.
