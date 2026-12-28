# Changelog

## Unreleased

### Fixed

- **An original-call trampoline is mapped near its target when it has to be.**
  `buildOriginalCallTrampoline` mapped the trampoline wherever the kernel
  chose. When a rel32 call or jump in the copied prologue could not reach its
  destination from there, it refused with `lrsUnsupportedInstruction`, now and
  then, depending on the address-space layout. It now tries once more, on the
  free page nearest to the target from which the copied calls and jumps do
  reach their destinations, and never replaces a mapping to get one. With no
  such page free it refuses with `lrsTrampolineAllocFailed`. A copied short
  jump that cannot be moved is still `lrsUnsupportedInstruction`.

- **Concurrent Linux patch writes on one page no longer fault.** Every
  writer that makes code writable to patch it (the syscall-site patch and
  restore, the body-patch install and restore, the vDSO overlay, on x86-64,
  32-bit ARM and AArch64) made the page `RWX`, wrote, and made it `R-X`
  again with nothing excluding a second writer. When two threads patched
  sites on one page, the one that finished first could return the page to
  `R-X` before the other wrote, and the process died of SIGSEGV. The
  sequence now runs under one lock per loaded copy of the library, taken
  with atomics and raw system calls only, held with every asynchronous
  signal blocked (a patching signal handler cannot interrupt a transaction
  on its own thread), and kept on a `MADV_WIPEONFORK` page so a fork child
  starts with it free. `tests/test_linux_patch_page_concurrency.nim` covers
  all three.

- **The Linux hook-depth guard and patch bookkeeping accept only their own
  image as caller.** `stackable_linux_preload_enter_hook`,
  `stackable_linux_patch_registry_reset` / `_record`,
  `stackable_linux_restore_absolute_jump`,
  `stackable_linux_restore_int3_syscall` and
  `stackable_linux_install_sigtrap_handler` / `_uninstall_sigtrap_handler`
  check that their caller lies in the executable segments of the image they
  are linked into. A call from anywhere else does nothing (an error code
  where the function returns one) and calls the consumer's optional
  `stackable_linux_on_foreign_call`, so a monitor can record it. The checked
  functions are not inlined; a consumer that calls one in tail position
  should build without sibling calls (`-fno-optimize-sibling-calls`).
  `tests/test_linux_foreign_caller_refused.nim` covers it.

- **`stackableSafeTlsCreate` keeps only an inline key.** It kept whatever key
  `pthread_key_create` / `TlsAlloc` returned, so with 32 glibc keys already
  taken it handed out a key whose first `set` on a thread `calloc`s a
  second-level block, the allocation `safe_tls` exists to avoid. It now
  deletes a key outside the inline range (glibc: 32 and up; Windows: 64 and
  up; FreeBSD: every key; musl and macOS: none) and returns a `SafeTls` whose
  `isValid` is false. An invalid `SafeTls` owns no key: `get` reads 0 and
  `set` does nothing, so it cannot alias a key created later. `isValid` used
  to test for key 0, which is a real key on glibc and Windows.
  `tests/test_safe_tls_inline_key_range.nim` covers glibc and musl.
  **Behaviour change for adopters:** code that never checked `isValid` now
  gets `get == 0` and a `set` that does nothing when the key is refused, so a
  reentrancy guard built on such a `SafeTls` never engages. Check `isValid`
  after `stackableSafeTlsCreate` and fall back explicitly.
- **`runWithMonitorShim` never injects a root of another machine.** An x64
  process on a Windows on Arm host that started a native ARM64 root called
  `CreateRemoteThread` with its own x64 `LoadLibraryW` address, got
  `ERROR_INVALID_HANDLE` (6) and raised, so the command failed. The injector
  now reads the child's actual machine
  (`GetProcessInformation(ProcessMachineTypeInfo)`) and the shim's PE machine
  before the park, and a root no shim of this process can serve (an ARM64
  root of an x64 process, an x86 or x64 root of an ARM64 one, or a hybrid
  ARM64X image such as System32's cmd.exe that an x64 process starts in
  x64 mode, detected by comparing the process machine with the machine of
  its image file) is not parked,
  has nothing written into it, and is resumed uninjected with
  `monitoringSkipped` and an `inject=unsupported-process-machine:<machine>`
  reason, the spelling io-mon's spawn gate already uses. A shim whose machine
  differs from the injecting process's is a packaging defect and raises. The
  decision is `windows_machine.rootInjectRoute`, a pure module tested on
  every host (`tests/test_windows_machine.nim`); the live cases run in
  `tests/test_windows_root_machine_gate.nim`.
- **Grandchild propagation applies the same machine gate.**
  `injectShimIntoChildReport`, which a shim's spawn hook calls, decided
  nothing about machines: on Windows on Arm an x64 shim's ARM64 grandchild
  and an ARM64 shim's x86 grandchild came back `ioInjectFailed`, and an
  ARM64X grandchild that the x64 shim's process started in x64 mode
  (`cmd.exe`) came back `ioParkFailed` after the park timed out (measured,
  run 45619632806). The gate (`windows_injector.machineGate`, shared with
  the root launcher, deciding through `windows_machine.injectRoute`) now
  runs before the park; a child no shim of this process serves is untouched
  and reported as the new `ioUnsupportedMachine`, with the machines it read
  in `InjectionReport.machineGate`. `rootInjectRoute` is now `injectRoute`.
- **`test_windows_injector_job` waits for the job to report itself empty**
  (`JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` on a completion port) before reading
  its active-process count. Nothing orders a member's exit from the job
  against its handle becoming signalled, and on native ARM64 the count read
  straight after the root's exit was still 1.
- **The entry park reports a child of another machine as `epsUnsupported`.**
  It reported `epsSetupFailed`, whose contract offers a remote-thread load as
  a sound fallback; for a foreign-machine child that fallback is the err=6
  failure above.

- **`rawSyscall6` / `staticRawSyscall6` are safe to forward a CLONE_VM clone
  through at every optimisation level.** A clone with `CLONE_VM` and a new
  stack resumes the child after the syscall instruction with its own stack
  pointer but the parent's frame registers. The x86-64 entry was a C function
  with an inline `syscall`; built at -O0 it kept the result in a frame slot,
  so the child stored its 0 into the parent's stack, where a later return
  address lived, and the parent jumped to address 0 (SIGSEGV). The 32-bit ARM
  entry restored `sp` from the frame pointer at any level, so the child ran on
  with the parent's stack. Both, and the AArch64
  `stackable_linux_aarch64_raw_syscall6`, are now single hand-written
  functions, as glibc's `syscall(2)` is: nothing touches memory between the
  syscall instruction and the return. `stackable_linux_static_raw_syscall6` is
  now a second entry label of the same function instead of a C wrapper.
  `tests/test_linux_raw_syscall_clone_vm.nim`, built at -O0, reads both
  entries from its own executable file and requires `ret` straight after the
  syscall instruction, and, when no syscall monitor has rewritten that
  instruction in memory, clones through both entries and checks the
  creator's stack. Both checks have a positive control that must see the old
  C body's store.

### Added

- **A native Windows on Arm test lane** (`windows-arm64-native.yml`,
  `scripts/windows-arm64-native-tests.ps1`): the ARM64 inline hook, entry
  park, root machine gate and injector tests built as ARM64 images with
  pinned llvm-mingw and run on the fleet's ARM64 Windows class, plus the x64
  build of the machine gate test on the same host. `ci-reprobuild.yml`'s
  windows-arm64 leg builds x64 under emulation, so these bodies never ran
  there.

- **`platform/linux_image_code_ranges`: the executable-section ranges of a
  mapped ELF image.** The inline raw-syscall scanner is a linear sweep that
  stays in sync only over instructions, and an executable `PT_LOAD` routinely
  holds data too: LLVM BOLT emits `.rodata`, `.eh_frame` and
  `.gcc_except_table` into its `R E` segment, and GNU ld does the same under
  `-z noseparate-code`. Sweeping a whole `r-xp` mapping INT3-patched a PIC
  jump-table entry (`fa 0f 05 fe`) in the upstream Rust 1.94.0
  `librustc_driver`, and rustc died with SIGILL on any crate with a
  `macro_rules!`. The new module reads the ELF header, program headers and
  section headers of the file a mapping names (bounded `pread`s, inode
  checked against `fstat`), ties the mapping to its executable `PT_LOAD`
  through the `/proc/self/maps` file offset, and returns the runtime ranges
  of the `SHF_EXECINSTR` sections inside the mapping with a diagnostic per
  failure class. `LinuxExecutableMapping` gained `offset`, `device` and
  `inode`, and `parseLinuxMapsLine` refuses a line whose offset or inode
  does not parse. A consumer scans those ranges and nothing else, and reports
  an image whose table cannot be read as unscanned (event loss) instead of
  sweeping it.

- **32-bit ARM (armhf) raw-syscall substrate.** `platform/linux_raw_syscalls`
  now implements the subset io-mon's Linux shim consumes on ARM EABI as well
  as x86-64, behind the same `stackable_linux_*` C ABI and struct contract:
  `rawSyscall6`, the glibc `syscall` body patch (8-byte `ldr pc,[pc,#-4]` +
  target word), the inline syscall-site trap (an equal-width `udf` over
  `svc #0`, 4 bytes ARM / 2 bytes Thumb, handled on **SIGILL** since ARM has
  no one-byte breakpoint and `bkpt` is not catchable without a ptracer), the
  `ucontext` register capture/write/replay, and the Elf32 vDSO image
  discovery/patch. `linuxRawSyscallSupported()` is `lrsOk` on `linux/arm`;
  the x86-only helpers (atomic-window classifier, near trampolines, INT3
  clone-continuation) report through the new `linuxX8664RawSyscallSupported()`
  so they never return a default-initialised (falsely OK) result elsewhere.
  The live ARM scanner reports word-aligned ARM-state `svc #0` only; automatic
  discovery of inline Thumb-state syscalls is out of scope (not boundary-sound
  without a decoder), though the patch itself supports an explicit Thumb site.
  Verified on a Raspberry Pi 2 (Raspberry Pi OS 13 armhf): `tests/
test_linux_raw_syscalls_armhf.nim`, and a monitored `sh -c "gcc … && ./a"`
  through io-mon grading `mcComplete` with zero event loss where it was
  `mcIncomplete` on the two `unsupported-architecture` losses before.

### Changed

- **ARM substrate review fixes.** The body patch writes the target word
  before the `ldr pc` word; `restoreInt3SyscallPatch` is idempotent on ARM
  (a site already holding `svc #0` is a success, as on x86-64);
  `restoreAbsoluteJumpPatch` is available on ARM. The armhf test's live-trap
  stub preserves r7 (callee-saved under AAPCS; the clobber crashed the
  `-d:release` driver on rpi2) and is guarded by an alarm so a wrong resume
  width fails in seconds instead of hanging.

- **A borrowed call that misses its deadline is reported; the caller picks
  what happens next** (owner decision, 2026-10-13: "building blocks; tool
  decides"). `windows_entry_park` no longer terminates anything on its own.
  `borrowParkedThread` returns `bcsTimedOut` (replacing `bcsPoisoned`) with
  the thread still suspended, its context still lent out and one extra
  suspend held, so a caller's reflexive `releaseEntryPark` + `ResumeThread`
  cannot run it (the park is `epsLentOut`). The `TimedOutBorrow` it carries
  has three building blocks: `keepWaitingForBorrow`, `terminateBorrowedChild`
  and `detachBorrowedChild`. Detach restores the entry bytes and releases the
  thread, and the call stub's tail carries it into the real entry point; the
  borrowed call is not cancelled, so a detached child's monitoring is
  unknown. A detach that cannot be carried out (`doFailed`) leaves the
  handle live so the child can still be terminated.
  `applyBorrowTimeoutPolicy` applies a `BorrowTimeoutPolicy`
  (`btpTerminate`, `btpDetach`; under `btpDetach` an impossible detach
  terminates). The entry points take the policy from their caller:
  `InjectionConfig.onBorrowTimeout` and `runWithMonitorShim(onBorrowTimeout)`
  default to `btpTerminate` for source compatibility, and
  `callOnParkedThread` now requires an `onTimeout` argument (**breaking**).
  `btpDetach` is reported as `ioChildDetached`, or through
  `monitoringSkipped` / `skipReason`. See
  `docs/windows-borrowed-call-deadline.md`.

### Fixed

- **A borrowed call no longer kills a /CETCOMPAT child.** The parked thread
  was borrowed by writing the entry point onto its stack as a return address
  and pointing `RIP` at the callee, so no `call` ever executed and the
  callee's `ret` had no matching shadow-stack entry. On a host that enforces
  user shadow stacks (CET), every /CETCOMPAT child (`pwsh.exe`, System32
  `curl.exe`, `conhost.exe`) died with `0xC0000409` before running any code
  of its own, which broke Windows `repro build .#apps` from 2026-09-18. The
  borrow now goes through a small stub written into the child that makes a
  real `call`, then restores the parked `RSP` and `RCX` and `jmp`s to the
  entry point. `tests/test_windows_entry_park_shadow_stack.nim` builds a
  genuine AMD64 CETCOMPAT child for it.
- **A slow Windows child is no longer turned into a corrupted one.** A call
  borrowed on a parked child's main thread (`LoadLibraryW`, then the shim's
  init) had a 5 s deadline. When a call missed it, the thread was suspended
  mid-call and every caller then resumed it. The child finished the call
  and returned into its real entry point on the borrowed stack, which
  crashed healthy but slow processes (compilers on an I/O-starved host).
  The park and every borrowed call now keep waiting while the child is
  alive, up to a hard deadline of `DefaultInjectDeadlineMs` (10 min;
  `InfiniteDeadline` waits for as long as the child lives). A call that
  outlives the hard deadline no longer resumes the thread. Under the
  default `btpTerminate` policy (see Changed) the child is terminated
  (`InjectionAbandonedExitCode`) and reported as its own outcome,
  `ioChildTerminated`. `autoPropagateCreateProcessW` then fails the spawn
  with `ERROR_TIMEOUT`, and `runWithMonitorShim` raises. See
  `docs/windows-borrowed-call-deadline.md`.

### Added

- `windows_entry_park.borrowParkedThread` / `BorrowedCallStatus`, the
  status-returning form of `callOnParkedThread`, and `epsAbandoned`.
- `injectShimIntoChildReport` (outcome plus time spent waiting on the
  child), `failSpawnForTerminatedChild`, and
  `setPropagationInjectionConfig`.
- `tests/test_windows_entry_park_slow_call.nim` plus
  `tests/fixtures/slow_load_lib.nim`. These force the slow path for real:
  `kernel32!Sleep` is borrowed on a real child's main thread, and a DLL
  whose load sleeps is injected. Slower than the old deadline completes,
  and the child reaches its own exit code. Past a short hard deadline, the
  child is terminated and is never resumed.

### Added

- **The child's own main thread now maps the shim**
  (`windows_entry_park.callOnParkedThread`). A parked child is injected by
  borrowing its already-parked main thread: the entry point still holds the
  park's `EB FE`, so it doubles as a return address — set `RIP` to
  `LoadLibraryW` with `RCX` = the remote path buffer, resume, wait for the
  instruction pointer to come back to the self-jump, read `RAX`, and
  restore the saved `CONTEXT` byte for byte. `repro_runtime_init` is
  dispatched the same way. The borrow is refused (`false`, never a silent
  fallback) for a WOW64 child, an unparked child, or a child that does not
  return to the self-jump, and both `runWithMonitorShim` and
  `injectShimIntoChild` now decline to park a WOW64 child at all rather
  than park one they cannot borrow.
- **The root spawn is parked too.** `runWithMonitorShim` parks the child it
  creates and injects through the borrow, so an MSYS2/Cygwin ROOT is
  monitored instead of refused. `parkTimeoutMs = 0` restores the pre-park
  behaviour verbatim for a regression test to demand.
- `tests/test_windows_entry_park_thread_locals.nim` plus
  `tests/fixtures/park_tls_lib.nim` and `tests/fixtures/park_tls_child.nim`
  — the failing-before / passing-after pair for the borrow, two-armed
  against one identical fixture: borrowed load passes, remote-thread load
  into the same parked child fails.

### Fixed

- **A use-after-free in every parked child**, found as a deterministic
  SIGSEGV. A `CreateRemoteThread(LoadLibraryW)` runs the injected DLL's
  module body on a thread that then exits. A Nim `--threads:on` shim keeps
  its allocator in a `MemRegion` **threadvar** — in that thread's TLS
  block, released when the thread goes — and every chunk carries a pointer
  back to the region that owns it, so every process-global the module body
  allocated is owned by a region that no longer exists. The first free of
  one from any other thread dereferences it. Before the entry-point park
  the injecting thread ran the whole loader while the child's main thread
  had not started and the two regions compared equal, so nothing bit; the
  park separates them. Measured in an injected child: a fault in
  `addToSharedFreeList` reading `owner.sharedFreeLists[]` in a page
  `VirtualQuery` reports as `MEM_RESERVE`, on the 64→128 rehash of a
  shim-global table, at the 44th distinct environment variable, 3/3 runs —
  and silent instead of fatal once an unrelated environment variable moved
  the heap. Borrowing the parked main thread removes the class: the thread
  that allocates the globals is the one that outlives every free of them.

### Added

- **Windows entry-point park** (`stackable_hooks/windows_entry_park`) — a
  new attach primitive that parks a `CREATE_SUSPENDED` child's MAIN thread
  at its image entry point (patch `EB FE`, resume, poll `GetThreadContext`
  until the instruction pointer reaches the entry, suspend) so the Windows
  loader initialises the process on that thread instead of on an injected
  remote thread. The park is suspend-count neutral: the caller's own
  `ResumeThread` is still the single wakeup.
- `InjectionConfig.attachStrategy` (`asEntryPark` / `asDirect`) and
  `InjectionConfig.parkTimeoutMs`. `asEntryPark` is the default and is
  applied to **every** Windows child, not only MSYS2/Cygwin ones.
- `injectShimIntoChild` takes an optional trailing `hThread` (the child's
  main thread). Existing three- and four-argument callers compile unchanged
  and keep their exact previous behaviour.
- `propagation_windows.mappedForkRuntime` and `isCygwinForkChild` — the
  fork-child detection. `mappedForkRuntime` asks the loader what is
  actually mapped into THIS process rather than asking the filesystem what
  sits next to an image.
- Three new `InjectionOutcome` values, all deliberately distinct from
  `ioInjected` so a consumer cannot grade a skipped subtree as complete:
  `ioSkippedForkChild`, `ioSkippedForkRuntime`, `ioParkFailed`.
- `tests/test_windows_entry_park_msys.nim` — the failing-before /
  passing-after pair, asserted through the public API on a real
  MSYS2/Cygwin shell and on a native child.
- `research/msys-attach-2026-09/` — the probes and measurements behind the
  diagnosis, including the two plausible alternatives that do not work.

### Fixed

- An MSYS2/Cygwin child can now be attached to. Previously a
  `CreateRemoteThread` into a never-run `CREATE_SUSPENDED` child made the
  loader run `LdrpInitializeProcess` — `msys-2.0.dll`'s
  `DLL_PROCESS_ATTACH` included — on that remote thread, which then exited;
  the shell wedged at its first `fork()` while `injectShimIntoChild` still
  reported `ioInjected`. This was **not** the `msys-2.0.dll` base-address
  collision class and rebasing does not address it; see the research
  directory for the measurement that separates them.
- `autoPropagateCreateProcessW` no longer skips every MSYS2/Cygwin child
  behind a filesystem heuristic. It parks and injects them, except when the
  CALLER asked for `CREATE_SUSPENDED` — a caller who did is entitled to a
  child that has executed nothing, which is exactly what Cygwin's own
  `fork()` relies on.
- `skipIfImageHasShim` is now meaningful: the probe runs against a child
  whose loader has finished, so `EnumProcessModulesEx` reports the real
  module list instead of the two or three entries a never-run process has.

## v0.1.0 — 2026-06-14

Initial release. Cross-platform stackable hooks framework for Nim,
extracted from the interposition layer of CodeTracer's native multi-core
recorder (MCR), to clean up the entanglement between reprobuild (simpler
monitor-only shim) and that layer (`ct_interpose`, the sophisticated MCR
record/replay layer).

### Added

- **Hook registry** (`stackable_hooks/hook_registry`) — priority-ordered hook chains with `dispatch` / `callNext` / `callReal` semantics.
- **Reentrancy guard** (`stackable_hooks/reentrancy`) — per-thread depth counter backed by a C-side `TlsAlloc` slot (Windows) / `_Thread_local` with `initial-exec` model (POSIX), correct under the CLR-spawned-thread + `NULL TEB.TLSPointer` edge case: a thread the .NET CLR starts can run hooked code before its TEB's thread-local storage pointer is set, where `__declspec(thread)` access faults and a `TlsAlloc` slot does not. Includes the depth-trace ancestor name stack used by `CT_DEPTH_TRACE` diagnostics.
- **Propagation framework** (`stackable_hooks/propagation` + `propagation_windows`):
  - Per-library `PropagationNode` registry (CAS-published linked list).
  - `enableAutoPropagation` / `disableAutoPropagation` per library.
  - `injectionEnvVar` + `buildInjectionEnv` + `buildInjectionEnvFromRegistry` for `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` on POSIX.
  - macOS SIP-aware path rewriting + sandbox-tools copy helpers.
  - Windows `injectShimIntoChild` + `autoPropagateCreateProcessW` with four safety knobs (configurable via `InjectionConfig`):
    - `maxInFlight` — global semaphore on concurrent injections (default 16).
    - `waitDeadlineMs` — replace `WaitForSingleObject(INFINITE)` with a deadline (default 5 000 ms).
    - `skipIfImageHasShim` — `EnumProcessModulesEx` probe to skip injection when the child already has the shim mapped (default true).
    - Resume-before-init ordering — the consumer's init proc runs on a separate remote thread AFTER the main thread resumes, so a slow init doesn't block forward progress.
  - `resolveSelfImagePath` helper for consumer self-registration.
- **Windows IAT patcher** (`stackable_hooks/platform/windows_iat_patcher`) — PE Import Address Table walker + per-entry pointer swap.
- **Windows inline-hook primitive** (`stackable_hooks/inline_hook/windows_inline_hook` + `inline_hook/windows/*.c`) — Detours-style 5-byte JMP rel32 installer with prologue length decoding, RIP-relative rel32 fixup, thread-suspension transaction. Vendored from the native recorder's Windows inline-hook library.

### Migration

Consumers migrate via shim modules:

- The native recorder's own hook-registry, reentrancy and propagation modules now re-export `stackable_hooks/*` so the ~30 MCR call sites compile unchanged.
- `reprobuild/libs/repro_monitor_*` libs swap `import ct_interpose/*` for `import stackable_hooks/*`. Build infrastructure (`config.nims`, `env.ps1`, `scripts/build_apps.sh`, `repro_test_support.ctInterposeSrcPath`) all follow.
- `reprobuild/libs/repro_monitor_shim/.../windows_interpose.nim`'s `snoopCreateProcessW`/`A` now route through the framework's safer `injectShimIntoChild` (the legacy in-file copy is retained for diagnostic comparability but no longer called).

### Specification

The public surface described above (the hook registry with its
`dispatch` / `callNext` / `callReal` semantics, the reentrancy guard and the
propagation framework) is its contract: it is the API the recorder's call
sites were written against before the extraction, and the re-exports above
keep them compiling unchanged.
