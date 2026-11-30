# M-FW-3 MCR Helper Migration

Status: DONE after final parent-level review on 2026-06-30.

This document is the M-FW-3 implementation artifact. For each MCR monkey-patch
helper family it states which low-level mechanism MCR consumes from
`nim-stackable-hooks`, what MCR keeps, the pass that moved it, and the runtime
validation still owed (§ "Remaining Validation"). MCR policy, record/replay
behavior, event schemas, target lists, diagnostics, and stage0 composition stay
MCR-owned.

## Boundary

Stage0 remains entirely MCR-owned. The stackable-hooks pieces below are
algorithmic helpers only: patch transactions, forwarding/trampoline builders,
trap dispatch substrate, symbol/mapping resolvers, and install diagnostics.
MCR owns record/replay policy, target symbol lists, clone3 attribution, stage0
lifecycle proofs, and event ABI.

## Helper Families

| Helper family                       | Shared mechanism                                                        | MCR keeps                                                                 | Migration pass | Remaining validation |
| ----------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------- | -------------- | -------------------- |
| Linux `syscall(2)` wrapper / clone3 | `linux_raw_syscalls`: patch transactions, resolver, C ABI, trampoline   | trampoline record/replay, clone3 attribution, install policy, diagnostics | M-FW-3H        | none listed          |
| Program-text syscall scan and INT3  | `linux_raw_syscalls`: INT3 transactions, register continuation, replay  | mapping selection, patched-site registry, SIGTRAP install policy, events  | M-FW-3I        | none listed          |
| Linux vDSO                          | `linux_raw_syscalls`: image/symbol resolution, direct and overlay patch | target list, trampolines, record/replay, recursion guards, overlay policy | M-FW-3J        | item 2               |
| POSIX atomic and JIT callsites      | `stackable_linux_*`: near allocation, patch strategy, JIT ranges        | scanning, trampoline emission, SIGTRAP dispatch, reverse patching, events | M-FW-3K        | item 2               |
| Windows inline and no-suspend hooks | `inline_hook/windows_inline_hook`: inline and no-suspend installs       | stage0 discrimination, target resolution, install ordering, diagnostics   | pass 1         | item 1               |

The sections below give each family's MCR modules and the full split.

### Linux `syscall(2)` Wrapper and clone3 Patching

MCR modules:

- `codetracer-native-recorder/ct_interpose/src/ct_interpose/recording/syscall_callsite_patch.nim`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/clone3_callsite_patch.c`

Shared mechanism, in `stackable_hooks/platform/linux_raw_syscalls`:

- a policy-free absolute-jump patch transaction that reports stage-specific
  permission failures (validation, pre-patch `mprotect`, write, post-patch
  `mprotect`-back, complete) without imposing restore/uninstall semantics;
- a neutral `stackable_linux_*` C ABI suitable for C translation units such as
  `clone3_callsite_patch.c`;
- executable-segment validation and optional duplicate-target bookkeeping;
- a symbol resolver driven by a consumer-supplied lookup chain such as
  `RTLD_DEFAULT` then `libc.so.6` `RTLD_NOLOAD`;
- instruction-aware original-call trampoline construction for Linux x86_64
  wrapper body patches that can be copied without relocation, with
  measure-only validation so consumers reject unsupported prologues before
  allocating trampoline memory.

The trampoline builder does not relocate RIP-relative instructions, has no full
instruction decoder, and imposes no thread-suspension or install-timing policy.

How MCR consumes it (M-FW-3H):

- `syscall_callsite_patch.nim` imports `stackable_hooks/platform/linux_raw_syscalls`
  so the neutral C ABI is linked into the MCR interpose library.
- MCR's `_ct_cp_apply_patch` compatibility symbol delegates to
  `stackable_linux_patch_absolute_jump_tx` and keeps the `_ct_cp_last_stage` /
  `_ct_cp_last_errno` diagnostic surface that MCR lifecycle logging and
  `clone3_callsite_patch.c` consume. A successful patch whose post-patch
  `mprotect` hardening step fails is reported as stage `2`, and installation
  continues because the patch is live.
- `_ct_cp_addr_in_executable_segment`, `_ct_cp_addr_already_patched`,
  `_ct_cp_record_patched_addr`, libc symbol resolution, the libc `RTLD_NOLOAD`
  fallback, and libpreload target lookup delegate to the stackable C ABI.
- `clone3_callsite_patch.c` reuses the `_ct_cp_*` wrappers unchanged.

MCR keeps:

- event recording/replay and syscall classification in the libc `syscall(2)`
  trampoline, preserving the event stream shape for futex, open-family,
  read/write/data-returning syscalls, and clone3 safeguards;
- clone3 pattern scanning, attribution, pending TLS payloads, trampoline body,
  and constructor lifecycle;
- wrapper-level counters, target selection, fatal/non-fatal install policy, and
  user-facing diagnostics.

### Program-Text Raw Syscall Scan and INT3 Trap

MCR modules:

- `codetracer-native-recorder/ct_interpose/src/ct_interpose/recording/program_syscall_scan.nim`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/static_shim/program_syscall_scan.c`

Shared mechanism, in `stackable_hooks/platform/linux_raw_syscalls`:

- INT3 callsite patch/unpatch transactions, including fixed-page transactions;
- sorted callsite-table lookup suitable for a signal handler;
- a low-level SIGTRAP install/chain/uninstall substrate;
- Linux x86_64 `ucontext_t` syscall-register capture and result/RIP writeback;
- raw syscall replay from captured register state;
- default clone/fork/vfork/clone3 syscall-number classifiers with
  caller-extensible classification hooks, and continuation-state helpers that
  compute parent result/RIP writeback and the child resume RIP;
- static-runtime C ABI symbols for raw syscall forwarding, the `rt_sigreturn`
  restorer address, and the clone continuation trampoline for consumers that
  cannot return through an ordinary C raw-syscall wrapper in the child.

How MCR consumes it (M-FW-3I):

- `recording/program_syscall_scan.nim` imports
  `stackable_hooks/platform/linux_raw_syscalls` so the static-runtime program
  scanner links the neutral C ABI.
- `static_shim/program_syscall_scan.c` delegates fixed-page INT3 patch
  transactions, `ucontext_t` register capture, result/RIP writeback, raw replay,
  the `rt_sigreturn` restorer, and the clone continuation trampoline to the
  stackable helpers.
- MCR keeps the `ct_program_syscall_scan_install` and `_ct_ps_clone_trampoline`
  compatibility symbols; `_ct_ps_clone_trampoline` wraps the stackable
  clone-continuation trampoline.

Live coverage: an INT3-patched `getpid` syscall stub continues through replay
and RIP writeback.

MCR keeps:

- executable mapping selection, self-exclusion, pseudo-mapping exclusion, and
  syscall-byte false-positive filtering;
- the sorted patched-site registry and diagnostic counters;
- SIGTRAP installation through the static no-libc `rt_sigaction` path;
- user SIGTRAP interception/chaining policy, SIGTRAP mask stripping, FS-base
  swapping, reentrancy guard policy, event conversion, and record/replay event
  stream shape.

### Linux vDSO Patching

MCR module:

- `codetracer-native-recorder/ct_interpose/src/ct_interpose/recording/vdso_patch.nim`

Shared mechanism, in `stackable_hooks/platform/linux_raw_syscalls`:

- a policy-free vDSO image and symbol resolver (`AT_SYSINFO_EHDR` discovery and
  ELF dynamic-section parsing);
- a vDSO patch transaction that supports a direct patch and a `MAP_FIXED`
  anonymous overlay fallback for kernels that reject RWX on the vDSO page;
- structured vDSO diagnostics.

How MCR consumes it (M-FW-3J): `recording/vdso_patch.nim` delegates live vDSO
image discovery, exported symbol resolution, direct absolute-jump patch
transactions, and the explicit `MAP_FIXED` overlay fallback to the shared
module.

MCR keeps `ct_vdso_install`, the `ct_vdso*` diagnostic exports, the
time/getcpu target symbol list, per-symbol trampoline bodies, record/replay
event schemas, recursion guards, the constructor/status lifecycle, and the
overlay policy: the overlay is attempted only after every resolved direct
symbol patch fails with a pre-patch `mprotect` refusal.

### POSIX Atomic and JIT Callsite Patching

MCR modules:

- `codetracer-native-recorder/ct_interpose/src/ct_interpose/atomic_callsite_patch_posix.c`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/atomic_jit_patch_posix.c`

Shared mechanism, as neutral `stackable_linux_*` C ABI symbols:

- bounded instruction-window classification for LOCK-prefixed memory RMW
  instructions, implicit-lock memory XCHG, and MFENCE/SFENCE/LFENCE;
- caller-writable near trampoline allocation with rel32 reachability reporting.
  When no rel32-reachable mapping is available it returns a far writable
  mapping, so MCR's INT3 demotion path stays local;
- a patch strategy chooser for JMP-rel32 versus INT3, based on instruction
  length and trampoline reachability;
- a JIT executable-range registry with merge/subtract/deregister bookkeeping.

How MCR consumes it (M-FW-3K):

- `atomic_callsite_patch_posix.c` delegates per-image near trampoline page
  allocation and JMP-rel32 versus INT3 reachability decisions to the shared
  helpers.
- `atomic_jit_patch_posix.c` delegates sorted executable-range
  merge/subtract/deregister bookkeeping to the shared helpers.

MCR keeps:

- instruction scanning, with decoder/relocator coverage of every instruction
  form `atomic_common.c` accepts;
- the register-saving atomic event trampoline emitter and the permission
  transition policy that makes those trampolines executable;
- SIGTRAP dispatch for short instructions, reverse patching, counters, and
  diagnostics;
- `CT_INSTRUMENT_ATOMICS` gating, locking, and integration with the
  `mmap`/`mprotect` hooks;
- atomic event, sync-id, replay, and recursion-guard policy.

### Windows Inline and No-Suspend Hooks

MCR modules:

- `codetracer-native-recorder/ct_interpose/src/ct_interpose/ntdll_detours_windows.nim`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/ldrloaddll_detour_windows.nim`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/getprocaddress_detour_windows.nim`
- `codetracer-native-recorder/ct_interpose/src/ct_interpose/gfx_capture_windows.nim`

Shared mechanism, in `stackable_hooks/inline_hook/windows_inline_hook`:

- normal suspending and noreturn inline installs;
- no-suspend install, noreturn no-suspend install, and no-suspend uninstall,
  each with an explicit caller-proved single-thread/non-racing precondition;
- rejection of active transactions at the no-suspend entry points, because
  transaction commit suspends threads by design;
- handler enter/leave reentrancy counters;
- source-level and Windows-target API checks for the public Nim wrappers and C
  symbols, and Linux-host runtime checks that the non-Windows C stubs return
  unsupported.

How MCR consumes it (parent pass 1):

- `ntdll_detours_windows.nim` uses the stackable wrapper for normal, no-suspend,
  noreturn, and no-suspend noreturn installs.
- `ldrloaddll_detour_windows.nim` uses it for normal and no-suspend installs and
  handler enter/leave guards.
- `getprocaddress_detour_windows.nim` uses it for normal and no-suspend installs
  and handler-state checks.
- `gfx_capture_windows.nim` imports the stackable wrapper as the shared compile
  point instead of compiling local inline-hook C sources.

MCR keeps stage0 discrimination, target resolution, install ordering, module
load, redirect and graphics-capture policy, trampoline consumers, event bodies,
and the diagnostics around target resolution, install ordering, and stage0
transitions.

## Remaining Validation

Several validation tasks remain outside what a Linux host can prove:

1. Perform live Windows validation for the migrated NT-detour, `LdrLoadDll`,
   `GetProcAddress`, graphics-capture, and stage0 no-suspend install paths,
   proving the stage0/single-thread no-suspend precondition at the migrated
   call sites, and review MCR's target-resolution, install-ordering, and stage0
   diagnostics against Windows traces.
2. Perform live vDSO and POSIX atomic/JIT runtime scenarios under representative
   traced workloads. The Linux-host review exercised controlled stackable
   fixtures and targeted compile/object checks, not those full runtime paths.
3. Keep tracking the known broad Windows `library_init_windows.nim` host
   limitation: from a Linux host, `nim check --os:windows -d:vcc` fails because
   Nim converts unrelated C compile pragmas to Windows-style absolute paths for
   graphics/OpenGL/Vulkan C files. The migrated Windows modules pass targeted
   cross-checks.
