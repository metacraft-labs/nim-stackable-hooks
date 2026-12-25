# MCR Helper Migration

Status: the shared helpers are done and live in this repository. The recorder's
mainline does not consume them: the migration passes described below were made
on a recorder branch on 2026-06-30, and that branch has not been merged. On its
mainline MCR uses this library's framework modules
(`stackable_hooks/hook_registry`, `stackable_hooks/propagation`, on Windows
also `stackable_hooks/propagation_windows`, and `stackable_hooks/reentrancy`)
and keeps its own copies of the five patch-install families below, which have
changed since that branch was cut. Whether the migration is redone against the
current recorder is undecided (§ "Remaining Validation", item 1).

This document records the planned migration of CodeTracer's multi-core
recorder (MCR) onto the helpers inventoried in
`docs/native-recorder-monkey-patch-inventory.md`. For each MCR monkey-patch
helper family it states which low-level mechanism MCR would consume from
`nim-stackable-hooks`, what MCR keeps, the pass that moved it on the unmerged
branch, and the runtime validation still owed (§ "Remaining Validation"). MCR
policy, record/replay behavior, event schemas, target lists, diagnostics, and
stage0 composition stay MCR-owned.

## Boundary

Stage0 remains entirely MCR-owned. The stackable-hooks pieces below are
algorithmic helpers only: patch transactions, forwarding/trampoline builders,
trap dispatch substrate, symbol/mapping resolvers, and install diagnostics.
MCR owns record/replay policy, target symbol lists, clone3 attribution, stage0
lifecycle proofs, and event ABI.

## Helper Families

| Helper family                       | Shared mechanism                                                        | MCR keeps                                                                 | Migration pass (unmerged branch) | Remaining work |
| ----------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------- | -------------------------------- | -------------- |
| Linux `syscall(2)` wrapper / clone3 | `linux_raw_syscalls`: patch transactions, resolver, C ABI, trampoline   | trampoline record/replay, clone3 attribution, install policy, diagnostics | syscall-wrapper pass             | item 1         |
| Program-text syscall scan and INT3  | `linux_raw_syscalls`: INT3 transactions, register continuation, replay  | mapping selection, patched-site registry, SIGTRAP install policy, events  | INT3-scan pass                   | item 1         |
| Linux vDSO                          | `linux_raw_syscalls`: image/symbol resolution, direct and overlay patch | target list, trampolines, record/replay, recursion guards, overlay policy | vDSO pass                        | items 1, 3     |
| POSIX atomic and JIT callsites      | `stackable_linux_*`: near allocation, patch strategy, JIT ranges        | scanning, trampoline emission, SIGTRAP dispatch, reverse patching, events | atomic/JIT pass                  | items 1, 3     |
| Windows inline and no-suspend hooks | `inline_hook/windows_inline_hook`: inline and no-suspend installs       | stage0 discrimination, target resolution, install ordering, diagnostics   | pass 1                           | items 1, 2     |

The sections below give each family's recorder components and the full split.
Each "How MCR consumes it" list describes the unmerged branch; on the
recorder's mainline that family's mechanism is still MCR's own code.

### Linux `syscall(2)` Wrapper and clone3 Patching

Recorder components:

- the native recorder's `syscall(2)` call-site patcher (Nim);
- its clone3 call-site patcher (C).

Shared mechanism, in `stackable_hooks/platform/linux_raw_syscalls`:

- a policy-free absolute-jump patch transaction that reports stage-specific
  permission failures (validation, pre-patch `mprotect`, write, post-patch
  `mprotect`-back, complete) without imposing restore/uninstall semantics;
- a neutral `stackable_linux_*` C ABI suitable for C translation units such as
  the clone3 call-site patcher;
- executable-segment validation and optional duplicate-target bookkeeping;
- a symbol resolver driven by a consumer-supplied lookup chain such as
  `RTLD_DEFAULT` then `libc.so.6` `RTLD_NOLOAD`;
- instruction-aware original-call trampoline construction for Linux x86_64
  wrapper body patches that can be copied without relocation, with
  measure-only validation so consumers reject unsupported prologues before
  allocating trampoline memory.

The trampoline builder does not relocate RIP-relative instructions, has no full
instruction decoder, and imposes no thread-suspension or install-timing policy.

How MCR consumes it on the unmerged branch (syscall-wrapper pass):

- the `syscall(2)` call-site patcher imports
  `stackable_hooks/platform/linux_raw_syscalls` so the neutral C ABI is linked
  into the MCR interpose library.
- MCR's `_ct_cp_apply_patch` compatibility symbol delegates to
  `stackable_linux_patch_absolute_jump_tx` and keeps the `_ct_cp_last_stage` /
  `_ct_cp_last_errno` diagnostic surface that MCR lifecycle logging and
  the clone3 call-site patcher consume. A successful patch whose post-patch
  `mprotect` hardening step fails is reported as stage `2`, and installation
  continues because the patch is live.
- `_ct_cp_addr_in_executable_segment`, `_ct_cp_addr_already_patched`,
  `_ct_cp_record_patched_addr`, libc symbol resolution, the libc `RTLD_NOLOAD`
  fallback, and libpreload target lookup delegate to the stackable C ABI.
- the clone3 call-site patcher reuses the `_ct_cp_*` wrappers unchanged.

MCR keeps:

- event recording/replay and syscall classification in the libc `syscall(2)`
  trampoline, preserving the event stream shape for futex, open-family,
  read/write/data-returning syscalls, and clone3 safeguards;
- clone3 pattern scanning, attribution, pending TLS payloads, trampoline body,
  and constructor lifecycle;
- wrapper-level counters, target selection, fatal/non-fatal install policy, and
  user-facing diagnostics.

### Program-Text Raw Syscall Scan and INT3 Trap

Recorder components:

- the native recorder's program-text syscall scanner (Nim);
- the C variant of the same scanner in its statically linked shim.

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

How MCR consumes it on the unmerged branch (INT3-scan pass):

- the Nim program-text scanner imports
  `stackable_hooks/platform/linux_raw_syscalls` so the static-runtime program
  scanner links the neutral C ABI.
- the static-shim C scanner delegates fixed-page INT3 patch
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

Recorder component:

- the native recorder's vDSO patcher.

Shared mechanism, in `stackable_hooks/platform/linux_raw_syscalls`:

- a policy-free vDSO image and symbol resolver (`AT_SYSINFO_EHDR` discovery and
  ELF dynamic-section parsing);
- a vDSO patch transaction that supports a direct patch and a `MAP_FIXED`
  anonymous overlay fallback for kernels that reject RWX on the vDSO page;
- structured vDSO diagnostics.

How MCR consumes it on the unmerged branch (vDSO pass): the vDSO patcher
delegates live vDSO image discovery, exported symbol resolution, direct
absolute-jump patch transactions, and the explicit `MAP_FIXED` overlay fallback
to the shared module.

MCR keeps `ct_vdso_install`, the `ct_vdso*` diagnostic exports, the
time/getcpu target symbol list, per-symbol trampoline bodies, record/replay
event schemas, recursion guards, the constructor/status lifecycle, and the
overlay policy: the overlay is attempted only after every resolved direct
symbol patch fails with a pre-patch `mprotect` refusal.

### POSIX Atomic and JIT Callsite Patching

Recorder components:

- the native recorder's POSIX atomic call-site patcher;
- its POSIX JIT-code atomic patcher.

Shared mechanism, as neutral `stackable_linux_*` C ABI symbols:

- bounded instruction-window classification for LOCK-prefixed memory RMW
  instructions, implicit-lock memory XCHG, and MFENCE/SFENCE/LFENCE;
- caller-writable near trampoline allocation with rel32 reachability reporting.
  When no rel32-reachable mapping is available it returns a far writable
  mapping, so MCR's INT3 demotion path stays local;
- a patch strategy chooser for JMP-rel32 versus INT3, based on instruction
  length and trampoline reachability;
- a JIT executable-range registry with merge/subtract/deregister bookkeeping.

How MCR consumes it on the unmerged branch (atomic/JIT pass):

- the atomic call-site patcher delegates per-image near trampoline page
  allocation and JMP-rel32 versus INT3 reachability decisions to the shared
  helpers.
- the JIT-code atomic patcher delegates sorted executable-range
  merge/subtract/deregister bookkeeping to the shared helpers.

MCR keeps:

- instruction scanning, with decoder/relocator coverage of every instruction
  form the recorder's shared atomic-instruction matcher accepts;
- the register-saving atomic event trampoline emitter and the permission
  transition policy that makes those trampolines executable;
- SIGTRAP dispatch for short instructions, reverse patching, counters, and
  diagnostics;
- `CT_INSTRUMENT_ATOMICS` gating, locking, and integration with the
  `mmap`/`mprotect` hooks;
- atomic event, sync-id, replay, and recursion-guard policy.

### Windows Inline and No-Suspend Hooks

Recorder components:

- the native recorder's ntdll detours;
- its `LdrLoadDll` detour;
- its `GetProcAddress` detour;
- its graphics-capture hooks.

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

How MCR consumes it on the unmerged branch (parent pass 1):

- the ntdll detours use the stackable wrapper for normal, no-suspend,
  noreturn, and no-suspend noreturn installs.
- the `LdrLoadDll` detour uses it for normal and no-suspend installs and
  handler enter/leave guards.
- the `GetProcAddress` detour uses it for normal and no-suspend installs
  and handler-state checks.
- the graphics-capture hooks import the stackable wrapper as the shared compile
  point instead of compiling local inline-hook C sources.

MCR keeps stage0 discrimination, target resolution, install ordering, module
load, redirect and graphics-capture policy, trampoline consumers, event bodies,
and the diagnostics around target resolution, install ordering, and stage0
transitions.

## Remaining Validation

The first item is the migration itself; the others remain outside what a
Linux host can prove:

1. Land the migration on the recorder's mainline, or record that the recorder
   keeps its own copies of these mechanisms; which of the two is undecided.
   The branch was written against the recorder as it was on 2026-06-30, and
   the recorder's mainline has since changed the same components, so landing
   it means redoing the passes against the current recorder and then running
   the recorder's direct-syscall, vDSO, atomic-callsite and NT-detour
   regression suites with the same event stream shape.
2. Perform live Windows validation for the migrated NT-detour, `LdrLoadDll`,
   `GetProcAddress`, graphics-capture, and stage0 no-suspend install paths,
   proving the stage0/single-thread no-suspend precondition at the migrated
   call sites, and review MCR's target-resolution, install-ordering, and stage0
   diagnostics against Windows traces.
3. Perform live vDSO and POSIX atomic/JIT runtime scenarios under representative
   traced workloads. The Linux-host review exercised controlled stackable
   fixtures and targeted compile/object checks, not those full runtime paths.
4. Keep tracking the known broad host limitation of the recorder's Windows
   library initialisation module: from a Linux host,
   `nim check --os:windows -d:vcc` fails because Nim converts unrelated C
   compile pragmas to Windows-style absolute paths for graphics/OpenGL/Vulkan C
   files. On the unmerged branch the migrated Windows modules passed targeted
   cross-checks.
