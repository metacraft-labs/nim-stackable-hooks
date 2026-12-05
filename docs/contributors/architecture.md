# Stackable Hooks — Architecture

This document describes the high-level architecture and design of `nim-stackable-hooks`.

## Core Components

The framework consists of three main parts:

1. **Hook Registry** (`hook_registry.nim`): Manages priority-ordered hook chains and provides `callNext`/`callReal` dispatching.
2. **Reentrancy Guard** (`reentrancy.nim`): Prevents recursive hook loops on the same thread using a per-thread depth guard.
3. **Auto-Propagation** (`propagation.nim` and `propagation_windows.nim`): Handles propagating loaded shim DLLs/libraries to child processes spawned by the host.

## Cross-image cooperation ☐ Planned

Gap: [issues/2026-12-05-separately-built-shims-do-not-share-a-hook-chain.md](../../issues/2026-12-05-separately-built-shims-do-not-share-a-hook-chain.md).

Shims built separately on this framework and loaded into one process share one hook chain
per target function. Each hook is one step of that chain: it calls the next step with
`callNext`, and the last step is the original function. Steps are ordered by priority,
whichever image registered them.

- **Installing.** The first shim to hook a target installs the patch. Every later shim joins
  that target's chain at its priority and installs no patch of its own.
- **`callReal`** reaches the original function, whichever image installed the patch.
- **Removing.** Removing a hook unlinks its own step and nothing else. The steps before it
  now call the step after it, and every other hook keeps running. Hooks leave in any order,
  whichever image installed the patch. The patch is removed only when the last hook leaves,
  and only then are the original bytes restored.
- **Unloading.** An image is unloaded only after its hooks have left the chain and no thread
  is executing any of its hook bodies.
- **Registry.** The chain is published through a process-wide registry whose ABI is
  versioned. A shim that finds an incompatible registry version does not install, and says
  so.

Hooks registered through one registry follow the same rules: removing one unlinks only its
step.

## Codebase Layout

```
src/
├── stackable_hooks.nim                  # Public re-export
└── stackable_hooks/
    ├── hook_registry.nim                # Priority-ordered chain dispatch
    ├── reentrancy.nim                   # Per-thread depth guard
    ├── propagation.nim                  # POSIX env-var helpers + macOS SIP rewrite
    ├── propagation_windows.nim          # Windows CreateProcess hook + DLL injection
    ├── safe_tls.nim                     # pthread-backed hostile-context-safe TLS
    ├── windows_env_block.nim            # lpEnvironment UTF-16 block encoding
    ├── windows_fork_runtime.nim         # Windows fork-runtime (MSYS/Cygwin) support
    ├── windows_injector.nim             # CreateProcessW + CreateRemoteThread injector
    ├── tools/
    │   ├── inject_helper.nim            # 64-bit injection helper executable
    │   └── wow64_proc_probe.nim         # 32-bit proc-address probe (--cpu:i386 only)
    ├── inline_hook/
    │   ├── windows_inline_hook.nim      # Nim wrapper over the C Detours-style patcher
    │   └── windows/
    │       ├── install_windows.c        # Detours-style inline JMP rel32 installer
    │       ├── length_decoder.c         # Prologue length decoding
    │       ├── rel32_fixup.c            # rel32 / RIP-relative displacement fixup
    │       └── *.h
    └── platform/
        ├── linux_preload.nim            # LD_PRELOAD + dlsym(RTLD_NEXT)
        ├── linux_image_code_ranges.nim  # SHF_EXECINSTR ranges of a mapped ELF image (what the scanner may decode)
        ├── linux_raw_syscalls.nim       # x86-64 + 32-bit ARM (armhf) raw-syscall substrate
        ├── linux_raw_syscalls_aarch64.nim  # AArch64 body patch + trampolines
        ├── macos_bodypatch.nim          # DYLD_INSERT_LIBRARIES + body patch
        └── windows_iat_patcher.nim      # PE Import Address Table patcher
tests/
├── corpus.nim                           # THE test corpus + cross-target matrix
└── test_*.nim                           # Acceptance and unit tests
```

(This listing had gone stale — it named `linux_backend.nim`,
`freebsd_backend.nim` and `macos_backend.nim`, none of which exist, and
omitted the whole Windows injector tree. It is now checked against reality
by `tests/test_lane_registration.nim`, which fails if any `src/**/*.nim`
is absent from `tests/corpus.nim`.)

## Testing & Verification

Three runners execute this repo's tests:

| Runner        | Entry point                                                         |
| ------------- | ------------------------------------------------------------------- |
| `just test`   | delegates to `repro test`                                           |
| `nimble test` | the `test` task in `stackable_hooks.nimble`                         |
| `repro test`  | the edges `repro.nim` emits (`.github/workflows/ci-reprobuild.yml`) |

**All three read one list: `tests/corpus.nim`.** Each entry declares the
`nim` `(--os, --cpu)` targets its source compiles for, and that single list
decides both which tests this host builds and runs (`runsOnHost`) and which
targets the cross-target compile matrix checks. Add a test file, add it
there — `tests/test_lane_registration.nim` fails the build otherwise, and it
also fails if either lane grows a test path of its own.

- Run all tests: `just test` (or `nimble test`)
- Compile-check every platform arm from this host:
  `just check-cross-targets`
- Run individual tests:
  ```bash
  nim c -r tests/test_smoke.nim
  nim c -r tests/test_hook_registry_priority_order.nim
  nim c -r tests/test_reentrancy_guard_prevents_recursion.nim
  ```

Note that a plain `nim check` of the umbrella is not sufficient verification
of the Windows/macOS arms: `src/stackable_hooks.nim` imports the Windows tree
only `when defined(windows)`, so a bogus symbol in
`src/stackable_hooks/windows_injector.nim` does not redden it on Linux or
macOS. `just check` therefore also checks that file for both Windows CPUs, and
the exhaustive matrix runs inside the suite.

## Consumer Integration

Consumers (such as `io-mon` or `CodeTracer`) import this package either via nimble or by mapping the path in their `config.nims`:

```nim
# consumer's config.nims
addPackagePath("STACKABLE_HOOKS_SRC", [
  ".." / "nim-stackable-hooks" / "src",
  "libs" / "vendor" / "nim-stackable-hooks" / "src",
], "stackable_hooks.nim")
```

macOS spawn propagation resolves each SIP replacement through
`resolveSipReplacement`: the invocation's `CT_SANDBOX_TOOLS_DIR`, then
`STACKABLE_HOOKS_TOOLS_DIR`, then the build-embedded shipped tools directory.
Set `STACKABLE_HOOKS_BUILT_TOOLS_DIR` while compiling (or the Nim strdefine
`StackableHooksBuiltToolsDir`) to retain that bundle independently of runtime
`PATH`. Candidates must be executable and their canonical targets must be
outside SIP prefixes. Missing or invalid candidates fall through; an unavailable
tool keeps its original path so the consumer can report incomplete capture.
Tests of the unavailable-tools case explicitly compile an empty strdefine or
build environment value, preserving their negative controls in packaged shells.
