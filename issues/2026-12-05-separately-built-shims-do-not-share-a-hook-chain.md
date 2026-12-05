# Separately built shims do not share a hook chain

Status: open (a gap against a planned design; no test captures it yet). Observed at `agents` `88de09a`.

## Expected

[docs/contributors/architecture.md § Cross-image cooperation](../docs/contributors/architecture.md#cross-image-cooperation--planned):
shims built separately and loaded into one process share one hook chain per target
function, the first shim installs the patch, later shims join at their priority, removing a
hook unlinks only its own step in any order, and the patch is removed only with the last hook.

## Observed (from reading the code)

- `HookRegistry` (`src/stackable_hooks/hook_registry.nim`) is a plain object each caller
  creates with `initHookRegistry()`. Nothing publishes it across images, so each image
  dispatches only its own chain. It has `registerHook` and no way to remove a hook.
- The Windows inline hooks keep per-image state (`static ct_hook_entry_t g_hooks[...]` in
  `src/stackable_hooks/inline_hook/windows/install_windows.c`), each with the "original
  prologue bytes (saved for uninstall)". When two images patch one function and the first
  uninstalls, it writes back the bytes it saved and removes the second image's patch.
- No consumer loads two stackable shims into one process today.

## Plan

1. A process-wide registry with a versioned ABI that every stackable shim joins, holding one
   chain per target; an image that finds an incompatible version does not install and says so.
2. Hook removal: unlink one step, in any order; restore the original bytes only when the
   chain becomes empty; wait until no thread is inside an image's hook bodies before it is
   unloaded.
3. Each patching backend (Windows inline and IAT, macOS body patch, Linux raw-syscall body
   patch) installs through that registry instead of keeping its own saved bytes.
4. Test: two shared libraries built separately from the framework, each hooking one
   exported function of a fixture library at distinct priorities, loaded into one process.
   It asserts that a call runs both hooks in priority order and reaches the original; then
   removes the first image's hook and asserts the second still runs and the call still
   reaches the original; then repeats with the opposite install and removal orders. Control:
   two hooks in one registry. Linux and Windows variants.

The test is not written yet: it needs the removal API and the shared registry to name, and
the test runners have no expected-failure marker.
