## Behaviour of `dispatch`, `setOriginal`, `registerHook` and
## `currentPriority` beyond the ordering that
## `test_hook_registry_priority_order` covers: a chain with no hooks still
## reaches the original, ties keep registration order, the reentrancy guard
## is held for exactly the length of a dispatch, and each hook can read its
## own priority.

import std/unittest

import stackable_hooks/hook_registry
import stackable_hooks/reentrancy

suite "hook_registry_dispatch":
  test "a chain with only an original dispatches straight to it":
    var registry = initHookRegistry()
    var origRan = false
    proc orig(ctx: var HookContext) {.raises: [].} =
      origRan = true
      ctx.result = 7'u64

    registry.setOriginal("F", orig)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check origRan
    check ctx.result == 7'u64

  test "a single hook runs and reaches the original through callNext":
    var registry = initHookRegistry()
    var order: seq[string] = @[]
    proc only(ctx: var HookContext) {.raises: [].} =
      order.add("hook"); callNext(ctx)
    proc orig(ctx: var HookContext) {.raises: [].} =
      order.add("orig")

    registry.setOriginal("F", orig)
    registry.registerHook("F", 5, only)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check order == @["hook", "orig"]

  test "dispatching a name nothing was registered for does nothing":
    var registry = initHookRegistry()
    var ran = false
    proc orig(ctx: var HookContext) {.raises: [].} = ran = true
    registry.setOriginal("Other", orig)

    var ctx = HookContext(result: 99'u64)
    registry.dispatch("Unknown", ctx)
    check not ran
    check ctx.result == 99'u64
    check hooksAllowed()

  test "setOriginal replaces an earlier original":
    var registry = initHookRegistry()
    proc first(ctx: var HookContext) {.raises: [].} = ctx.result = 1'u64
    proc second(ctx: var HookContext) {.raises: [].} = ctx.result = 2'u64

    registry.setOriginal("F", first)
    registry.setOriginal("F", second)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check ctx.result == 2'u64

  test "hooks of equal priority run in registration order":
    var registry = initHookRegistry()
    var order: seq[string] = @[]
    proc a(ctx: var HookContext) {.raises: [].} = order.add("a"); callNext(ctx)
    proc b(ctx: var HookContext) {.raises: [].} = order.add("b"); callNext(ctx)
    proc c(ctx: var HookContext) {.raises: [].} = order.add("c"); callNext(ctx)
    proc early(ctx: var HookContext) {.raises: [].} =
      order.add("early"); callNext(ctx)

    registry.registerHook("F", 10, a)
    registry.registerHook("F", 10, b)
    registry.registerHook("F", 1, early)
    registry.registerHook("F", 10, c)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check order == @["early", "a", "b", "c"]

  test "each hook reads its own priority through currentPriority":
    var registry = initHookRegistry()
    var seen: seq[int] = @[]
    proc rec(ctx: var HookContext) {.raises: [].} =
      seen.add(currentPriority(ctx)); callNext(ctx)

    registry.registerHook("F", 30, rec)
    registry.registerHook("F", -5, rec)
    registry.registerHook("F", 12, rec)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check seen == @[-5, 12, 30]

  test "currentPriority is zero when no hook is executing":
    var registry = initHookRegistry()
    var inOriginal = -1
    proc orig(ctx: var HookContext) {.raises: [].} =
      inOriginal = currentPriority(ctx)

    registry.setOriginal("F", orig)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check inOriginal == 0

  test "the reentrancy guard is held while hooks run and released after":
    var registry = initHookRegistry()
    var depthInHook = -1
    var allowedInHook = true
    var depthInOrig = -1
    proc hook(ctx: var HookContext) {.raises: [].} =
      depthInHook = currentHookDepth()
      allowedInHook = hooksAllowed()
      callNext(ctx)
    proc orig(ctx: var HookContext) {.raises: [].} =
      depthInOrig = currentHookDepth()

    check currentHookDepth() == 0
    registry.setOriginal("F", orig)
    registry.registerHook("F", 1, hook)
    var ctx = HookContext()
    registry.dispatch("F", ctx)
    check depthInHook == 1
    check not allowedInHook
    check depthInOrig == 1
    check currentHookDepth() == 0
    check hooksAllowed()

  test "chains of different names do not see each other's hooks":
    var registry = initHookRegistry()
    var order: seq[string] = @[]
    proc fHook(ctx: var HookContext) {.raises: [].} =
      order.add("F:" & ctx.functionName); callNext(ctx)
    proc gHook(ctx: var HookContext) {.raises: [].} =
      order.add("G:" & ctx.functionName); callNext(ctx)
    proc gOrig(ctx: var HookContext) {.raises: [].} = ctx.result = 3'u64

    registry.registerHook("F", 1, fHook)
    registry.registerHook("G", 1, gHook)
    registry.setOriginal("G", gOrig)
    var ctx = HookContext()
    registry.dispatch("G", ctx)
    check order == @["G:G"]
    check ctx.result == 3'u64
