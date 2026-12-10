## The public reentrancy surface that `test_reentrancy_guard_prevents_recursion`
## and `test_explicit_hook_suppression` leave unchecked:
##
## * an unbalanced `exitHook` saturates at zero instead of closing the gate;
## * the `hookDepth` compatibility setter and `withReentrancy` (the
##   value-returning form) at depth zero and inside a hook;
## * the named brackets `enterHookN` / `exitHookN` and the per-thread
##   ancestor-name stack behind them, rendered by `ctDepthTraceSnapshot` as
##   `outer>middle>inner` with `?` for an anonymous frame, truncated to
##   `cap - 1` bytes and always NUL-terminated;
## * `suppressHooksForCurrentThread` parking the depth counter at 1, and the
##   C-callable `ctHooksExplicitlySuppressedForCurrentThread` predicate.
##
## Suppression is permanent for a thread, so those cases run on a thread of
## their own.

import std/unittest

import stackable_hooks/reentrancy

proc snapshot(cap: int): tuple[text: string, written: int] =
  var buf = newString(max(cap, 1) + 8)
  let written = int(ctDepthTraceSnapshot(cstring(buf), cint(cap)))
  (text: $cstring(buf), written: written)

type SuppressionObservation = object
  depthAfter: int
  explicitAfter: bool
  exportedBefore: cint
  exportedAfter: cint
  allowedAfter: bool

var observed: SuppressionObservation
var voidBodyDepth = -1

proc recordDepth() {.nimcall, raises: [].} =
  {.cast(gcsafe).}:
    voidBodyDepth = currentHookDepth()

proc suppressOnFreshThread() {.thread.} =
  {.cast(gcsafe).}:
    observed.exportedBefore = ctHooksExplicitlySuppressedForCurrentThread()
    suppressHooksForCurrentThread()
    observed.depthAfter = currentHookDepth()
    observed.explicitAfter = hooksExplicitlySuppressedForCurrentThread()
    observed.exportedAfter = ctHooksExplicitlySuppressedForCurrentThread()

proc setterOnFreshThread() {.thread.} =
  {.cast(gcsafe).}:
    `hookDepth=`(3)
    observed.depthAfter = currentHookDepth()
    observed.allowedAfter = hooksAllowed()

suite "reentrancy depth bookkeeping":
  test "an unbalanced exitHook leaves the depth at zero":
    check currentHookDepth() == 0
    exitHook()
    check currentHookDepth() == 0
    check hooksAllowed()

  test "withHookGuard brackets its body with one level of depth":
    var inside = -1
    withHookGuard:
      inside = currentHookDepth()
    check inside == 1
    check currentHookDepth() == 0

  test "the hookDepth setter writes the per-thread depth":
    var t: Thread[void]
    createThread(t, setterOnFreshThread)
    joinThread(t)
    check observed.depthAfter == 3
    check not observed.allowedAfter
    check currentHookDepth() == 0 # the main thread's depth is untouched

  test "withReentrancy returns the body's value at depth zero":
    proc body(): int {.nimcall, raises: [].} = 40 + currentHookDepth()
    check withReentrancy(body) == 40
    check currentHookDepth() == 0

  test "withReentrancy runs its body one level lower and restores it":
    proc body(): int {.nimcall, raises: [].} = currentHookDepth()
    enterHook()
    enterHook()
    check withReentrancy(body) == 1
    check currentHookDepth() == 2
    exitHook()
    exitHook()
    check currentHookDepth() == 0

  test "withReentrancyVoid at depth zero leaves the depth at zero":
    voidBodyDepth = -1
    withReentrancyVoid(recordDepth)
    check voidBodyDepth == 0
    check currentHookDepth() == 0
    check hooksAllowed()

suite "named hook brackets and the ancestor-name stack":
  test "the stack starts empty and renders as an empty string":
    check ctDepthTraceGetDepth() == 0
    let s = snapshot(64)
    check s.text == ""
    check s.written == 0

  test "enterHookN / exitHookN move both the depth and the name stack":
    enterHookN("outer")
    check currentHookDepth() == 1
    check ctDepthTraceGetDepth() == 1
    check not hooksAllowed()
    exitHookN("outer")
    check currentHookDepth() == 0
    check ctDepthTraceGetDepth() == 0
    check hooksAllowed()

  test "nested names render outermost first, separated by '>'":
    enterHookN("outer")
    enterHookN("middle")
    enterHookN("inner")
    let s = snapshot(64)
    check s.text == "outer>middle>inner"
    check s.written == "outer>middle>inner".len
    exitHookN("inner")
    check snapshot(64).text == "outer>middle"
    exitHookN("middle")
    exitHookN("outer")
    check snapshot(64).text == ""

  test "an anonymous frame renders as '?'":
    enterHookN("outer")
    ctDepthTracePush(nil)
    enterHookN("inner")
    check snapshot(64).text == "outer>?>inner"
    exitHookN("inner")
    ctDepthTracePop()
    exitHookN("outer")
    check ctDepthTraceGetDepth() == 0

  test "the snapshot truncates to cap - 1 bytes and stays NUL-terminated":
    enterHookN("outer")
    enterHookN("middle")
    var buf = newString(16)
    for i in 0 ..< buf.len: buf[i] = 'Z'
    let written = ctDepthTraceSnapshot(cstring(buf), 8)
    check written == 7
    check buf[0 ..< 7] == "outer>m"
    check buf[7] == '\0'
    check buf[8] == 'Z' # nothing written past the buffer it was given
    # A cap that ends right after a separator.
    check snapshot(7).text == "outer>"
    check snapshot(1).text == ""
    check snapshot(1).written == 0
    exitHookN("middle")
    exitHookN("outer")

  test "a zero-capacity snapshot writes nothing":
    enterHookN("outer")
    var buf = "ZZZZ"
    check ctDepthTraceSnapshot(cstring(buf), 0) == 0
    check buf == "ZZZZ"
    check ctDepthTraceSnapshot(nil, 16) == 0
    exitHookN("outer")

  test "popping an empty stack saturates at zero":
    check ctDepthTraceGetDepth() == 0
    ctDepthTracePop()
    check ctDepthTraceGetDepth() == 0
    enterHookN("after")
    check snapshot(64).text == "after"
    exitHookN("after")
    check ctDepthTraceGetDepth() == 0

  test "depth past the 16-name cap stays balanced":
    for i in 0 ..< 20:
      enterHookN("f")
    check ctDepthTraceGetDepth() == 20
    check currentHookDepth() == 20
    for i in 0 ..< 20:
      exitHookN("f")
    check ctDepthTraceGetDepth() == 0
    check currentHookDepth() == 0
    enterHookN("fresh")
    check snapshot(64).text == "fresh"
    exitHookN("fresh")

suite "explicit suppression on a fresh thread":
  test "suppressHooksForCurrentThread parks the depth at 1 and sets the flag":
    var t: Thread[void]
    createThread(t, suppressOnFreshThread)
    joinThread(t)
    check observed.exportedBefore == 0
    check observed.depthAfter == 1
    check observed.explicitAfter
    check observed.exportedAfter == 1
    # The main thread is not affected.
    check not hooksExplicitlySuppressedForCurrentThread()
    check ctHooksExplicitlySuppressedForCurrentThread() == 0
    check hooksAllowed()
