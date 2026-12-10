## test_safe_tls_inline_key_range — `stackableSafeTlsCreate` keeps only a key
## whose slot is inline (docs/compilation-settings.md, "The safe primitive").
##
## On glibc only the first 32 pthread keys live in the thread descriptor; a
## thread's first `pthread_setspecific` of a higher key `calloc`s a
## second-level block, which is exactly what a hook running inside the
## allocator must never do. So once keys 0..31 are taken, the key glibc hands
## to `stackableSafeTlsCreate` must be refused, deleted again, and reported
## through `isValid`. On musl every key is inline, so the same key is kept.
##
## No mocks: the test takes the real low keys with `pthread_key_create`
## (glibc and musl both hand out the lowest free key), then checks that the
## key the safe-TLS constructor was given is free again afterwards.

when not defined(linux):
  {.error: "test_safe_tls_inline_key_range is Linux-only".}

import std/[posix, unittest]
import stackable_hooks/safe_tls

{.emit: """
#include <features.h>
static int safeTlsTestIsGlibc(void) {
#if defined(__GLIBC__)
  return 1;
#else
  return 0;
#endif
}
""".}
proc safeTlsTestIsGlibc(): cint {.importc, nodecl.}

const glibcInlineKeys = 32   # glibc's PTHREAD_KEY_2NDLEVEL_SIZE

proc newRawKey(): Pthread_key =
  doAssert pthread_key_create(addr result, nil) == 0

suite "safe_tls refuses a pthread key outside the inline range":
  # Take every free key below the inline limit, so the next key handed out is
  # the first one past it.
  var fillers: seq[Pthread_key]
  while true:
    let k = newRawKey()
    fillers.add k
    if int(k) >= glibcInlineKeys - 1:
      break
  check int(fillers[^1]) == glibcInlineKeys - 1

  # The key the constructor will be given: the lowest free one.
  let next = newRawKey()
  doAssert pthread_key_delete(next) == 0
  check int(next) >= glibcInlineKeys

  test "the first key past the inline range is refused on glibc, kept on musl":
    let t = stackableSafeTlsCreate()
    let afterwards = newRawKey()
    if safeTlsTestIsGlibc() != 0:
      check not t.isValid
      # The refused key was deleted, so it is the lowest free key again.
      check afterwards == next
      # A refused SafeTls never touches a key: it reads 0 and ignores writes,
      # so it cannot alias the key `afterwards` now owns.
      doAssert pthread_setspecific(afterwards, cast[pointer](7)) == 0
      t.set(42)
      check t.get == 0'u
      check pthread_getspecific(afterwards) == cast[pointer](7)
    else:
      check t.isValid
      check afterwards != next
      t.set(42)
      check t.get == 42'u
    doAssert pthread_key_delete(afterwards) == 0

  test "a key inside the inline range is kept":
    doAssert pthread_key_delete(fillers[^1]) == 0
    let t = stackableSafeTlsCreate()
    check t.isValid
    t.set(5)
    check t.get == 5'u
    fillers.setLen(fillers.len - 1)

  for k in fillers:
    doAssert pthread_key_delete(k) == 0
