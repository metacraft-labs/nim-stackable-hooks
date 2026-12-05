## docs/compilation-settings.md, "The safe primitive": `safe_tls` accepts only
## an inline key. On glibc the first PTHREAD_KEY_2NDLEVEL_SIZE (32) keys live in
## the thread descriptor; a thread's first `pthread_setspecific` of a higher key
## `calloc`s a second-level block, which re-enters the allocator from a hostile
## context. A key creation that lands beyond the inline range must fail and
## `isValid` must report it.
##
## Expected to fail until `safe_tls` checks the key range. The fix flips it.

import std/unittest
import stackable_hooks/safe_tls

when defined(linux):
  type PthreadKey {.importc: "pthread_key_t", header: "<pthread.h>".} = cuint
  proc pthread_key_create(k: ptr PthreadKey; d: pointer): cint
    {.importc, header: "<pthread.h>".}

  const glibcInlineKeys = 32  # PTHREAD_KEY_2NDLEVEL_SIZE

  suite "safe_tls refuses a key outside the inline range":
    test "a key at or above 32 on glibc is reported invalid":
      # Use up the inline range the way a host and its other libraries do.
      var last: PthreadKey
      for i in 0 ..< glibcInlineKeys + 8:
        doAssert pthread_key_create(addr last, nil) == 0
      # Vacuity guard: the next key really is beyond the inline range.
      doAssert int(last) >= glibcInlineKeys, "keys did not reach the second level"
      let t = stackableSafeTlsCreate()
      check not t.isValid
