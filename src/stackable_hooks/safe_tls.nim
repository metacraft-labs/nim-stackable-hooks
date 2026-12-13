## Hostile-context-safe thread-local storage for injected shims.
##
## An interpose / inline-hook shim runs its hooks in contexts where touching
## ORDINARY thread-local storage is unsafe:
##
##   * INSIDE libmalloc — libmalloc grows an arena via `mmap` while holding its
##     arena lock, so a hook on `mmap` runs with that lock held;
##   * from a signal handler;
##   * on a thread created BEFORE the shim's image was mapped (see
##     `reentrancy.nim` for the Windows .NET-CLR variant of this).
##
## The hazard (macOS, verified). A Nim `{.threadvar.}` or a C `__thread` /
## `_Thread_local` — with ANY `tls_model`, including `initial-exec` — is, in a
## dlopen'd / DYLD_INSERT_LIBRARIES image, a dyld **TLV**. The FIRST access on a
## given thread calls `tlv_get_addr -> tlv_allocate_and_initialize_for_key ->
## malloc`. Reached from inside libmalloc that re-enters the allocator under its
## own lock and corrupts the heap → SIGSEGV. Measured with a minimal `mmap`
## interpose hook: touching a `_Thread_local(initial-exec)` counter crashes
## `rustc` 6/6; the identical hook using the accessors below is safe 0/6.
##
## The safe primitive. `pthread_getspecific` / `pthread_setspecific` (Windows:
## `TlsGetValue` / `TlsSetValue` over a `TlsAlloc` slot) on an inline key. Which
## keys are inline on each platform, and what key creation does with one that
## is not, is stated in `docs/compilation-settings.md`, "The safe primitive".
##
## Two rules for using this safely from a hostile context:
##   1. Create the key ONCE, at shim-constructor time, on the main thread
##      (`stackableSafeTlsCreate`), never lazily from a hook.
##   2. The accessors are plain C functions (`{.emit.}`) with thin Nim wrappers.
##      When the surrounding code path can run inside libmalloc, call the C
##      accessors (`stackable_safe_tls_get` / `_set`) directly from your C thunk,
##      or ensure the Nim wrapper is compiled magic-free (`{.raises: [].}`,
##      `--stackTrace:off`, and no `--exceptions:goto` error-flag on the path) —
##      otherwise ENTERING the Nim wrapper itself touches the `nimInErrorMode` /
##      `framePtr` threadvars and re-introduces the very TLV-malloc it avoids.
##      See `docs/compilation-settings.md`.
##
## The stored value is a single opaque machine word (`uint`): use it for a small
## re-entrancy depth, a boolean flag, or a cast pointer.

{.push raises: [].}

{.emit: """
#include <stddef.h>   /* size_t — pointer-sized on ILP32/LP64/LLP64, unlike `unsigned long` */

/* A hostile-context-safe per-thread word. The key is created ONCE at
 * construction (main thread); the get/set accessors read/write the calling
 * thread's slot for an inline key (docs/compilation-settings.md, "The safe
 * primitive"). Windows: TlsAlloc + TlsGetValue/TlsSetValue (see
 * reentrancy.nim's TlsAlloc-fix note on why not __declspec(thread)). POSIX:
 * pthread_getspecific/setspecific. NOTE: `size_t` is used throughout so a pointer-sized value is not
 * truncated on LLP64 (Win64), where `unsigned long` is 32-bit. */
#if defined(_WIN32)
#  include <windows.h>
static int stackable_safe_tls_create(size_t *out_key) {
  DWORD idx = TlsAlloc();
  if (idx == TLS_OUT_OF_INDEXES) return 1;
  /* Only the first TLS_MINIMUM_AVAILABLE (64) indexes live in the TEB; a
   * higher one is in an expansion block allocated on first use. */
  if (idx >= TLS_MINIMUM_AVAILABLE) {
    (void)TlsFree(idx);
    return 1;
  }
  *out_key = (size_t)idx;
  return 0;
}
static size_t stackable_safe_tls_get(size_t key) {
  return (size_t)(SIZE_T)TlsGetValue((DWORD)key);   /* NULL (0) until first set */
}
static void stackable_safe_tls_set(size_t key, size_t value) {
  (void)TlsSetValue((DWORD)key, (LPVOID)(SIZE_T)value);
}
#else
#  include <pthread.h>
/* Whether a key's per-thread slot is inline on the running libc (see
 * docs/compilation-settings.md, "The safe primitive"). */
static int stackable_safe_tls_key_is_inline(pthread_key_t k) {
#  if defined(__FreeBSD__)
  /* libthr callocs a thread's whole key array on its first set of any key. */
  (void)k;
  return 0;
#  elif defined(__GLIBC__)
  /* Only the first PTHREAD_KEY_2NDLEVEL_SIZE (32) keys live in the thread
   * descriptor; a higher key's first set callocs a second-level block. */
  return (size_t)k < 32;
#  else
  /* macOS: every key is in the thread's TSD array. musl: every key's slot is
   * in an array allocated with the thread. */
  (void)k;
  return 1;
#  endif
}
static int stackable_safe_tls_create(size_t *out_key) {
  pthread_key_t k;
  int rc = pthread_key_create(&k, (void (*)(void *))0);
  if (rc != 0) return rc;
  if (!stackable_safe_tls_key_is_inline(k)) {
    (void)pthread_key_delete(k);
    return 1;
  }
  *out_key = (size_t)k;
  return 0;
}
static size_t stackable_safe_tls_get(size_t key) {
  return (size_t)pthread_getspecific((pthread_key_t)key);
}
static void stackable_safe_tls_set(size_t key, size_t value) {
  (void)pthread_setspecific((pthread_key_t)key, (void *)value);
}
#endif
""".}

type
  SafeTls* = object
    ## A hostile-context-safe thread-local word, backed by a pthread key (POSIX)
    ## or a TlsAlloc slot (Windows). Value-typed and cheap to copy; the identity
    ## is the underlying key.
    key: csize_t
    valid: bool

proc stackableSafeTlsCreateImpl(outKey: ptr csize_t): cint
  {.importc: "stackable_safe_tls_create", nodecl.}
proc stackableSafeTlsGetImpl(key: csize_t): csize_t
  {.importc: "stackable_safe_tls_get", nodecl.}
proc stackableSafeTlsSetImpl(key: csize_t; value: csize_t)
  {.importc: "stackable_safe_tls_set", nodecl.}

proc stackableSafeTlsCreate*(): SafeTls =
  ## Allocate a hostile-context-safe thread-local word. Call ONCE, from the shim
  ## constructor, on the main thread — NEVER lazily from a hook (key creation is
  ## not itself hostile-context-safe). Raises `OSError`-free.
  ##
  ## Only a key whose slot is inline on the running libc or OS is kept (glibc:
  ## keys below 32; Windows: indexes below 64; FreeBSD: none; macOS and musl:
  ## all — see docs/compilation-settings.md, "The safe primitive"). A key outside
  ## that range would make a thread's first `set` allocate, so it is deleted
  ## again and the result is invalid, as it is when key creation itself fails
  ## (PTHREAD_KEYS_MAX / TLS_OUT_OF_INDEXES). Check `isValid`: an invalid
  ## `SafeTls` owns no key, reads 0 and ignores writes.
  var k: csize_t = 0
  if stackableSafeTlsCreateImpl(addr k) == 0:
    SafeTls(key: k, valid: true)
  else:
    SafeTls(key: 0, valid: false)

proc isValid*(t: SafeTls): bool {.inline.} =
  ## False if key creation failed or returned a key outside the inline range
  ## (see `stackableSafeTlsCreate`). Normally true.
  t.valid

proc get*(t: SafeTls): uint =
  ## Read this thread's word (0 until first `set` on the thread). Safe from a
  ## hostile context PROVIDED the caller reaches here without touching other
  ## thread-locals (see the module note on magic-free compilation).
  ##
  ## NOT `{.inline.}` on purpose: the C accessor it forwards to is `static`, so it
  ## must be CALLED from this module's translation unit rather than inlined into a
  ## caller's. A C thunk on a genuine hostile hot path (running inside libmalloc)
  ## should instead inline the two-line `pthread_getspecific` / `TlsGetValue`
  ## pattern directly (see the `{.emit.}` above) — the same primitive, no cross-TU
  ## call.
  if not t.valid: return 0
  uint(stackableSafeTlsGetImpl(t.key))

proc set*(t: SafeTls; value: uint) =
  ## Write this thread's word. Same hostile-context caveat as `get`. A no-op on
  ## an invalid `SafeTls`, which owns no key.
  if t.valid:
    stackableSafeTlsSetImpl(t.key, csize_t(value))

{.pop.}
