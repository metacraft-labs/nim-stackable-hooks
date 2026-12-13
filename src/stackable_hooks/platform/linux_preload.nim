when not defined(linux):
  {.error: "stackable_hooks/platform/linux_preload is Linux-only".}

## Policy-free helper primitives for traditional Linux LD_PRELOAD shims.
##
## Consumers still own the exported interpose symbols, target list, hook bodies,
## and observation policy. This module only centralizes reusable mechanics that
## every preload shim otherwise reimplements: `RTLD_NEXT` lookup and a small
## thread-local reentrancy depth used to bypass hooks while resolving or
## forwarding.

{.emit: """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>

/* OWN-IMAGE CALLERS ONLY. The functions below that change hook dispatch or
 * the code patches are reachable as code in every process the image is
 * loaded into. Each one checks that its caller lies in this image's own
 * executable segments (found when the image is loaded); a call from anywhere
 * else does nothing, and the consumer is told through the optional
 * `stackable_linux_on_foreign_call`, which it may define (a monitor records
 * the attempt). The check reads the return address: the checked functions
 * are never inlined, and a consumer that calls one in tail position should
 * build without sibling calls. */
static uintptr_t stackable_linux_preload_own_lo = 0, stackable_linux_preload_own_hi = 0;
static int stackable_linux_preload_own_known = 0;
static int stackable_linux_preload_own_cb(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  uintptr_t self = (uintptr_t)data;
  int mine = 0;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD) continue;
    uintptr_t lo = (uintptr_t)info->dlpi_addr + ph->p_vaddr;
    if (self >= lo && self < lo + ph->p_memsz) mine = 1;
  }
  if (!mine) return 0;
  uintptr_t lo_all = UINTPTR_MAX, hi_all = 0;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
    uintptr_t lo = (uintptr_t)info->dlpi_addr + ph->p_vaddr;
    if (lo < lo_all) lo_all = lo;
    if (lo + ph->p_memsz > hi_all) hi_all = lo + ph->p_memsz;
  }
  if (hi_all > lo_all) {
    stackable_linux_preload_own_lo = lo_all;
    stackable_linux_preload_own_hi = hi_all;
    __atomic_store_n(&stackable_linux_preload_own_known, 1, __ATOMIC_RELEASE);
  }
  return 1;
}
static void stackable_linux_preload_own_find(void) {
  if (__atomic_load_n(&stackable_linux_preload_own_known, __ATOMIC_ACQUIRE)) return;
  dl_iterate_phdr(stackable_linux_preload_own_cb, (void *)(uintptr_t)&stackable_linux_preload_own_find);
}
__attribute__((constructor(101))) static void stackable_linux_preload_own_ctor(void) {
  stackable_linux_preload_own_find();
}
extern void stackable_linux_on_foreign_call(void) __attribute__((weak));
__attribute__((noinline)) static int stackable_linux_preload_own_caller(const void *ra) {
  if (!__atomic_load_n(&stackable_linux_preload_own_known, __ATOMIC_ACQUIRE)) stackable_linux_preload_own_find();
  if (!__atomic_load_n(&stackable_linux_preload_own_known, __ATOMIC_ACQUIRE)) return 1;
  uintptr_t a = (uintptr_t)ra;
  if (a >= stackable_linux_preload_own_lo && a < stackable_linux_preload_own_hi) return 1;
  if (stackable_linux_on_foreign_call != NULL) stackable_linux_on_foreign_call();
  return 0;
}
#define STACKABLE_LINUX_PRELOAD_OWN_CALLER_ONLY(...) do { \
  if (!stackable_linux_preload_own_caller(__builtin_return_address(0))) return __VA_ARGS__; \
} while (0)

static __thread int stackable_linux_preload_hook_depth = 0;

void *stackable_linux_preload_resolve_next(const char *name) {
  stackable_linux_preload_hook_depth++;
  void *result = dlsym(RTLD_NEXT, name);
  stackable_linux_preload_hook_depth--;
  return result;
}

int stackable_linux_preload_current_depth(void) {
  return stackable_linux_preload_hook_depth;
}

int stackable_linux_preload_hooks_allowed(void) {
  return stackable_linux_preload_hook_depth == 0;
}

__attribute__((noinline)) void stackable_linux_preload_enter_hook(void) { STACKABLE_LINUX_PRELOAD_OWN_CALLER_ONLY();
  stackable_linux_preload_hook_depth++;
}

void stackable_linux_preload_exit_hook(void) {
  if (stackable_linux_preload_hook_depth > 0) {
    stackable_linux_preload_hook_depth--;
  }
}
""".}

proc resolveNextSymbol*(name: cstring): pointer
  {.importc: "stackable_linux_preload_resolve_next", cdecl, raises: [].}
  ## Resolve a symbol using `dlsym(RTLD_NEXT, name)` while suppressing nested
  ## preload hooks on the current thread.

proc currentPreloadHookDepth*(): cint
  {.importc: "stackable_linux_preload_current_depth", cdecl, raises: [].}
  ## Return the current thread's preload-hook reentrancy depth.

proc preloadHooksAllowed*(): cint
  {.importc: "stackable_linux_preload_hooks_allowed", cdecl, raises: [].}
  ## Non-zero when a preload wrapper may dispatch into consumer hook bodies.

proc enterPreloadHook*()
  {.importc: "stackable_linux_preload_enter_hook", cdecl, raises: [].}
  ## Enter a consumer hook body or other hook-suppressed section.

proc exitPreloadHook*()
  {.importc: "stackable_linux_preload_exit_hook", cdecl, raises: [].}
  ## Leave a consumer hook body or other hook-suppressed section.
