## The lock that serialises every code-patch write on Linux.
##
## Each patch writer in `linux_raw_syscalls` (x86-64 and 32-bit ARM) and
## `linux_raw_syscalls_aarch64` makes the target page writable with a raw
## `mprotect`, writes, and makes the page `R-X` again. Two writers on one
## page must not interleave: when the second finishes first, its `R-X` lands
## between the first one's `mprotect` and its write, and the write faults
## (SIGSEGV in the patched process). Concurrent writers are ordinary for a
## monitor: two threads `dlopen` at once and both scans walk the same pages.
## So every write-enable / write / write-disable sequence runs under the one
## lock defined here.
##
## The lock must work where the writers work, which constrains it:
##
## * **No libc.** The writers serve no-libc / static-runtime consumers (the
##   fixed-page-size variants), and run inside syscall hooks. The lock is a
##   word taken with compiler atomics; it makes only raw system calls,
##   through the architecture's own raw-syscall entry, which the module that
##   splices this code names as `STACKABLE_PATCH_LOCK_SYSCALL6`.
## * **Async-signal-safe.** A signal handler that patches (a monitor's hook
##   run from a handler) must not run on a thread that holds the lock: it
##   would spin on a lock its own thread holds, and without the lock its
##   inner transaction would end `R-X` under the outer one's write. The lock
##   is held with every asynchronous signal blocked (raw `rt_sigprocmask`),
##   so a handler runs only after the transaction. The synchronous fault and
##   trap signals (SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS) stay
##   unblocked: the kernel kills a process outright when one of them is
##   raised while blocked, and a trapped instruction inside the transaction
##   (`__clear_cache` reaching a patched `svc` on ARM) must still reach its
##   handler. Such a handler serves the trapped call and does not patch.
## * **Fork-safe.** A fork taken by another thread while the lock is held
##   copies the word as held into a child where its holder does not exist.
##   The word therefore lives on its own anonymous page marked
##   `MADV_WIPEONFORK` (Linux 4.14 and later): the kernel hands a fork child
##   a zeroed, unlocked page, while a `CLONE_VM` child (`vfork`,
##   `posix_spawn`) shares the real page and waits for the real holder.
##   https://man7.org/linux/man-pages/man2/madvise.2.html
##   Where the page cannot be mapped or the kernel refuses `MADV_WIPEONFORK`,
##   the word is a static one holding the holder's process id, and a process
##   that finds it held under another process id takes it over (it was
##   copied by a fork). On such a kernel a `CLONE_VM` child that patches
##   while a parent thread holds the lock takes it over too.
##
## One loaded copy of this library has one lock. Two copies that both patch
## in one process are not serialised against each other; a consumer that may
## be loaded twice must let only one copy patch.
##
## The module only provides the C text; it is spliced with `{.emit.}` into
## the C of each patching module, after that module's raw-syscall entry is
## declared.

{.used.}

const linuxPatchWriteLockC* = """
/* ---- the patch write lock (see linux_patch_write_lock.nim) ---- */
#include <stdint.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

struct stackable_linux_patch_lock {
  int *word;
  uint64_t saved_mask;
  int mask_saved; /* release restores saved_mask only when this is set */
};

static int *stackable_linux_patch_lock_word_ptr = 0;
static int stackable_linux_patch_lock_static_word = 0;

static int stackable_linux_patch_lock_raw_failed(long rc) {
  return (unsigned long)rc > (unsigned long)-4096L;
}

static long stackable_linux_patch_lock_raw_mmap_page(void) {
#ifdef SYS_mmap2
  return STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_mmap2, 0, 4096,
      (long)(PROT_READ | PROT_WRITE), (long)(MAP_PRIVATE | MAP_ANONYMOUS), -1, 0);
#else
  return STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_mmap, 0, 4096,
      (long)(PROT_READ | PROT_WRITE), (long)(MAP_PRIVATE | MAP_ANONYMOUS), -1, 0);
#endif
}

/* The lock word, set up on first use. A word on a wipe-on-fork page is
 * preferred; the static word is the fallback described above. Concurrent
 * first uses race to publish their page and the losers unmap theirs. */
static int *stackable_linux_patch_lock_word(void) {
  int *word = __atomic_load_n(&stackable_linux_patch_lock_word_ptr, __ATOMIC_ACQUIRE);
  if (word != 0) return word;
  int *fresh = &stackable_linux_patch_lock_static_word;
  long page = stackable_linux_patch_lock_raw_mmap_page();
  if (!stackable_linux_patch_lock_raw_failed(page)) {
    long advised = STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_madvise, page, 4096,
                                                 (long)MADV_WIPEONFORK, 0, 0, 0);
    if (advised == 0) {
      fresh = (int *)(uintptr_t)page;
    } else {
      (void)STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_munmap, page, 4096, 0, 0, 0, 0);
    }
  }
  int *expected = 0;
  if (__atomic_compare_exchange_n(&stackable_linux_patch_lock_word_ptr, &expected,
                                  fresh, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    return fresh;
  }
  if (fresh != &stackable_linux_patch_lock_static_word) {
    (void)STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_munmap, (long)(uintptr_t)fresh,
                                        4096, 0, 0, 0, 0);
  }
  return expected;
}

static void stackable_linux_patch_lock_pause(unsigned spins) {
  if ((spins & 63u) == 63u) {
    (void)STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    return;
  }
#if defined(__x86_64__) || defined(__i386__)
  __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
  __asm__ __volatile__("yield" ::: "memory");
#endif
}

/* Every signal except the synchronous fault and trap signals. Bit n-1 is
 * signal n in the kernel's sigset (8 bytes on every Linux ABI built here). */
static uint64_t stackable_linux_patch_lock_mask(void) {
  uint64_t mask = ~(uint64_t)0;
  mask &= ~((uint64_t)1 << (SIGILL - 1));
  mask &= ~((uint64_t)1 << (SIGTRAP - 1));
  mask &= ~((uint64_t)1 << (SIGBUS - 1));
  mask &= ~((uint64_t)1 << (SIGFPE - 1));
  mask &= ~((uint64_t)1 << (SIGSEGV - 1));
  mask &= ~((uint64_t)1 << (SIGSYS - 1));
  return mask;
}

static void stackable_linux_patch_lock_acquire(struct stackable_linux_patch_lock *lock) {
  uint64_t block = stackable_linux_patch_lock_mask();
  lock->saved_mask = 0;
  lock->mask_saved = STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_rt_sigprocmask,
      (long)SIG_BLOCK, (long)(uintptr_t)&block,
      (long)(uintptr_t)&lock->saved_mask, 8, 0, 0) == 0;
  int *word = stackable_linux_patch_lock_word();
  int self = (int)STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (self == 0) self = 1;
  for (unsigned spins = 0;; ++spins) {
    int seen = __atomic_load_n(word, __ATOMIC_RELAXED);
    if (seen == 0 ||
        (word == &stackable_linux_patch_lock_static_word && seen != self)) {
      /* Free, or (static word only) left held by a fork parent. */
      if (__atomic_compare_exchange_n(word, &seen, self, 0, __ATOMIC_ACQUIRE,
                                      __ATOMIC_RELAXED)) {
        lock->word = word;
        return;
      }
    }
    stackable_linux_patch_lock_pause(spins);
  }
}

static void stackable_linux_patch_lock_release(struct stackable_linux_patch_lock *lock) {
  __atomic_store_n(lock->word, 0, __ATOMIC_RELEASE);
  if (lock->mask_saved) {
    (void)STACKABLE_PATCH_LOCK_SYSCALL6((long)SYS_rt_sigprocmask, (long)SIG_SETMASK,
        (long)(uintptr_t)&lock->saved_mask, 0, 8, 0, 0);
  }
}
/* ---- end of the patch write lock ---- */
"""
