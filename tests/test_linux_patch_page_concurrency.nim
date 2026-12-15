## Concurrent patch transactions on one page must not fault each other.
##
## A syscall-site patch makes its page writable with a raw `mprotect`, writes
## the trap, and makes the page `R-X` again. Two threads patching two sites
## on the SAME page used to interleave as
##
##   A: mprotect(page, RWX)       B: mprotect(page, RWX)
##   B: write trap, mprotect(page, R-X)
##   A: write trap  -> SIGSEGV, the page is read-only again
##
## so a monitored process could die while its monitor scanned two images at
## once (two concurrent `dlopen`s walk the same pages). The library now runs
## every write-enable / write / write-disable sequence under one lock. These
## cases check the three properties that lock must have, against real
## threads, real `mprotect` and real `fork`; nothing is mocked.
##
## 1. Exclusion: eight threads patch and restore their own sites on one page
##    for many rounds. Without the lock the child dies of SIGSEGV.
## 2. Fork safety: a fork child taken while other threads hold the lock (they
##    contend for it constantly) can still patch. A lock word copied into the
##    child as "held", with its holder gone, would spin the child forever;
##    the parent kills a grandchild that has not finished in 20 seconds.
## 3. Signal safety: a signal handler that patches, delivered to a thread
##    that is in the middle of its own patch transaction, neither faults (an
##    inner transaction ending with `R-X` under the outer one's write) nor
##    deadlocks (the handler waiting for a lock its own thread holds).
##
## Each case runs in a forked child so a fault or a hang is reported as an
## outcome instead of killing the test runner. The sites are byte patterns in
## an anonymous `R-X` page that is never executed.
import std/unittest

import stackable_hooks/platform/linux_raw_syscalls

when defined(linux) and (defined(amd64) or defined(arm)):
  {.passL: "-pthread".}
  {.emit: """
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>

/* The result struct is the library's; this file only needs the return code,
 * so it passes a buffer larger than the struct instead of restating it. */
struct stackable_linux_int3_patch_result;
int stackable_linux_patch_int3_syscall_tx_fixed_page(
    void *target, unsigned long page_size,
    struct stackable_linux_int3_patch_result *out);
int stackable_linux_restore_int3_syscall(void *target,
                                         unsigned char original_first_byte,
                                         int *out_errno);

#if defined(__x86_64__)
#define PPC_SITE_SIZE 2
static const unsigned char ppc_site[PPC_SITE_SIZE] = {0x0f, 0x05};
static const unsigned char ppc_trap0 = 0xcc;
#else
/* A32 `svc #0`, patched to an equal-width `udf`. */
#define PPC_SITE_SIZE 4
static const unsigned char ppc_site[PPC_SITE_SIZE] = {0x00, 0x00, 0x00, 0xef};
static const unsigned char ppc_trap0 = 0xf0; /* first byte of the A32 udf */
#endif

#define PPC_THREADS 8
#define PPC_SITES_PER_THREAD 8

static unsigned char *ppc_page;
static unsigned long ppc_page_size;
static volatile int ppc_stop;
static int ppc_failures;
static int ppc_active;
static int ppc_max_active;
static long ppc_rounds_done[PPC_THREADS + 2];

static unsigned char *ppc_site_at(int index) {
  return ppc_page + (size_t)index * PPC_SITE_SIZE;
}

/* A fresh page full of syscall sites, left `R-X` as loaded code is. */
static int ppc_make_page(void) {
  long ps = sysconf(_SC_PAGESIZE);
  ppc_page_size = (unsigned long)(ps > 0 ? ps : 4096);
  void *p = mmap(NULL, ppc_page_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return -1;
  ppc_page = (unsigned char *)p;
  for (size_t off = 0; off + PPC_SITE_SIZE <= ppc_page_size; off += PPC_SITE_SIZE)
    memcpy(ppc_page + off, ppc_site, PPC_SITE_SIZE);
  return mprotect(p, ppc_page_size, PROT_READ | PROT_EXEC);
}

/* One patch-and-restore of a site; 0 when both report success and the
 * bytes were the trap in between and the syscall again after. */
static int ppc_patch_restore(int index) {
  long buf[32];
  unsigned char *site = ppc_site_at(index);
  if (stackable_linux_patch_int3_syscall_tx_fixed_page(
          site, ppc_page_size,
          (struct stackable_linux_int3_patch_result *)buf) != 0)
    return 1;
  if (site[0] != ppc_trap0) return 2;
  int err = 0;
  if (stackable_linux_restore_int3_syscall(site, ppc_site[0], &err) != 0)
    return 3;
  if (memcmp(site, ppc_site, PPC_SITE_SIZE) != 0) return 4;
  return 0;
}

static void ppc_note_active(int delta) {
  int now = __atomic_add_fetch(&ppc_active, delta, __ATOMIC_SEQ_CST);
  int seen = __atomic_load_n(&ppc_max_active, __ATOMIC_SEQ_CST);
  while (now > seen &&
         !__atomic_compare_exchange_n(&ppc_max_active, &seen, now, 0,
                                      __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
  }
}

struct ppc_worker {
  int id;
  long rounds; /* 0: until ppc_stop */
  pthread_barrier_t *start;
};

static void *ppc_worker_main(void *arg) {
  struct ppc_worker *w = (struct ppc_worker *)arg;
  if (w->start) pthread_barrier_wait(w->start);
  ppc_note_active(1);
  long round = 0;
  while (w->rounds == 0 ? !ppc_stop : round < w->rounds) {
    for (int s = 0; s < PPC_SITES_PER_THREAD; ++s) {
      if (ppc_patch_restore(w->id * PPC_SITES_PER_THREAD + s) != 0)
        __atomic_add_fetch(&ppc_failures, 1, __ATOMIC_SEQ_CST);
    }
    ++round;
    __atomic_store_n(&ppc_rounds_done[w->id], round, __ATOMIC_SEQ_CST);
  }
  ppc_note_active(-1);
  return NULL;
}

/* Runs fn in a forked child and returns its exit status, 1000 + the signal
 * that killed it, or PPC_TIMED_OUT when it has not finished after
 * timeout_seconds (it is then killed). The deadline is kept by the parent:
 * a child spinning for the lock has its asynchronous signals blocked, so an
 * alarm of its own would never fire. */
#define PPC_TIMED_OUT 2000
static int ppc_in_child(int (*fn)(void), int timeout_seconds) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    _exit(fn());
  }
  int status = 0;
  struct timespec tick = {0, 1000000};
  for (long waited_ms = 0;; ++waited_ms) {
    pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid) break;
    if (done < 0 && errno != EINTR) return -2;
    if (waited_ms >= (long)timeout_seconds * 1000) {
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
      }
      return PPC_TIMED_OUT;
    }
    nanosleep(&tick, NULL);
  }
  if (WIFSIGNALED(status)) return 1000 + WTERMSIG(status);
  return WEXITSTATUS(status);
}

/* ---- 1. exclusion ---- */

static int ppc_exclusion_child(void) {
  if (ppc_make_page() != 0) return 90;
  pthread_barrier_t start;
  pthread_barrier_init(&start, NULL, PPC_THREADS);
  pthread_t threads[PPC_THREADS];
  struct ppc_worker workers[PPC_THREADS];
  for (int i = 0; i < PPC_THREADS; ++i) {
    workers[i].id = i;
    workers[i].rounds = 4000;
    workers[i].start = &start;
    if (pthread_create(&threads[i], NULL, ppc_worker_main, &workers[i]) != 0)
      return 91;
  }
  for (int i = 0; i < PPC_THREADS; ++i) pthread_join(threads[i], NULL);
  if (ppc_failures != 0) return 92;
  for (int i = 0; i < PPC_THREADS; ++i)
    if (ppc_rounds_done[i] != workers[i].rounds) return 93;
  /* Anti-vacuity: the workers really overlapped. */
  if (ppc_max_active < 2) return 94;
  for (size_t off = 0; off + PPC_SITE_SIZE <= ppc_page_size; off += PPC_SITE_SIZE)
    if (memcmp(ppc_page + off, ppc_site, PPC_SITE_SIZE) != 0) return 95;
  return 0;
}

int stackable_test_ppc_exclusion(void) {
  return ppc_in_child(ppc_exclusion_child, 300);
}

/* ---- 2. fork safety ---- */

#define PPC_FORK_SITE (PPC_THREADS * PPC_SITES_PER_THREAD)

static int ppc_fork_grandchild(void) {
  return ppc_patch_restore(PPC_FORK_SITE) == 0 ? 0 : 80;
}

static int ppc_fork_child(void) {
  if (ppc_make_page() != 0) return 90;
  pthread_t threads[PPC_THREADS];
  struct ppc_worker workers[PPC_THREADS];
  const int hammers = 6;
  for (int i = 0; i < hammers; ++i) {
    workers[i].id = i;
    workers[i].rounds = 0;
    workers[i].start = NULL;
    if (pthread_create(&threads[i], NULL, ppc_worker_main, &workers[i]) != 0)
      return 91;
  }
  int bad = 0;
  for (int i = 0; i < 200 && bad == 0; ++i) {
    int rc = ppc_in_child(ppc_fork_grandchild, 20);
    if (rc != 0) bad = rc;
  }
  ppc_stop = 1;
  for (int i = 0; i < hammers; ++i) pthread_join(threads[i], NULL);
  if (bad == PPC_TIMED_OUT) return 81; /* a grandchild spun on the lock */
  if (bad != 0) return 82;
  if (ppc_failures != 0) return 92;
  for (int i = 0; i < hammers; ++i)
    if (ppc_rounds_done[i] == 0) return 93;
  return 0;
}

int stackable_test_ppc_fork(void) {
  return ppc_in_child(ppc_fork_child, 600);
}

/* ---- 3. signal safety ---- */

#define PPC_SIGNAL_SITE (PPC_THREADS * PPC_SITES_PER_THREAD + 1)
static long ppc_handler_runs;

static void ppc_patching_handler(int sig) {
  (void)sig;
  int saved = errno;
  if (ppc_patch_restore(PPC_SIGNAL_SITE) != 0)
    __atomic_add_fetch(&ppc_failures, 1, __ATOMIC_SEQ_CST);
  __atomic_add_fetch(&ppc_handler_runs, 1, __ATOMIC_SEQ_CST);
  errno = saved;
}

static int ppc_signal_child(void) {
  if (ppc_make_page() != 0) return 90;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = ppc_patching_handler;
  sa.sa_flags = SA_RESTART;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) return 91;
  struct ppc_worker worker = {0, 0, NULL};
  pthread_t thread;
  if (pthread_create(&thread, NULL, ppc_worker_main, &worker) != 0) return 91;
  /* Signal the worker until both it and the handler have run many times,
   * so handlers land inside transactions (a signal is delivered on the
   * return from a system call, such as the transaction's first mprotect).
   * One signal is in flight at a time: the next is sent only after the
   * handler of the previous one has run. An unpaced flood starves the
   * worker instead of interrupting it; under qemu-user, which runs a
   * pending handler before restarting the interrupted system call, a
   * 60-second run completed 214 worker rounds and 4.8 million handlers.
   * A handler that never runs (a deadlocked worker) leaves this loop
   * waiting, and the parent's deadline reports it. */
  long handled = 0;
  while (__atomic_load_n(&ppc_rounds_done[0], __ATOMIC_SEQ_CST) < 2000 ||
         handled < 20000) {
    pthread_kill(thread, SIGUSR1);
    while (__atomic_load_n(&ppc_handler_runs, __ATOMIC_SEQ_CST) == handled)
      sched_yield();
    handled = __atomic_load_n(&ppc_handler_runs, __ATOMIC_SEQ_CST);
  }
  ppc_stop = 1;
  pthread_join(thread, NULL);
  if (ppc_failures != 0) return 92;
  if (ppc_rounds_done[0] < 2000) return 93;
  if (ppc_handler_runs < 20000) return 94;
  return 0;
}

int stackable_test_ppc_signal(void) {
  return ppc_in_child(ppc_signal_child, 300);
}
""".}

  proc exclusionOutcome(): cint {.importc: "stackable_test_ppc_exclusion", cdecl.}
  proc forkOutcome(): cint {.importc: "stackable_test_ppc_fork", cdecl.}
  proc signalOutcome(): cint {.importc: "stackable_test_ppc_signal", cdecl.}

  # Outcome codes: 0 is a pass, 1000 + n is "the child died of signal n"
  # (1011 is SIGSEGV), 2000 is "the child did not finish and was killed",
  # and 8x / 9x name the check that failed in the C fixture above.
  suite "linux patch transactions on one page":
    test "concurrent transactions on one page never fault each other":
      check linuxRawSyscallSupported() == lrsOk
      check exclusionOutcome() == 0

    test "a fork child can patch while other threads hold the patch lock":
      check forkOutcome() == 0

    test "a patching signal handler interrupting a transaction neither faults nor deadlocks":
      check signalOutcome() == 0
else:
  static:
    doAssert not (defined(linux) and (defined(amd64) or defined(arm)))
  suite "linux patch transactions on one page":
    test "the patch lock is exercised only on linux x86-64 and 32-bit ARM":
      check true
