/* A heap that, like an injected shim's private heap, frees only what it
 * allocated: the program is compiled with malloc, calloc, realloc and free
 * renamed to the checked_* functions below, and a pointer the C library
 * allocated reaching checked_free stops the program (exit 86). */
#undef malloc
#undef calloc
#undef realloc
#undef free
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECKED_MAGIC 0x6368656bu
typedef struct { uint32_t magic; uint32_t pad; size_t size; } checked_header;

void *checked_malloc(size_t size) {
  checked_header *h = malloc(sizeof(checked_header) + size);
  if (h == NULL) return NULL;
  h->magic = CHECKED_MAGIC;
  h->size = size;
  return h + 1;
}

void *checked_calloc(size_t count, size_t size) {
  if (size != 0 && count > SIZE_MAX / size) return NULL;
  void *p = checked_malloc(count * size);
  if (p != NULL) memset(p, 0, count * size);
  return p;
}

void checked_free(void *p) {
  if (p == NULL) return;
  checked_header *h = (checked_header *)p - 1;
  if (h->magic != CHECKED_MAGIC) {
    static const char msg[] = "freed memory this heap did not allocate\n";
    (void)!write(2, msg, sizeof msg - 1);
    _exit(86);
  }
  h->magic = 0;
  free(h);
}

void *checked_realloc(void *p, size_t size) {
  if (p == NULL) return checked_malloc(size);
  checked_header *h = (checked_header *)p - 1;
  if (h->magic != CHECKED_MAGIC) {
    static const char msg[] = "reallocated memory this heap did not allocate\n";
    (void)!write(2, msg, sizeof msg - 1);
    _exit(86);
  }
  void *q = checked_malloc(size);
  if (q == NULL) return NULL;
  memcpy(q, p, h->size < size ? h->size : size);
  checked_free(p);
  return q;
}
