/* Exercises the freestanding WebAssembly runtime (bedrock_alloc and friends
   from bedrock/compiler/c-runtime.rkt) directly. run() returns 0 on success,
   or the number of the first check that failed. */
#include <stdint.h>
#include <stddef.h>

void *bedrock_try_alloc(uint64_t count, uint64_t stride, uint64_t align);
void *bedrock_alloc(uint64_t size, uint64_t align);
void *bedrock_alloc_uninit(uint64_t size, uint64_t align);
void *bedrock_realloc(void *p, uint64_t old_size, uint64_t new_size, uint64_t align);
void bedrock_free(void *p);
void *bedrock_arena_create(void);
void *bedrock_arena_alloc(void *a, uint64_t size, uint64_t align);
void bedrock_arena_destroy(void *a);
void bedrock_epoch_enter(void);
void bedrock_epoch_exit(void);

static void *ptrs[2000];

__attribute__((export_name("run")))
int run(void) {
  if (bedrock_try_alloc(UINT64_MAX, 8, 8)) return 16;
  if (bedrock_try_alloc((uint64_t)PTRDIFF_MAX / 8 + 1, 8, 8)) return 17;
  unsigned char *tmp = bedrock_try_alloc(16, 8, 64);
  if (!tmp || ((uintptr_t)tmp & 63) || tmp[0] || tmp[127]) return 18;
  bedrock_free(tmp);
  for (int round = 0; round < 3; round++) {
    for (int i = 0; i < 2000; i++) {
      uint64_t sz = (uint64_t)(i * 37 % 5000) + 1;
      uint64_t al = (i % 16 == 0) ? 4096 : ((i % 4 == 0) ? 64 : ((i % 3 == 0) ? 32 : 8));
      unsigned char *p = bedrock_alloc(sz, al);
      if (((uintptr_t)p & (al - 1)) != 0) return 1;            /* aligned */
      for (uint64_t k = 0; k < sz; k++) {
        if (p[k] != 0) return 2;                                 /* zeroed, even when reused */
        p[k] = (unsigned char)(i + k);
      }
      ptrs[i] = p;
    }
    /* Free odd indices first, then even, exercising backward + forward coalescing. */
    for (int phase = 0; phase < 2; phase++) {
      for (int i = phase; i < 2000; i += 2) {
        uint64_t sz = (uint64_t)(i * 37 % 5000) + 1;
        unsigned char *p = ptrs[i];
        for (uint64_t k = 0; k < sz; k++)
          if (p[k] != (unsigned char)(i + k)) return 3;          /* no overlap */
        bedrock_free(p);
      }
    }
  }
  /* Coalescing & splitting: large block freed, then broken into many 4 KiB blocks
     without growing memory beyond a small bound. */
  void *big = bedrock_alloc(8u << 20, 16);                       /* needs memory.grow */
  if (!big) return 4;
  size_t pages_after_big = __builtin_wasm_memory_size(0);
  bedrock_free(big);
  for (int i = 0; i < 1500; i++) {
    unsigned char *pg = bedrock_alloc_uninit(4096, 16);
    if (!pg || ((uintptr_t)pg & 15) != 0) return 6;
    pg[0] = (unsigned char)i;
    pg[4095] = (unsigned char)(i ^ 0x5a);
    ptrs[i] = pg;
  }
  if (__builtin_wasm_memory_size(0) > pages_after_big) return 7; /* split reused big block */
  for (int i = 0; i < 1500; i++) {
    unsigned char *pg = ptrs[i];
    if (pg[0] != (unsigned char)i || pg[4095] != (unsigned char)(i ^ 0x5a)) return 8;
    bedrock_free(pg);
  }
  /* Realloc growth (in-place & moving), shrink, and data preservation. */
  unsigned char *r = bedrock_alloc_uninit(32, 16);
  for (int k = 0; k < 32; k++) r[k] = (unsigned char)(k + 7);
  uint64_t cur_sz = 32;
  for (int step = 0; step < 12; step++) {
    uint64_t next_sz = cur_sz * 2;
    r = bedrock_realloc(r, cur_sz, next_sz, 16);
    if (!r || ((uintptr_t)r & 15) != 0) return 9;
    for (uint64_t k = 0; k < 32; k++)
      if (r[k] != (unsigned char)(k + 7)) return 10;
    for (uint64_t k = cur_sz; k < next_sz; k++) r[k] = (unsigned char)(k & 0xff);
    cur_sz = next_sz;
  }
  /* Shrink back down and verify prefix intact */
  r = bedrock_realloc(r, cur_sz, 64, 16);
  if (!r) return 11;
  for (int k = 0; k < 32; k++)
    if (r[k] != (unsigned char)(k + 7)) return 12;
  bedrock_free(r);

  /* Neighbor-coalesced in-place realloc */
  unsigned char *a1 = bedrock_alloc_uninit(128, 16);
  unsigned char *a2 = bedrock_alloc_uninit(512, 16);
  unsigned char *a3 = bedrock_alloc_uninit(64, 16);
  for (int k = 0; k < 128; k++) a1[k] = (unsigned char)(k ^ 0x33);
  a3[0] = 0x99;
  bedrock_free(a2);
  unsigned char *a1_grown = bedrock_realloc(a1, 128, 400, 16);
  if (!a1_grown) return 13;
  for (int k = 0; k < 128; k++)
    if (a1_grown[k] != (unsigned char)(k ^ 0x33)) return 14;
  if (a3[0] != 0x99) return 15;
  bedrock_free(a1_grown);
  bedrock_free(a3);

  void *a = bedrock_arena_create();
  for (int i = 0; i < 1000; i++) {
    unsigned char *p = bedrock_arena_alloc(a, 100, 8);
    if (((uintptr_t)p & 7) != 0) return 5;
    p[99] = 1;
  }
  bedrock_arena_destroy(a);
  bedrock_epoch_enter();
  bedrock_epoch_exit();
  return 0;
}
