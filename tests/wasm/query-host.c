/* experiments/query/pool_test.c for WebAssembly: the same buffer pool and the
   same five requests, without stdio. run_tests records each result so that
   query-harness.mjs can print the lines of expected/pool_test.out. */
#include <stdint.h>
#include <stddef.h>

typedef struct { int64_t id, val; } Row;
typedef struct { const Row *rows; uint64_t n; uint64_t frame; } Latch;
typedef struct BufferPool { Row page[8]; int pins, unpins; } BufferPool;

int pool_pin(BufferPool *p, uint64_t pid, Latch *out) {
  if (pid != 7) return 1;
  p->pins++; out->rows = p->page; out->n = 8; out->frame = 0;
  return 0;
}
void pool_unpin(BufferPool *p, Latch *l) { (void)l; p->unpins++; }

int32_t handle_query(BufferPool *, const uint8_t *, uint64_t, uint8_t *, uint64_t, uint64_t *);

static void req(uint8_t *b, uint16_t magic, uint64_t page, int64_t minv) {
  __builtin_memcpy(b, &magic, 2); __builtin_memcpy(b + 2, &page, 8); __builtin_memcpy(b + 10, &minv, 8);
}

static BufferPool pool;
static uint8_t rx[18], tx[256];

/* res: 5 cases x {ret, bytes, first id, first val, pins, unpins} */
__attribute__((export_name("run_tests")))
void run_tests(int64_t *res) {
  __builtin_memset(&pool, 0, sizeof pool);
  for (int i = 0; i < 8; i++) { pool.page[i].id = i; pool.page[i].val = i * 10; }
  uint64_t out;
  int64_t *r = res;
#define RECORD(ret) do { r[0] = (ret); r[1] = (int64_t)out; __builtin_memcpy(&r[2], tx, 8); \
    __builtin_memcpy(&r[3], tx + 8, 8); r[4] = pool.pins; r[5] = pool.unpins; r += 6; } while (0)
  req(rx, 0xDB01, 7, 35); out = 0; RECORD(handle_query(&pool, rx, 18, tx, 256, &out));
  out = 0; RECORD(handle_query(&pool, rx, 18, tx, 40, &out));
  out = 0; RECORD(handle_query(&pool, rx, 17, tx, 256, &out));
  req(rx, 0xBEEF, 7, 35); out = 0; RECORD(handle_query(&pool, rx, 18, tx, 256, &out));
  req(rx, 0xDB01, 9, 35); out = 0; RECORD(handle_query(&pool, rx, 18, tx, 256, &out));
}
