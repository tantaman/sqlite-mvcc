// C transliteration of the specialized Core IR for worked example 2.
// One static function per Core function; aborts are int tags; closures are lifted.
#include <stdint.h>
#include <string.h>
typedef struct { int64_t id, val; } Row;
typedef struct BufferPool BufferPool;
typedef struct { const Row *rows; uint64_t n; uint64_t frame; } Latch;
int  pool_pin(BufferPool *pool, uint64_t pid, Latch *out);   /* import-c: nonzero = DiskIO */
void pool_unpin(BufferPool *pool, Latch *l);                 /* import-c */
enum { OK = 0, WIRE_ERR = 1, DISK_IO = 2 };
typedef struct { uint64_t page; int64_t min_v; } QueryReq;

/* packet.rkt: decode-req, aborts with WireErr */
static int decode_req(const uint8_t *buf, uint64_t n, QueryReq *out) {
  if (n < 18) return WIRE_ERR;
  uint16_t magic; memcpy(&magic, buf, 2);
  if (magic != 0xDB01) return WIRE_ERR;
  memcpy(&out->page, buf + 2, 8);
  memcpy(&out->min_v, buf + 10, 8);
  return OK;
}
/* packet.rkt: encode-row, aborts with WireErr */
static int encode_row(uint8_t *tx, uint64_t cap, uint64_t *cursor, const Row *r) {
  uint64_t c = *cursor;
  if (cap < 16 || c > cap - 16) return WIRE_ERR;
  memcpy(tx + c, &r->id, 8);
  memcpy(tx + c + 8, &r->val, 8);
  *cursor = c + 16;
  return OK;
}
/* server.rkt: the Emit clause, lifted; it captured tx, tx-cap and out */
static int emit_clause(uint8_t *tx, uint64_t cap, uint64_t *out, const Row *row) {
  return encode_row(tx, cap, out, row);
}
/* query.rkt: run-filter-gt, specialized on that Emit handler */
static int run_filter_gt__emit(const Row *rows, uint64_t n, int64_t min_v,
                               uint8_t *tx, uint64_t cap, uint64_t *out) {
  for (uint64_t i = 0; i < n; i++) {
    const Row *row = &rows[i];
    if (row->val > min_v) {
      int tag = emit_clause(tx, cap, out, row);
      if (tag) return tag;
    }
  }
  return OK;
}
/* server.rkt: the lambda given to with-pinned-page, lifted */
static int body_lambda(const Row *rows, uint64_t n, int64_t min_v,
                       uint8_t *tx, uint64_t cap, uint64_t *out) {
  return run_filter_gt__emit(rows, n, min_v, tx, cap, out);
}
/* storage.rkt: with-pinned-page, specialized on that lambda */
static int with_pinned_page__body(BufferPool *pool, uint64_t pid, int64_t min_v,
                                  uint8_t *tx, uint64_t cap, uint64_t *out) {
  Latch latch;
  if (pool_pin(pool, pid, &latch)) return DISK_IO;
  int tag = body_lambda(latch.rows, latch.n, min_v, tx, cap, out);
  pool_unpin(pool, &latch);                 /* the drop: runs on every path */
  return tag;
}
int32_t handle_query(BufferPool *pool, const uint8_t *rx, uint64_t rx_len,
                     uint8_t *tx, uint64_t tx_cap, uint64_t *out) {
  QueryReq req;
  int tag = decode_req(rx, rx_len, &req);
  if (tag == OK) tag = with_pinned_page__body(pool, req.page, req.min_v, tx, tx_cap, out);
  return tag == OK ? 0 : tag == WIRE_ERR ? -1 : -2;
}
