#pragma once

#include <stdint.h>

/* Opaque forward/placeholder typedefs for Bedrock-compiled union handles/fields */
typedef struct AggBox AggBox;
typedef struct { void *_opaque; } OptTableChunk;
typedef struct { void *_opaque; } OptIndexChunk;
typedef struct { void *_opaque; } OptNode;
typedef struct { void *_opaque; } KOptNode;
typedef struct { void *_opaque; } OptDbRoot;
typedef struct { void *_opaque; } OptCowPager;
typedef struct { uint64_t _opaque[2]; } BvNode;

#ifdef CORE_TEST_BRIDGE
#include "sqlite_core_test.h"
#else
typedef struct DbEngine DbEngine;
typedef struct TxState TxState;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Shared storage/comparison test entrypoints exported by `sqlite_core.o` */
DbEngine *mvcc_engine_open_cow(const uint8_t *path, uint64_t plen, uint64_t cache_sets, int32_t *out_err);
void mvcc_engine_free(DbEngine *eng);
int32_t mvcc_engine_find_table(const DbEngine *eng, const uint8_t *name, uint64_t nlen);
int32_t mvcc_engine_find_index(const DbEngine *eng, const uint8_t *name, uint64_t nlen);
int32_t mvcc_engine_commit_cow(const DbEngine *eng, const TxState *tx, uint64_t *out_new_ver);
TxState *mvcc_tx_begin(const DbEngine *eng, int32_t read_only);
void mvcc_tx_free(TxState *tx);
int32_t mvcc_tx_get(TxState *tx, uint32_t table_id, int64_t key, uint8_t *out_buf, uint64_t cap, uint64_t *out_len);
int32_t mvcc_tx_put(TxState *tx, uint32_t table_id, int64_t key, const uint8_t *val, uint64_t vlen);
int32_t mvcc_tx_idx_put(TxState *tx, uint32_t index_id, const uint8_t *key, uint64_t klen, int64_t rowid);
int32_t mvcc_sql_val_cmp(int32_t ta, int64_t ia, double fa, const uint8_t *ba, uint64_t la,
                         int32_t tb, int64_t ib, double fb, const uint8_t *bb, uint64_t lb, uint8_t coll);

#ifdef __cplusplus
}
#endif
