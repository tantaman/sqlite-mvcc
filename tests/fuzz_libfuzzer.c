/*
 * tests/fuzz_libfuzzer.c — Multi-Target Coverage-Guided libFuzzer & UBSan Harness
 *                          for Lang-maker MVCC SQLite.
 *
 * Targets (select with -DFUZZ_TARGET=N, or omit for multiplexed mode across all 4):
 *   0: SQL lexer, parser, planner & bounded executor (`sqlite3_prepare_v2` / `sqlite3_step`)
 *   1: Binary format decoders (`LMCM` meta + inline delta replay, `LMCP` CoW page frame,
 *      BLeaf/BInternal/KBLeaf/KBInternal/Catalog/Freelist, `LMRG` branch registry + roundtrip,
 *      SQLite 3 binary record codec) — with optional CRC32 fixup so mutations penetrate past
 *      checksum gates into every structural parser branch.
 *   2: S3 HTTP/1.1 chunked response parser, URI/branch/snapshot/endpoint/policy parsers &
 *      SigV4 canonical URI encoder (`sqlite/s3-http.rkt`, `sqlite/s3-crypto.rkt`).
 *   3: C object-store transport glue (`sqlite/s3_store.c`, `sqlite/c_mem.c`) via adversarial
 *      custom `db_object_store_ops` returning fuzzer-mutated `meta/head`, `meta/registry`,
 *      `meta/heads/<uid>`, and `seg/<id>.cow` payloads into `db_engine_open_object_ex`, `branch_list`,
 *      `snapshot_list`, `diff`, `gc`, and `sweep`.
 *
 * Build with libFuzzer (Linux / LLVM with compiler-rt fuzzer):
 *   make fuzz-libfuzzer
 *   ./build/fuzz_libfuzzer -max_total_time=30 -max_len=8192
 *
 * Build standalone mutator + seed corpus runner (macOS Apple Clang / UBSan / ASan):
 *   make ubsan && ./build/fuzz_libfuzzer_ubsan --iters 8000
 */

#define _POSIX_C_SOURCE 200809L

#include "mvcc_sqlite.h"

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Core Bedrock fuzz & protocol decoder C-ABI entrypoints (`sqlite/core_bridge.rkt`) */
extern int32_t bedrock_fuzz_decode_binary(int32_t kind, const uint8_t *data, uint64_t len);

extern void   *bedrock_s3_http_resp_new(void);
extern void    bedrock_s3_http_resp_free(void *p);
extern int32_t bedrock_s3_http_resp_feed(void *p, const uint8_t *data, uint64_t len);
extern int64_t bedrock_s3_http_resp_status(const void *p);
extern int32_t bedrock_s3_http_resp_conn_close(const void *p);
extern uint64_t bedrock_s3_http_resp_body_len(const void *p);
extern uint64_t bedrock_s3_http_resp_copy_body(const void *p, uint8_t *dst, uint64_t cap);
extern uint64_t bedrock_s3_http_resp_etag_len(const void *p);
extern uint64_t bedrock_s3_http_resp_copy_etag(const void *p, uint8_t *dst, uint64_t cap);
extern int32_t bedrock_s3_http_resp_eof_complete(const void *p);
extern uint64_t bedrock_s3_http_resp_retry_after_ms(const void *p);

extern void   *bedrock_s3_uri_parse(const uint8_t *uri, uint64_t len);
extern void    bedrock_s3_uri_free(void *u);
extern int32_t bedrock_s3_uri_ok(const void *u);
extern int32_t bedrock_s3_uri_is_mem(const void *u);
extern uint64_t bedrock_s3_uri_copy_field(const void *u, int32_t field_id, uint8_t *dst, uint64_t cap);
extern void    bedrock_s3_uri_numbers(const void *u, uint64_t *cache_mb, uint64_t *chunk_pages,
                                      int32_t *ps_set, int32_t *ps, int32_t *has_lat, uint64_t *lat_us);
extern int32_t bedrock_s3_parse_endpoint_url(const uint8_t *url, uint64_t len,
                                             int32_t *is_https, uint8_t *host, uint64_t hcap,
                                             int32_t *port, uint8_t *bp, uint64_t bcap);
extern void    bedrock_s3_parse_uri_sync_policy(const uint8_t *uri, uint64_t len,
                                                uint32_t *sync_ms, uint32_t *max_stale_ms);
extern void    bedrock_s3_parse_uri_commit_policy(const uint8_t *uri, uint64_t len,
                                                  uint32_t *linger_ms, uint32_t *flush_ms,
                                                  uint32_t *flush_max_commits);
extern int32_t bedrock_s3_canonical_uri(const uint8_t *bp, uint64_t bpl,
                                        const uint8_t *bk, uint64_t bkl,
                                        int32_t path_style,
                                        const uint8_t *key, uint64_t kyl,
                                        uint8_t *out, uint64_t cap,
                                        uint64_t *out_len);

/* Standard IEEE CRC32 (matches `sqlite/format.rkt` / `cow-format.rkt` / `branch-format.rkt`) */
static uint32_t fuzz_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/* =========================================================================
 * Target 0: SQL Lexer, Parser, Planner & Bounded Executor
 * ========================================================================= */

static sqlite3 *g_sql_db = NULL;
static uint64_t g_sql_exec_count = 0;

static void fuzz_sql_reset_db(void) {
    if (g_sql_db) {
        sqlite3_close(g_sql_db);
        g_sql_db = NULL;
    }
    if (sqlite3_open(":memory:", &g_sql_db) != SQLITE_OK || !g_sql_db) return;
    /* Seed rich schema exercising indexes, STRICT, WITHOUT ROWID, GENERATED, FKs,
     * rich types (BOOLEAN/UUID/JSONB/ENUM/ARRAY), FTS, vector search, and snapshots. */
    (void)sqlite3_exec(g_sql_db,
        "CREATE TABLE t1(id INTEGER PRIMARY KEY, a INT, b TEXT, c REAL, d BLOB);"
        "CREATE INDEX idx_t1_a ON t1(a);"
        "CREATE INDEX idx_t1_lb ON t1(lower(b));"
        "INSERT INTO t1 VALUES (1, 10, 'Alpha', 1.5, X'0102'), (2, 20, 'beta', -3.25, NULL), (3, NULL, '10abc', 0.0, X'');"
        "CREATE TABLE ts(id INTEGER PRIMARY KEY, x INT, y TEXT, z ANY) STRICT;"
        "CREATE INDEX idx_ts_x ON ts(x);"
        "INSERT INTO ts VALUES (1, 5, 'hi', 42), (2, 15, 'lo', 'str');"
        "CREATE TABLE tw(k1 TEXT, k2 INT, v TEXT, PRIMARY KEY(k1, k2)) WITHOUT ROWID;"
        "INSERT INTO tw VALUES ('a', 1, 'v1'), ('b', 2, 'v2');"
        "CREATE TABLE tg(id INTEGER PRIMARY KEY, p INT, q INT, s INT GENERATED ALWAYS AS (p + q) STORED, v INT GENERATED ALWAYS AS (p * 2) VIRTUAL);"
        "INSERT INTO tg(id, p, q) VALUES (1, 3, 4), (2, 10, -5);"
        "CREATE TYPE prio AS ENUM ('low', 'med', 'high');"
        "CREATE TABLE tr(id INTEGER PRIMARY KEY, flag BOOLEAN, uid UUID, st prio, meta JSONB, tags TEXT[], nums INT[]);"
        "CREATE INDEX idx_tr_st ON tr(st, flag);"
        "INSERT INTO tr VALUES (1, TRUE, '550e8400-e29b-41d4-a716-446655440001', 'high', '{\"k\":1,\"ok\":true}', ARRAY['mvcc','sql'], ARRAY[1,2,3]),"
        "                      (2, FALSE, NULL, 'low', NULL, ARRAY['fts'], ARRAY[10,NULL]);"
        "CREATE TABLE tdocs(id INTEGER PRIMARY KEY, title TEXT, body TEXT, emb BLOB);"
        "CREATE INDEX tdocs_fts ON tdocs USING fts(title, body) WITH (tokenizer = 'code');"
        "CREATE INDEX tdocs_vec ON tdocs USING vec_flat(emb) WITH (dims = 4, metric = 'l2', quant = 'f32');"
        "INSERT INTO tdocs VALUES (1, 'CamelCaseFoo', 'mvcc snapshot branch_merge', vec_f32('[1.0,0.0,0.0,0.0]')),"
        "                         (2, 'snake_case_bar', 'sqlite vector search', vec_f32('[0.0,1.0,0.0,0.0]'));"
        "CREATE SNAPSHOT s0;",
        NULL, NULL, NULL);
}

static int sql_has_unsafe_fs_path(const char *buf) {
    /* Allow ATTACH ':memory:' while blocking filesystem paths in ATTACH / VACUUM INTO */
    const char *p = buf;
    while (*p) {
        if ((p[0] == 'I' || p[0] == 'i') && (p[1] == 'N' || p[1] == 'n') &&
            (p[2] == 'T' || p[2] == 't') && (p[3] == 'O' || p[3] == 'o')) {
            if (strstr(buf, "VACUUM") || strstr(buf, "vacuum") || strstr(buf, "Vacuum")) {
                return 1;
            }
        }
        if ((p[0] == 'A' || p[0] == 'a') && (p[1] == 'T' || p[1] == 't') &&
            (p[2] == 'T' || p[2] == 't') && (p[3] == 'A' || p[3] == 'a') &&
            (p[4] == 'C' || p[4] == 'c') && (p[5] == 'H' || p[5] == 'h')) {
            if (!strstr(p, "':memory:'")) return 1;
        }
        p++;
    }
    return 0;
}

static void fuzz_target_sql(const uint8_t *data, size_t size) {
    if (size == 0) return;
    if (size > 4096) size = 4096;

    if (!g_sql_db || (++g_sql_exec_count % 256ULL) == 0ULL) {
        fuzz_sql_reset_db();
    }
    if (!g_sql_db) return;

    char buf[4097];
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Reject filesystem ATTACH/VACUUM INTO paths so the fuzzer never creates files on disk */
    if (sql_has_unsafe_fs_path(buf)) {
        /* Still exercise syntax checker & lexer without executing filesystem I/O */
        (void)sqlite3_complete(buf);
        return;
    }

    (void)sqlite3_complete(buf);

    const char *tail = buf;
    int stmts_run = 0;
    while (tail && *tail && stmts_run < 4) {
        sqlite3_stmt *st = NULL;
        const char *next = NULL;
        int rc = sqlite3_prepare_v2(g_sql_db, tail, -1, &st, &next);
        if (rc == SQLITE_OK && st) {
            int steps = 0;
            while (steps < 32) {
                int src = sqlite3_step(st);
                if (src == SQLITE_ROW) {
                    int nc = sqlite3_column_count(st);
                    for (int c = 0; c < nc && c < 16; c++) {
                        int tp = sqlite3_column_type(st, c);
                        if (tp == SQLITE_INTEGER) (void)sqlite3_column_int64(st, c);
                        else if (tp == SQLITE_FLOAT) (void)sqlite3_column_double(st, c);
                        else if (tp == SQLITE_TEXT) (void)sqlite3_column_text(st, c);
                        else if (tp == SQLITE_BLOB) (void)sqlite3_column_blob(st, c);
                    }
                    steps++;
                } else {
                    break;
                }
            }
            (void)sqlite3_finalize(st);
        } else if (st) {
            (void)sqlite3_finalize(st);
        }
        if (!next || next <= tail) break;
        tail = next;
        stmts_run++;
    }
    /* Ensure no dangling open transaction leaks into subsequent fuzz inputs */
    if (!sqlite3_get_autocommit(g_sql_db)) {
        (void)sqlite3_exec(g_sql_db, "ROLLBACK", NULL, NULL, NULL);
    }
}

/* =========================================================================
 * Target 1: Binary Format Decoders (LMCM, LMCP, B/KB-Tree, Catalog, Freelist
 *           V1 & V2 Chunked Root/Block, LMRG Branch Registry, SQLite 3 Binary Record,
 *           LMRB/LMRT Replication)
 * ========================================================================= */

static void fuzz_target_decoders(const uint8_t *data, size_t size) {
    if (size < 2) return;
    uint8_t sel = data[0];
    int32_t kind = (int32_t)(sel & 0x0Fu); /* 0..15 */
    int fix_crc = (sel & 0x80u) != 0;
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    if (plen > 65536) plen = 65536;

    /* Raw mutated decode (tests CRC/header rejection & truncation safety) */
    int32_t raw_rc = bedrock_fuzz_decode_binary(kind, payload, (uint64_t)plen);
    if (raw_rc == -2) abort(); /* roundtrip invariant failure */

    /* CRC/header-fixed decode so coverage-guided mutations penetrate into inner parsers! */
    if (fix_crc) {
        if (kind == 0) {
            /* LMCM CowMetaHdr: exact 4096-byte page, magic "LMCM" at 0..3, CRC32 at 4092..4095 */
            uint8_t page[4096];
            memset(page, 0, sizeof(page));
            size_t cp = plen < sizeof(page) ? plen : sizeof(page);
            memcpy(page, payload, cp);
            page[0] = 'L'; page[1] = 'M'; page[2] = 'C'; page[3] = 'M';
            put_be32(page + 4, 6u); /* format version 6 */
            put_be32(page + 4092, fuzz_crc32(page, 4092));
            (void)bedrock_fuzz_decode_binary(0, page, 4096ULL);
        } else if (kind == 1 && plen >= 32) {
            /* LMCP CoW page frame: exact 4096-byte page, magic "LMCP" at 0..3, CRC32 at 4092..4095 */
            uint8_t page[4096];
            memset(page, 0, sizeof(page));
            size_t cp = plen < sizeof(page) ? plen : sizeof(page);
            memcpy(page, payload, cp);
            page[0] = 'L'; page[1] = 'M'; page[2] = 'C'; page[3] = 'P';
            put_be32(page + 4092, fuzz_crc32(page, 4092));
            (void)bedrock_fuzz_decode_binary(1, page, 4096ULL);
        } else if (kind == 8 && plen >= 40) {
            /* LMRG BranchRegistry: magic "LMRG" at 0..3, version 1 at 4..7, trailing CRC32 at plen-4..plen-1 */
            uint8_t *buf = (uint8_t *)malloc(plen);
            if (buf) {
                memcpy(buf, payload, plen);
                buf[0] = 'L'; buf[1] = 'M'; buf[2] = 'R'; buf[3] = 'G';
                put_be32(buf + 4, 1u);
                put_be32(buf + plen - 4, fuzz_crc32(buf, plen - 4));
                (void)bedrock_fuzz_decode_binary(8, buf, (uint64_t)plen);
                free(buf);
            }
        } else if (kind == 10 && plen >= 48) {
            /* LMRB replication batch envelope: magic "LMRB", ver=1, body_len=plen-48, trailing CRC32 */
            uint8_t *buf = (uint8_t *)malloc(plen);
            if (buf) {
                memcpy(buf, payload, plen);
                buf[0] = 'L'; buf[1] = 'M'; buf[2] = 'R'; buf[3] = 'B';
                buf[4] = 0; buf[5] = 1;
                put_be32(buf + 40, (uint32_t)(plen - 48));
                put_be32(buf + plen - 4, fuzz_crc32(buf, plen - 4));
                (void)bedrock_fuzz_decode_binary(10, buf, (uint64_t)plen);
                free(buf);
            }
        } else if (kind == 11 && plen >= 12) {
            /* LMRT replication tx chunk: magic "LMRT", total>=1, idx<total, trailing CRC32 */
            uint8_t *buf = (uint8_t *)malloc(plen);
            if (buf) {
                memcpy(buf, payload, plen);
                buf[0] = 'L'; buf[1] = 'M'; buf[2] = 'R'; buf[3] = 'T';
                if (buf[4] == 0 && buf[5] == 0) buf[5] = 1;
                buf[6] = 0; buf[7] = 0;
                put_be32(buf + plen - 4, fuzz_crc32(buf, plen - 4));
                (void)bedrock_fuzz_decode_binary(11, buf, (uint64_t)plen);
                free(buf);
            }
        } else if (kind == 14 && plen >= 60) {
            /* V2 Chunked CoW Freelist Root: 60 + count*16 bytes (0 <= count <= 250) */
            size_t cnt = (plen - 60) / 16;
            if (cnt > 250) cnt = 250;
            size_t flen = 60 + cnt * 16;
            uint8_t *buf = (uint8_t *)malloc(flen);
            if (buf) {
                memcpy(buf, payload, flen);
                put_be32(buf + 0, 0xFFFFFFFFu);
                put_be16(buf + 4, 1u);
                put_be16(buf + 6, 1u); /* KIND_ROOT */
                put_be16(buf + 56, (uint16_t)cnt);
                put_be16(buf + 58, 0u); /* reserved */
                int32_t rc = bedrock_fuzz_decode_binary(14, buf, (uint64_t)flen);
                if (rc != 0) abort();
                free(buf);
            }
        } else if (kind == 15 && plen >= 60) {
            /* V2 Chunked CoW Freelist Block: 44 + count*16 bytes (1 <= count <= 251) */
            size_t cnt = (plen - 44) / 16;
            if (cnt < 1) cnt = 1;
            if (cnt > 251) cnt = 251;
            size_t flen = 44 + cnt * 16;
            if (flen <= plen) {
                uint8_t *buf = (uint8_t *)malloc(flen);
                if (buf) {
                    memcpy(buf, payload, flen);
                    put_be32(buf + 0, 0xFFFFFFFFu);
                    put_be16(buf + 4, 1u);
                    put_be16(buf + 6, 2u); /* KIND_BLOCK */
                    put_be16(buf + 40, (uint16_t)cnt);
                    put_be16(buf + 42, 0u); /* reserved */
                    int32_t rc = bedrock_fuzz_decode_binary(15, buf, (uint64_t)flen);
                    if (rc != 0) abort();
                    free(buf);
                }
            }
        }
    }
}

/* =========================================================================
 * Target 2: HTTP/1.1 Chunked Response Parser, S3 URI / Endpoint / Policy
 *           Parsers & SigV4 Canonical URI Encoder
 * ========================================================================= */

static void fuzz_target_http_uri(const uint8_t *data, size_t size) {
    if (size == 0) return;
    if (size > 16384) size = 16384;

    /* 2a. HTTP/1.1 parser: whole-chunk feed + split trickle feed */
    void *p = bedrock_s3_http_resp_new();
    if (p) {
        size_t split = (size > 2) ? ((size_t)data[0] % size) : 0;
        if (split > 0) {
            int32_t rc1 = bedrock_s3_http_resp_feed(p, data, (uint64_t)split);
            if (rc1 == 0) {
                (void)bedrock_s3_http_resp_feed(p, data + split, (uint64_t)(size - split));
            }
        } else {
            (void)bedrock_s3_http_resp_feed(p, data, (uint64_t)size);
        }
        (void)bedrock_s3_http_resp_status(p);
        (void)bedrock_s3_http_resp_conn_close(p);
        (void)bedrock_s3_http_resp_eof_complete(p);
        (void)bedrock_s3_http_resp_retry_after_ms(p);
        uint8_t tmp[256];
        (void)bedrock_s3_http_resp_body_len(p);
        (void)bedrock_s3_http_resp_copy_body(p, tmp, sizeof(tmp));
        (void)bedrock_s3_http_resp_etag_len(p);
        (void)bedrock_s3_http_resp_copy_etag(p, tmp, sizeof(tmp));
        bedrock_s3_http_resp_free(p);
    }

    /* 2b. Open-URI, branch/snapshot ref validation, sync/commit policies & endpoint URL */
    size_t ulen = size < 1024 ? size : 1024;
    void *u = bedrock_s3_uri_parse(data, (uint64_t)ulen);
    if (u) {
        if (bedrock_s3_uri_ok(u)) {
            (void)bedrock_s3_uri_is_mem(u);
            uint8_t fbuf[256];
            for (int32_t f = 0; f <= 9; f++) {
                (void)bedrock_s3_uri_copy_field(u, f, fbuf, sizeof(fbuf));
            }
            uint64_t cm = 0, cp = 0, lat = 0;
            int32_t pss = 0, ps = 0, hlat = 0;
            bedrock_s3_uri_numbers(u, &cm, &cp, &pss, &ps, &hlat, &lat);
        }
        bedrock_s3_uri_free(u);
    }

    uint32_t sm = 0, msm = 0, lm = 0, fm = 0, fmc = 0;
    bedrock_s3_parse_uri_sync_policy(data, (uint64_t)ulen, &sm, &msm);
    bedrock_s3_parse_uri_commit_policy(data, (uint64_t)ulen, &lm, &fm, &fmc);

    int32_t is_https = 0, port = 0;
    uint8_t host[256], bp[256], canon[512];
    (void)bedrock_s3_parse_endpoint_url(data, (uint64_t)ulen, &is_https, host, sizeof(host),
                                        &port, bp, sizeof(bp));
    size_t klen = ulen < 128 ? ulen : 128;
    uint64_t canon_len = 0;
    (void)bedrock_s3_canonical_uri((const uint8_t *)"v1", 2, (const uint8_t *)"bkt", 3,
                                   (int32_t)(data[0] & 1u), data, (uint64_t)klen,
                                   canon, sizeof(canon), &canon_len);
}

/* =========================================================================
 * Target 3: C Object-Store Glue (`sqlite/s3_store.c`, `sqlite/c_mem.c`)
 *           Adversarial `db_object_store_ops` returning fuzzer-mutated blobs
 * ========================================================================= */

typedef struct {
    const uint8_t *raw;
    size_t len;
    int fix_crc;
} AdvObjCtx;

static int adv_get_head(void *raw_ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    AdvObjCtx *a = (AdvObjCtx *)raw_ctx;
    if (!cb) return DB_OBJ_OK;
    if (a->len == 0) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    if (key && strstr(key, "meta/registry") != NULL) {
        if (a->fix_crc && a->len >= 40) {
            uint8_t *buf = (uint8_t *)malloc(a->len);
            if (!buf) { cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0); return DB_OBJ_OK; }
            memcpy(buf, a->raw, a->len);
            buf[0] = 'L'; buf[1] = 'M'; buf[2] = 'R'; buf[3] = 'G';
            put_be32(buf + 4, 1u);
            put_be32(buf + a->len - 4, fuzz_crc32(buf, a->len - 4));
            cb(cb_ctx, DB_OBJ_OK, buf, (uint64_t)a->len, "\"e-reg\"", 7);
            free(buf);
            return DB_OBJ_OK;
        }
        cb(cb_ctx, DB_OBJ_OK, a->raw, (uint64_t)a->len, "\"e-reg\"", 7);
        return DB_OBJ_OK;
    }
    /* meta/head or meta/heads/<uid> or meta/snaps/<uid> */
    if (a->fix_crc) {
        uint8_t page[4096];
        memset(page, 0, sizeof(page));
        size_t cp = a->len < sizeof(page) ? a->len : sizeof(page);
        memcpy(page, a->raw, cp);
        page[0] = 'L'; page[1] = 'M'; page[2] = 'C'; page[3] = 'M';
        put_be32(page + 4, 5u);
        put_be32(page + 4092, fuzz_crc32(page, 4092));
        cb(cb_ctx, DB_OBJ_OK, page, 4096ULL, "\"e-hd\"", 6);
        return DB_OBJ_OK;
    }
    cb(cb_ctx, DB_OBJ_OK, a->raw, (uint64_t)a->len, "\"e-hd\"", 6);
    return DB_OBJ_OK;
}

static int adv_get_range(void *raw_ctx, const char *key, uint64_t offset, uint64_t length,
                         db_obj_complete_cb cb, void *cb_ctx) {
    (void)key;
    AdvObjCtx *a = (AdvObjCtx *)raw_ctx;
    if (!cb) return DB_OBJ_OK;
    if (offset >= (uint64_t)a->len) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    uint64_t avail = (uint64_t)a->len - offset;
    uint64_t n = length < avail ? length : avail;
    cb(cb_ctx, DB_OBJ_OK, a->raw + offset, n, "\"e-seg\"", 7);
    return DB_OBJ_OK;
}

static int adv_put(void *raw_ctx, const char *key, const uint8_t *data, uint64_t len,
                   db_obj_complete_cb cb, void *cb_ctx) {
    (void)raw_ctx; (void)key; (void)data; (void)len;
    if (cb) cb(cb_ctx, DB_OBJ_OK, NULL, 0, "\"e-put\"", 7);
    return DB_OBJ_OK;
}

static int adv_put_cas(void *raw_ctx, const char *key, const char *etag, uint64_t elen,
                       const uint8_t *data, uint64_t len, db_obj_complete_cb cb, void *cb_ctx) {
    (void)raw_ctx; (void)key; (void)etag; (void)elen; (void)data; (void)len;
    if (cb) cb(cb_ctx, DB_OBJ_CAS_CONFLICT, NULL, 0, NULL, 0);
    return DB_OBJ_OK;
}

static int adv_del(void *raw_ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    (void)raw_ctx; (void)key;
    if (cb) cb(cb_ctx, DB_OBJ_OK, NULL, 0, NULL, 0);
    return DB_OBJ_OK;
}

static void adv_destroy(void *raw_ctx) { (void)raw_ctx; }

static int noop_br_cb(void *ud, const db_branch_info *info) { (void)ud; (void)info; return 0; }
static int noop_sn_cb(void *ud, const db_snapshot_info *info) { (void)ud; (void)info; return 0; }

static void fuzz_target_c_glue(const uint8_t *data, size_t size) {
    if (size < 2) return;
    uint8_t flags = data[0];
    AdvObjCtx ctx;
    ctx.raw = data + 1;
    ctx.len = (size - 1) > 16384 ? 16384 : (size - 1);
    ctx.fix_crc = (flags & 1u) != 0;

    db_object_store_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.get_range_async = adv_get_range;
    ops.get_head_async  = adv_get_head;
    ops.put_async       = adv_put;
    ops.put_cas_async   = adv_put_cas;
    ops.delete_async    = adv_del;
    ops.destroy         = adv_destroy;

    int ref_kind = (flags & 2u) ? DB_REF_SNAPSHOT : DB_REF_BRANCH;
    const char *ref_name = (flags & 4u) ? "feat" : NULL;

    db_engine *eng = NULL;
    int rc = db_engine_open_object_ex("adv", &ops, &ctx, 0, NULL, 1, 16, ref_kind, ref_name, 0, &eng);
    if (rc == DB_OK && eng) {
        (void)db_engine_branch_list(eng, noop_br_cb, NULL);
        (void)db_engine_snapshot_list(eng, noop_sn_cb, NULL);
        db_sweep_stats sw;
        memset(&sw, 0, sizeof(sw));
        (void)db_engine_sweep_objects(eng, 0, &sw);
        db_diff_stats ds;
        memset(&ds, 0, sizeof(ds));
        (void)db_engine_diff(eng, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat",
                             DB_DIFF_DEFAULT, NULL, NULL, &ds);
        db_engine_close(eng);
    }

    /* Also fuzz `mem://` URI open path in `sqlite_obj_open_uri` (no real network!) */
    if (ctx.len > 0 && ctx.len < 200) {
        char uri[256];
        size_t n = ctx.len;
        memcpy(uri, "mem://", 6);
        for (size_t i = 0; i < n; i++) {
            uint8_t ch = ctx.raw[i];
            uri[6 + i] = (ch == 0) ? 'a' : (char)ch;
        }
        uri[6 + n] = '\0';
        db_engine *ueng = NULL;
        if (db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE,
                           &ueng) == DB_OK && ueng) {
            db_engine_close(ueng);
        }
    }
}

/* =========================================================================
 * Target 4: Logical Replication Wire Decoder & Applier (`db_repl_decode`,
 *           `db_repl_apply`) with CRC32 Fixup & Subscriber Integrity Checks
 * ========================================================================= */

static db_engine *g_repl_sub_eng = NULL;
static uint64_t   g_repl_apply_count = 0;

static void fuzz_touch_str(const char *s, volatile uint64_t *sink) {
    if (!s) return;
    uint64_t h = *sink;
    for (size_t i = 0; s[i] != '\0' && i < 256; i++) {
        h = (h * 131u) ^ (uint8_t)s[i];
    }
    *sink = h;
}

static void fuzz_touch_val(const db_repl_val *v, volatile uint64_t *sink) {
    if (!v) return;
    uint64_t h = *sink ^ (uint64_t)(unsigned)v->type ^ (uint64_t)v->i ^ v->len;
    if (v->type == SQLITE_TEXT && v->data) {
        /* Must be NUL-terminated at data[len] */
        h ^= (uint64_t)v->data[v->len];
        for (uint64_t i = 0; i < v->len && i < 64; i++) h ^= v->data[i];
    } else if (v->type == SQLITE_BLOB && v->data) {
        for (uint64_t i = 0; i < v->len && i < 64; i++) h ^= v->data[i];
    }
    *sink = h;
}

static void fuzz_touch_schema(const db_repl_table_schema *s, volatile uint64_t *sink) {
    if (!s) return;
    fuzz_touch_str(s->table_name, sink);
    fuzz_touch_str(s->sql, sink);
    for (uint32_t i = 0; i < s->ncols && i < 64; i++) {
        fuzz_touch_str(s->cols[i].name, sink);
        fuzz_touch_str(s->cols[i].declared_type, sink);
        fuzz_touch_str(s->cols[i].default_sql, sink);
        if (s->cols[i].has_default_val) fuzz_touch_val(&s->cols[i].default_val, sink);
    }
}

static int fuzz_repl_on_begin(void *ud, const uint8_t db_id[16], uint64_t lsn,
                              uint64_t origin_id, uint32_t flags) {
    volatile uint64_t *sink = (volatile uint64_t *)ud;
    *sink ^= lsn ^ origin_id ^ flags ^ db_id[0] ^ db_id[15];
    return DB_OK;
}

static int fuzz_repl_on_ddl(void *ud, const db_repl_ddl_event *ev) {
    volatile uint64_t *sink = (volatile uint64_t *)ud;
    *sink ^= ev->kind ^ ev->table_id ^ ev->new_table_epoch;
    fuzz_touch_str(ev->object_name, sink);
    fuzz_touch_str(ev->old_name, sink);
    fuzz_touch_str(ev->new_name, sink);
    fuzz_touch_str(ev->table_name, sink);
    fuzz_touch_str(ev->sql, sink);
    fuzz_touch_str(ev->select_sql, sink);
    for (uint32_t i = 0; i < ev->n_index_cols && i < 32; i++) {
        fuzz_touch_str(ev->index_cols[i].col_name, sink);
    }
    fuzz_touch_schema(ev->schema, sink);
    return DB_OK;
}

static int fuzz_repl_on_row(void *ud, const db_repl_row_event *ev) {
    volatile uint64_t *sink = (volatile uint64_t *)ud;
    *sink ^= ev->op ^ (uint64_t)ev->rowid ^ ev->ncols ^ ev->n_old_pk;
    fuzz_touch_schema(ev->schema, sink);
    for (uint32_t i = 0; i < ev->ncols && i < 64; i++) fuzz_touch_val(&ev->cols[i], sink);
    for (uint32_t i = 0; i < ev->n_old_pk && i < 16; i++) fuzz_touch_val(&ev->old_pk[i], sink);
    return DB_OK;
}

static int fuzz_repl_on_truncate(void *ud, const db_repl_table_schema *schema) {
    volatile uint64_t *sink = (volatile uint64_t *)ud;
    fuzz_touch_schema(schema, sink);
    return DB_OK;
}

static int fuzz_repl_on_commit(void *ud, uint64_t lsn) {
    volatile uint64_t *sink = (volatile uint64_t *)ud;
    *sink ^= lsn;
    return DB_OK;
}

static void fuzz_repl_reset_sub(void) {
    if (g_repl_sub_eng) {
        /* Verify subscriber DB remained structurally intact even under adversarial batches! */
        db_worker *w = db_worker_create(0);
        db_conn *c = NULL;
        if (w && db_conn_open(g_repl_sub_eng, w, &c) == DB_OK && c) {
            db_stmt *st = NULL;
            if (db_prepare(c, "PRAGMA integrity_check;", -1, &st, NULL) == DB_OK && st) {
                if (db_step_blocking(st) == DB_ROW) {
                    const char *res = db_column_text(st, 0);
                    if (!res || strcmp(res, "ok") != 0) {
                        fprintf(stderr, "FUZZ FATAL: subscriber integrity_check failed: %s\n",
                                res ? res : "(null)");
                        abort();
                    }
                }
                db_finalize(st);
            }
            db_conn_close(c);
        }
        if (w) db_worker_destroy(w);
        db_engine_close(g_repl_sub_eng);
        g_repl_sub_eng = NULL;
    }
    (void)db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &g_repl_sub_eng);
    g_repl_apply_count = 0;
}

static void fuzz_target_replication(const uint8_t *data, size_t size) {
    if (size < 2) return;
    uint8_t flags = data[0];
    int fix_crc = (flags & 1u) != 0;
    int do_apply = (flags & 2u) != 0;
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    if (plen > 32768) plen = 32768;

    static const db_repl_callbacks cbs = {
        fuzz_repl_on_begin,
        fuzz_repl_on_ddl,
        fuzz_repl_on_row,
        fuzz_repl_on_truncate,
        fuzz_repl_on_commit
    };
    volatile uint64_t sink = 0;

    /* 1. Raw mutated decode (exercises header & CRC rejection) */
    (void)db_repl_decode(payload, (uint64_t)plen, &cbs, (void *)&sink);

    /* 2. CRC32-fixed decode & apply so mutations penetrate every inner record parser! */
    if (fix_crc && plen >= 48) {
        uint8_t *buf = (uint8_t *)malloc(plen);
        if (buf) {
            memcpy(buf, payload, plen);
            buf[0] = 'L'; buf[1] = 'M'; buf[2] = 'R'; buf[3] = 'B';
            buf[4] = 0; buf[5] = 1;
            put_be32(buf + 40, (uint32_t)(plen - 48));
            put_be32(buf + plen - 4, fuzz_crc32(buf, plen - 4));
            (void)db_repl_decode(buf, (uint64_t)plen, &cbs, (void *)&sink);
            if (do_apply) {
                if (!g_repl_sub_eng || g_repl_apply_count >= 128) fuzz_repl_reset_sub();
                if (g_repl_sub_eng) {
                    uint64_t applied = 0;
                    db_repl_apply_opts aopts;
                    memset(&aopts, 0, sizeof(aopts));
                    if (flags & 4u) aopts.flags |= DB_REPL_APPLY_SKIP_DDL;
                    (void)db_repl_apply(g_repl_sub_eng, buf, (uint64_t)plen, &aopts, &applied);
                    g_repl_apply_count++;
                }
            }
            free(buf);
        }
    }
}

/* =========================================================================
 * libFuzzer Entrypoint
 * ========================================================================= */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) return 0;
#if defined(FUZZ_TARGET)
    #if FUZZ_TARGET == 0
        fuzz_target_sql(data, size);
    #elif FUZZ_TARGET == 1
        fuzz_target_decoders(data, size);
    #elif FUZZ_TARGET == 2
        fuzz_target_http_uri(data, size);
    #elif FUZZ_TARGET == 3
        fuzz_target_c_glue(data, size);
    #elif FUZZ_TARGET == 4
        fuzz_target_replication(data, size);
    #else
        #error "FUZZ_TARGET must be 0, 1, 2, 3, or 4"
    #endif
#else
    /* Multiplexed mode: data[0] selects target 0..4 */
    uint8_t which = (uint8_t)(data[0] % 5u);
    const uint8_t *sub = data + 1;
    size_t slen = size - 1;
    switch (which) {
    case 0: fuzz_target_sql(sub, slen); break;
    case 1: fuzz_target_decoders(sub, slen); break;
    case 2: fuzz_target_http_uri(sub, slen); break;
    case 3: fuzz_target_c_glue(sub, slen); break;
    case 4: fuzz_target_replication(sub, slen); break;
    }
#endif
    return 0;
}

/* =========================================================================
 * Standalone Seed Corpus + Havoc Mutator Driver (for macOS / UBSan / CI)
 * ========================================================================= */

#ifdef FUZZ_STANDALONE

typedef struct { uint64_t s; } FRng;
static uint64_t frng_next(FRng *r) {
    uint64_t x = r->s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void run_seed(uint8_t target, const uint8_t *payload, size_t len) {
    uint8_t *buf = (uint8_t *)malloc(len + 1);
    if (!buf) return;
    buf[0] = target;
    if (len > 0) memcpy(buf + 1, payload, len);
    LLVMFuzzerTestOneInput(buf, len + 1);
    free(buf);
}

static void mutate_buf(FRng *r, uint8_t *buf, size_t *len, size_t cap) {
    static const uint8_t interesting[8] = { 0x00, 0x01, 0x7F, 0x80, 0xFF, '\'', '"', '%' };
    int ops = 1 + (int)(frng_next(r) % 5);
    for (int i = 0; i < ops; i++) {
        size_t n = *len;
        uint64_t op = frng_next(r) % 6;
        if (op == 0 && n > 0) {
            /* Bit flip */
            size_t pos = (size_t)(frng_next(r) % n);
            buf[pos] ^= (uint8_t)(1u << (frng_next(r) & 7u));
        } else if (op == 1 && n > 0) {
            /* Interesting byte overwrite */
            size_t pos = (size_t)(frng_next(r) % n);
            buf[pos] = interesting[frng_next(r) & 7u];
        } else if (op == 2 && n > 4) {
            /* Truncate */
            *len = (size_t)(frng_next(r) % n);
        } else if (op == 3 && n + 8 < cap) {
            /* Append random bytes */
            size_t add = 1 + (size_t)(frng_next(r) % 8);
            for (size_t k = 0; k < add; k++) buf[n + k] = (uint8_t)(frng_next(r) & 0xFFu);
            *len = n + add;
        } else if (op == 4 && n >= 4) {
            /* Overwrite 4-byte integer with edge value */
            static const uint32_t edges[6] = { 0u, 1u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu, 4096u };
            size_t pos = (size_t)(frng_next(r) % (n - 3));
            put_be32(buf + pos, edges[frng_next(r) % 6]);
        } else if (op == 5 && n > 2) {
            /* Delete byte */
            size_t pos = (size_t)(frng_next(r) % n);
            memmove(buf + pos, buf + pos + 1, n - pos - 1);
            *len = n - 1;
        }
    }
}

static void export_seed_file(const char *dir, int *idx, uint8_t target,
                             const uint8_t *payload, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/seed_%03d_t%u.bin", dir, (*idx)++, (unsigned)target);
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    fputc((int)target, fp);
    if (len > 0 && payload) fwrite(payload, 1, len, fp);
    fclose(fp);
}

int main(int argc, char **argv) {
    uint64_t seed = 0xF022B007C0FFEEULL;
    int iters = 6000;
    const char *export_dir = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--export-corpus") == 0 && i + 1 < argc) {
            export_dir = argv[++i];
        }
    }

    static const char *sql_seeds[] = {
        "SELECT a, lower(b) FROM t1 WHERE a > 5 ORDER BY id DESC LIMIT 2",
        "SELECT x, y FROM ts WHERE x + 5 = 10",
        "SELECT k1, v FROM tw WHERE k1 >= 'a' ORDER BY k1, k2",
        "SELECT id, s, v FROM tg WHERE s > 0",
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 20) SELECT SUM(n) FROM r",
        "INSERT INTO ts VALUES (9, 'bad_int', 'ok', 1)",
        "SELECT json_extract('{\"a\":[1,2,3]}', '$.a[1]'), printf('%05d', 42)",
        "UPDATE t1 SET a = a + 1 WHERE id = 1 RETURNING id, a",
        "INSERT INTO t1 VALUES (1, 99, 'x', 2.0, X'AA') ON CONFLICT(id) DO UPDATE SET a=excluded.a",
        "SELECT id, ROW_NUMBER() OVER (ORDER BY a DESC NULLS LAST) FROM t1",
        /* Rich types: BOOLEAN, UUID, JSONB, ENUM, ARRAY */
        "SELECT id, enum_ordinal(st), array_length(tags) FROM tr WHERE flag = TRUE AND meta @> '{\"ok\":true}' AND tags @> ARRAY['mvcc'] AND 2 = ANY(nums)",
        "INSERT INTO tr VALUES (3, TRUE, uuidv7(), 'med', jsonb('{\"x\":[1,2]}'), ARRAY['a','b'], ARRAY[5,6])",
        "SELECT id FROM tr WHERE uid > '550e8400-e29b-41d4-a716-446655440000' AND tags && ARRAY['fts','sql']",
        /* Extended ALTER TABLE */
        "ALTER TABLE t1 ADD COLUMN extra BOOLEAN DEFAULT FALSE; ALTER TABLE t1 DROP COLUMN extra",
        "ALTER TABLE t1 ALTER COLUMN a TYPE TEXT USING CAST(a AS TEXT); ALTER TABLE t1 RENAME COLUMN b TO b2",
        /* Hybrid Search: FTS (code tokenizer) + Vector (vec_flat / vec_ivf) */
        "SELECT id, fts_score('tdocs_fts', 'camel case') FROM tdocs WHERE fts_match('tdocs_fts', 'camel OR branch') ORDER BY id",
        "SELECT id, vec_distance('tdocs_vec', vec_f32('[1,0,0,0]')) FROM tdocs WHERE vec_match('tdocs_vec', vec_f32('[1,0,0,0]'), 2)",
        "CREATE INDEX tdocs_ivf ON tdocs USING vec_ivf(emb) WITH (dims = 4, lists = 2, metric = 'cosine', quant = 'sq8')",
        /* SQL-native branching, time travel & 3-way merge */
        "CREATE BRANCH feat; USE BRANCH feat; UPDATE t1 SET a = 777 WHERE id = 1; USE BRANCH main; SELECT * FROM t1 AS OF BRANCH 'feat'; MERGE BRANCH feat INTO main",
        "SELECT * FROM t1 AS OF SNAPSHOT 's0'; SELECT * FROM db_branches; SELECT * FROM branch_diff('main', 'main')",
        /* In-memory ATTACH */
        "ATTACH ':memory:' AS aux; CREATE TABLE aux.m(k INT PRIMARY KEY); INSERT INTO aux.m VALUES (1); SELECT * FROM aux.m; DETACH aux",
    };
    static const char *http_seeds[] = {
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nETag: \"abc\"\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
        "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n",
        "s3://bkt/app?endpoint=http://127.0.0.1:9000&branch=feat-1.0&cache_mb=32&sync_ms=100&flush_ms=500",
        "mem://bkt/app?snapshot=v1.2_ok&chunk_pages=16",
        "s3://bkt/app?branch=a&snapshot=b",
        "https://[::1]:9000/base/api///",
    };

    /* Build valid LMRG empty registry seed (36 bytes + 4-byte CRC32 = 40 bytes) */
    uint8_t lmrg_seed[41];
    memset(lmrg_seed, 0, sizeof(lmrg_seed));
    lmrg_seed[0] = 0x88; /* kind=8 (LMRG) + fix_crc */
    lmrg_seed[1] = 'L'; lmrg_seed[2] = 'M'; lmrg_seed[3] = 'R'; lmrg_seed[4] = 'G';
    put_be32(lmrg_seed + 5, 1u);
    put_be32(lmrg_seed + 37, fuzz_crc32(lmrg_seed + 1, 36));

    /* Build valid V2 chunked CoW freelist root seed (60 + 2*16 = 92 bytes + 1 selector) */
    uint8_t flv2_root_seed[93];
    memset(flv2_root_seed, 0, sizeof(flv2_root_seed));
    flv2_root_seed[0] = 0x8Eu; /* kind=14 (V2 Root) + fix_crc */
    put_be32(flv2_root_seed + 1, 0xFFFFFFFFu);
    put_be16(flv2_root_seed + 5, 1u);
    put_be16(flv2_root_seed + 7, 1u);
    put_be16(flv2_root_seed + 57, 2u); /* 2 inline entries */
    flv2_root_seed[68] = 7u;  /* pid 7 */
    flv2_root_seed[76] = 2u;  /* retired_at 2 */
    flv2_root_seed[84] = 8u;  /* pid 8 */
    flv2_root_seed[92] = 3u;  /* retired_at 3 */

    /* Build valid V2 chunked CoW freelist block seed (44 + 2*16 = 76 bytes + 1 selector) */
    uint8_t flv2_blk_seed[77];
    memset(flv2_blk_seed, 0, sizeof(flv2_blk_seed));
    flv2_blk_seed[0] = 0x8Fu; /* kind=15 (V2 Block) + fix_crc */
    put_be32(flv2_blk_seed + 1, 0xFFFFFFFFu);
    put_be16(flv2_blk_seed + 5, 1u);
    put_be16(flv2_blk_seed + 7, 2u);
    put_be16(flv2_blk_seed + 41, 2u); /* 2 entries */
    flv2_blk_seed[52] = 11u;
    flv2_blk_seed[60] = 4u;
    flv2_blk_seed[68] = 12u;
    flv2_blk_seed[76] = 5u;

    /* Build a real, rich LMRB logical replication seed batch covering DDL + DML + old_pk */
    uint8_t *repl_seed = NULL;
    size_t repl_seed_len = 0;
    {
        db_engine *peng = NULL;
        db_worker *pw = db_worker_create(0);
        db_conn *pc = NULL;
        if (db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &peng) == DB_OK &&
            pw && db_conn_open(peng, pw, &pc) == DB_OK) {
            db_repl_slot_info si;
            if (db_repl_slot_create(peng, "fseed", NULL, &si) == DB_OK) {
                (void)db_exec(pc,
                    "CREATE TABLE f1(id INTEGER PRIMARY KEY, a TEXT DEFAULT 'hi', b REAL);"
                    "CREATE TABLE f2(k TEXT PRIMARY KEY, v INT) WITHOUT ROWID;"
                    "CREATE INDEX idx_f1_a ON f1(a DESC);"
                    "CREATE VIEW v_f1 AS SELECT id, a FROM f1;"
                    "CREATE TRIGGER tr_f1 AFTER INSERT ON f1 BEGIN SELECT 1; END;"
                    "INSERT INTO f1 VALUES(1, 'alpha', 2.5);"
                    "ALTER TABLE f1 ADD COLUMN c INT DEFAULT 7;"
                    "ALTER TABLE f1 RENAME COLUMN b TO b2;"
                    "INSERT INTO f2 VALUES('k1', 10);"
                    "UPDATE f2 SET k='k2', v=20 WHERE k='k1';"
                    "DELETE FROM f2 WHERE k='k2';"
                    "DELETE FROM f1;"
                    "ALTER TABLE f1 RENAME TO f1_ren;"
                    "DROP TRIGGER tr_f1; DROP VIEW v_f1; DROP INDEX idx_f1_a; DROP TABLE f1_ren;",
                    NULL);
                db_repl_batch *b = NULL;
                if (db_repl_read(peng, si.snapshot_lsn, NULL, &b) == DB_OK && b) {
                    uint64_t blen = 0;
                    const uint8_t *bd = db_repl_batch_data(b, &blen);
                    if (bd && blen > 0 && blen <= 3800) {
                        repl_seed = (uint8_t *)malloc((size_t)blen + 1);
                        if (repl_seed) {
                            repl_seed[0] = 0x03; /* fix_crc | do_apply */
                            memcpy(repl_seed + 1, bd, (size_t)blen);
                            repl_seed_len = (size_t)blen + 1;
                        }
                    }
                    db_repl_batch_free(b);
                }
            }
            db_conn_close(pc);
        }
        if (pw) db_worker_destroy(pw);
        if (peng) db_engine_close(peng);
    }

    /* Optional: export all curated structured seeds into a libFuzzer corpus directory */
    if (export_dir) {
        (void)mkdir(export_dir, 0755);
        int sidx = 0;
        for (size_t i = 0; i < sizeof(sql_seeds) / sizeof(sql_seeds[0]); i++) {
            export_seed_file(export_dir, &sidx, 0, (const uint8_t *)sql_seeds[i], strlen(sql_seeds[i]));
        }
        for (size_t i = 0; i < sizeof(http_seeds) / sizeof(http_seeds[0]); i++) {
            export_seed_file(export_dir, &sidx, 2, (const uint8_t *)http_seeds[i], strlen(http_seeds[i]));
        }
        export_seed_file(export_dir, &sidx, 1, lmrg_seed, sizeof(lmrg_seed));
        export_seed_file(export_dir, &sidx, 1, flv2_root_seed, sizeof(flv2_root_seed));
        export_seed_file(export_dir, &sidx, 1, flv2_blk_seed, sizeof(flv2_blk_seed));
        export_seed_file(export_dir, &sidx, 3, lmrg_seed, sizeof(lmrg_seed));
        if (repl_seed && repl_seed_len > 0) {
            export_seed_file(export_dir, &sidx, 4, repl_seed, repl_seed_len);
        }
        printf("fuzz_libfuzzer: exported %d structured seeds to %s\n", sidx, export_dir);
        free(repl_seed);
        return 0;
    }

    /* 1. Run all curated seeds directly */
    for (size_t i = 0; i < sizeof(sql_seeds) / sizeof(sql_seeds[0]); i++) {
        run_seed(0, (const uint8_t *)sql_seeds[i], strlen(sql_seeds[i]));
    }
    for (size_t i = 0; i < sizeof(http_seeds) / sizeof(http_seeds[0]); i++) {
        run_seed(2, (const uint8_t *)http_seeds[i], strlen(http_seeds[i]));
    }
    run_seed(1, lmrg_seed, sizeof(lmrg_seed));
    run_seed(1, flv2_root_seed, sizeof(flv2_root_seed));
    run_seed(1, flv2_blk_seed, sizeof(flv2_blk_seed));
    for (uint8_t k = 0; k < 16; k++) {
        uint8_t probe[65];
        memset(probe, 0, sizeof(probe));
        probe[0] = (uint8_t)(0x80u | k);
        run_seed(1, probe, sizeof(probe));
    }
    run_seed(3, lmrg_seed, sizeof(lmrg_seed));
    if (repl_seed && repl_seed_len > 0) {
        run_seed(4, repl_seed, repl_seed_len);
    }

    /* 2. Run randomized havoc mutations across all 5 targets */
    FRng rng = { seed };
    uint8_t work[4200];
    for (int it = 0; it < iters; it++) {
        uint8_t tgt = (uint8_t)(it % 5);
        size_t len = 0;
        work[0] = tgt;
        if (tgt == 0) {
            const char *s = sql_seeds[frng_next(&rng) % (sizeof(sql_seeds) / sizeof(sql_seeds[0]))];
            len = strlen(s);
            memcpy(work + 1, s, len);
        } else if (tgt == 1) {
            uint8_t k = (uint8_t)(frng_next(&rng) % 16);
            uint8_t flag = (frng_next(&rng) & 1u) ? 0x80u : 0x00u;
            len = 2 + (size_t)(frng_next(&rng) % 256);
            work[1] = (uint8_t)(flag | k);
            if (k == 8 && (frng_next(&rng) & 1u)) {
                memcpy(work + 1, lmrg_seed, sizeof(lmrg_seed));
                len = sizeof(lmrg_seed);
            } else if (k == 14 && (frng_next(&rng) & 1u)) {
                memcpy(work + 1, flv2_root_seed, sizeof(flv2_root_seed));
                len = sizeof(flv2_root_seed);
            } else if (k == 15 && (frng_next(&rng) & 1u)) {
                memcpy(work + 1, flv2_blk_seed, sizeof(flv2_blk_seed));
                len = sizeof(flv2_blk_seed);
            } else if (k == 10 && repl_seed && repl_seed_len > 1 && (frng_next(&rng) & 1u)) {
                size_t cp = repl_seed_len - 1;
                if (cp > 256) cp = 256;
                memcpy(work + 2, repl_seed + 1, cp);
                len = cp + 1;
            } else {
                for (size_t j = 1; j < len; j++) work[1 + j] = (uint8_t)(frng_next(&rng) & 0xFFu);
            }
        } else if (tgt == 2) {
            const char *s = http_seeds[frng_next(&rng) % (sizeof(http_seeds) / sizeof(http_seeds[0]))];
            len = strlen(s);
            memcpy(work + 1, s, len);
        } else if (tgt == 3) {
            len = 2 + (size_t)(frng_next(&rng) % 200);
            work[1] = (uint8_t)(frng_next(&rng) & 0x07u);
            for (size_t j = 1; j < len; j++) work[1 + j] = (uint8_t)(frng_next(&rng) & 0xFFu);
        } else {
            if (repl_seed && repl_seed_len > 0 && (frng_next(&rng) % 4u) != 0) {
                len = repl_seed_len;
                memcpy(work + 1, repl_seed, len);
                work[1] = (uint8_t)((frng_next(&rng) & 7u) | 1u);
            } else {
                len = 49 + (size_t)(frng_next(&rng) % 256);
                work[1] = (uint8_t)((frng_next(&rng) & 7u) | 1u);
                for (size_t j = 1; j < len; j++) work[1 + j] = (uint8_t)(frng_next(&rng) & 0xFFu);
            }
        }
        mutate_buf(&rng, work + 1, &len, sizeof(work) - 1);
        LLVMFuzzerTestOneInput(work, len + 1);
    }

    free(repl_seed);
    if (g_repl_sub_eng) {
        fuzz_repl_reset_sub();
        if (g_repl_sub_eng) {
            db_engine_close(g_repl_sub_eng);
            g_repl_sub_eng = NULL;
        }
    }
    if (g_sql_db) {
        sqlite3_close(g_sql_db);
        g_sql_db = NULL;
    }
    db_engine_reclaim_epoch();
    printf("fuzz_libfuzzer standalone: %d mutated inputs across 5 targets (SQL, decoders, HTTP/URI, C glue, replication) OK\n",
           iters);
    return 0;
}
#endif
