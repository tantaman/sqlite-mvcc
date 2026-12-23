/*
 * test_replication.c — Comprehensive C11 test suite for storage-agnostic
 * logical replication & structured CDC (`db_repl_*`).
 *
 * Covers:
 *   1. :memory: CDC decode, same-tx write-chain collapsing, TRUNCATE,
 *      SAVEPOINT/ROLLBACK TO, triggers & FK cascades (captured once, never
 *      re-fired on subscriber apply).
 *   2. 100% offline structured decode (`db_repl_decode` after closing publisher):
 *      every column metadata field, ALTER ADD COLUMN DEFAULT materialization,
 *      TEXT NUL-termination & binary BLOB with embedded NULs, CRC32 corruption,
 *      callback DB_ABORT.
 *   3. Non-INTEGER PRIMARY KEY & WITHOUT ROWID tables (single TEXT PK and
 *      composite PK): old_pk presence on DELETE & PK-changing UPDATE, and
 *      0-byte old_pk omission on INTEGER PRIMARY KEY & non-PK UPDATE.
 *   4. All 11 structured DDL event kinds (autocommit & explicit tx), zero
 *      spurious row-copy events on ALTER RENAME TABLE / VIRTUAL generated col,
 *      and historical schema-at-LSN decoding after subsequent ALTER/DROP.
 *   5. Consistent wait-free MVCC snapshot backfill with small max_bytes
 *      pagination + concurrent post-snapshot writes + seamless incremental handoff.
 *   6. Large multi-chunk transactions (> 40 KiB), max_bytes pagination,
 *      slot lifecycle (create/dup/get/advance/prune/drop) and zero-overhead
 *      deactivation when last slot is dropped.
 *   7. NVMe POSIX CoW persistence across close/reopen & durability gating
 *      (`PRAGMA synchronous=NORMAL` vs `FULL`, `DB_REPL_READ_STRICT_SYNCED`).
 *   8. Object storage (`mem://` / `db_engine_open_object`): Tier-1 inline delta
 *      reopen, Tier-3 `flush_ms` durability gating, and multi-node CAS writers
 *      + remote-synced RO CDC reader.
 *   9. Cross-storage `db_repl_apply` (NVMe <-> object storage) with extra
 *      subscriber-only secondary indexes, idempotent duplicate/re-delivery,
 *      and cascading replication (`DB_REPL_APPLY_ALLOW_CASCADE` + `origin_id`).
 *  10. Seeded randomized DML+DDL differential parity test + multi-threaded
 *      concurrent writers + live CDC reader/pruner (TSan stress).
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mvcc_sqlite.h"

#include <dirent.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern void mvcc_io_inject_fail_after(int64_t n);

static void rm_rf_dir(const char *path) {
    if (!path || !path[0]) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                char child[512];
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                rm_rf_dir(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* =========================================================================
 * Test Harness & Helpers
 * ========================================================================= */

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__);           \
            fprintf(stderr, __VA_ARGS__);                                    \
            fprintf(stderr, "\n");                                           \
            g_tests_failed++;                                                \
            return 0;                                                        \
        }                                                                    \
    } while (0)

#define RUN_TEST(fn)                                                         \
    do {                                                                     \
        printf("Running %-48s ... ", #fn);                                   \
        fflush(stdout);                                                      \
        if (fn()) {                                                          \
            printf("PASS\n");                                                \
            g_tests_passed++;                                                \
        } else {                                                             \
            printf("FAIL\n");                                                \
        }                                                                    \
    } while (0)

static void unlink_db_files(const char *base) {
    char buf[512];
    (void)unlink(base);
    snprintf(buf, sizeof(buf), "%s-wal", base);
    (void)unlink(buf);
    snprintf(buf, sizeof(buf), "%s-shm", base);
    (void)unlink(buf);
    snprintf(buf, sizeof(buf), "%s-journal", base);
    (void)unlink(buf);
    snprintf(buf, sizeof(buf), "%s.lock", base);
    (void)unlink(buf);
}

static int exec_sql(db_conn *conn, const char *sql) {
    char *err = NULL;
    int rc = db_exec(conn, sql, &err);
    if (rc != DB_OK) {
        fprintf(stderr, "  SQL error (%d) on [%s]: %s\n", rc, sql,
                err ? err : (db_errmsg(conn) ? db_errmsg(conn) : "(none)"));
        if (err) sqlite3_free(err);
    }
    return rc;
}

static int query_int64(db_conn *conn, const char *sql, int64_t *out) {
    db_stmt *st = NULL;
    int rc = db_prepare(conn, sql, -1, &st, NULL);
    if (rc != DB_OK) {
        fprintf(stderr, "  prepare failed (%d) on [%s]: %s\n", rc, sql, db_errmsg(conn));
        return rc;
    }
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        *out = db_column_int64(st, 0);
        rc = DB_OK;
    } else if (rc == DB_DONE) {
        rc = DB_NOTFOUND;
    }
    db_finalize(st);
    return rc;
}

static int query_text(db_conn *conn, const char *sql, char *buf, size_t cap) {
    db_stmt *st = NULL;
    int rc = db_prepare(conn, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        const char *t = db_column_text(st, 0);
        snprintf(buf, cap, "%s", t ? t : "");
        rc = DB_OK;
    } else if (rc == DB_DONE) {
        buf[0] = '\0';
        rc = DB_NOTFOUND;
    }
    db_finalize(st);
    return rc;
}

/* Dump all rows of a SELECT query into a heap-allocated canonical string for
 * exact differential comparison between primary and replica. */
static char *dump_query(db_conn *conn, const char *sql) {
    db_stmt *st = NULL;
    if (db_prepare(conn, sql, -1, &st, NULL) != DB_OK) return NULL;
    size_t cap = 4096;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    if (!out) {
        db_finalize(st);
        return NULL;
    }
    out[0] = '\0';

    int rc;
    while ((rc = db_step_blocking(st)) == DB_ROW) {
        int nc = db_column_count(st);
        for (int c = 0; c < nc; c++) {
            char tmp[256];
            int t = db_column_type(st, c);
            const char *seg = tmp;
            size_t seglen = 0;
            char *heap_seg = NULL;
            if (t == SQLITE_NULL) {
                seglen = (size_t)snprintf(tmp, sizeof(tmp), "NULL");
            } else if (t == SQLITE_INTEGER) {
                seglen = (size_t)snprintf(tmp, sizeof(tmp), "I:%" PRId64, db_column_int64(st, c));
            } else if (t == SQLITE_FLOAT) {
                seglen = (size_t)snprintf(tmp, sizeof(tmp), "F:%.12g", db_column_double(st, c));
            } else if (t == SQLITE_TEXT) {
                const char *s = db_column_text(st, c);
                int n = db_column_bytes(st, c);
                heap_seg = (char *)malloc((size_t)n + 16);
                seglen = (size_t)snprintf(heap_seg, (size_t)n + 16, "T(%d):", n);
                if (n > 0 && s) memcpy(heap_seg + seglen, s, (size_t)n);
                seglen += (size_t)n;
                heap_seg[seglen] = '\0';
                seg = heap_seg;
            } else {
                const uint8_t *b = (const uint8_t *)db_column_blob(st, c);
                int n = db_column_bytes(st, c);
                heap_seg = (char *)malloc((size_t)n * 2 + 16);
                seglen = (size_t)snprintf(heap_seg, (size_t)n * 2 + 16, "B(%d):", n);
                for (int k = 0; k < n; k++) {
                    seglen += (size_t)snprintf(heap_seg + seglen, 4, "%02x", b[k]);
                }
                seg = heap_seg;
            }
            while (len + seglen + 4 >= cap) {
                cap *= 2;
                out = (char *)realloc(out, cap);
            }
            memcpy(out + len, seg, seglen);
            len += seglen;
            out[len++] = (c + 1 < nc) ? '|' : '\n';
            out[len] = '\0';
            free(heap_seg);
        }
    }
    db_finalize(st);
    if (rc != DB_DONE) {
        free(out);
        return NULL;
    }
    return out;
}

static int check_integrity_ok(db_conn *conn) {
    char buf[128] = {0};
    if (query_text(conn, "PRAGMA integrity_check;", buf, sizeof(buf)) != DB_OK) return 0;
    return strcmp(buf, "ok") == 0;
}

/* Stream all available incremental batches from `src` after `*cursor_lsn` and
 * apply them to `dst`. Returns DB_OK on success. */
static int stream_and_apply_all(db_engine *src, db_engine *dst,
                                uint64_t *cursor_lsn, uint64_t max_bytes,
                                const db_repl_apply_opts *aopts,
                                uint64_t *out_batches) {
    uint64_t batches = 0;
    for (;;) {
        db_repl_read_opts ropts;
        memset(&ropts, 0, sizeof(ropts));
        ropts.max_bytes = max_bytes;
        db_repl_batch *b = NULL;
        int rc = db_repl_read(src, *cursor_lsn, &ropts, &b);
        if (rc != DB_OK) return rc;
        if (!b) break;
        uint64_t blen = 0;
        const uint8_t *bdata = db_repl_batch_data(b, &blen);
        uint64_t last_lsn = db_repl_batch_last_lsn(b);
        int more = db_repl_batch_has_more(b);
        uint64_t applied = 0;
        rc = db_repl_apply(dst, bdata, blen, aopts, &applied);
        db_repl_batch_free(b);
        if (rc != DB_OK) return rc;
        if (last_lsn > *cursor_lsn) *cursor_lsn = last_lsn;
        batches++;
        if (!more) break;
    }
    if (out_batches) *out_batches = batches;
    return DB_OK;
}

/* =========================================================================
 * Generic Event Recorder for Offline Decode Assertions
 * ========================================================================= */

typedef struct {
    int kind; /* 1=BEGIN, 2=DDL, 3=ROW, 4=TRUNCATE, 5=COMMIT */
    uint64_t lsn;
    uint64_t origin_id;
    uint32_t tx_flags;
    uint8_t db_id[16];

    /* ROW */
    uint8_t row_op;
    int64_t rowid;
    char table_name[64];
    uint32_t ncols;
    int col_types[16];
    int64_t col_i[16];
    double col_f[16];
    char col_s[16][128];
    uint64_t col_len[16];
    uint32_t n_old_pk;
    int old_pk_types[8];
    int64_t old_pk_i[8];
    char old_pk_s[8][64];

    /* DDL */
    uint8_t ddl_kind;
    uint32_t ddl_table_id;
    uint32_t ddl_old_table_id;
    uint64_t ddl_old_epoch;
    uint64_t ddl_new_epoch;
    char object_name[64];
    char old_name[64];
    char new_name[64];
    char sql[512];
    char select_sql[256];
    uint32_t col_index;
    uint8_t is_unique;
    uint8_t timing;
    uint8_t event;
    uint32_t n_index_cols;
    char index_col_names[8][64];
    uint8_t index_col_desc[8];
    int has_schema;
    uint32_t schema_ncols;
    uint8_t schema_strict;
    uint8_t schema_without_rowid;
    int32_t schema_int_pk_col;
} RecordedEv;

typedef struct {
    RecordedEv *evs;
    size_t count;
    size_t cap;
    int abort_after; /* > 0 => return DB_ABORT after this many events */
} Recorder;

static void rec_init(Recorder *r) {
    memset(r, 0, sizeof(*r));
}

static void rec_free(Recorder *r) {
    free(r->evs);
    memset(r, 0, sizeof(*r));
}

static RecordedEv *rec_push(Recorder *r) {
    if (r->count == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 64;
        r->evs = (RecordedEv *)realloc(r->evs, r->cap * sizeof(RecordedEv));
    }
    RecordedEv *e = &r->evs[r->count++];
    memset(e, 0, sizeof(*e));
    return e;
}

static int cb_begin(void *ud, const uint8_t db_id[16], uint64_t lsn,
                    uint64_t origin_id, uint32_t flags) {
    Recorder *r = (Recorder *)ud;
    RecordedEv *e = rec_push(r);
    e->kind = 1;
    memcpy(e->db_id, db_id, 16);
    e->lsn = lsn;
    e->origin_id = origin_id;
    e->tx_flags = flags;
    if (r->abort_after > 0 && (int)r->count >= r->abort_after) return DB_ABORT;
    return DB_OK;
}

static int cb_ddl(void *ud, const db_repl_ddl_event *ev) {
    Recorder *r = (Recorder *)ud;
    RecordedEv *e = rec_push(r);
    e->kind = 2;
    e->ddl_kind = ev->kind;
    e->ddl_table_id = ev->table_id;
    e->ddl_old_table_id = ev->old_table_id;
    e->ddl_old_epoch = ev->old_table_epoch;
    e->ddl_new_epoch = ev->new_table_epoch;
    if (ev->object_name) snprintf(e->object_name, sizeof(e->object_name), "%s", ev->object_name);
    if (ev->old_name) snprintf(e->old_name, sizeof(e->old_name), "%s", ev->old_name);
    if (ev->new_name) snprintf(e->new_name, sizeof(e->new_name), "%s", ev->new_name);
    if (ev->table_name) snprintf(e->table_name, sizeof(e->table_name), "%s", ev->table_name);
    if (ev->sql) snprintf(e->sql, sizeof(e->sql), "%s", ev->sql);
    if (ev->select_sql) snprintf(e->select_sql, sizeof(e->select_sql), "%s", ev->select_sql);
    e->col_index = ev->col_index;
    e->is_unique = ev->is_unique;
    e->timing = ev->timing;
    e->event = ev->event;
    e->n_index_cols = ev->n_index_cols;
    for (uint32_t i = 0; i < ev->n_index_cols && i < 8; i++) {
        if (ev->index_cols[i].col_name) {
            snprintf(e->index_col_names[i], sizeof(e->index_col_names[i]), "%s",
                     ev->index_cols[i].col_name);
        }
        e->index_col_desc[i] = ev->index_cols[i].desc;
    }
    if (ev->schema) {
        e->has_schema = 1;
        e->schema_ncols = ev->schema->ncols;
        e->schema_strict = ev->schema->is_strict;
        e->schema_without_rowid = ev->schema->without_rowid;
        e->schema_int_pk_col = ev->schema->int_pk_col;
    }
    if (r->abort_after > 0 && (int)r->count >= r->abort_after) return DB_ABORT;
    return DB_OK;
}

static int cb_row(void *ud, const db_repl_row_event *ev) {
    Recorder *r = (Recorder *)ud;
    RecordedEv *e = rec_push(r);
    e->kind = 3;
    e->row_op = ev->op;
    e->rowid = ev->rowid;
    if (ev->schema && ev->schema->table_name) {
        snprintf(e->table_name, sizeof(e->table_name), "%s", ev->schema->table_name);
    }
    e->ncols = ev->ncols;
    for (uint32_t i = 0; i < ev->ncols && i < 16; i++) {
        const db_repl_val *v = &ev->cols[i];
        e->col_types[i] = v->type;
        e->col_i[i] = v->i;
        e->col_f[i] = v->f;
        e->col_len[i] = v->len;
        if ((v->type == SQLITE_TEXT || v->type == SQLITE_BLOB) && v->data) {
            size_t n = v->len < sizeof(e->col_s[i]) - 1 ? (size_t)v->len : sizeof(e->col_s[i]) - 1;
            memcpy(e->col_s[i], v->data, n);
            e->col_s[i][n] = '\0';
        }
    }
    e->n_old_pk = ev->n_old_pk;
    for (uint32_t i = 0; i < ev->n_old_pk && i < 8; i++) {
        const db_repl_val *v = &ev->old_pk[i];
        e->old_pk_types[i] = v->type;
        e->old_pk_i[i] = v->i;
        if (v->type == SQLITE_TEXT && v->data) {
            size_t n = v->len < sizeof(e->old_pk_s[i]) - 1 ? (size_t)v->len : sizeof(e->old_pk_s[i]) - 1;
            memcpy(e->old_pk_s[i], v->data, n);
            e->old_pk_s[i][n] = '\0';
        }
    }
    if (r->abort_after > 0 && (int)r->count >= r->abort_after) return DB_ABORT;
    return DB_OK;
}

static int cb_truncate(void *ud, const db_repl_table_schema *schema) {
    Recorder *r = (Recorder *)ud;
    RecordedEv *e = rec_push(r);
    e->kind = 4;
    if (schema && schema->table_name) {
        snprintf(e->table_name, sizeof(e->table_name), "%s", schema->table_name);
    }
    if (r->abort_after > 0 && (int)r->count >= r->abort_after) return DB_ABORT;
    return DB_OK;
}

static int cb_commit(void *ud, uint64_t lsn) {
    Recorder *r = (Recorder *)ud;
    RecordedEv *e = rec_push(r);
    e->kind = 5;
    e->lsn = lsn;
    if (r->abort_after > 0 && (int)r->count >= r->abort_after) return DB_ABORT;
    return DB_OK;
}

static const db_repl_callbacks g_rec_cbs = {
    cb_begin, cb_ddl, cb_row, cb_truncate, cb_commit
};

/* =========================================================================
 * Test 1: :memory: CDC Decode, Write-Chain Collapsing, TRUNCATE, SAVEPOINT,
 *         Triggers & FK Cascades
 * ========================================================================= */

static int test_memory_dml_collapse_savepoint_triggers_fk(void) {
    db_engine *eng = NULL;
    db_engine *sub = NULL;
    db_worker *w1 = db_worker_create(0);
    db_worker *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK,
          "open primary");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK,
          "open replica");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK, "conn primary");
    CHECK(db_conn_open(sub, w2, &c2) == DB_OK, "conn replica");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "s1", NULL, &sinfo) == DB_OK, "slot_create");
    uint64_t cur_lsn = sinfo.snapshot_lsn;

    /* Hidden __mvcc_repl_* tables MUST NOT appear in sqlite_master */
    int64_t hidden_cnt = -1;
    CHECK(query_int64(c1, "SELECT count(*) FROM sqlite_master WHERE name LIKE '__mvcc_repl%';",
                      &hidden_cnt) == DB_OK, "sqlite_master check");
    CHECK(hidden_cnt == 0, "expected 0 hidden repl tables in sqlite_master, got %" PRId64, hidden_cnt);

    /* Create schema with FK cascade and trigger */
    CHECK(exec_sql(c1,
        "CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT, n INT);"
        "CREATE TABLE parent(id INTEGER PRIMARY KEY, label TEXT);"
        "CREATE TABLE child(id INTEGER PRIMARY KEY, pid INT REFERENCES parent(id) ON DELETE CASCADE, v TEXT);"
        "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT);"
        "CREATE TRIGGER tr_items AFTER INSERT ON items BEGIN "
        "  INSERT INTO audit(msg) VALUES('ins:' || NEW.val); "
        "END;") == DB_OK, "create schema");

    /* Stream initial DDL to replica */
    CHECK(stream_and_apply_all(eng, sub, &cur_lsn, 0, NULL, NULL) == DB_OK, "apply ddl");

    /* 1a. Same-tx write-chain collapsing:
     *   - row 1: INSERT + UPDATE -> collapsed to single INSERT with final values
     *   - row 2: INSERT + DELETE -> collapsed to no-op (not emitted!)
     *   - row 3: INSERT (seeded first), then in next tx DELETE + INSERT -> single UPDATE
     */
    CHECK(exec_sql(c1, "INSERT INTO items VALUES(3, 'orig3', 30);") == DB_OK, "seed row 3");
    CHECK(stream_and_apply_all(eng, sub, &cur_lsn, 0, NULL, NULL) == DB_OK, "apply row 3");

    /* Trigger must have fired ONCE on primary and NOT re-fired on replica! */
    int64_t a1 = 0, a2 = 0;
    CHECK(query_int64(c1, "SELECT count(*) FROM audit;", &a1) == DB_OK, "audit c1");
    CHECK(query_int64(c2, "SELECT count(*) FROM audit;", &a2) == DB_OK, "audit c2");
    CHECK(a1 == 1 && a2 == 1, "trigger double-fire check: primary=%" PRId64 " replica=%" PRId64, a1, a2);

    /* Now run one transaction testing INSERT+UPDATE, INSERT+DELETE, DELETE+INSERT,
     * AND SAVEPOINT / ROLLBACK TO (rolled-back row 99 must not appear). */
    CHECK(exec_sql(c1,
        "BEGIN;"
        "INSERT INTO items VALUES(1, 'v1', 10);"
        "UPDATE items SET val='v1_final', n=11 WHERE id=1;"
        "INSERT INTO items VALUES(2, 'ephemeral', 20);"
        "DELETE FROM items WHERE id=2;"
        "DELETE FROM items WHERE id=3;"
        "INSERT INTO items VALUES(3, 'replaced3', 33);"
        "SAVEPOINT sp1;"
        "INSERT INTO items VALUES(99, 'rolled_back', 99);"
        "ROLLBACK TO sp1;"
        "RELEASE sp1;"
        "COMMIT;") == DB_OK, "collapse + savepoint tx");

    db_repl_batch *b = NULL;
    CHECK(db_repl_read(eng, cur_lsn, NULL, &b) == DB_OK && b != NULL, "read collapse tx");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(b, &blen);
    Recorder rec;
    rec_init(&rec);
    CHECK(db_repl_decode(bdata, blen, &g_rec_cbs, &rec) == DB_OK, "decode collapse tx");

    int saw_r1_ins = 0, saw_r2 = 0, saw_r3_upd = 0, saw_r99 = 0, items_rows = 0;
    for (size_t i = 0; i < rec.count; i++) {
        RecordedEv *e = &rec.evs[i];
        if (e->kind == 3 && strcmp(e->table_name, "items") == 0) {
            items_rows++;
            if (e->rowid == 1) {
                CHECK(e->row_op == DB_REPL_OP_INSERT, "row 1 collapsed to INSERT, got %u", e->row_op);
                CHECK(strcmp(e->col_s[1], "v1_final") == 0 && e->col_i[2] == 11,
                      "row 1 final values mismatch");
                CHECK(e->n_old_pk == 0, "IPK table must have 0 old_pk");
                saw_r1_ins = 1;
            } else if (e->rowid == 2) {
                saw_r2 = 1;
            } else if (e->rowid == 3) {
                CHECK(e->row_op == DB_REPL_OP_UPDATE, "row 3 DELETE+INSERT -> UPDATE, got %u", e->row_op);
                CHECK(strcmp(e->col_s[1], "replaced3") == 0 && e->col_i[2] == 33,
                      "row 3 final values mismatch");
                saw_r3_upd = 1;
            } else if (e->rowid == 99) {
                saw_r99 = 1;
            }
        }
    }
    CHECK(saw_r1_ins == 1 && saw_r2 == 0 && saw_r3_upd == 1 && saw_r99 == 0 && items_rows == 2,
          "collapse counts mismatch: r1=%d r2=%d r3=%d r99=%d total=%d",
          saw_r1_ins, saw_r2, saw_r3_upd, saw_r99, items_rows);
    rec_free(&rec);

    uint64_t applied = 0;
    CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "apply collapse tx");
    cur_lsn = db_repl_batch_last_lsn(b);
    db_repl_batch_free(b);

    /* 1b. Same-tx INSERT -> ALTER TABLE ADD COLUMN -> UPDATE collapse */
    CHECK(exec_sql(c1,
        "BEGIN;"
        "INSERT INTO items VALUES(10, 'pre_alter', 100);"
        "ALTER TABLE items ADD COLUMN tag TEXT DEFAULT 'def_tag';"
        "UPDATE items SET tag='updated_tag' WHERE id=10;"
        "COMMIT;") == DB_OK, "insert+alter+update tx");
    CHECK(stream_and_apply_all(eng, sub, &cur_lsn, 0, NULL, NULL) == DB_OK, "apply insert+alter+update");

    /* 1c. FK ON DELETE CASCADE: enable FKs on primary, delete parent, verify
     * child delete is captured and applied cleanly. */
    CHECK(exec_sql(c1, "PRAGMA foreign_keys = ON;") == DB_OK, "enable fk");
    CHECK(exec_sql(c1,
        "INSERT INTO parent VALUES(1, 'p1');"
        "INSERT INTO child VALUES(10, 1, 'c1'), (11, 1, 'c2');") == DB_OK, "seed fk");
    CHECK(exec_sql(c1, "DELETE FROM parent WHERE id=1;") == DB_OK, "cascade delete");
    CHECK(stream_and_apply_all(eng, sub, &cur_lsn, 0, NULL, NULL) == DB_OK, "apply fk cascade");
    int64_t ccnt = -1;
    CHECK(query_int64(c2, "SELECT count(*) FROM child;", &ccnt) == DB_OK && ccnt == 0,
          "replica child count after FK cascade = %" PRId64, ccnt);

    /* 1d. Unqualified DELETE FROM t -> TRUNCATE record */
    CHECK(exec_sql(c1, "DELETE FROM parent; DELETE FROM child;") == DB_OK, "seed clean");
    CHECK(exec_sql(c1, "INSERT INTO parent VALUES(5, 'x'), (6, 'y');") == DB_OK, "insert parent");
    CHECK(stream_and_apply_all(eng, sub, &cur_lsn, 0, NULL, NULL) == DB_OK, "sync before trunc");
    CHECK(exec_sql(c1, "PRAGMA foreign_keys = OFF; DELETE FROM parent;") == DB_OK, "truncate parent");

    b = NULL;
    CHECK(db_repl_read(eng, cur_lsn, NULL, &b) == DB_OK && b != NULL, "read truncate");
    bdata = db_repl_batch_data(b, &blen);
    rec_init(&rec);
    CHECK(db_repl_decode(bdata, blen, &g_rec_cbs, &rec) == DB_OK, "decode truncate");
    int saw_trunc = 0;
    for (size_t i = 0; i < rec.count; i++) {
        if (rec.evs[i].kind == 4 && strcmp(rec.evs[i].table_name, "parent") == 0) saw_trunc = 1;
    }
    CHECK(saw_trunc == 1, "expected TRUNCATE event for parent");
    rec_free(&rec);
    CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "apply truncate");
    cur_lsn = db_repl_batch_last_lsn(b);
    db_repl_batch_free(b);

    /* Final parity across items, parent, child, audit */
    char *d1 = dump_query(c1, "SELECT id, val, n, tag FROM items ORDER BY id;");
    char *d2 = dump_query(c2, "SELECT id, val, n, tag FROM items ORDER BY id;");
    CHECK(d1 && d2 && strcmp(d1, d2) == 0, "items parity mismatch:\nP:\n%s\nR:\n%s", d1 ? d1 : "", d2 ? d2 : "");
    free(d1); free(d2);

    d1 = dump_query(c1, "SELECT id, msg FROM audit ORDER BY id;");
    d2 = dump_query(c2, "SELECT id, msg FROM audit ORDER BY id;");
    CHECK(d1 && d2 && strcmp(d1, d2) == 0, "audit parity mismatch:\nP:\n%s\nR:\n%s", d1 ? d1 : "", d2 ? d2 : "");
    free(d1); free(d2);

    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "integrity check");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 2: Offline Structured Decode, Column Metadata, ALTER ADD COLUMN
 *         Default Materialization, TEXT/BLOB Edge Cases, CRC32 & DB_ABORT
 * ========================================================================= */

typedef struct {
    int checked_schema;
    int checked_row1;
    int checked_row2;
    int checked_alter_row;
} MetaCheckCtx;

static int meta_check_ddl(void *ud, const db_repl_ddl_event *ev) {
    MetaCheckCtx *ctx = (MetaCheckCtx *)ud;
    if (ev->kind == DB_REPL_DDL_CREATE_TABLE && ev->schema &&
        strcmp(ev->schema->table_name, "rich") == 0) {
        const db_repl_table_schema *s = ev->schema;
        if (s->ncols != 6) return DB_ERROR;
        if (s->int_pk_col != 0) return DB_ERROR;
        /* col 0: id INTEGER PRIMARY KEY AUTOINCREMENT */
        if (strcmp(s->cols[0].name, "id") != 0 ||
            s->cols[0].affinity != DB_REPL_AFF_INTEGER ||
            !s->cols[0].is_pk || !s->cols[0].is_int_pk ||
            !s->cols[0].autoincrement || s->cols[0].pk_ordinal != 1) return DB_ERROR;
        /* col 1: code TEXT NOT NULL UNIQUE COLLATE NOCASE */
        if (strcmp(s->cols[1].name, "code") != 0 ||
            s->cols[1].affinity != DB_REPL_AFF_TEXT ||
            s->cols[1].collation != 1 ||
            !s->cols[1].not_null || !s->cols[1].is_unique) return DB_ERROR;
        /* col 2: score REAL DEFAULT 3.5 */
        if (strcmp(s->cols[2].name, "score") != 0 ||
            s->cols[2].affinity != DB_REPL_AFF_REAL ||
            !s->cols[2].has_default || !s->cols[2].has_default_val ||
            s->cols[2].default_val.type != SQLITE_FLOAT ||
            fabs(s->cols[2].default_val.f - 3.5) > 1e-9) return DB_ERROR;
        /* col 3: payload BLOB */
        if (strcmp(s->cols[3].name, "payload") != 0 ||
            s->cols[3].affinity != DB_REPL_AFF_BLOB) return DB_ERROR;
        /* col 4: note TEXT DEFAULT 'hello' */
        if (strcmp(s->cols[4].name, "note") != 0 ||
            !s->cols[4].has_default || !s->cols[4].has_default_val ||
            s->cols[4].default_val.type != SQLITE_TEXT ||
            strcmp((const char *)s->cols[4].default_val.data, "hello") != 0) return DB_ERROR;
        /* col 5: dbl INT GENERATED ALWAYS AS (id * 2) VIRTUAL */
        if (strcmp(s->cols[5].name, "dbl") != 0 ||
            s->cols[5].gen_kind != DB_REPL_GEN_VIRTUAL) return DB_ERROR;
        ctx->checked_schema = 1;
    }
    return DB_OK;
}

static int meta_check_row(void *ud, const db_repl_row_event *ev) {
    MetaCheckCtx *ctx = (MetaCheckCtx *)ud;
    if (!ev->schema || strcmp(ev->schema->table_name, "rich") != 0) return DB_OK;
    if (ev->rowid == 1 && ev->op == DB_REPL_OP_INSERT) {
        if (ev->ncols < 6) return DB_ERROR;
        if (ev->cols[0].type != SQLITE_INTEGER || ev->cols[0].i != 1) return DB_ERROR;
        /* TEXT must be NUL-terminated */
        if (ev->cols[1].type != SQLITE_TEXT || ev->cols[1].len != 5 ||
            ev->cols[1].data[5] != '\0' || strcmp((const char *)ev->cols[1].data, "Alpha") != 0)
            return DB_ERROR;
        if (ev->cols[2].type != SQLITE_FLOAT || fabs(ev->cols[2].f - 3.5) > 1e-9) return DB_ERROR;
        /* Binary BLOB with embedded NUL bytes: {0x00, 0x01, 0x00, 0xFF, 0x42} */
        static const uint8_t want_blob[5] = {0x00, 0x01, 0x00, 0xFF, 0x42};
        if (ev->cols[3].type != SQLITE_BLOB || ev->cols[3].len != 5 ||
            memcmp(ev->cols[3].data, want_blob, 5) != 0) return DB_ERROR;
        if (ev->cols[4].type != SQLITE_TEXT ||
            strcmp((const char *)ev->cols[4].data, "hello") != 0) return DB_ERROR;
        ctx->checked_row1 = 1;
    } else if (ev->rowid == 2 && ev->op == DB_REPL_OP_INSERT) {
        if (ev->cols[3].type != SQLITE_NULL) return DB_ERROR;
        ctx->checked_row2 = 1;
    } else if (ev->rowid == 1 && ev->op == DB_REPL_OP_UPDATE) {
        /* After ALTER TABLE rich ADD COLUMN extra INT DEFAULT 77, updating `code`
         * must present 7 columns with extra == 77 materialized even if stored record
         * had fewer columns or updated record carries 77. */
        if (ev->ncols != 7) return DB_ERROR;
        if (ev->cols[6].type != SQLITE_INTEGER || ev->cols[6].i != 77) return DB_ERROR;
        ctx->checked_alter_row = 1;
    }
    return DB_OK;
}

static int test_offline_decode_metadata_blobs_crc(void) {
    db_engine *eng = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c = NULL;
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open");
    CHECK(db_conn_open(eng, w, &c) == DB_OK, "conn");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "meta_slot", NULL, &sinfo) == DB_OK, "slot");

    CHECK(exec_sql(c,
        "CREATE TABLE rich("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  code TEXT NOT NULL UNIQUE COLLATE NOCASE,"
        "  score REAL DEFAULT 3.5,"
        "  payload BLOB,"
        "  note TEXT DEFAULT 'hello',"
        "  dbl INT GENERATED ALWAYS AS (id * 2) VIRTUAL"
        ");") == DB_OK, "create rich");

    /* Insert row 1 with binary BLOB containing embedded NULs */
    db_stmt *st = NULL;
    CHECK(db_prepare(c, "INSERT INTO rich(id, code, payload) VALUES(1, 'Alpha', ?);", -1, &st, NULL) == DB_OK,
          "prep blob");
    static const uint8_t blob_bytes[5] = {0x00, 0x01, 0x00, 0xFF, 0x42};
    CHECK(db_bind_blob(st, 1, blob_bytes, 5) == DB_OK, "bind blob");
    CHECK(db_step_blocking(st) == DB_DONE, "step blob");
    db_finalize(st);

    CHECK(exec_sql(c, "INSERT INTO rich(id, code, payload) VALUES(2, 'Beta', NULL);") == DB_OK, "row 2");
    CHECK(exec_sql(c, "ALTER TABLE rich ADD COLUMN extra INT DEFAULT 77;") == DB_OK, "alter add");
    CHECK(exec_sql(c, "UPDATE rich SET code='Alpha2' WHERE id=1;") == DB_OK, "update after alter");

    /* Read ALL bytes into a standalone heap buffer, THEN CLOSE THE PUBLISHER ENGINE
     * completely to prove `db_repl_decode` is 100% offline! */
    db_repl_batch *b = NULL;
    CHECK(db_repl_read(eng, sinfo.snapshot_lsn, NULL, &b) == DB_OK && b != NULL, "read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(b, &blen);
    uint8_t *copy = (uint8_t *)malloc((size_t)blen);
    CHECK(copy != NULL, "malloc");
    memcpy(copy, bdata, (size_t)blen);
    db_repl_batch_free(b);

    /* Close publisher completely before decoding! */
    db_conn_close(c);
    db_worker_destroy(w);
    db_engine_close(eng);

    MetaCheckCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    db_repl_callbacks mcbs;
    memset(&mcbs, 0, sizeof(mcbs));
    mcbs.on_ddl = meta_check_ddl;
    mcbs.on_row = meta_check_row;

    CHECK(db_repl_decode(copy, blen, &mcbs, &mctx) == DB_OK, "offline decode");
    CHECK(mctx.checked_schema == 1, "metadata schema check failed");
    CHECK(mctx.checked_row1 == 1, "row 1 TEXT/BLOB check failed");
    CHECK(mctx.checked_row2 == 1, "row 2 NULL check failed");
    CHECK(mctx.checked_alter_row == 1, "row after ALTER ADD COLUMN DEFAULT check failed");

    /* Early abort from user callback must return DB_ABORT */
    Recorder r;
    rec_init(&r);
    r.abort_after = 2;
    CHECK(db_repl_decode(copy, blen, &g_rec_cbs, &r) == DB_ABORT, "callback abort");
    CHECK(r.count == 2, "abort stopped immediately at 2 events, got %zu", r.count);
    rec_free(&r);

    /* Truncated batch -> DB_CORRUPT */
    CHECK(db_repl_decode(copy, blen - 1, &g_rec_cbs, &r) == DB_CORRUPT, "truncated batch -> DB_CORRUPT");
    CHECK(db_repl_decode(copy, 10, &g_rec_cbs, &r) == DB_CORRUPT, "tiny batch -> DB_CORRUPT");

    /* Flipped byte in payload -> CRC32 mismatch -> DB_CORRUPT */
    copy[blen / 2] ^= 0x01;
    CHECK(db_repl_decode(copy, blen, &g_rec_cbs, &r) == DB_CORRUPT, "flipped byte -> DB_CORRUPT");

    free(copy);
    return 1;
}

/* =========================================================================
 * Test 3: Non-INTEGER PRIMARY KEY & WITHOUT ROWID Tables (`old_pk`)
 * ========================================================================= */

static int test_non_ipk_and_without_rowid_old_pk(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK && db_conn_open(sub, w2, &c2) == DB_OK, "conns");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "pk_slot", NULL, &sinfo) == DB_OK, "slot");
    uint64_t cur = sinfo.snapshot_lsn;

    CHECK(exec_sql(c1,
        "CREATE TABLE kv(k TEXT PRIMARY KEY, v INT);"
        "CREATE TABLE comp(a TEXT, b INT, val TEXT, PRIMARY KEY(a, b)) WITHOUT ROWID;"
        "CREATE TABLE ipk(id INTEGER PRIMARY KEY, v TEXT);") == DB_OK, "create tables");
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "apply ddl");

    CHECK(exec_sql(c1,
        "INSERT INTO kv VALUES('k1', 10), ('k2', 20);"
        "INSERT INTO comp VALUES('orgA', 1, 'hello'), ('orgA', 2, 'world');"
        "INSERT INTO ipk VALUES(100, 'one');") == DB_OK, "seed");
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "apply seed");

    /* Perform:
     * 1. non-PK update on kv ('k1': v=11) -> n_old_pk == 0
     * 2. PK-changing update on kv ('k1' -> 'k1_new') -> n_old_pk == 1, old_pk[0] == 'k1'
     * 3. DELETE on kv ('k2') -> n_old_pk == 1, old_pk[0] == 'k2'
     * 4. non-PK update on comp ('orgA', 1: val='hi') -> n_old_pk == 0
     * 5. PK-changing update on comp ('orgA', 1 -> 'orgB', 9) -> n_old_pk == 2 ('orgA', 1)
     * 6. DELETE on comp ('orgA', 2) -> n_old_pk == 2 ('orgA', 2)
     * 7. DELETE on ipk (100) -> n_old_pk == 0
     */
    CHECK(exec_sql(c1, "UPDATE kv SET v=11 WHERE k='k1';") == DB_OK, "kv non-pk upd");
    CHECK(exec_sql(c1, "UPDATE kv SET k='k1_new', v=12 WHERE k='k1';") == DB_OK, "kv pk upd");
    CHECK(exec_sql(c1, "DELETE FROM kv WHERE k='k2';") == DB_OK, "kv del");
    CHECK(exec_sql(c1, "UPDATE comp SET val='hi' WHERE a='orgA' AND b=1;") == DB_OK, "comp non-pk upd");
    CHECK(exec_sql(c1, "UPDATE comp SET a='orgB', b=9 WHERE a='orgA' AND b=1;") == DB_OK, "comp pk upd");
    CHECK(exec_sql(c1, "DELETE FROM comp WHERE a='orgA' AND b=2;") == DB_OK, "comp del");
    CHECK(exec_sql(c1, "DELETE FROM ipk WHERE id=100;") == DB_OK, "ipk del");

    db_repl_batch *b = NULL;
    CHECK(db_repl_read(eng, cur, NULL, &b) == DB_OK && b != NULL, "read pk ops");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(b, &blen);
    Recorder rec;
    rec_init(&rec);
    CHECK(db_repl_decode(bdata, blen, &g_rec_cbs, &rec) == DB_OK, "decode pk ops");

    int saw_kv_nonpk = 0, saw_kv_pkupd = 0, saw_kv_del = 0;
    int saw_comp_nonpk = 0, saw_comp_pkupd = 0, saw_comp_del = 0;
    int saw_ipk_del = 0;
    for (size_t i = 0; i < rec.count; i++) {
        RecordedEv *e = &rec.evs[i];
        if (e->kind != 3) continue;
        if (strcmp(e->table_name, "kv") == 0) {
            if (e->row_op == DB_REPL_OP_UPDATE && e->col_i[1] == 11) {
                CHECK(e->n_old_pk == 0, "kv non-PK UPDATE should have n_old_pk==0, got %u", e->n_old_pk);
                saw_kv_nonpk = 1;
            } else if (e->row_op == DB_REPL_OP_UPDATE && strcmp(e->col_s[0], "k1_new") == 0) {
                CHECK(e->n_old_pk == 1 && e->old_pk_types[0] == SQLITE_TEXT &&
                      strcmp(e->old_pk_s[0], "k1") == 0,
                      "kv PK-changing UPDATE old_pk mismatch (n=%u, s='%s')", e->n_old_pk, e->old_pk_s[0]);
                saw_kv_pkupd = 1;
            } else if (e->row_op == DB_REPL_OP_DELETE) {
                CHECK(e->n_old_pk == 1 && e->old_pk_types[0] == SQLITE_TEXT &&
                      strcmp(e->old_pk_s[0], "k2") == 0,
                      "kv DELETE old_pk mismatch (n=%u, s='%s')", e->n_old_pk, e->old_pk_s[0]);
                saw_kv_del = 1;
            }
        } else if (strcmp(e->table_name, "comp") == 0) {
            if (e->row_op == DB_REPL_OP_UPDATE && strcmp(e->col_s[2], "hi") == 0 &&
                strcmp(e->col_s[0], "orgA") == 0) {
                CHECK(e->n_old_pk == 0, "comp non-PK UPDATE should have n_old_pk==0, got %u", e->n_old_pk);
                saw_comp_nonpk = 1;
            } else if (e->row_op == DB_REPL_OP_UPDATE && strcmp(e->col_s[0], "orgB") == 0) {
                CHECK(e->n_old_pk == 2 &&
                      e->old_pk_types[0] == SQLITE_TEXT && strcmp(e->old_pk_s[0], "orgA") == 0 &&
                      e->old_pk_types[1] == SQLITE_INTEGER && e->old_pk_i[1] == 1,
                      "comp PK-changing UPDATE old_pk mismatch");
                saw_comp_pkupd = 1;
            } else if (e->row_op == DB_REPL_OP_DELETE) {
                CHECK(e->n_old_pk == 2 &&
                      e->old_pk_types[0] == SQLITE_TEXT && strcmp(e->old_pk_s[0], "orgA") == 0 &&
                      e->old_pk_types[1] == SQLITE_INTEGER && e->old_pk_i[1] == 2,
                      "comp DELETE old_pk mismatch");
                saw_comp_del = 1;
            }
        } else if (strcmp(e->table_name, "ipk") == 0 && e->row_op == DB_REPL_OP_DELETE) {
            CHECK(e->n_old_pk == 0, "IPK DELETE must have n_old_pk==0, got %u", e->n_old_pk);
            saw_ipk_del = 1;
        }
    }
    CHECK(saw_kv_nonpk && saw_kv_pkupd && saw_kv_del &&
          saw_comp_nonpk && saw_comp_pkupd && saw_comp_del && saw_ipk_del,
          "missing pk events: kv(%d,%d,%d) comp(%d,%d,%d) ipk(%d)",
          saw_kv_nonpk, saw_kv_pkupd, saw_kv_del,
          saw_comp_nonpk, saw_comp_pkupd, saw_comp_del, saw_ipk_del);
    rec_free(&rec);

    uint64_t applied = 0;
    CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "apply pk ops");
    db_repl_batch_free(b);

    char *p1 = dump_query(c1, "SELECT k, v FROM kv ORDER BY k;");
    char *s1 = dump_query(c2, "SELECT k, v FROM kv ORDER BY k;");
    CHECK(p1 && s1 && strcmp(p1, s1) == 0, "kv parity mismatch");
    free(p1); free(s1);

    p1 = dump_query(c1, "SELECT a, b, val FROM comp ORDER BY a, b;");
    s1 = dump_query(c2, "SELECT a, b, val FROM comp ORDER BY a, b;");
    CHECK(p1 && s1 && strcmp(p1, s1) == 0, "comp parity mismatch");
    free(p1); free(s1);

    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 4: All 11 Structured DDL Kinds (Autocommit & Explicit Tx), Zero
 *         Spurious Row Copies, Historical Schema-at-LSN Decoding
 * ========================================================================= */

static int test_all_11_ddl_kinds_and_schema_history(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK && db_conn_open(sub, w2, &c2) == DB_OK, "conns");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "ddl_slot", NULL, &sinfo) == DB_OK, "slot");

    /* Run all 11 DDL kinds (mixing autocommit and explicit-tx) PLUS interleaved
     * CREATE -> INSERT -> ALTER ADD COL -> INSERT in one transaction,
     * PLUS ALTER RENAME TABLE on a populated table (must emit ZERO spurious INSERT rows!),
     * PLUS ALTER ADD COLUMN VIRTUAL (must emit ZERO spurious row updates!),
     * PLUS DROP TABLE at the end (earlier rows must still decode cleanly against
     * historical schema epochs!). */
    CHECK(exec_sql(c1,
        "BEGIN;"
        "CREATE TABLE docs(id INTEGER PRIMARY KEY, title TEXT, body TEXT) STRICT;"
        "INSERT INTO docs VALUES(1, 't1', 'b1');"
        "ALTER TABLE docs ADD COLUMN views INT DEFAULT 0;"
        "INSERT INTO docs VALUES(2, 't2', 'b2', 42);"
        "COMMIT;") == DB_OK, "tx1 interleaved ddl+dml");

    /* Autocommit DDL for remaining kinds */
    CHECK(exec_sql(c1, "ALTER TABLE docs ADD COLUMN title_len INT GENERATED ALWAYS AS (length(title)) VIRTUAL;") == DB_OK,
          "alter add virtual");
    CHECK(exec_sql(c1, "ALTER TABLE docs RENAME COLUMN body TO content;") == DB_OK, "rename col");
    CHECK(exec_sql(c1, "CREATE UNIQUE INDEX idx_docs_title ON docs(title DESC, views);") == DB_OK, "create idx");
    CHECK(exec_sql(c1, "CREATE VIEW v_docs AS SELECT id, title, views FROM docs WHERE views > 0;") == DB_OK, "create view");
    CHECK(exec_sql(c1, "CREATE TABLE log_tbl(x TEXT);") == DB_OK, "create log_tbl");
    CHECK(exec_sql(c1, "CREATE TRIGGER tr_docs AFTER UPDATE ON docs BEGIN INSERT INTO log_tbl VALUES(NEW.title); END;") == DB_OK,
          "create trigger");
    CHECK(exec_sql(c1, "ALTER TABLE docs RENAME TO articles;") == DB_OK, "rename table");
    CHECK(exec_sql(c1, "DROP TRIGGER tr_docs;") == DB_OK, "drop trigger");
    CHECK(exec_sql(c1, "DROP VIEW v_docs;") == DB_OK, "drop view");
    CHECK(exec_sql(c1, "DROP INDEX idx_docs_title;") == DB_OK, "drop index");
    CHECK(exec_sql(c1, "CREATE TABLE temp_drop(a INT); INSERT INTO temp_drop VALUES(7); DROP TABLE temp_drop;") == DB_OK,
          "create+insert+drop");

    /* Read everything in ONE batch from before the first DDL — even though `docs`
     * was altered/renamed and `temp_drop` was already dropped, every historical
     * row must decode accurately with the exact schema active at its LSN! */
    db_repl_batch *b = NULL;
    CHECK(db_repl_read(eng, sinfo.snapshot_lsn, NULL, &b) == DB_OK && b != NULL, "read all ddl");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(b, &blen);
    Recorder rec;
    rec_init(&rec);
    CHECK(db_repl_decode(bdata, blen, &g_rec_cbs, &rec) == DB_OK, "decode all ddl");

    int seen_kind[16] = {0};
    int docs_or_articles_row_count = 0;
    int checked_idx = 0, checked_view = 0, checked_trig = 0, checked_rename_col = 0, checked_rename_tbl = 0;
    int checked_hist_row1 = 0, checked_hist_row2 = 0;

    for (size_t i = 0; i < rec.count; i++) {
        RecordedEv *e = &rec.evs[i];
        if (e->kind == 2) {
            CHECK(e->ddl_kind >= 1 && e->ddl_kind <= 11, "valid ddl kind %u", e->ddl_kind);
            seen_kind[e->ddl_kind]++;
            if (e->ddl_kind == DB_REPL_DDL_CREATE_TABLE && strcmp(e->object_name, "docs") == 0) {
                CHECK(e->has_schema && e->schema_strict == 1 && e->schema_ncols == 3,
                      "CREATE TABLE docs metadata mismatch");
            } else if (e->ddl_kind == DB_REPL_DDL_ALTER_RENAME_COLUMN) {
                CHECK(strcmp(e->table_name, "docs") == 0 &&
                      strcmp(e->old_name, "body") == 0 &&
                      strcmp(e->new_name, "content") == 0 &&
                      e->col_index == 2,
                      "RENAME COLUMN fields mismatch: tbl=%s old=%s new=%s idx=%u",
                      e->table_name, e->old_name, e->new_name, e->col_index);
                checked_rename_col = 1;
            } else if (e->ddl_kind == DB_REPL_DDL_ALTER_RENAME_TABLE) {
                CHECK(strcmp(e->old_name, "docs") == 0 &&
                      strcmp(e->new_name, "articles") == 0 &&
                      e->ddl_old_table_id != 0 &&
                      e->ddl_table_id != e->ddl_old_table_id,
                      "RENAME TABLE fields mismatch");
                checked_rename_tbl = 1;
            } else if (e->ddl_kind == DB_REPL_DDL_CREATE_INDEX) {
                CHECK(strcmp(e->object_name, "idx_docs_title") == 0 &&
                      strcmp(e->table_name, "docs") == 0 &&
                      e->is_unique == 1 &&
                      e->n_index_cols == 2 &&
                      strcmp(e->index_col_names[0], "title") == 0 && e->index_col_desc[0] == 1 &&
                      strcmp(e->index_col_names[1], "views") == 0 && e->index_col_desc[1] == 0,
                      "CREATE INDEX structured fields mismatch");
                checked_idx = 1;
            } else if (e->ddl_kind == DB_REPL_DDL_CREATE_VIEW) {
                CHECK(strcmp(e->object_name, "v_docs") == 0 &&
                      strstr(e->select_sql, "SELECT") != NULL,
                      "CREATE VIEW select_sql mismatch: '%s'", e->select_sql);
                checked_view = 1;
            } else if (e->ddl_kind == DB_REPL_DDL_CREATE_TRIGGER) {
                CHECK(strcmp(e->object_name, "tr_docs") == 0 &&
                      strcmp(e->table_name, "docs") == 0 &&
                      e->timing == 1 && e->event == 1, /* AFTER UPDATE */
                      "CREATE TRIGGER metadata mismatch: timing=%u event=%u", e->timing, e->event);
                checked_trig = 1;
            }
        } else if (e->kind == 3) {
            if (strcmp(e->table_name, "docs") == 0 || strcmp(e->table_name, "articles") == 0) {
                docs_or_articles_row_count++;
                if (e->rowid == 1) {
                    CHECK(e->ncols == 3 && strcmp(e->col_s[1], "t1") == 0,
                          "historical row 1 before ALTER should have 3 cols, got %u", e->ncols);
                    checked_hist_row1 = 1;
                } else if (e->rowid == 2) {
                    CHECK(e->ncols == 4 && e->col_i[3] == 42,
                          "historical row 2 after ALTER should have 4 cols, got %u", e->ncols);
                    checked_hist_row2 = 1;
                }
            }
        }
    }

    for (int k = 1; k <= 11; k++) {
        CHECK(seen_kind[k] >= 1, "DDL kind %d never emitted!", k);
    }
    /* Exactly 2 rows ever inserted into docs/articles — ZERO spurious copies from
     * ALTER ADD VIRTUAL COLUMN or ALTER RENAME TABLE! */
    CHECK(docs_or_articles_row_count == 2,
          "expected exactly 2 row events on docs/articles (no spurious DDL copies), got %d",
          docs_or_articles_row_count);
    CHECK(checked_idx && checked_view && checked_trig && checked_rename_col &&
          checked_rename_tbl && checked_hist_row1 && checked_hist_row2,
          "missing structured DDL checks");
    rec_free(&rec);

    /* Apply the entire stream to replica and verify identical final state */
    uint64_t applied = 0;
    CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "apply all 11 ddl");
    db_repl_batch_free(b);

    char *p = dump_query(c1, "SELECT id, title, content, views, title_len FROM articles ORDER BY id;");
    char *s = dump_query(c2, "SELECT id, title, content, views, title_len FROM articles ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "articles parity mismatch:\nP:\n%s\nR:\n%s", p ? p : "", s ? s : "");
    free(p); free(s);

    /* Verify dropped objects are absent on replica */
    int64_t cnt = -1;
    CHECK(query_int64(c2, "SELECT count(*) FROM sqlite_master WHERE name IN ('temp_drop','idx_docs_title','v_docs','tr_docs');",
                      &cnt) == DB_OK && cnt == 0,
          "dropped objects still exist on replica: %" PRId64, cnt);
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 5: Consistent Wait-Free MVCC Snapshot Backfill + Incremental Handoff
 * ========================================================================= */

static int test_snapshot_backfill_and_handoff(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK && db_conn_open(sub, w2, &c2) == DB_OK, "conns");

    /* Populate BEFORE creating any slot (classic initial-sync CDC scenario!) */
    CHECK(exec_sql(c1,
        "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, email TEXT);"
        "CREATE INDEX idx_users_name ON users(name);"
        "CREATE TABLE orders(oid TEXT PRIMARY KEY, uid INT, amt INT) WITHOUT ROWID;"
        "CREATE VIEW v_big AS SELECT oid, amt FROM orders WHERE amt >= 100;") == DB_OK, "schema");

    CHECK(exec_sql(c1, "BEGIN;") == DB_OK, "begin seed");
    for (int i = 1; i <= 150; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO users VALUES(%d, 'user_%03d', 'u%d@example.com');", i, i, i);
        CHECK(exec_sql(c1, sql) == DB_OK, "seed user");
        snprintf(sql, sizeof(sql),
                 "INSERT INTO orders VALUES('ord_%03d', %d, %d);", i, i, i * 10);
        CHECK(exec_sql(c1, sql) == DB_OK, "seed order");
    }
    CHECK(exec_sql(c1, "COMMIT;") == DB_OK, "commit seed");

    /* Create slot, open snapshot */
    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "snap_slot", NULL, &sinfo) == DB_OK, "slot");
    db_repl_snapshot *snap = NULL;
    CHECK(db_repl_snapshot_open(eng, "snap_slot", &snap) == DB_OK && snap != NULL, "snap open");
    uint64_t snap_lsn = db_repl_snapshot_lsn(snap);
    CHECK(snap_lsn == sinfo.snapshot_lsn, "snap_lsn matches slot snapshot_lsn");

    /* While snapshot is open and BEFORE draining it, perform concurrent mutations
     * (inserts, updates, deletes, new table) on the live primary! */
    CHECK(exec_sql(c1,
        "UPDATE users SET name='changed_1' WHERE id=1;"
        "DELETE FROM users WHERE id=2;"
        "INSERT INTO users VALUES(151, 'post_snap', 'p@example.com');"
        "DELETE FROM orders WHERE oid='ord_003';"
        "UPDATE orders SET amt=9999 WHERE oid='ord_004';"
        "CREATE TABLE extra(k INT PRIMARY KEY, v TEXT);"
        "INSERT INTO extra VALUES(1, 'after_snap');") == DB_OK, "concurrent post-snap writes");

    /* Drain snapshot in tiny 1024-byte batches to exercise multi-batch pagination */
    int snap_batches = 0;
    int saw_done_flag = 0;
    for (;;) {
        db_repl_batch *b = NULL;
        CHECK(db_repl_snapshot_next_batch(snap, 1024, &b) == DB_OK, "snap next");
        if (!b) break;
        snap_batches++;
        uint16_t bflags = db_repl_batch_flags(b);
        CHECK((bflags & DB_REPL_BATCH_SNAPSHOT) != 0, "snapshot batch flag missing");
        if (bflags & DB_REPL_BATCH_SNAPSHOT_DONE) saw_done_flag = 1;
        uint64_t blen = 0;
        const uint8_t *bdata = db_repl_batch_data(b, &blen);
        uint64_t applied = 0;
        CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "apply snap batch %d", snap_batches);
        db_repl_batch_free(b);
    }
    db_repl_snapshot_close(snap);
    CHECK(snap_batches >= 5 && saw_done_flag == 1,
          "expected multi-batch snapshot (>=5 batches) with DONE flag; got %d, done=%d",
          snap_batches, saw_done_flag);

    /* At this exact instant (before incremental handoff), replica MUST show the
     * exact point-in-time snapshot (150 users, user 1 still 'user_001', no 'extra' table)
     * and `db_repl_applied_lsn` MUST equal `snap_lsn`! */
    uint64_t sub_lsn = 0;
    CHECK(db_repl_applied_lsn(sub, sinfo.db_id, &sub_lsn) == DB_OK && sub_lsn == snap_lsn,
          "applied_lsn after snapshot: got %" PRIu64 " want %" PRIu64, sub_lsn, snap_lsn);
    int64_t ucnt = 0;
    char uname[64] = {0};
    CHECK(query_int64(c2, "SELECT count(*) FROM users;", &ucnt) == DB_OK && ucnt == 150,
          "snapshot user count = %" PRId64, ucnt);
    CHECK(query_text(c2, "SELECT name FROM users WHERE id=1;", uname, sizeof(uname)) == DB_OK &&
          strcmp(uname, "user_001") == 0, "snapshot isolation violated: got '%s'", uname);

    /* Now seamlessly hand off to incremental `db_repl_read` starting at `snap_lsn`! */
    uint64_t cur = snap_lsn;
    CHECK(stream_and_apply_all(eng, sub, &cur, 4096, NULL, NULL) == DB_OK, "incremental handoff");

    /* Exact parity across users, orders, v_big, extra! */
    const char *queries[] = {
        "SELECT id, name, email FROM users ORDER BY id;",
        "SELECT oid, uid, amt FROM orders ORDER BY oid;",
        "SELECT oid, amt FROM v_big ORDER BY oid;",
        "SELECT k, v FROM extra ORDER BY k;"
    };
    for (int q = 0; q < 4; q++) {
        char *p = dump_query(c1, queries[q]);
        char *s = dump_query(c2, queries[q]);
        CHECK(p && s && strcmp(p, s) == 0, "handoff parity mismatch on query %d", q);
        free(p); free(s);
    }
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 6: Large Multi-Chunk Transactions (> 40 KiB), Pagination, Slot
 *         Lifecycle, Prune, and Zero-Overhead Deactivation
 * ========================================================================= */

static int test_large_multichunk_pagination_slots_prune(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK && db_conn_open(sub, w2, &c2) == DB_OK, "conns");

    /* Slot lifecycle & duplicate rejection */
    db_repl_slot_info s1, s2, got;
    CHECK(db_repl_slot_create(eng, "slot_a", NULL, &s1) == DB_OK, "create slot_a");
    CHECK(db_repl_slot_create(eng, "slot_a", NULL, &got) == DB_CONSTRAINT, "duplicate slot -> DB_CONSTRAINT");
    CHECK(db_repl_slot_create(eng, "slot_b", NULL, &s2) == DB_OK, "create slot_b");
    CHECK(memcmp(s1.db_id, s2.db_id, 16) == 0, "db_id consistent across slots");
    CHECK(db_repl_slot_get(eng, "slot_a", &got) == DB_OK &&
          got.snapshot_lsn == s1.snapshot_lsn && got.confirmed_lsn == s1.confirmed_lsn, "slot_get");
    CHECK(db_repl_slot_get(eng, "nonexistent", &got) == DB_NOTFOUND, "missing slot -> DB_NOTFOUND");

    CHECK(exec_sql(c1, "CREATE TABLE big(id INTEGER PRIMARY KEY, payload TEXT);") == DB_OK, "create big");

    /* Single transaction with > 50 KiB payload => spans >= 4 16 KiB chunks in __mvcc_repl_log! */
    char big_str[6000];
    memset(big_str, 'Z', sizeof(big_str) - 1);
    big_str[sizeof(big_str) - 1] = '\0';

    CHECK(exec_sql(c1, "BEGIN;") == DB_OK, "begin big");
    db_stmt *st = NULL;
    CHECK(db_prepare(c1, "INSERT INTO big VALUES(?, ?);", -1, &st, NULL) == DB_OK, "prep big");
    for (int i = 1; i <= 10; i++) {
        big_str[0] = (char)('A' + (i % 26));
        big_str[sizeof(big_str) - 2] = (char)('0' + (i % 10));
        db_bind_int64(st, 1, i);
        db_bind_text(st, 2, big_str, -1);
        CHECK(db_step_blocking(st) == DB_DONE, "insert big %d", i);
        db_reset(st);
    }
    db_finalize(st);
    CHECK(exec_sql(c1, "COMMIT;") == DB_OK, "commit big");

    /* Also commit 6 small transactions + an ALTER so we have multiple LSNs & retired schema epochs */
    for (int i = 11; i <= 16; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO big VALUES(%d, 'small_%d');", i, i);
        CHECK(exec_sql(c1, sql) == DB_OK, "small tx %d", i);
    }
    CHECK(exec_sql(c1, "ALTER TABLE big ADD COLUMN tag TEXT DEFAULT 'v2';") == DB_OK, "alter big");
    CHECK(exec_sql(c1, "INSERT INTO big VALUES(17, 'post_alter', 't17');") == DB_OK, "post alter");

    /* Paginate with small max_bytes = 256: even a single 60 KiB multi-chunk tx MUST
     * be emitted whole in one batch, and subsequent small txs paginate cleanly with
     * accurate `db_repl_batch_has_more`! */
    uint64_t cur = s1.snapshot_lsn;
    uint64_t nbatches = 0;
    CHECK(stream_and_apply_all(eng, sub, &cur, 256, NULL, &nbatches) == DB_OK, "paginated stream");
    CHECK(nbatches >= 5, "expected paginated batches >= 5, got %" PRIu64, nbatches);

    char *p = dump_query(c1, "SELECT id, length(payload), substr(payload,1,4), tag FROM big ORDER BY id;");
    char *s = dump_query(c2, "SELECT id, length(payload), substr(payload,1,4), tag FROM big ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "big parity mismatch");
    free(p); free(s);

    /* Prune test: advance ONLY slot_a to `cur`, leave slot_b behind -> prune deletes 0! */
    CHECK(db_repl_slot_advance(eng, "slot_a", cur) == DB_OK, "advance slot_a");
    uint64_t deleted = 999;
    CHECK(db_repl_prune(eng, &deleted) == DB_OK && deleted == 0,
          "prune blocked by lagging slot_b: deleted=%" PRIu64, deleted);

    /* Now advance slot_b as well -> prune must reclaim the multi-chunk log + retired schema! */
    CHECK(db_repl_slot_advance(eng, "slot_b", cur) == DB_OK, "advance slot_b");
    CHECK(db_repl_prune(eng, &deleted) == DB_OK && deleted >= 10,
          "prune should delete log chunks & retired schema, got %" PRIu64, deleted);

    /* Active schema MUST survive prune: a subsequent row on `big` still reads & decodes! */
    CHECK(exec_sql(c1, "INSERT INTO big VALUES(18, 'after_prune', 'ok');") == DB_OK, "post-prune write");
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream post-prune");
    int64_t cnt18 = 0;
    CHECK(query_int64(c2, "SELECT count(*) FROM big WHERE id=18;", &cnt18) == DB_OK && cnt18 == 1,
          "post-prune row replicated");

    /* Drop both slots -> repl_active turns OFF cleanly; further writes do NOT log */
    CHECK(db_repl_slot_drop(eng, "slot_a") == DB_OK, "drop slot_a");
    CHECK(db_repl_slot_drop(eng, "slot_b") == DB_OK, "drop slot_b");
    CHECK(db_repl_slot_drop(eng, "slot_b") == DB_NOTFOUND, "double drop -> DB_NOTFOUND");

    CHECK(exec_sql(c1, "INSERT INTO big VALUES(19, 'unlogged', 'no_slot');") == DB_OK, "unlogged write");
    db_repl_batch *empty_b = NULL;
    CHECK(db_repl_read(eng, cur, NULL, &empty_b) == DB_OK && empty_b == NULL,
          "writes after dropping last slot should produce zero repl log entries");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 7: NVMe POSIX CoW Persistence Across Reopen & Durability Gating
 * ========================================================================= */

static int test_nvme_persistence_and_durability(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_repl_nvme_%d.db", (int)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c = NULL;
    uint8_t orig_id[16];
    uint64_t start_lsn = 0, mid_lsn = 0;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open nvme 1");
    CHECK(db_conn_open(eng, w, &c) == DB_OK, "conn nvme 1");
    CHECK(exec_sql(c, "PRAGMA synchronous = FULL;") == DB_OK, "sync full");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "nvme_slot", NULL, &sinfo) == DB_OK, "slot nvme");
    memcpy(orig_id, sinfo.db_id, 16);
    start_lsn = sinfo.snapshot_lsn;

    CHECK(exec_sql(c,
        "CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);"
        "INSERT INTO kv VALUES(1, 'persisted_1'), (2, 'persisted_2');") == DB_OK, "write nvme");

    uint64_t dur_full = db_repl_durable_lsn(eng, DB_REPL_READ_STRICT_SYNCED);
    CHECK(dur_full > start_lsn, "strict durable lsn under FULL sync: %" PRIu64 " > %" PRIu64,
          dur_full, start_lsn);
    mid_lsn = dur_full;

    /* Under PRAGMA synchronous=NORMAL, commit without fsync -> durable_lsn(0) advances,
     * durable_lsn(STRICT_SYNCED) does NOT exceed synced_txid until checkpoint/FULL! */
    CHECK(exec_sql(c, "PRAGMA synchronous = NORMAL;") == DB_OK, "sync normal");
    CHECK(exec_sql(c, "INSERT INTO kv VALUES(3, 'normal_sync');") == DB_OK, "write normal");
    uint64_t dur_loose = db_repl_durable_lsn(eng, 0);
    uint64_t dur_strict = db_repl_durable_lsn(eng, DB_REPL_READ_STRICT_SYNCED);
    CHECK(dur_loose > mid_lsn, "loose durable lsn advanced");
    CHECK(dur_strict <= dur_loose, "strict durable lsn <= loose");

    /* Close and reopen the NVMe file completely! */
    db_conn_close(c);
    db_engine_close(eng);
    eng = NULL; c = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE, &eng) == DB_OK, "reopen nvme");
    CHECK(db_conn_open(eng, w, &c) == DB_OK, "reopen conn");

    /* db_id, slot metadata, repl_active, and unread log MUST all survive restart */
    uint8_t reopen_id[16] = {0};
    CHECK(db_repl_db_id(eng, reopen_id) == DB_OK && memcmp(orig_id, reopen_id, 16) == 0,
          "db_id persisted across reopen");
    db_repl_slot_info got;
    CHECK(db_repl_slot_get(eng, "nvme_slot", &got) == DB_OK &&
          got.snapshot_lsn == start_lsn, "slot persisted across reopen");

    /* New write after reopen MUST be automatically logged (repl_active restored on open!) */
    CHECK(exec_sql(c, "INSERT INTO kv VALUES(4, 'after_reopen');") == DB_OK, "write after reopen");

    /* Apply entire stream from start_lsn to fresh :memory: replica and verify all 4 rows */
    db_engine *sub = NULL;
    db_conn *cs = NULL;
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &cs) == DB_OK, "conn sub");
    uint64_t cur = start_lsn;
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream nvme after reopen");

    int64_t cnt = 0;
    CHECK(query_int64(cs, "SELECT count(*) FROM kv;", &cnt) == DB_OK && cnt == 4,
          "all 4 rows (pre+post reopen) replicated, got %" PRId64, cnt);
    CHECK(check_integrity_ok(c) && check_integrity_ok(cs), "integrity");

    db_conn_close(cs); db_engine_close(sub);
    db_conn_close(c); db_engine_close(eng);
    db_worker_destroy(w);
    unlink_db_files(path);
    return 1;
}

/* =========================================================================
 * Test 8: Object Storage (`mem://` / `db_engine_open_object`):
 *         Tier-1 Inline Delta Reopen, Tier-3 `flush_ms` Durability Gating,
 *         Multi-Node CAS Writers + Remote-Synced RO CDC Reader
 * ========================================================================= */

static int test_object_storage_tier1_tier3_multinode(void) {
    const db_object_store_ops *ops = NULL;
    void *mem_store = db_object_store_mem_create(0, &ops);
    CHECK(mem_store != NULL && ops != NULL, "create mem object store");

    db_worker *w = db_worker_create(0);
    db_engine *nodeA = NULL, *nodeB = NULL, *readerRO = NULL;
    db_conn *cA = NULL, *cB = NULL;

    /* 8a. Open Node A on object store, create slot, make small Tier-1 inline delta writes */
    db_object_store_mem_retain(mem_store);
    CHECK(db_engine_open_object("repl_obj_test", ops, mem_store, 1, NULL, 16, 0,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &nodeA) == DB_OK,
          "open nodeA");
    CHECK(db_conn_open(nodeA, w, &cA) == DB_OK, "conn nodeA");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(nodeA, "obj_slot", NULL, &sinfo) == DB_OK, "slot on object store");
    uint64_t start_lsn = sinfo.snapshot_lsn;

    CHECK(exec_sql(cA, "CREATE TABLE events(id INTEGER PRIMARY KEY, src TEXT, val INT);") == DB_OK, "ddl A");
    CHECK(exec_sql(cA, "INSERT INTO events VALUES(1, 'A', 100);") == DB_OK, "write A1 (Tier-1 inline delta)");

    /* 8b. Tier-3 deferred flush durability gating:
     * Enable flush_ms=60000 on Node A; commit a row -> MUST NOT be visible to
     * `db_repl_durable_lsn` or `db_repl_read` until `db_engine_flush(nodeA)`! */
    uint64_t before_t3 = db_repl_durable_lsn(nodeA, 0);
    CHECK(db_engine_set_commit_policy(nodeA, 0, 60000, 1000) == DB_OK, "enable tier3");
    CHECK(exec_sql(cA, "INSERT INTO events VALUES(2, 'A_tier3', 200);") == DB_OK, "write A2 tier3");

    uint64_t during_t3 = db_repl_durable_lsn(nodeA, 0);
    CHECK(during_t3 == before_t3,
          "Tier-3 unflushed commit leaked into durable_lsn: before=%" PRIu64 " during=%" PRIu64,
          before_t3, during_t3);
    db_repl_batch *unflushed_b = NULL;
    CHECK(db_repl_read(nodeA, before_t3, NULL, &unflushed_b) == DB_OK && unflushed_b == NULL,
          "Tier-3 unflushed commit must NOT be readable before flush!");

    CHECK(db_engine_flush(nodeA) == DB_OK, "flush tier3");
    CHECK(db_engine_set_commit_policy(nodeA, 0, 0, 0) == DB_OK, "disable tier3");
    uint64_t after_t3 = db_repl_durable_lsn(nodeA, 0);
    CHECK(after_t3 > before_t3, "after flush, durable_lsn must advance");

    /* 8c. Multi-node CAS writer: Open Node B independently on the SAME object store.
     * Node B MUST auto-discover `repl_active` on open and log its writes under
     * HTTP 412 CAS with Node A! */
    db_object_store_mem_retain(mem_store);
    CHECK(db_engine_open_object("repl_obj_test", ops, mem_store, 1, NULL, 16, 0,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &nodeB) == DB_OK,
          "open nodeB");
    CHECK(db_conn_open(nodeB, w, &cB) == DB_OK, "conn nodeB");

    CHECK(exec_sql(cB, "INSERT INTO events VALUES(3, 'B', 300);") == DB_OK, "write B1");
    /* Node A writes again without manual sync -> triggers 412 CAS rebase + retry! */
    CHECK(exec_sql(cA, "INSERT INTO events VALUES(4, 'A_cas', 400);") == DB_OK, "write A4 CAS");
    CHECK(exec_sql(cB, "INSERT INTO events VALUES(5, 'B_cas', 500);") == DB_OK, "write B5 CAS");

    /* 8d. Independent cold Read-Only CDC reader opens the same object store,
     * syncs remote, reads EVERY commit from both Node A and Node B in strict
     * monotonic LSN order, and applies to a fresh replica! */
    db_object_store_mem_retain(mem_store);
    CHECK(db_engine_open_object("repl_obj_test", ops, mem_store, 1, NULL, 16, 0,
                                SQLITE_OPEN_READONLY, &readerRO) == DB_OK, "open readerRO");
    int updated = 0;
    CHECK(db_engine_sync_remote(readerRO, &updated) == DB_OK, "sync readerRO");

    /* Verify cold reopen saw all inline deltas + slot metadata + db_id */
    uint8_t ro_id[16] = {0};
    CHECK(db_repl_db_id(readerRO, ro_id) == DB_OK && memcmp(ro_id, sinfo.db_id, 16) == 0,
          "RO reader db_id matches");

    db_engine *sub = NULL;
    db_conn *cSub = NULL;
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &cSub) == DB_OK, "conn sub");

    uint64_t cur = start_lsn;
    CHECK(stream_and_apply_all(readerRO, sub, &cur, 0, NULL, NULL) == DB_OK, "stream from RO reader");

    /* Sync Node A to latest and assert 100% parity with replica */
    CHECK(db_engine_sync_remote(nodeA, &updated) == DB_OK, "sync nodeA");
    char *p = dump_query(cA, "SELECT id, src, val FROM events ORDER BY id;");
    char *s = dump_query(cSub, "SELECT id, src, val FROM events ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "multi-node object parity mismatch:\nP:\n%s\nR:\n%s",
          p ? p : "", s ? s : "");
    free(p); free(s);

    int64_t cnt = 0;
    CHECK(query_int64(cSub, "SELECT count(*) FROM events;", &cnt) == DB_OK && cnt == 5,
          "expected 5 events from A+B, got %" PRId64, cnt);

    db_conn_close(cSub); db_engine_close(sub);
    db_conn_close(cA); db_conn_close(cB);
    db_engine_close(readerRO);
    db_engine_close(nodeB);
    db_engine_close(nodeA);
    db_worker_destroy(w);
    db_object_store_mem_destroy(mem_store);
    return 1;
}

/* =========================================================================
 * Test 9: Cross-Storage Apply (NVMe <-> Object), Extra Subscriber Indexes,
 *         Idempotent Redelivery, and Cascading Replication + `origin_id`
 * ========================================================================= */

static int test_cross_storage_idempotency_and_cascade(void) {
    char nvme_a[256], nvme_c[256];
    snprintf(nvme_a, sizeof(nvme_a), "/tmp/test_repl_xa_%d.db", (int)getpid());
    snprintf(nvme_c, sizeof(nvme_c), "/tmp/test_repl_xc_%d.db", (int)getpid());
    unlink_db_files(nvme_a);
    unlink_db_files(nvme_c);

    const db_object_store_ops *ops = NULL;
    void *mem_b = db_object_store_mem_create(0, &ops);
    CHECK(mem_b != NULL, "mem store B");

    db_worker *w = db_worker_create(0);
    db_engine *engA = NULL, *engB = NULL, *engC = NULL;
    db_conn *cA = NULL, *cB = NULL, *cC = NULL;

    /* Primary A = NVMe, Replica B = Object Storage, Replica C = NVMe */
    CHECK(db_engine_open(nvme_a, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &engA) == DB_OK, "open A");
    db_object_store_mem_retain(mem_b);
    CHECK(db_engine_open_object("cascade_b", ops, mem_b, 1, NULL, 16, 0,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &engB) == DB_OK, "open B");
    CHECK(db_engine_open(nvme_c, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &engC) == DB_OK, "open C");
    CHECK(db_conn_open(engA, w, &cA) == DB_OK &&
          db_conn_open(engB, w, &cB) == DB_OK &&
          db_conn_open(engC, w, &cC) == DB_OK, "conns");

    db_repl_slot_info slotA, slotB;
    CHECK(db_repl_slot_create(engA, "a_to_b", NULL, &slotA) == DB_OK, "slot A");
    CHECK(db_repl_slot_create(engB, "b_to_c", NULL, &slotB) == DB_OK, "slot B");

    CHECK(exec_sql(cA, "CREATE TABLE products(id INTEGER PRIMARY KEY, sku TEXT, price INT);") == DB_OK, "ddl A");

    /* Stream initial table DDL A -> B with cascade enabled & custom origin_id = 777 */
    db_repl_apply_opts cascade_opts;
    memset(&cascade_opts, 0, sizeof(cascade_opts));
    cascade_opts.flags = DB_REPL_APPLY_ALLOW_CASCADE;
    cascade_opts.origin_id = 777;

    uint64_t curA = slotA.snapshot_lsn;
    uint64_t curB = slotB.snapshot_lsn;
    CHECK(stream_and_apply_all(engA, engB, &curA, 0, &cascade_opts, NULL) == DB_OK, "A->B ddl");

    /* Add an EXTRA subscriber-only secondary index on Replica B! */
    CHECK(exec_sql(cB, "CREATE INDEX idx_sub_only_sku ON products(sku);") == DB_OK, "sub-only idx on B");

    /* Write rows, update, and delete on Primary A */
    CHECK(exec_sql(cA,
        "INSERT INTO products VALUES(1, 'SKU-1', 100), (2, 'SKU-2', 200), (3, 'SKU-3', 300);"
        "UPDATE products SET sku='SKU-1B', price=150 WHERE id=1;"
        "DELETE FROM products WHERE id=2;") == DB_OK, "dml A");

    /* Read batch from A, apply TWICE to B to prove strict idempotency! */
    db_repl_batch *bA = NULL;
    CHECK(db_repl_read(engA, curA, NULL, &bA) == DB_OK && bA != NULL, "read A");
    uint64_t bAlen = 0;
    const uint8_t *bAdata = db_repl_batch_data(bA, &bAlen);
    uint64_t ap1 = 0, ap2 = 0;
    CHECK(db_repl_apply(engB, bAdata, bAlen, &cascade_opts, &ap1) == DB_OK, "apply A->B #1");
    CHECK(db_repl_apply(engB, bAdata, bAlen, &cascade_opts, &ap2) == DB_OK, "apply A->B #2 (duplicate)");
    CHECK(ap1 == ap2 && ap1 == db_repl_batch_last_lsn(bA),
          "idempotent applied_lsn mismatch: ap1=%" PRIu64 " ap2=%" PRIu64, ap1, ap2);
    curA = db_repl_batch_last_lsn(bA);
    db_repl_batch_free(bA);

    /* Verify Replica B's subscriber-only secondary index is 100% maintained! */
    int64_t found_id = -1;
    CHECK(query_int64(cB, "SELECT id FROM products WHERE sku = 'SKU-1B';", &found_id) == DB_OK &&
          found_id == 1, "subscriber-only index lookup after update");
    CHECK(query_int64(cB, "SELECT id FROM products WHERE sku = 'SKU-2';", &found_id) == DB_NOTFOUND,
          "subscriber-only index deleted row gone");
    CHECK(check_integrity_ok(cB), "B integrity with subscriber-only index");

    /* Now read from Replica B (Object Storage) and check that cascaded txs carry
     * `origin_id == 777`, then apply B -> C (NVMe)! */
    db_repl_batch *bB = NULL;
    CHECK(db_repl_read(engB, curB, NULL, &bB) == DB_OK && bB != NULL, "read cascade from B");
    uint64_t bBlen = 0;
    const uint8_t *bBdata = db_repl_batch_data(bB, &bBlen);

    Recorder rec;
    rec_init(&rec);
    CHECK(db_repl_decode(bBdata, bBlen, &g_rec_cbs, &rec) == DB_OK, "decode cascade B");
    int saw_origin_777 = 0;
    for (size_t i = 0; i < rec.count; i++) {
        if (rec.evs[i].kind == 1 && rec.evs[i].origin_id == 777) saw_origin_777++;
    }
    CHECK(saw_origin_777 >= 2, "expected cascaded transactions with origin_id==777, got %d", saw_origin_777);
    rec_free(&rec);

    uint64_t apC = 0;
    CHECK(db_repl_apply(engC, bBdata, bBlen, NULL, &apC) == DB_OK, "apply B->C");
    db_repl_batch_free(bB);

    /* Verify A, B, and C have 100% identical data and clean integrity_check */
    char *dA = dump_query(cA, "SELECT id, sku, price FROM products ORDER BY id;");
    char *dB = dump_query(cB, "SELECT id, sku, price FROM products ORDER BY id;");
    char *dC = dump_query(cC, "SELECT id, sku, price FROM products ORDER BY id;");
    CHECK(dA && dB && dC && strcmp(dA, dB) == 0 && strcmp(dA, dC) == 0,
          "A/B/C parity mismatch:\nA:%s\nB:%s\nC:%s",
          dA ? dA : "", dB ? dB : "", dC ? dC : "");
    free(dA); free(dB); free(dC);
    CHECK(check_integrity_ok(cA) && check_integrity_ok(cB) && check_integrity_ok(cC), "A/B/C integrity");

    db_conn_close(cA); db_conn_close(cB); db_conn_close(cC);
    db_engine_close(engA); db_engine_close(engB); db_engine_close(engC);
    db_worker_destroy(w);
    db_object_store_mem_destroy(mem_b);
    unlink_db_files(nvme_a);
    unlink_db_files(nvme_c);
    return 1;
}

/* =========================================================================
 * Test 10: Seeded Randomized DML+DDL Differential Parity + Multi-Threaded
 *          Concurrent Writers & Live CDC Reader/Pruner (TSan Stress)
 * ========================================================================= */

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static int test_randomized_differential_parity(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w1, &c1) == DB_OK && db_conn_open(sub, w2, &c2) == DB_OK, "conns");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "fuzz_slot", NULL, &sinfo) == DB_OK, "slot");
    uint64_t cur = sinfo.snapshot_lsn;

    CHECK(exec_sql(c1,
        "CREATE TABLE t1(id INTEGER PRIMARY KEY, a INT, b TEXT);"
        "CREATE INDEX idx_t1_a ON t1(a);"
        "CREATE TABLE t2(k TEXT PRIMARY KEY, n INT, s TEXT);") == DB_OK, "init tables");

    uint64_t rng = 0xCAFEBABE12345678ULL;
    int t1_has_c = 0;
    int t1_b_renamed = 0;
    int t1_has_idx2 = 0;

    for (int step = 0; step < 240; step++) {
        uint64_t r = xorshift64(&rng);
        int op = (int)(r % 20);
        char sql[512];
        const char *bcol = t1_b_renamed ? "b2" : "b";

        if (op < 5) {
            /* INSERT OR REPLACE into t1 */
            int id = (int)((xorshift64(&rng) % 40) + 1);
            int a = (int)(xorshift64(&rng) % 100);
            if (t1_has_c) {
                snprintf(sql, sizeof(sql),
                         "INSERT OR REPLACE INTO t1(id, a, %s, c) VALUES(%d, %d, 's_%d', %d);",
                         bcol, id, a, step, step * 3);
            } else {
                snprintf(sql, sizeof(sql),
                         "INSERT OR REPLACE INTO t1(id, a, %s) VALUES(%d, %d, 's_%d');",
                         bcol, id, a, step);
            }
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d ins t1", step);
        } else if (op < 8) {
            /* UPDATE t1 */
            int id = (int)((xorshift64(&rng) % 40) + 1);
            int a = (int)(xorshift64(&rng) % 100);
            snprintf(sql, sizeof(sql), "UPDATE t1 SET a=%d, %s='u_%d' WHERE id=%d;",
                     a, bcol, step, id);
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d upd t1", step);
        } else if (op < 10) {
            /* DELETE t1 */
            int id = (int)((xorshift64(&rng) % 40) + 1);
            snprintf(sql, sizeof(sql), "DELETE FROM t1 WHERE id=%d;", id);
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d del t1", step);
        } else if (op < 13) {
            /* INSERT OR REPLACE into t2 (TEXT PK) */
            int k = (int)(xorshift64(&rng) % 30);
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO t2 VALUES('key_%02d', %d, 'val_%d');",
                     k, step, step);
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d ins t2", step);
        } else if (op < 15) {
            /* PK-changing UPDATE or DELETE on t2 */
            int k1 = (int)(xorshift64(&rng) % 30);
            int k2 = (int)(xorshift64(&rng) % 30);
            if (op == 13 && k1 != k2) {
                snprintf(sql, sizeof(sql),
                         "DELETE FROM t2 WHERE k='key_%02d';"
                         "UPDATE t2 SET k='key_%02d', n=%d WHERE k='key_%02d';",
                         k2, k2, step, k1);
            } else {
                snprintf(sql, sizeof(sql), "DELETE FROM t2 WHERE k='key_%02d';", k1);
            }
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d upd/del t2", step);
        } else if (op == 15) {
            /* Multi-statement tx with SAVEPOINT + ROLLBACK TO */
            int id1 = (int)((xorshift64(&rng) % 40) + 1);
            int id2 = (int)((xorshift64(&rng) % 40) + 1);
            snprintf(sql, sizeof(sql),
                     "BEGIN;"
                     "UPDATE t1 SET a=a+1 WHERE id=%d;"
                     "SAVEPOINT sp;"
                     "DELETE FROM t1 WHERE id=%d;"
                     "ROLLBACK TO sp;"
                     "RELEASE sp;"
                     "COMMIT;", id1, id2);
            CHECK(exec_sql(c1, sql) == DB_OK, "step %d savepoint", step);
        } else if (op == 16) {
            /* Occasional TRUNCATE on t2 */
            if (step % 37 == 0) {
                CHECK(exec_sql(c1, "DELETE FROM t2;") == DB_OK, "step %d trunc t2", step);
            }
        } else if (op == 17) {
            /* One-time DDL evolutions */
            if (!t1_has_c && step > 40) {
                CHECK(exec_sql(c1, "ALTER TABLE t1 ADD COLUMN c INT DEFAULT 9;") == DB_OK, "alter add c");
                t1_has_c = 1;
            } else if (!t1_b_renamed && step > 90) {
                CHECK(exec_sql(c1, "ALTER TABLE t1 RENAME COLUMN b TO b2;") == DB_OK, "rename b->b2");
                t1_b_renamed = 1;
            }
        } else if (op == 18) {
            /* Toggle secondary index */
            if (!t1_has_idx2) {
                snprintf(sql, sizeof(sql), "CREATE INDEX idx_t1_b ON t1(%s);", bcol);
                CHECK(exec_sql(c1, sql) == DB_OK, "create idx_t1_b");
                t1_has_idx2 = 1;
            } else {
                CHECK(exec_sql(c1, "DROP INDEX idx_t1_b;") == DB_OK, "drop idx_t1_b");
                t1_has_idx2 = 0;
            }
        } else {
            /* Periodic small-batch streaming + prune */
            CHECK(stream_and_apply_all(eng, sub, &cur, 1500, NULL, NULL) == DB_OK, "mid stream");
            CHECK(db_repl_slot_advance(eng, "fuzz_slot", cur) == DB_OK, "advance");
            uint64_t del = 0;
            CHECK(db_repl_prune(eng, &del) == DB_OK, "prune");
        }
    }

    /* Final catch-up stream */
    CHECK(stream_and_apply_all(eng, sub, &cur, 1500, NULL, NULL) == DB_OK, "final stream");

    const char *q1 = t1_has_c
        ? (t1_b_renamed ? "SELECT id, a, b2, c FROM t1 ORDER BY id;" : "SELECT id, a, b, c FROM t1 ORDER BY id;")
        : (t1_b_renamed ? "SELECT id, a, b2 FROM t1 ORDER BY id;" : "SELECT id, a, b FROM t1 ORDER BY id;");
    char *p1 = dump_query(c1, q1);
    char *s1 = dump_query(c2, q1);
    CHECK(p1 && s1 && strcmp(p1, s1) == 0, "fuzz t1 parity mismatch");
    free(p1); free(s1);

    char *p2 = dump_query(c1, "SELECT k, n, s FROM t2 ORDER BY k;");
    char *s2 = dump_query(c2, "SELECT k, n, s FROM t2 ORDER BY k;");
    CHECK(p2 && s2 && strcmp(p2, s2) == 0, "fuzz t2 parity mismatch");
    free(p2); free(s2);

    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "fuzz integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w1); db_worker_destroy(w2);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* Multi-threaded concurrent writers + streaming CDC reader/applier/pruner */
typedef struct {
    db_engine *eng;
    int tid;
    int n_iters;
    atomic_int *errors;
} MtWriterArg;

static void *mt_writer_thread(void *arg) {
    MtWriterArg *a = (MtWriterArg *)arg;
    db_worker *w = db_worker_create(0);
    db_conn *c = NULL;
    if (db_conn_open(a->eng, w, &c) != DB_OK) {
        atomic_fetch_add(a->errors, 1);
        db_worker_destroy(w);
        return NULL;
    }
    for (int i = 0; i < a->n_iters; i++) {
        int id = a->tid * 1000 + i + 1;
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO mt(id, wid, v) VALUES(%d, %d, %d);", id, a->tid, i);
        int rc = DB_CONFLICT;
        for (int retry = 0; retry < 32 && (rc == DB_CONFLICT || rc == DB_ERROR); retry++) {
            rc = db_exec(c, sql, NULL);
        }
        if (rc != DB_OK) {
            atomic_fetch_add(a->errors, 1);
            break;
        }
    }
    db_conn_close(c);
    db_worker_destroy(w);
    return NULL;
}

typedef struct {
    db_engine *src;
    db_engine *dst;
    uint64_t cur_lsn;
    atomic_int *writers_done;
    atomic_int *errors;
} MtReaderArg;

static void *mt_reader_thread(void *arg) {
    MtReaderArg *a = (MtReaderArg *)arg;
    for (;;) {
        int done = atomic_load(a->writers_done);
        int rc = stream_and_apply_all(a->src, a->dst, &a->cur_lsn, 2048, NULL, NULL);
        if (rc != DB_OK) {
            atomic_fetch_add(a->errors, 1);
            break;
        }
        (void)db_repl_slot_advance(a->src, "mt_slot", a->cur_lsn);
        uint64_t del = 0;
        (void)db_repl_prune(a->src, &del);
        if (done) {
            /* One final drain after all writers exited */
            rc = stream_and_apply_all(a->src, a->dst, &a->cur_lsn, 0, NULL, NULL);
            if (rc != DB_OK) atomic_fetch_add(a->errors, 1);
            break;
        }
        usleep(1000);
    }
    return NULL;
}

static int test_multithreaded_writers_and_live_reader(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_repl_mt_%d.db", (int)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL, *sub = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open mt p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open mt s");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK && db_conn_open(sub, w, &c2) == DB_OK, "conns");

    db_repl_slot_info sinfo;
    CHECK(db_repl_slot_create(eng, "mt_slot", NULL, &sinfo) == DB_OK, "mt slot");
    CHECK(exec_sql(c1, "CREATE TABLE mt(id INTEGER PRIMARY KEY, wid INT, v INT);") == DB_OK, "create mt");

    atomic_int errors = 0;
    atomic_int writers_done = 0;

    MtReaderArg rarg = { eng, sub, sinfo.snapshot_lsn, &writers_done, &errors };
    pthread_t rthr;
    CHECK(pthread_create(&rthr, NULL, mt_reader_thread, &rarg) == 0, "spawn reader");

    enum { NWRITERS = 4, NITERS = 60 };
    pthread_t wthrs[NWRITERS];
    MtWriterArg wargs[NWRITERS];
    for (int t = 0; t < NWRITERS; t++) {
        wargs[t].eng = eng;
        wargs[t].tid = t;
        wargs[t].n_iters = NITERS;
        wargs[t].errors = &errors;
        CHECK(pthread_create(&wthrs[t], NULL, mt_writer_thread, &wargs[t]) == 0, "spawn writer %d", t);
    }
    for (int t = 0; t < NWRITERS; t++) pthread_join(wthrs[t], NULL);
    atomic_store(&writers_done, 1);
    pthread_join(rthr, NULL);

    CHECK(atomic_load(&errors) == 0, "mt errors=%d", atomic_load(&errors));

    int64_t cnt1 = 0, cnt2 = 0;
    CHECK(query_int64(c1, "SELECT count(*) FROM mt;", &cnt1) == DB_OK, "cnt1");
    CHECK(query_int64(c2, "SELECT count(*) FROM mt;", &cnt2) == DB_OK, "cnt2");
    CHECK(cnt1 == NWRITERS * NITERS && cnt2 == cnt1,
          "mt count mismatch: primary=%" PRId64 " replica=%" PRId64 " expected=%d",
          cnt1, cnt2, NWRITERS * NITERS);

    char *p = dump_query(c1, "SELECT id, wid, v FROM mt ORDER BY id;");
    char *s = dump_query(c2, "SELECT id, wid, v FROM mt ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "mt data parity mismatch");
    free(p); free(s);
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "mt integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w);
    db_engine_close(eng); db_engine_close(sub);
    unlink_db_files(path);
    return 1;
}

/* =========================================================================
 * Test 12: Selective Slot DDL Flags (`DB_REPL_SLOT_INCLUDE_*`) &
 *          `DB_REPL_APPLY_SKIP_DDL`
 * ========================================================================= */

static int test_selective_ddl_flags_and_skip_ddl(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK && db_conn_open(sub, w, &c2) == DB_OK, "conns");

    CHECK(exec_sql(c1,
        "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE INDEX idx_items_name ON items(name);"
        "CREATE VIEW v_items AS SELECT id, name FROM items;"
        "CREATE TABLE log(x TEXT);"
        "CREATE TRIGGER tr_items AFTER INSERT ON items BEGIN INSERT INTO log VALUES(NEW.name); END;"
        "INSERT INTO items VALUES(1, 'alpha');") == DB_OK, "seed");

    /* Slot 1: indexes ONLY */
    db_repl_slot_opts opts_idx = { DB_REPL_SLOT_INCLUDE_INDEXES };
    db_repl_slot_info si_idx;
    CHECK(db_repl_slot_create(eng, "idx_only", &opts_idx, &si_idx) == DB_OK, "create idx_only");
    CHECK(si_idx.flags == DB_REPL_SLOT_INCLUDE_INDEXES, "idx_only flags");

    db_repl_snapshot *snap = NULL;
    CHECK(db_repl_snapshot_open(eng, "idx_only", &snap) == DB_OK && snap != NULL, "snap idx_only");
    Recorder rec;
    rec_init(&rec);
    for (;;) {
        db_repl_batch *b = NULL;
        CHECK(db_repl_snapshot_next_batch(snap, 0, &b) == DB_OK, "next idx_only");
        if (!b) break;
        uint64_t blen = 0;
        const uint8_t *bd = db_repl_batch_data(b, &blen);
        CHECK(db_repl_decode(bd, blen, &g_rec_cbs, &rec) == DB_OK, "decode idx_only");
        db_repl_batch_free(b);
    }
    db_repl_snapshot_close(snap);

    int saw_tbl = 0, saw_idx = 0, saw_view = 0, saw_trig = 0;
    for (size_t i = 0; i < rec.count; i++) {
        if (rec.evs[i].kind != 2) continue;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_TABLE) saw_tbl++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_INDEX) saw_idx++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_VIEW) saw_view++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_TRIGGER) saw_trig++;
    }
    CHECK(saw_tbl >= 2 && saw_idx == 1 && saw_view == 0 && saw_trig == 0,
          "idx_only filter mismatch: tbl=%d idx=%d view=%d trig=%d",
          saw_tbl, saw_idx, saw_view, saw_trig);
    rec_free(&rec);

    /* Slot 2: views ONLY */
    db_repl_slot_opts opts_view = { DB_REPL_SLOT_INCLUDE_VIEWS };
    db_repl_slot_info si_view;
    CHECK(db_repl_slot_create(eng, "view_only", &opts_view, &si_view) == DB_OK, "create view_only");
    snap = NULL;
    CHECK(db_repl_snapshot_open(eng, "view_only", &snap) == DB_OK && snap != NULL, "snap view_only");
    rec_init(&rec);
    for (;;) {
        db_repl_batch *b = NULL;
        CHECK(db_repl_snapshot_next_batch(snap, 0, &b) == DB_OK, "next view_only");
        if (!b) break;
        uint64_t blen = 0;
        const uint8_t *bd = db_repl_batch_data(b, &blen);
        CHECK(db_repl_decode(bd, blen, &g_rec_cbs, &rec) == DB_OK, "decode view_only");
        db_repl_batch_free(b);
    }
    db_repl_snapshot_close(snap);

    saw_tbl = saw_idx = saw_view = saw_trig = 0;
    for (size_t i = 0; i < rec.count; i++) {
        if (rec.evs[i].kind != 2) continue;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_TABLE) saw_tbl++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_INDEX) saw_idx++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_VIEW) saw_view++;
        if (rec.evs[i].ddl_kind == DB_REPL_DDL_CREATE_TRIGGER) saw_trig++;
    }
    CHECK(saw_tbl >= 2 && saw_idx == 0 && saw_view == 1 && saw_trig == 0,
          "view_only filter mismatch: tbl=%d idx=%d view=%d trig=%d",
          saw_tbl, saw_idx, saw_view, saw_trig);
    rec_free(&rec);

    /* Test DB_REPL_APPLY_SKIP_DDL: pre-create `items` & `log` on subscriber, commit DDL + DML
     * on primary, apply with SKIP_DDL -> DML lands, new DDL objects are skipped! */
    CHECK(exec_sql(c2, "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE log(x TEXT);") == DB_OK,
          "precreate sub");
    uint64_t cur = si_view.snapshot_lsn;
    CHECK(exec_sql(c1,
        "CREATE TABLE skipped_tbl(x INT);"
        "CREATE INDEX idx_skipped ON items(id);"
        "INSERT INTO items VALUES(2, 'beta'), (3, 'gamma');") == DB_OK, "ddl+dml");

    db_repl_apply_opts skip_opts = { DB_REPL_APPLY_SKIP_DDL, 0 };
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, &skip_opts, NULL) == DB_OK, "apply skip_ddl");

    int64_t cnt = 0;
    CHECK(query_int64(c2, "SELECT count(*) FROM items;", &cnt) == DB_OK && cnt == 2,
          "rows applied under SKIP_DDL: got %" PRId64, cnt);
    CHECK(query_int64(c2, "SELECT count(*) FROM sqlite_master WHERE name IN ('skipped_tbl','idx_skipped');",
                      &cnt) == DB_OK && cnt == 0,
          "SKIP_DDL must not create new DDL objects, got %" PRId64, cnt);

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 13: Multi-Source Fan-In (Source A + Source B -> Shared Subscriber C)
 * ========================================================================= */

static int test_multisource_fanin(void) {
    db_engine *srcA = NULL, *srcB = NULL, *subC = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *cA = NULL, *cB = NULL, *cC = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &srcA) == DB_OK, "open A");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &srcB) == DB_OK, "open B");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &subC) == DB_OK, "open C");
    CHECK(db_conn_open(srcA, w, &cA) == DB_OK &&
          db_conn_open(srcB, w, &cB) == DB_OK &&
          db_conn_open(subC, w, &cC) == DB_OK, "conns");

    db_repl_slot_info siA, siB;
    CHECK(db_repl_slot_create(srcA, "fa", NULL, &siA) == DB_OK, "slot A");
    CHECK(db_repl_slot_create(srcB, "fb", NULL, &siB) == DB_OK, "slot B");
    CHECK(memcmp(siA.db_id, siB.db_id, 16) != 0, "distinct db_ids for A and B");

    uint64_t curA = siA.snapshot_lsn, curB = siB.snapshot_lsn;
    CHECK(exec_sql(cA, "CREATE TABLE a_tbl(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO a_tbl VALUES(1, 'a1');") == DB_OK, "A1");
    CHECK(exec_sql(cB, "CREATE TABLE b_tbl(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO b_tbl VALUES(10, 'b1');") == DB_OK, "B1");
    CHECK(stream_and_apply_all(srcA, subC, &curA, 0, NULL, NULL) == DB_OK, "stream A1");
    CHECK(stream_and_apply_all(srcB, subC, &curB, 0, NULL, NULL) == DB_OK, "stream B1");

    /* Advance A further than B, verify independent applied_lsn tracking */
    CHECK(exec_sql(cA, "INSERT INTO a_tbl VALUES(2, 'a2');") == DB_OK, "A2");
    CHECK(exec_sql(cA, "INSERT INTO a_tbl VALUES(3, 'a3');") == DB_OK, "A3");
    CHECK(exec_sql(cA, "UPDATE a_tbl SET v='a1_u' WHERE id=1;") == DB_OK, "A4");
    CHECK(stream_and_apply_all(srcA, subC, &curA, 0, NULL, NULL) == DB_OK, "stream A2..4");

    uint64_t apA = 0, apB = 0;
    CHECK(db_repl_applied_lsn(subC, siA.db_id, &apA) == DB_OK && apA == curA, "apA == curA");
    CHECK(db_repl_applied_lsn(subC, siB.db_id, &apB) == DB_OK && apB == curB, "apB == curB");
    CHECK(apA > apB, "independent LSN watermarks: A=%" PRIu64 " B=%" PRIu64, apA, apB);

    /* Advance B and verify A's watermark is untouched */
    CHECK(exec_sql(cB, "INSERT INTO b_tbl VALUES(20, 'b2');") == DB_OK, "B2");
    CHECK(stream_and_apply_all(srcB, subC, &curB, 0, NULL, NULL) == DB_OK, "stream B2");
    uint64_t apA2 = 0, apB2 = 0;
    CHECK(db_repl_applied_lsn(subC, siA.db_id, &apA2) == DB_OK && apA2 == apA, "apA unchanged");
    CHECK(db_repl_applied_lsn(subC, siB.db_id, &apB2) == DB_OK && apB2 == curB, "apB updated");

    char *pA = dump_query(cA, "SELECT id, v FROM a_tbl ORDER BY id;");
    char *sA = dump_query(cC, "SELECT id, v FROM a_tbl ORDER BY id;");
    char *pB = dump_query(cB, "SELECT id, v FROM b_tbl ORDER BY id;");
    char *sB = dump_query(cC, "SELECT id, v FROM b_tbl ORDER BY id;");
    CHECK(pA && sA && strcmp(pA, sA) == 0 && pB && sB && strcmp(pB, sB) == 0, "fan-in parity");
    free(pA); free(sA); free(pB); free(sB);
    CHECK(check_integrity_ok(cC), "fan-in integrity");

    db_conn_close(cA); db_conn_close(cB); db_conn_close(cC);
    db_worker_destroy(w);
    db_engine_close(srcA); db_engine_close(srcB); db_engine_close(subC);
    return 1;
}

/* =========================================================================
 * Test 14: SQL Edge Cases (UPSERT, IPK Rowid Move, ALTER RENAME with Child
 *          FK Rewrite, STORED Generated Column, UNIQUE Replace, 64-Col Wide)
 * ========================================================================= */

static int test_sql_edges_upsert_ipk_move_fk_rename_stored_wide64(void) {
    db_engine *eng = NULL, *sub = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open p");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open s");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK && db_conn_open(sub, w, &c2) == DB_OK, "conns");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(eng, "edges", NULL, &si) == DB_OK, "slot");
    uint64_t cur = si.snapshot_lsn;

    /* 14a. UPSERT (non-PK & rowid-changing) + UNIQUE INSERT OR REPLACE + IPK UPDATE move
     * + STORED generated column */
    CHECK(exec_sql(c1,
        "CREATE TABLE edge_t("
        "  id INTEGER PRIMARY KEY,"
        "  u TEXT UNIQUE,"
        "  x INT,"
        "  s INT GENERATED ALWAYS AS (x * 10 + 1) STORED"
        ");"
        "INSERT INTO edge_t(id, u, x) VALUES(1, 'u1', 5), (2, 'u2', 10);"
        "INSERT INTO edge_t(id, u, x) VALUES(1, 'u1', 7) ON CONFLICT(id) DO UPDATE SET x = excluded.x;"
        "INSERT INTO edge_t(id, u, x) VALUES(99, 'u2', 20) ON CONFLICT(u) DO UPDATE SET id = 22, x = excluded.x;"
        "INSERT OR REPLACE INTO edge_t(id, u, x) VALUES(3, 'u1', 30);"
        "UPDATE edge_t SET id = id + 100, x = x + 1 WHERE id = 3;") == DB_OK, "edge dml");

    /* 14b. ALTER TABLE parent RENAME TO parent_v2 with child FK table!
     * Child table's schema & table_epoch are implicitly rewritten by ALTER RENAME;
     * subsequent writes to child MUST decode cleanly via catch-all epoch sync! */
    CHECK(exec_sql(c1,
        "PRAGMA foreign_keys = ON;"
        "CREATE TABLE fk_par(id INTEGER PRIMARY KEY, nm TEXT);"
        "CREATE TABLE fk_ch(id INTEGER PRIMARY KEY, pid INT REFERENCES fk_par(id), note TEXT);"
        "INSERT INTO fk_par VALUES(1, 'p1');"
        "INSERT INTO fk_ch VALUES(10, 1, 'before_rename');"
        "ALTER TABLE fk_par RENAME TO fk_par_v2;"
        "INSERT INTO fk_ch VALUES(11, 1, 'after_rename');") == DB_OK, "fk rename");

    /* 14c. 64-column wide table (engine max width) with secondary index on col 63 */
    char wide_ddl[2048];
    size_t pos = (size_t)snprintf(wide_ddl, sizeof(wide_ddl), "CREATE TABLE wide64(c0 INTEGER PRIMARY KEY");
    for (int i = 1; i < 64; i++) {
        pos += (size_t)snprintf(wide_ddl + pos, sizeof(wide_ddl) - pos, ", c%d INT", i);
    }
    snprintf(wide_ddl + pos, sizeof(wide_ddl) - pos, "); CREATE INDEX idx_wide_c63 ON wide64(c63);");
    CHECK(exec_sql(c1, wide_ddl) == DB_OK, "create wide64");

    char wide_ins[1024];
    pos = (size_t)snprintf(wide_ins, sizeof(wide_ins), "INSERT INTO wide64 VALUES(1");
    for (int i = 1; i < 64; i++) {
        pos += (size_t)snprintf(wide_ins + pos, sizeof(wide_ins) - pos, ", %d", i * 2);
    }
    snprintf(wide_ins + pos, sizeof(wide_ins) - pos, ");");
    CHECK(exec_sql(c1, wide_ins) == DB_OK, "insert wide64");
    CHECK(exec_sql(c1, "UPDATE wide64 SET c63 = 999 WHERE c0 = 1;") == DB_OK, "update wide64");

    /* Stream & also decode every batch to verify offline 64-col + FK-rewritten decode */
    for (;;) {
        db_repl_batch *b = NULL;
        CHECK(db_repl_read(eng, cur, NULL, &b) == DB_OK, "read edges");
        if (!b) break;
        uint64_t blen = 0;
        const uint8_t *bd = db_repl_batch_data(b, &blen);
        Recorder rec;
        rec_init(&rec);
        CHECK(db_repl_decode(bd, blen, &g_rec_cbs, &rec) == DB_OK, "decode edges");
        rec_free(&rec);
        uint64_t applied = 0;
        CHECK(db_repl_apply(sub, bd, blen, NULL, &applied) == DB_OK, "apply edges");
        cur = db_repl_batch_last_lsn(b);
        int more = db_repl_batch_has_more(b);
        db_repl_batch_free(b);
        if (!more) break;
    }

    const char *qs[] = {
        "SELECT id, u, x, s FROM edge_t ORDER BY id;",
        "SELECT id, nm FROM fk_par_v2 ORDER BY id;",
        "SELECT id, pid, note FROM fk_ch ORDER BY id;",
        "SELECT c0, c1, c32, c62, c63 FROM wide64 ORDER BY c0;"
    };
    for (int q = 0; q < 4; q++) {
        char *p = dump_query(c1, qs[q]);
        char *s = dump_query(c2, qs[q]);
        CHECK(p && s && strcmp(p, s) == 0, "edge parity mismatch q=%d:\nP:%s\nR:%s",
              q, p ? p : "", s ? s : "");
        free(p); free(s);
    }
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "edge integrity");

    db_conn_close(c1); db_conn_close(c2);
    db_worker_destroy(w);
    db_engine_close(eng); db_engine_close(sub);
    return 1;
}

/* =========================================================================
 * Test 15: NVMe `VACUUM` with Active Replication Slot & Unread Log
 * ========================================================================= */

static int test_nvme_vacuum_with_active_slot(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_repl_vac_%d.db", (int)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL, *sub = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open vac");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "conn vac");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(eng, "vac_slot", NULL, &si) == DB_OK, "slot vac");
    uint64_t start_lsn = si.snapshot_lsn;

    CHECK(exec_sql(c1, "CREATE TABLE vtab(id INTEGER PRIMARY KEY, pad BLOB);") == DB_OK, "create vtab");
    CHECK(exec_sql(c1, "BEGIN;") == DB_OK, "begin bloat");
    for (int i = 1; i <= 250; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO vtab VALUES(%d, zeroblob(512));", i);
        CHECK(exec_sql(c1, sql) == DB_OK, "ins bloat");
    }
    CHECK(exec_sql(c1, "COMMIT;") == DB_OK, "commit bloat");
    CHECK(exec_sql(c1, "DELETE FROM vtab WHERE id > 50;") == DB_OK, "delete bloat");

    /* Run VACUUM while `__mvcc_repl_log` holds unread commits! */
    CHECK(exec_sql(c1, "VACUUM;") == DB_OK, "VACUUM with active slot");

    /* Write more data after VACUUM, close & reopen cold */
    CHECK(exec_sql(c1, "INSERT INTO vtab VALUES(999, zeroblob(128));") == DB_OK, "post-vacuum write");
    db_conn_close(c1); c1 = NULL;
    db_engine_close(eng); eng = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE, &eng) == DB_OK, "reopen after vacuum");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "conn reopen");

    uint8_t id2[16] = {0};
    CHECK(db_repl_db_id(eng, id2) == DB_OK && memcmp(id2, si.db_id, 16) == 0,
          "db_id survived VACUUM");
    db_repl_slot_info got;
    CHECK(db_repl_slot_get(eng, "vac_slot", &got) == DB_OK && got.snapshot_lsn == start_lsn,
          "slot survived VACUUM");

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &c2) == DB_OK, "conn sub");
    uint64_t cur = start_lsn;
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream across VACUUM");

    char *p = dump_query(c1, "SELECT id, length(pad) FROM vtab ORDER BY id;");
    char *s = dump_query(c2, "SELECT id, length(pad) FROM vtab ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "post-VACUUM parity mismatch");
    free(p); free(s);
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "post-VACUUM integrity");

    db_conn_close(c2); db_engine_close(sub);
    db_conn_close(c1); db_engine_close(eng);
    db_worker_destroy(w);
    unlink_db_files(path);
    return 1;
}

/* =========================================================================
 * Test 16: NVMe Durability Fault Injection with Active Replication Slot
 *          (Verify Zero Orphan / Corrupt Chunks After Mid-COMMIT & Mid-VACUUM Faults)
 * ========================================================================= */

static int test_nvme_io_fault_injection_atomicity(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_repl_fault_%d.db", (int)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL, *sub = NULL;
    db_worker *w = db_worker_create(0);
    db_conn *c1 = NULL, *c2 = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open fault");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "conn fault");
    CHECK(exec_sql(c1, "PRAGMA synchronous = FULL;") == DB_OK, "sync full");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(eng, "fault_slot", NULL, &si) == DB_OK, "slot fault");
    uint64_t start_lsn = si.snapshot_lsn;

    CHECK(exec_sql(c1, "CREATE TABLE ft(id INTEGER PRIMARY KEY, v TEXT);") == DB_OK, "create ft");
    CHECK(exec_sql(c1, "INSERT INTO ft VALUES(1, 'ok1'), (2, 'ok2');") == DB_OK, "seed ft");

    /* Inject write fault on DML autocommit -> must fail cleanly without partial repl log! */
    mvcc_io_inject_fail_after(0);
    int frc = db_exec(c1, "INSERT INTO ft VALUES(99, 'must_not_commit');", NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != DB_OK, "faulted DML must fail");

    /* Inject write fault mid-COMMIT on multi-row tx */
    CHECK(exec_sql(c1, "BEGIN;") == DB_OK, "begin fault tx");
    for (int i = 100; i < 130; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO ft VALUES(%d, 'rollback_me_%d');", i, i);
        CHECK(exec_sql(c1, sql) == DB_OK, "stage fault rows");
    }
    mvcc_io_inject_fail_after(1);
    frc = db_exec(c1, "COMMIT;", NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != DB_OK, "mid-commit fault must fail");
    (void)db_exec(c1, "ROLLBACK;", NULL);

    /* Inject write fault on DDL autocommit -> must not leak schema or DDL event! */
    mvcc_io_inject_fail_after(0);
    frc = db_exec(c1, "CREATE TABLE ghost_tbl(a INT);", NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != DB_OK, "faulted DDL must fail");

    /* Cold reopen after all faults, commit one more valid row, stream from start_lsn! */
    db_conn_close(c1); c1 = NULL;
    db_engine_close(eng); eng = NULL;

    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE, &eng) == DB_OK, "reopen after faults");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "conn reopen");
    CHECK(exec_sql(c1, "INSERT INTO ft VALUES(3, 'ok3_post_fault');") == DB_OK, "post-fault write");

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &c2) == DB_OK, "conn sub");
    uint64_t cur = start_lsn;
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream post-fault");

    char *p = dump_query(c1, "SELECT id, v FROM ft ORDER BY id;");
    char *s = dump_query(c2, "SELECT id, v FROM ft ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "post-fault parity mismatch:\nP:%s\nR:%s",
          p ? p : "", s ? s : "");
    free(p); free(s);
    int64_t cnt = 0;
    CHECK(query_int64(c2, "SELECT count(*) FROM ft;", &cnt) == DB_OK && cnt == 3,
          "expected exactly 3 committed rows, got %" PRId64, cnt);
    CHECK(query_int64(c2, "SELECT count(*) FROM sqlite_master WHERE name='ghost_tbl';", &cnt) == DB_OK &&
          cnt == 0, "ghost_tbl must not exist on replica");
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "post-fault integrity");

    db_conn_close(c2); db_engine_close(sub);
    db_conn_close(c1); db_engine_close(eng);
    db_worker_destroy(w);
    unlink_db_files(path);
    return 1;
}

/* =========================================================================
 * Test 17: Multi-Process NVMe (`fork()` Writer Auto-Discovery + `SIGKILL`
 *          Mid-Snapshot Recovery + Separate-Process RO CDC Reader)
 * ========================================================================= */

static int g_single_proc = 0;

static int test_nvme_multiprocess_fork_and_sigkill(void) {
#if defined(__SANITIZE_THREAD__)
    return 1;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
    return 1;
#endif
#endif
    if (g_single_proc) return 1;

    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_repl_mp_%d.db", (int)getpid());
    unlink_db_files(path);

    /* Process A (parent): open DB, create table & replication slot, write rows 1..20 */
    db_engine *engA = NULL;
    db_worker *wA = db_worker_create(0);
    db_conn *cA = NULL;
    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &engA) == DB_OK, "open A");
    CHECK(db_conn_open(engA, wA, &cA) == DB_OK, "conn A");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(engA, "mp_slot", NULL, &si) == DB_OK, "slot mp");
    uint64_t start_lsn = si.snapshot_lsn;

    CHECK(exec_sql(cA, "CREATE TABLE mp(id INTEGER PRIMARY KEY, proc TEXT);") == DB_OK, "create mp");
    for (int i = 1; i <= 20; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO mp VALUES(%d, 'procA');", i);
        CHECK(exec_sql(cA, sql) == DB_OK, "A insert %d", i);
    }

    /* Flush stdio before fork so child processes don't duplicate output */
    fflush(stdout);
    fflush(stderr);

    /* Process B (child writer): opens same NVMe file AFTER slot exists, auto-discovers
     * `repl_active` via .shm/catalog, writes rows 21..45! */
    pid_t pidB = fork();
    CHECK(pidB >= 0, "fork B");
    if (pidB == 0) {
        db_engine *engB = NULL;
        db_worker *wB = db_worker_create(0);
        db_conn *cB = NULL;
        if (db_engine_open(path, SQLITE_OPEN_READWRITE, &engB) != DB_OK) _exit(10);
        if (db_conn_open(engB, wB, &cB) != DB_OK) _exit(11);
        for (int i = 21; i <= 45; i++) {
            char sql[96];
            snprintf(sql, sizeof(sql), "INSERT INTO mp VALUES(%d, 'procB');", i);
            int rc = DB_CONFLICT;
            for (int r = 0; r < 16 && (rc == DB_CONFLICT || rc == DB_ERROR); r++) {
                rc = db_exec(cB, sql, NULL);
            }
            if (rc != DB_OK) _exit(12);
        }
        db_conn_close(cB);
        db_engine_close(engB);
        db_worker_destroy(wB);
        _exit(0);
    }
    int stB = 0;
    CHECK(waitpid(pidB, &stB, 0) == pidB && WIFEXITED(stB) && WEXITSTATUS(stB) == 0,
          "child writer B exited cleanly (status=%d)", stB);

    /* Process C (child reader): opens a snapshot, signals readiness via pipe, then gets SIGKILLed */
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    pid_t pidC = fork();
    CHECK(pidC >= 0, "fork C");
    if (pidC == 0) {
        close(pfd[0]);
        db_engine *engC = NULL;
        if (db_engine_open(path, SQLITE_OPEN_READONLY, &engC) != DB_OK) _exit(20);
        db_repl_snapshot *snapC = NULL;
        if (db_repl_snapshot_open(engC, "mp_slot", &snapC) != DB_OK) _exit(21);
        char ok = '1';
        (void)write(pfd[1], &ok, 1);
        close(pfd[1]);
        /* Hold snapshot pinned until SIGKILLed */
        for (;;) pause();
    }
    close(pfd[1]);
    char ready = 0;
    CHECK(read(pfd[0], &ready, 1) == 1 && ready == '1', "child C pinned snapshot");
    close(pfd[0]);
    kill(pidC, SIGKILL);
    int stC = 0;
    CHECK(waitpid(pidC, &stC, 0) == pidC && WIFSIGNALED(stC), "child C SIGKILLed");

    /* Process A writes rows 46..60 after SIGKILL (reclaiming C's dead .shm slot cleanly) */
    for (int i = 46; i <= 60; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO mp VALUES(%d, 'procA_post');", i);
        CHECK(exec_sql(cA, sql) == DB_OK, "A post-kill insert %d", i);
    }

    /* Process D (separate RO CDC reader): reads EVERY commit from start_lsn across
     * Process A + Process B, applies to :memory: replica, verifies all 60 rows! */
    pid_t pidD = fork();
    CHECK(pidD >= 0, "fork D");
    if (pidD == 0) {
        db_engine *engD = NULL, *subD = NULL;
        db_worker *wD = db_worker_create(0);
        db_conn *cD = NULL;
        if (db_engine_open(path, SQLITE_OPEN_READONLY, &engD) != DB_OK) _exit(30);
        if (db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &subD) != DB_OK) _exit(31);
        if (db_conn_open(subD, wD, &cD) != DB_OK) _exit(32);
        uint64_t cur = start_lsn;
        if (stream_and_apply_all(engD, subD, &cur, 1024, NULL, NULL) != DB_OK) _exit(33);
        int64_t cnt = 0, cntB = 0;
        if (query_int64(cD, "SELECT count(*) FROM mp;", &cnt) != DB_OK || cnt != 60) _exit(34);
        if (query_int64(cD, "SELECT count(*) FROM mp WHERE proc='procB';", &cntB) != DB_OK || cntB != 25) _exit(35);
        if (!check_integrity_ok(cD)) _exit(36);
        db_conn_close(cD);
        db_engine_close(subD);
        db_engine_close(engD);
        db_worker_destroy(wD);
        _exit(0);
    }
    int stD = 0;
    CHECK(waitpid(pidD, &stD, 0) == pidD && WIFEXITED(stD) && WEXITSTATUS(stD) == 0,
          "child RO CDC reader D exited cleanly (status=%d exit=%d)", stD, WEXITSTATUS(stD));

    db_conn_close(cA);
    db_engine_close(engA);
    db_worker_destroy(wA);
    unlink_db_files(path);
    return 1;
}

/* =========================================================================
 * Test 18: Object-Storage Branching + Diff Filtering + GC/Sweep + Tier-2
 *          Local Disk Cache with Active Replication Slot
 * ========================================================================= */

typedef struct {
    int saw_internal;
    int saw_user_row;
} DiffCheckCtx;

static int diff_check_cb(void *ud, const db_diff_entry *e) {
    DiffCheckCtx *ctx = (DiffCheckCtx *)ud;
    if (e->name && strncmp(e->name, "__mvcc_repl_", 12) == 0) ctx->saw_internal++;
    if (e->kind == DB_DIFF_ROW_INSERT || e->kind == DB_DIFF_ROW_UPDATE) ctx->saw_user_row++;
    return 0;
}

static int test_object_branching_diff_gc_sweep_and_disk_cache(void) {
    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/test_repl_cache_%d", (int)getpid());
    rm_rf_dir(cache_dir);

    const db_object_store_ops *ops = NULL;
    void *mem_store = db_object_store_mem_create(0, &ops);
    CHECK(mem_store != NULL && ops != NULL, "mem store");

    db_worker *w = db_worker_create(0);
    db_engine *main_eng = NULL, *feat_eng = NULL, *sub = NULL;
    db_conn *cMain = NULL, *cFeat = NULL, *cSub = NULL;

    db_object_store_mem_retain(mem_store);
    CHECK(db_engine_open_object_ex("repl_br", ops, mem_store, 1, cache_dir, 16, 4,
                                   DB_REF_BRANCH, "main",
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &main_eng) == DB_OK,
          "open main");
    CHECK(db_conn_open(main_eng, w, &cMain) == DB_OK, "conn main");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(main_eng, "br_slot", NULL, &si) == DB_OK, "slot main");
    uint64_t start_lsn = si.snapshot_lsn;

    CHECK(exec_sql(cMain,
        "CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT);"
        "INSERT INTO docs VALUES(1, 'main_v1'), (2, 'main_v2');") == DB_OK, "seed main");

    /* Fork branch `feat` from `main` (inherits active replication slot!) */
    CHECK(db_engine_branch_create(main_eng, "feat", DB_REF_BRANCH, "main") == DB_OK, "branch create");
    db_object_store_mem_retain(mem_store);
    CHECK(db_engine_open_object_ex("repl_br", ops, mem_store, 1, cache_dir, 16, 4,
                                   DB_REF_BRANCH, "feat",
                                   SQLITE_OPEN_READWRITE, &feat_eng) == DB_OK, "open feat");
    CHECK(db_conn_open(feat_eng, w, &cFeat) == DB_OK, "conn feat");

    CHECK(exec_sql(cFeat, "INSERT INTO docs VALUES(3, 'feat_v3');") == DB_OK, "write feat");

    /* Structural diff between main and feat MUST NOT leak __mvcc_repl_* hidden tables! */
    DiffCheckCtx dctx = { 0, 0 };
    db_diff_stats dstats;
    memset(&dstats, 0, sizeof(dstats));
    CHECK(db_engine_diff(main_eng, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat",
                         DB_DIFF_DEFAULT, diff_check_cb, &dctx, &dstats) == DB_OK, "branch diff");
    CHECK(dctx.saw_internal == 0, "db_engine_diff leaked %d __mvcc_repl_* internal entries!",
          dctx.saw_internal);
    CHECK(dctx.saw_user_row >= 1, "db_engine_diff saw user row diff");

    /* Promote `feat` -> `main` (fast-forward) and write one more row on `main` after sync */
    CHECK(db_engine_branch_promote(main_eng, "feat", "main", DB_PROMOTE_FAST_FORWARD) == DB_OK,
          "promote feat -> main");
    int updated = 0;
    CHECK(db_engine_sync_remote(main_eng, &updated) == DB_OK, "sync main after promote");
    CHECK(exec_sql(cMain, "INSERT INTO docs VALUES(4, 'post_promote');") == DB_OK, "post promote write");

    /* Run object compaction + GC + two-phase sweep + cache eviction (exercises Tier-2 disk cache!) */
    CHECK(db_engine_gc_objects(main_eng, 1, 0) >= 0, "gc objects");
    db_sweep_stats sw;
    memset(&sw, 0, sizeof(sw));
    CHECK(db_engine_sweep_objects(main_eng, 0, &sw) == DB_OK, "sweep objects");
    (void)db_engine_evict_cache(main_eng);

    /* Unread log from before fork + feat + post-promote MUST all survive GC, sweep, and eviction! */
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &cSub) == DB_OK, "conn sub");
    uint64_t cur = start_lsn;
    CHECK(stream_and_apply_all(main_eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream after branch/gc/sweep");

    char *p = dump_query(cMain, "SELECT id, body FROM docs ORDER BY id;");
    char *s = dump_query(cSub, "SELECT id, body FROM docs ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "branch/gc/sweep parity mismatch:\nP:%s\nR:%s",
          p ? p : "", s ? s : "");
    free(p); free(s);
    int64_t cnt = 0;
    CHECK(query_int64(cSub, "SELECT count(*) FROM docs;", &cnt) == DB_OK && cnt == 4,
          "expected 4 docs after promote+gc+sweep, got %" PRId64, cnt);
    CHECK(check_integrity_ok(cMain) && check_integrity_ok(cSub), "branch integrity");

    db_conn_close(cSub); db_engine_close(sub);
    db_conn_close(cFeat); db_engine_close(feat_eng);
    db_conn_close(cMain); db_engine_close(main_eng);
    db_worker_destroy(w);
    db_object_store_mem_destroy(mem_store);
    rm_rf_dir(cache_dir);
    return 1;
}

/* =========================================================================
 * Test 18b: Local-File PROMOTE BRANCH with an Active Replication Slot
 *
 * Promoting onto a file's main gives every table a new epoch (it fences transactions open
 * in other processes). Log records name their table's schema by epoch, so rows logged
 * before and after the promote must both still decode.
 * ========================================================================= */
static int test_local_file_promote_with_active_slot(void) {
    char path[256], shm[264];
    snprintf(path, sizeof(path), "/tmp/test_repl_promote_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    db_worker *w = db_worker_create(0);
    db_engine *eng = NULL, *sub = NULL;
    db_conn *c = NULL, *cs = NULL;
    CHECK(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open file");
    CHECK(db_conn_open(eng, w, &c) == DB_OK, "conn file");
    db_repl_slot_info si;
    CHECK(db_repl_slot_create(eng, "file_slot", NULL, &si) == DB_OK, "slot create");
    uint64_t cur = si.snapshot_lsn;

    CHECK(exec_sql(c,
        "CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX docs_body ON docs(body);"
        "INSERT INTO docs VALUES(1, 'main_v1');"
        "CREATE BRANCH feat; USE BRANCH feat;"
        "INSERT INTO docs VALUES(2, 'feat_v2');"
        "USE BRANCH main; PROMOTE BRANCH feat TO main;"
        "INSERT INTO docs VALUES(3, 'post_promote');"
        "UPDATE docs SET body = 'main_v1b' WHERE id = 1;") == DB_OK, "promote with slot");

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(sub, w, &cs) == DB_OK, "conn sub");
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream across promote");
    char *p = dump_query(c, "SELECT id, body FROM docs ORDER BY id;");
    char *s = dump_query(cs, "SELECT id, body FROM docs ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "file promote parity mismatch:\nP:%s\nR:%s", p ? p : "", s ? s : "");
    free(p); free(s);
    int64_t cnt = 0;
    CHECK(query_int64(cs, "SELECT count(*) FROM docs;", &cnt) == DB_OK && cnt == 3,
          "expected 3 docs after promote, got %" PRId64, cnt);
    CHECK(check_integrity_ok(c) && check_integrity_ok(cs), "file promote integrity");

    db_conn_close(cs); db_engine_close(sub);
    db_conn_close(c); db_engine_close(eng);
    db_worker_destroy(w);
    unlink(path); unlink(shm);
    return 1;
}

/* ============================================================================
 * Test 19: Clustered WITHOUT ROWID Multi-Batch Snapshot Pagination + Full CDC
 * ============================================================================ */
static int test_without_rowid_snapshot_pagination_and_full_cdc(void) {
    db_worker *w = db_worker_create(0);
    db_engine *eng = NULL, *sub = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    CHECK(w != NULL, "worker");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "open pri");
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &sub) == DB_OK, "open sub");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK && db_conn_open(sub, w, &c2) == DB_OK, "conns");

    /* Seed 240 rows BEFORE enabling replication so snapshot backfill must paginate clustered KBTree */
    CHECK(exec_sql(c1,
        "CREATE TABLE wr(k1 TEXT COLLATE NOCASE, k2 INT, v TEXT, score INT, PRIMARY KEY(k1, k2 DESC)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_score ON wr(score);"
        "CREATE INDEX idx_wr_k1_v ON wr(k1, v);") == DB_OK, "create wr");
    CHECK(exec_sql(c1, "BEGIN;") == DB_OK, "begin seed");
    for (int i = 1; i <= 240; i++) {
        char sql[192];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO wr VALUES('Org%02d', %d, 'val_%03d_payload_xyz', %d);",
                 i % 12, i, i, (i * 7) % 100);
        CHECK(exec_sql(c1, sql) == DB_OK, "seed %d", i);
    }
    CHECK(exec_sql(c1, "COMMIT;") == DB_OK, "commit seed");

    db_repl_slot_info si;
    CHECK(db_repl_slot_create(eng, "wr_snap", NULL, &si) == DB_OK, "slot create");
    uint64_t handoff_lsn = si.snapshot_lsn;

    /* Force tiny 512-byte batches so clustered snapshot backfill exercises multi-batch `next-offset` pagination */
    db_repl_snapshot *snap = NULL;
    CHECK(db_repl_snapshot_open(eng, "wr_snap", &snap) == DB_OK && snap != NULL, "snap open");
    int snap_batches = 0;
    for (;;) {
        db_repl_batch *b = NULL;
        CHECK(db_repl_snapshot_next_batch(snap, 512, &b) == DB_OK, "snap next");
        if (!b) break;
        snap_batches++;
        uint64_t blen = 0;
        const uint8_t *bdata = db_repl_batch_data(b, &blen);
        CHECK(db_repl_apply(sub, bdata, blen, NULL, NULL) == DB_OK, "snap apply batch %d", snap_batches);
        int more = db_repl_batch_has_more(b);
        db_repl_batch_free(b);
        if (!more) break;
    }
    db_repl_snapshot_close(snap);
    CHECK(snap_batches >= 5, "expected >= 5 paginated snapshot batches for 240 rows, got %d", snap_batches);

    char *p = dump_query(c1, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    char *s = dump_query(c2, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    CHECK(p && s && strcmp(p, s) == 0, "snapshot parity mismatch");
    free(p); free(s);
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "snapshot integrity");

    /* Live CDC: same-tx collapse (INSERT->MOVE, MOVE->MOVE, INSERT->DELETE, DELETE->INSERT),
     * savepoint rollback, multi-row PK swap, OR REPLACE, UPSERT (PK & non-PK), TRUNCATE, same-tx CREATE+INSERT */
    CHECK(exec_sql(c1,
        "BEGIN;"
        "INSERT INTO wr VALUES('Tmp', 901, 'a', 1);"
        "UPDATE wr SET k1='TmpMoved', k2=902, v='b' WHERE k1='tmp' AND k2=901;"
        "INSERT INTO wr VALUES('Vanish', 903, 'x', 2);"
        "DELETE FROM wr WHERE k1='vanish' AND k2=903;"
        "UPDATE wr SET k1='Chain1', k2=910 WHERE k1='org01' AND k2=1;"
        "UPDATE wr SET k1='Chain2', k2=911, v='chained' WHERE k1='chain1' AND k2=910;"
        "DELETE FROM wr WHERE k1='org02' AND k2=2;"
        "INSERT INTO wr VALUES('Org02', 2, 'reborn', 77);"
        "SAVEPOINT sp1;"
        "INSERT INTO wr VALUES('RolledBack', 999, 'no', 99);"
        "DELETE FROM wr WHERE k1='org03' AND k2=3;"
        "ROLLBACK TO sp1;"
        "RELEASE sp1;"
        "COMMIT;") == DB_OK, "same-tx collapse + savepoint");

    /* Multi-row PK swap + OR REPLACE + UPSERT + same-tx CREATE+INSERT */
    CHECK(exec_sql(c1,
        "UPDATE wr SET k2 = 1000 - k2 WHERE k1 = 'org04' AND k2 IN (4, 16, 28);"
        "INSERT OR REPLACE INTO wr VALUES('Org05', 5, 'replaced5', 55);"
        "INSERT INTO wr VALUES('Org06', 6, 'ups6', 66) ON CONFLICT(k1, k2) DO UPDATE SET v=excluded.v, score=excluded.score;"
        "INSERT INTO wr VALUES('Org07', 7, 'ups7_mv', 77) ON CONFLICT(k1, k2) DO UPDATE SET k2=707, v='moved7';"
        "BEGIN;"
        "CREATE TABLE wr2(id TEXT PRIMARY KEY, n INT) WITHOUT ROWID;"
        "INSERT INTO wr2 VALUES('k1', 10), ('k2', 20);"
        "COMMIT;") == DB_OK, "pk swap + replace + upsert + create+insert");

    uint64_t cur = handoff_lsn;
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream live wr cdc");

    p = dump_query(c1, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    s = dump_query(c2, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    CHECK(p && s && strcmp(p, s) == 0, "live CDC wr parity mismatch");
    free(p); free(s);

    /* Also verify secondary index queries match on subscriber */
    p = dump_query(c1, "SELECT k1, k2 FROM wr WHERE score >= 50 ORDER BY score, k1, k2;");
    s = dump_query(c2, "SELECT k1, k2 FROM wr WHERE score >= 50 ORDER BY score, k1, k2;");
    CHECK(p && s && strcmp(p, s) == 0, "live CDC wr sec-idx parity mismatch");
    free(p); free(s);

    p = dump_query(c1, "SELECT id, n FROM wr2 ORDER BY id;");
    s = dump_query(c2, "SELECT id, n FROM wr2 ORDER BY id;");
    CHECK(p && s && strcmp(p, s) == 0, "live CDC wr2 parity mismatch");
    free(p); free(s);

    /* Unqualified DELETE (TRUNCATE fast path) + post-truncate INSERT */
    CHECK(exec_sql(c1, "DELETE FROM wr; INSERT INTO wr VALUES('Fresh', 1, 'after_trunc', 42);") == DB_OK, "truncate+insert");
    CHECK(stream_and_apply_all(eng, sub, &cur, 0, NULL, NULL) == DB_OK, "stream truncate");
    p = dump_query(c1, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    s = dump_query(c2, "SELECT k1, k2, v, score FROM wr ORDER BY k1, k2;");
    CHECK(p && s && strcmp(p, s) == 0, "post-truncate parity mismatch");
    free(p); free(s);
    CHECK(check_integrity_ok(c1) && check_integrity_ok(c2), "final wr integrity");

    db_conn_close(c2); db_conn_close(c1);
    db_engine_close(sub); db_engine_close(eng);
    db_worker_destroy(w);
    return 1;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--single-proc") == 0) g_single_proc = 1;
    }
    printf("=== Storage-Agnostic Logical Replication & Structured CDC Tests ===\n");
    RUN_TEST(test_memory_dml_collapse_savepoint_triggers_fk);
    RUN_TEST(test_offline_decode_metadata_blobs_crc);
    RUN_TEST(test_non_ipk_and_without_rowid_old_pk);
    RUN_TEST(test_all_11_ddl_kinds_and_schema_history);
    RUN_TEST(test_snapshot_backfill_and_handoff);
    RUN_TEST(test_large_multichunk_pagination_slots_prune);
    RUN_TEST(test_nvme_persistence_and_durability);
    RUN_TEST(test_object_storage_tier1_tier3_multinode);
    RUN_TEST(test_cross_storage_idempotency_and_cascade);
    RUN_TEST(test_randomized_differential_parity);
    RUN_TEST(test_selective_ddl_flags_and_skip_ddl);
    RUN_TEST(test_multisource_fanin);
    RUN_TEST(test_sql_edges_upsert_ipk_move_fk_rename_stored_wide64);
    RUN_TEST(test_nvme_vacuum_with_active_slot);
    RUN_TEST(test_nvme_io_fault_injection_atomicity);
    RUN_TEST(test_nvme_multiprocess_fork_and_sigkill);
    RUN_TEST(test_object_branching_diff_gc_sweep_and_disk_cache);
    RUN_TEST(test_local_file_promote_with_active_slot);
    RUN_TEST(test_multithreaded_writers_and_live_reader);
    RUN_TEST(test_without_rowid_snapshot_pagination_and_full_cdc);

    db_engine_reclaim_epoch();
    printf("===================================================================\n");
    printf("Replication tests: %d passed, %d failed\n", g_tests_passed, g_tests_failed);
    return g_tests_failed == 0 ? 0 : 1;
}
