/* Exercise the checked SQL kernels at the actual C slice boundary. */
#include <math.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mvcc_sqlite.h"
#include "../sqlite/core_api.h"

/* Mirror the inline Bytes fields used by sqlite/engine/storage.brk. */
typedef struct { uint8_t *ptr; uint64_t len, cap; } EngineBytes;
_Static_assert(sizeof(Bytes) == sizeof(EngineBytes), "engine byte buffer size");
_Static_assert(offsetof(Bytes, data.ptr) == offsetof(EngineBytes, ptr), "engine byte pointer");
_Static_assert(offsetof(Bytes, data.len) == offsetof(EngineBytes, len), "engine byte length");
_Static_assert(offsetof(Bytes, data.cap) == offsetof(EngineBytes, cap), "engine byte capacity");

_Static_assert(sizeof(SqlReplVal) == sizeof(db_repl_val), "SqlReplVal ABI size");
_Static_assert(offsetof(SqlReplVal, type) == offsetof(db_repl_val, type), "SqlReplVal.type");
_Static_assert(offsetof(SqlReplVal, i) == offsetof(db_repl_val, i), "SqlReplVal.i");
_Static_assert(offsetof(SqlReplVal, f) == offsetof(db_repl_val, f), "SqlReplVal.f");
_Static_assert(offsetof(SqlReplVal, data.ptr) == offsetof(db_repl_val, data), "SqlReplVal.data");
_Static_assert(offsetof(SqlReplVal, data.len) == offsetof(db_repl_val, len), "SqlReplVal.len");
_Static_assert(sizeof(SqlReplColDef) == sizeof(db_repl_col_def), "SqlReplColDef ABI size");
_Static_assert(offsetof(SqlReplColDef, default_sql) == offsetof(db_repl_col_def, default_sql), "SqlReplColDef.default_sql");
_Static_assert(offsetof(SqlReplColDef, default_val) == offsetof(db_repl_col_def, default_val), "SqlReplColDef.default_val");
_Static_assert(sizeof(SqlReplIndexCol) == sizeof(db_repl_index_col), "SqlReplIndexCol ABI size");
_Static_assert(offsetof(SqlReplIndexCol, collation) == offsetof(db_repl_index_col, collation), "SqlReplIndexCol.collation");

static const uint8_t *bytes_ptr(const Bytes *b) { return b->data.ptr; }

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #condition); \
    exit(1); \
} } while (0)
#define LITERAL(s) ((const uint8_t *)(s)), (sizeof(s) - 1)
enum { BINARY = 0, NOCASE = 1, RTRIM = 2 };
enum { BLOB_AFF = 0, TEXT_AFF = 1, NUMERIC_AFF = 2, INTEGER_AFF = 3, REAL_AFF = 4 };

static void text_and_numbers(void) {
    CHECK(mvcc_sql_like_escape(LITERAL("A_%💡"), LITERAL("a!_!%_"), '!'));
    CHECK(!mvcc_sql_like_escape(LITERAL("a"), LITERAL("a!"), '!'));
    CHECK(mvcc_sql_like(LITERAL("long prefix — ABCDEFGHIJKLMNOPQ"), LITERAL("%abcdefghijklmnopq%")));
    CHECK(!mvcc_sql_like(LITERAL("é"), LITERAL("É")));
    CHECK(mvcc_sql_glob(LITERAL("a42🙂"), LITERAL("[a-z]*[^a-z]?")));
    CHECK(!mvcc_sql_glob(LITERAL("x"), LITERAL("[x")));
    CHECK(mvcc_sql_glob(LITERAL("x\0ignored"), LITERAL("x")));
    CHECK(sqlite3_strnicmp("ascii", "AsCIIx", 5) == 0);
    CHECK(sqlite3_stricmp("a", "D") == -3);
    CHECK(mvcc_sql_utf8_count(LITERAL("aé💡b")) == 4);
    uint64_t len;
    CHECK(mvcc_sql_substr_span(LITERAL("aé💡b"), true, -2, 1, true, &len) == 3 && len == 4);
    CHECK(mvcc_sql_substr_span(LITERAL("aé💡b"), true, 4, -2, true, &len) == 1 && len == 6);
    CHECK(mvcc_sql_substr_span(LITERAL("aé💡b"), false, -2, 1, true, &len) == 6 && len == 1);
    const int64_t adjacent = INT64_C(9007199254740993);
    CHECK(mvcc_sql_val_cmp(SQLITE_INTEGER, adjacent, 0, LITERAL(""),
                           SQLITE_FLOAT, 0, 0x1p53, LITERAL(""), BINARY) > 0);
    CHECK(mvcc_i64_f64_cmp(-adjacent, -0x1p53) < 0);
    CHECK(mvcc_i64_f64_cmp(INT64_MAX, 0x1p63) < 0);
    CHECK(mvcc_i64_f64_cmp(INT64_MIN, -0x1p63) == 0);
    CHECK(mvcc_i64_f64_cmp(0, -0.25) > 0);
    CHECK(mvcc_sql_val_hash(SQLITE_INTEGER, 0, 0, LITERAL(""), BINARY) ==
          mvcc_sql_val_hash(SQLITE_FLOAT, 0, -0.0, LITERAL(""), BINARY));
    CHECK(mvcc_sql_val_hash(SQLITE_TEXT, 0, 0, LITERAL("A\0B"), NOCASE) ==
          mvcc_sql_val_hash(SQLITE_TEXT, 0, 0, LITERAL("a\0b"), NOCASE));
    CHECK(mvcc_sql_val_hash(SQLITE_TEXT, 0, 0, LITERAL("abc  "), RTRIM) ==
          mvcc_sql_val_hash(SQLITE_TEXT, 0, 0, LITERAL("abc"), RTRIM));
    CHECK(mvcc_sql_val_cmp(SQLITE_BLOB, 0, 0, LITERAL("A"),
                           SQLITE_BLOB, 0, 0, LITERAL("a"), NOCASE) < 0);
    /* Token codes shared with the parser. A failed operation leaves its output alone. */
    enum { PLUS = 7, MINUS, STAR, SLASH, PERCENT };
    int64_t v = 42;
    CHECK(!mvcc_sql_integer_op(PLUS, INT64_MAX, 1, &v));
    CHECK(!mvcc_sql_integer_op(MINUS, INT64_MIN, 1, &v));
    CHECK(!mvcc_sql_integer_op(STAR, INT64_MIN, -1, &v));
    CHECK(!mvcc_sql_integer_op(SLASH, INT64_MIN, -1, &v));
    CHECK(!mvcc_sql_integer_op(PERCENT, 9, 0, &v) && v == 42);
    CHECK(mvcc_sql_integer_op(STAR, INT64_MIN / 2, 2, &v) && v == INT64_MIN);
    CHECK(mvcc_sql_integer_op(PERCENT, -11, 3, &v) && v == -2);
    CHECK(mvcc_column_affinity(LITERAL("")) == BLOB_AFF);
    CHECK(mvcc_column_affinity(LITERAL("Floating Point")) == INTEGER_AFF);
    CHECK(mvcc_column_affinity(LITERAL("float blob cHaR")) == TEXT_AFF);
    CHECK(mvcc_column_affinity(LITERAL("blob double")) == BLOB_AFF);
    CHECK(mvcc_column_affinity(LITERAL("decimal(8,2)")) == NUMERIC_AFF);
    CHECK(mvcc_column_affinity(LITERAL("double")) == REAL_AFF);
    BvCell cell = {0};
    mvcc_numeric_affinity(SQLITE_TEXT, 0, 0, LITERAL(" 3.0e+5 "), INTEGER_AFF, &cell);
    CHECK(cell.tag == SQLITE_INTEGER && cell.ival == 300000);
    mvcc_numeric_affinity(SQLITE_TEXT, 0, 0, LITERAL("3.5x"), INTEGER_AFF, &cell);
    CHECK(cell.tag == SQLITE_TEXT);
    mvcc_numeric_affinity(SQLITE_FLOAT, 0, -0x1p63, LITERAL(""), NUMERIC_AFF, &cell);
    CHECK(cell.tag == SQLITE_FLOAT);
    CHECK(mvcc_exact_pk(SQLITE_FLOAT, 0, -0x1p63, LITERAL(""), BLOB_AFF, &v) && v == INT64_MIN);
    CHECK(!mvcc_exact_pk(SQLITE_FLOAT, 0, 0x1p63, LITERAL(""), BLOB_AFF, &v));
    CHECK(mvcc_exact_pk(SQLITE_TEXT, 0, 0, LITERAL("52"), BLOB_AFF, &v) && v == 52);
    CHECK(!mvcc_exact_pk(SQLITE_TEXT, 0, 0, LITERAL("52"), NUMERIC_AFF, &v));
}

static void record_and_index(void) {
    /* Header, NULL rowid alias, signed 24-bit integer, three text bytes, one blob byte. */
    const uint8_t rec[] = {5, 0, 3, 19, 14, 0xff, 0xff, 0xfe, 'A', 0, 'b', 0xff};
    BvCell cells[65] = {0};
    RecordInfo info = {.edit_col = 2};
    CHECK(mvcc_decode_record(rec, sizeof(rec), 83, 0, UINT64_MAX, cells, 5, &info) == 4);
    CHECK(cells[0].tag == SQLITE_INTEGER && cells[0].ival == 83);
    CHECK(cells[1].tag == SQLITE_INTEGER && cells[1].ival == -2);
    CHECK(cells[2].tag == SQLITE_TEXT && cells[2].off == 8 && cells[2].len == 3);
    CHECK(cells[3].tag == SQLITE_BLOB && cells[3].off == 11 && cells[3].len == 1);
    CHECK(info.stored == 4 && info.type_pos == 3 && info.body_pos == 8 && info.prior == 3);
    CHECK(mvcc_decode_record(rec, sizeof(rec), 0, -1, 2, cells, 4, &info) == 2);
    CHECK(cells[0].tag == SQLITE_NULL && cells[1].ival == -2 && info.stored == -1);
    CHECK(mvcc_decode_record(rec, sizeof(rec), 0, -1, UINT64_MAX, cells, 65, &info) == -1);
    for (size_t n = 0; n < sizeof(rec); ++n)
        CHECK(mvcc_decode_record(rec, n, 83, 0, UINT64_MAX, cells, 4, &info) == -1);
    CHECK(mvcc_decode_record(LITERAL("\2\200"), 0, -1, 1, cells, 1, &info) == -1);
    int64_t v;
    double f;
    CHECK(mvcc_decode_numeric(rec, sizeof(rec), 1, &v, &f) == SQLITE_INTEGER && v == -2);
    CHECK(mvcc_decode_numeric(rec, sizeof(rec), 2, &v, &f) == 0);
    CHECK(mvcc_decode_numeric(rec, 7, 1, &v, &f) == -1);

    uint8_t buf[32];
    uint64_t size;
    const uint8_t text_key[] = {0x20, 'a', 0, 0xff, 'b', 0, 0};
    for (int desc = 0; desc <= 1; ++desc) {
        memset(buf, 0xaa, sizeof(buf));
        for (size_t cap = 0; cap < sizeof(text_key); ++cap) {
            CHECK(mvcc_key_encode_val(SQLITE_TEXT, 0, 0, LITERAL("A\0B"), NOCASE,
                                      desc, buf + 1, cap, &size) == -2);
            CHECK(size == sizeof(text_key));
            for (size_t i = 0; i < sizeof(buf); ++i) CHECK(buf[i] == 0xaa);
        }
        CHECK(mvcc_key_encode_val(SQLITE_TEXT, 0, 0, LITERAL("A\0B"), NOCASE,
                                  desc, buf + 1, size, &size) == 0);
        CHECK(buf[0] == 0xaa && buf[size + 1] == 0xaa);
        for (size_t i = 0; i < size; ++i)
            CHECK((buf[1 + i] ^ (desc ? 255 : 0)) == text_key[i]);
        Bytes scratch = {0};
        BvCell out = {0};
        for (size_t n = 0; n <= size; ++n) {
            CHECK(!mvcc_idx_col_len(buf, n, 1, desc));
            CHECK(!mvcc_idx_decode(buf, n, 1, desc, TEXT_AFF, &scratch, &out));
        }
        CHECK(!bytes_ptr(&scratch));
        CHECK(mvcc_idx_col_len(buf, size + 1, 1, desc) == size);
        CHECK(mvcc_idx_decode(buf, size + 1, 1, desc, TEXT_AFF, &scratch, &out) == 1 + size);
        CHECK(out.tag == SQLITE_TEXT && out.slab_id == 2 && out.len == 3);
        CHECK(!memcmp(bytes_ptr(&scratch) + out.off, "a\0b", 4));
        mvcc_buffer_free(&scratch);
        scratch = (Bytes){0};
        buf[4] ^= 1;
        CHECK(!mvcc_idx_col_len(buf, size + 1, 1, desc));
        CHECK(!mvcc_idx_decode(buf, size + 1, 1, desc, TEXT_AFF, &scratch, &out));
        CHECK(!bytes_ptr(&scratch));
        const int64_t wide[] = {INT64_MIN, -INT64_C(9007199254740993), 0,
                                INT64_C(9007199254740993), INT64_MAX};
        for (size_t i = 0; i < sizeof(wide) / sizeof(*wide); ++i) {
            CHECK(!mvcc_key_encode_val(SQLITE_INTEGER, wide[i], 0, LITERAL(""), BINARY,
                                       desc, buf, sizeof(buf), &size));
            CHECK(size == (i == 0 || i == 2 ? 10 : 18));
            CHECK(!mvcc_idx_col_len(buf, size - 1, 0, desc));
            CHECK(mvcc_idx_decode(buf, size, 0, desc, INTEGER_AFF, &scratch, &out) == size);
            CHECK(out.tag == SQLITE_INTEGER && out.ival == wide[i]);
        }
    }
    CHECK(!mvcc_key_encode_val(SQLITE_TEXT, 0, 0, LITERAL("cat   "), RTRIM,
                               0, buf, sizeof(buf), &size));
    Bytes scratch = {0};
    CHECK(mvcc_idx_decode(buf, size, 0, 0, TEXT_AFF, &scratch, cells) == size);
    CHECK(!bytes_ptr(&scratch) && cells[0].len == 3 && cells[0].off == 1);
    CHECK(!mvcc_idx_col_len(buf, size, UINT64_MAX, 0));
}

static SqlIndexKey moved_key(size_t size) {
    SqlIndexKey k = {0};
    for (size_t i = 0; i < size; ++i) CHECK(mvcc_index_key_push(&k, (uint8_t)i));
    return k;
}

static void index_key_storage(void) {
    SqlIndexKey a = moved_key(256), b = moved_key(257);
    CHECK(a.len == 256 && !bytes_ptr(&a.spill) && b.len == 257 && bytes_ptr(&b.spill));
    CHECK(mvcc_index_key_compare(&a, &b) < 0);
    CHECK(mvcc_index_key_push(&a, 0) && !mvcc_index_key_compare(&a, &b));
    for (size_t i = 0; i < a.len; ++i) CHECK(bytes_ptr(&a.spill)[i] == (uint8_t)i);
    mvcc_index_key_truncate(&a, 248);
    CHECK(mvcc_index_key_rowid(&a, INT64_MIN) && a.len == 256);
    for (size_t i = 248; i < 256; ++i) CHECK(!bytes_ptr(&a.spill)[i]);
    CHECK(!mvcc_index_key_append(&b, &a, 257) && b.len == 257);
    CHECK(mvcc_index_key_append(&b, &a, 256) && b.len == 513);
    CHECK(!memcmp(bytes_ptr(&b.spill) + 257, bytes_ptr(&a.spill), 256));
    CHECK(mvcc_index_key_ff9(&b) && b.len == 522);
    for (size_t i = 513; i < b.len; ++i) CHECK(bytes_ptr(&b.spill)[i] == 255);
    uint8_t zero[1024] = {0};
    mvcc_index_key_truncate(&a, 0);
    CHECK(mvcc_index_key_value(&a, SQLITE_BLOB, 0, 0, zero, sizeof(zero), BINARY, true));
    CHECK(a.len == 2051 && bytes_ptr(&a.spill)[1] == 255 && bytes_ptr(&a.spill)[2] == 0);
    Bytes bytes = {.data = {.ptr = zero, .len = sizeof(zero), .cap = sizeof(zero)}};
    CHECK(mvcc_index_key_copy(&b, &bytes) && b.len == 1024);
    CHECK(!memcmp(bytes_ptr(&b.spill), zero, sizeof(zero)));
    SqlIndexKey ref = {0};
    CHECK(mvcc_join_bounds(&a, &b, SQLITE_TEXT, 0, 0, LITERAL("9007199254740993"),
                           5, 2, BINARY, true));
    CHECK(mvcc_index_key_value(&ref, SQLITE_INTEGER, INT64_C(9007199254740993), 0,
                               LITERAL(""), BINARY, true));
    CHECK(!mvcc_index_key_compare(&a, &ref));
    CHECK(mvcc_index_key_ff9(&ref) && !mvcc_index_key_compare(&b, &ref));
    CHECK(mvcc_join_bounds(&a, &b, SQLITE_INTEGER, -125, 0, LITERAL(""), 5, 1, BINARY, false));
    mvcc_index_key_truncate(&ref, 0);
    CHECK(mvcc_index_key_value(&ref, SQLITE_TEXT, 0, 0, LITERAL("-125"), BINARY, false));
    CHECK(!mvcc_index_key_compare(&a, &ref) && b.len == a.len + 9);
    CHECK(mvcc_join_bounds(&a, &b, SQLITE_BLOB, 0, 0, zero, sizeof(zero), 0, 1, BINARY, true));
    CHECK(a.len == 2051 && b.len == 2060);
    CHECK(!mvcc_join_bounds(&a, &b, SQLITE_NULL, 0, 0, LITERAL(""), 0, 0, BINARY, false));
    CHECK(!a.len && !b.len);
    mvcc_index_key_release(&ref);
    mvcc_index_key_release(&a);
    mvcc_index_key_release(&b);
    CHECK(!a.len && !b.len && !bytes_ptr(&a.spill) && !bytes_ptr(&b.spill));

    /* Both OR branches can move their plans. The MIN lookup must read
       the entire secondary key, including its large text payload. */
    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(k integer primary key,a text,b text);"
                           "create index ia on t(a desc); create index ib on t(b);"
                           "insert into t values(1,hex(zeroblob(800)),'a'),(2,'a','b'),"
                           "(3,'ab','a'),(4,'ac','b');", NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_stmt *stmt;
    CHECK(sqlite3_prepare_v2(db, "select length(max(a)) from t", -1, &stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 2);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select min(a) from t indexed by ia", -1, &stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_bytes(stmt, 0) == 1600);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select k from t where a=?1 or b='a' order by k",
                             -1, &stmt, NULL) == SQLITE_OK);
    char large[1600];
    memset(large, '0', sizeof(large));
    CHECK(sqlite3_bind_text(stmt, 1, large, sizeof(large), SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 3);
    CHECK(sqlite3_step(stmt) == SQLITE_DONE);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void scan_sets(void) {
    SqlRowids *ids = mvcc_rowids_new();
    SqlUniqueKeys *keys = mvcc_unique_keys_new();
    CHECK(!mvcc_duplicate_key(keys, 0, LITERAL("")));
    CHECK(mvcc_duplicate_key(keys, 0, LITERAL("")));
    for (int pass = 0; pass < 2; ++pass) {
        for (int64_t i = -4096; i < 4096; ++i) {
            CHECK(mvcc_rowids_insert(ids, i) == !pass);
            uint8_t key[sizeof(i)];
            memcpy(key, &i, sizeof(key));
            CHECK(mvcc_duplicate_key(keys, 0, key, sizeof(key)) == pass);
            CHECK(mvcc_duplicate_key(keys, 1, key, sizeof(key)) == pass);
        }
    }
    mvcc_rowids_free(ids);
    mvcc_unique_keys_free(keys);
    uint8_t tags[2] = {0};
    int64_t values[2] = {0};
    CHECK(!mvcc_bulk_key(tags, values, 2, 0, 7, true));
    CHECK(mvcc_bulk_key(tags, values, 2, 0, 7, true));
    CHECK(!mvcc_bulk_key(tags, values, 2, 1, 7, false));
    CHECK(!mvcc_bulk_key(tags, values, 2, 1, 7, true));
    CHECK(!mvcc_bulk_key(tags, values, 2, 0, 8, false));
    CHECK(mvcc_bulk_key(tags, values, 2, 0, 8, true));

    SqlBuckets *b = mvcc_buckets_new(0);
    uint64_t p = 0, q = 0;
    CHECK(mvcc_bucket_next(b, 0, &p) == -1);
    p = 0;
    mvcc_bucket_add(b, 0, 9);
    mvcc_bucket_add(b, 0, 7);
    mvcc_bucket_add(b, UINT64_MAX, 12);
    CHECK(mvcc_bucket_next(b, 0, &p) == 7);
    /* Hash collisions in the directory, growth, and duplicate row keys
       must preserve the position of a probe already in progress. */
    for (uint64_t i = 1; i <= 4096; ++i) {
        mvcc_bucket_add(b, i << 6, i);
        if (i % 16 == 0) mvcc_bucket_add(b, 0, i);
    }
    CHECK(mvcc_bucket_next(b, 0, &p) == 9);
    CHECK(mvcc_bucket_next(b, 0, &p) == -1 && mvcc_bucket_next(b, 0, &p) == -1);
    CHECK(mvcc_bucket_next(b, UINT64_MAX, &q) == 12);
    CHECK(mvcc_bucket_next(b, UINT64_MAX, &q) == -1);
    p = q = 0;
    for (int i = 4096; i > 0; i -= 16) CHECK(mvcc_bucket_next(b, 0, &p) == i);
    CHECK(mvcc_bucket_next(b, 0, &p) == 7 && mvcc_bucket_next(b, 0, &p) == 9);
    CHECK(mvcc_bucket_next(b, 0, &p) == -1);
    CHECK(mvcc_bucket_next(b, 111 << 6, &q) == 111);
    q = UINT64_MAX / 2;
    CHECK(mvcc_bucket_next(b, 0, &q) == -1);
    mvcc_buckets_free(b);
}

static void hash_joins(void) {
    /* The right side supplies two build keys. Numeric conversion applies
       only to its first column. The second is compared case insensitively. */
    EquiKeyPlan plan[] = {{BLOB_AFF, INTEGER_AFF, BINARY}, {BLOB_AFF, BLOB_AFF, NOCASE}};
    SqlHashJoin *ht = mvcc_hash_join_new(plan, 2, false, 1);
    plan[1].coll = BINARY; /* the plan was borrowed */
    uint8_t text[] = {'A', 0, 'b'};
    for (int i = 999; i >= 0; --i) {
        mvcc_hash_begin(ht, true);
        CHECK(mvcc_hash_key(ht, SQLITE_TEXT, 0, 0, LITERAL("00042")));
        if (i % 5 == 0) {
            CHECK(!mvcc_hash_key(ht, SQLITE_NULL, 0, 0, LITERAL("")));
            CHECK(!mvcc_hash_store(ht, i));
            continue;
        }
        text[0] = i % 2 ? 'A' : 'B';
        CHECK(mvcc_hash_key(ht, SQLITE_TEXT, 0, 0, text, sizeof text));
        CHECK(mvcc_hash_store(ht, i));
        CHECK(!mvcc_hash_store(ht, i));
    }
    memset(text, 0x7f, sizeof text);
    mvcc_hash_begin(ht, false);
    CHECK(mvcc_hash_key(ht, SQLITE_INTEGER, 42, 0, LITERAL("")));
    CHECK(mvcc_hash_key(ht, SQLITE_TEXT, 0, 0, LITERAL("a\0B")));
    CHECK(mvcc_hash_next(ht) == 1);
    mvcc_hash_begin(ht, false); /* abandon 399 remaining matches */
    CHECK(mvcc_hash_key(ht, SQLITE_INTEGER, 42, 0, LITERAL("")));
    CHECK(mvcc_hash_next(ht) == -1); /* partial key */
    mvcc_hash_begin(ht, false);
    CHECK(!mvcc_hash_key(ht, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(mvcc_hash_next(ht) == -1);
    mvcc_hash_begin(ht, false);
    CHECK(mvcc_hash_key(ht, SQLITE_FLOAT, 0, 42.0, LITERAL("")));
    CHECK(mvcc_hash_key(ht, SQLITE_TEXT, 0, 0, LITERAL("b\0B")));
    for (int i = 0; i < 1000; i += 2)
        if (i % 5) CHECK(mvcc_hash_next(ht) == i);
    CHECK(mvcc_hash_next(ht) == -1 && mvcc_hash_next(ht) == -1);
    mvcc_hash_begin(ht, false);
    CHECK(mvcc_hash_key(ht, SQLITE_INTEGER, 42, 0, LITERAL("")));
    CHECK(mvcc_hash_key(ht, SQLITE_TEXT, 0, 0, LITERAL("a\0B")));
    CHECK(!mvcc_hash_key(ht, SQLITE_INTEGER, 42, 0, LITERAL("")));
    CHECK(mvcc_hash_next(ht) == -1);
    mvcc_hash_free(ht);

    /* Exercise the reverse build side and SQL's handling of unmatched rows. */
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE l(k INTEGER,s TEXT COLLATE NOCASE);"
                          "CREATE TABLE r(k TEXT,s TEXT,w TEXT);"
                          "INSERT INTO l VALUES(1,'a'),(NULL,'a'),(2,'c');"
                          "INSERT INTO r VALUES('01','A','x'),('1','a','y'),(NULL,'a','z');",
                        NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT count(*),count(w),sum(k) FROM l LEFT JOIN r USING(k,s)",
                             -1, &stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 4 &&
          sqlite3_column_int(stmt, 1) == 2 && sqlite3_column_int(stmt, 2) == 4);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void projection_slots(void) {
    SqlProjection *p = mvcc_projection(0, 0, false);
    mvcc_projection_input(p, LITERAL("left"), true, LITERAL("x"), true, false);
    mvcc_projection_input(p, LITERAL("left"), true, LITERAL("X"), true, false);
    mvcc_projection_input(p, LITERAL("left"), true, LITERAL(""), false, true);
    mvcc_projection_input(p, LITERAL("right"), true, LITERAL("x"), true, false);
    mvcc_projection_input(p, LITERAL("right"), true, LITERAL(""), false, true);
    mvcc_projection_input(p, LITERAL(""), false, LITERAL("y"), true, false);
    CHECK(mvcc_projection_item(p, true, LITERAL(""), false, LITERAL(""), false, false) == 4);
    CHECK(mvcc_projection_item(p, true, LITERAL("LeFt"), true, LITERAL(""), false, false) == 6);
    CHECK(mvcc_projection_item(p, false, LITERAL(""), false, LITERAL("x"), true, false) == 7);
    CHECK(mvcc_projection_item(p, false, LITERAL("RIGHT"), true, LITERAL("X"), true, false) == 8);
    CHECK(mvcc_projection_item(p, false, LITERAL("left"), true, LITERAL("oid"), true, true) == 9);
    CHECK(mvcc_projection_item(p, false, LITERAL(""), false, LITERAL("oid"), true, true) == 10);
    CHECK(mvcc_projection_item(p, false, LITERAL(""), false, LITERAL(""), false, false) == 11);
    const int direct[] = {0, 1, 3, 5, 0, 1, 0, 3, 2, -1, -1};
    SqlProjectionSlot slot;
    for (int i = 0; i < 11; ++i) {
        CHECK(mvcc_projection_slot(p, i, &slot));
        CHECK(slot.direct == direct[i] && slot.source == (i < 6 ? direct[i] : -1));
        CHECK(slot.item == (i < 4 ? 0 : i < 6 ? 1 : i - 4));
    }
    CHECK(!mvcc_projection_slot(p, 11, &slot));
    CHECK(!mvcc_projection_slot(p, UINT64_MAX, &slot));
    CHECK(mvcc_projection_item(p, true, LITERAL("missing"), true, LITERAL(""), false, false) == -1);
    mvcc_projection_free(p);

    p = mvcc_projection(1, 3, true);
    mvcc_projection_input(p, LITERAL("a"), true, LITERAL("rowid"), true, false);
    CHECK(mvcc_projection_item(p, false, LITERAL("a"), true, LITERAL("ROWID"), true, true) == 1);
    CHECK(mvcc_projection_item(p, false, LITERAL("A"), true, LITERAL("oid"), true, true) == 2);
    CHECK(mvcc_projection_item(p, false, LITERAL("b"), true, LITERAL("oid"), true, true) == 3);
    CHECK(mvcc_projection_slot(p, 0, &slot) && slot.direct == 0);
    CHECK(mvcc_projection_slot(p, 1, &slot) && slot.direct == -2);
    CHECK(mvcc_projection_slot(p, 2, &slot) && slot.direct == -1);
    mvcc_projection_free(p);

    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table p(k integer primary key,v text);"
                           "insert into p values(1,'x'),(2,'y');", NULL, NULL, NULL) == SQLITE_OK);
    const char *sql[] = {
        "select A.*,a.v as label,*,a.oid from p a order by a.k desc limit 1",
        "select A.*,a.v as label,*,a.oid,count(*) over () from p a order by a.k desc limit 1",
    };
    for (int i = 0; i < 2; ++i) {
        sqlite3_stmt *s;
        CHECK(sqlite3_prepare_v2(db, sql[i], -1, &s, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_count(s) == 6 + i);
        CHECK(!strcmp(sqlite3_column_name(s, 2), "label"));
        CHECK(sqlite3_column_int(s, 0) == 2 && sqlite3_column_int(s, 3) == 2);
        CHECK(sqlite3_column_int(s, 5) == 2 && !strcmp((const char *)sqlite3_column_text(s, 2), "y"));
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    /* A materialized ordered subquery must not replace explicit
     * rowid/oid columns with the primary key during star expansion. */
    CHECK(sqlite3_exec(db, "create table shadow(rowid text,oid integer,k integer primary key);"
                           "insert into shadow values('z',5,1),('a',6,2);", NULL, NULL, NULL) == SQLITE_OK);
    const char *shadow[] = {
        "select * from (select s.*,s._rowid_ from shadow s order by s.k desc limit 1)",
        "select * from (select s.rowid,s.oid,s.k,s._rowid_ from shadow s order by s.rowid limit 1)"
    };
    for (int i = 0; i < 2; ++i) {
        sqlite3_stmt *s;
        CHECK(sqlite3_prepare_v2(db, shadow[i], -1, &s, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 0), "a"));
        CHECK(sqlite3_column_int(s, 1) == 6 && sqlite3_column_int(s, 2) == 2);
        CHECK(sqlite3_column_int(s, 3) == 2);
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void returning_projection(void) {
    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table r(k integer primary key, s text)",
                       NULL, NULL, NULL) == SQLITE_OK);
    const char *sql[] = {
        "insert into r values(1,'one'),(2,'two') returning *,k+1 as next_id,R.*",
        "update r set k=k+2 returning *,k+1 as next_id,R.*",
        "delete from r returning *,k+1 as next_id,R.*"
    };
    for (int i = 0; i < 3; ++i) {
        sqlite3_stmt *s;
        CHECK(sqlite3_prepare_v2(db, sql[i], -1, &s, NULL) == SQLITE_OK);
        for (int k = 1; k <= 2; ++k) {
            int id = i ? k + 2 : k;
            CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_count(s) == 5);
            CHECK(!strcmp(sqlite3_column_name(s, 2), "next_id"));
            CHECK(sqlite3_column_int(s, 0) == id && sqlite3_column_int(s, 3) == id);
            CHECK(sqlite3_column_int(s, 2) == id + 1);
            CHECK(!strcmp((const char *)sqlite3_column_text(s, 4), k == 1 ? "one" : "two"));
        }
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_exec(db, "insert into r values(3,'x') returning *,missing.*",
                       NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void join_predicates(void) {
    SqlJoinPredicate p[] = {
        {.mask = 1}, {.mask = 2}, {.mask = 4}, {.mask = 1}, {.mask = 3},
        {.mask = 1, .subquery = true}, {.mask = 0}, {.mask = UINT64_C(1) << 63}
    };
    int32_t counts[65] = {0};
    /* A LEFT JOIN at input 1 prevents WHERE pushdown on either that
     * input or any following one. Input 0 retains both predicates. */
    mvcc_join_push(p, 8, UINT64_MAX, 2, counts, 64);
    CHECK(counts[0] == 2 && counts[1] == 0 && counts[2] == 0 && counts[63] == 0);
    CHECK(p[0].target == 0 && p[0].slot == 0 && p[3].slot == 1);
    for (int i = 1; i < 8; ++i)
        if (i != 3) CHECK(!p[i].used && p[i].target == -1 && p[i].slot == -1);
    mvcc_join_push(p, 8, UINT64_MAX ^ 2, 0, counts, 64);
    CHECK(counts[0] == 2 && counts[1] == 0 && counts[2] == 1 && counts[63] == 1);
    CHECK(p[7].target == 63 && p[7].slot == 0);
    mvcc_join_push(p, 8, UINT64_MAX, 0, counts, 65);
    for (int i = 0; i < 8; ++i) CHECK(!p[i].used);

    SqlJoinTerms out;
    SqlJoinPredicate on[] = {
        {.mask = 1}, {.mask = 2}, {.mask = 3, .lhs = 2, .rhs = 1},
        {.mask = 2, .subquery = true}, {.mask = 0}
    };
    CHECK(mvcc_join_step(on, 5, 1, 1, 1, -1, true, true, &out));
    CHECK(out.count == 1 && out.keys[0] == 2 && out.swapped[0]);
    CHECK(out.pushed == 1 && on[1].target == 1 && on[1].slot == 0);
    CHECK(out.residual == 3 && on[0].slot == 0 && on[3].slot == 1 && on[4].slot == 2);

    /* Honor a late driving edge, keep excess keys as ordinary residuals,
     * and defer expressions spanning the next input until it is bound. */
    SqlJoinPredicate eq[23] = {0};
    for (int i = 0; i < 20; ++i)
        eq[i] = (SqlJoinPredicate){.mask = 3, .lhs = 1, .rhs = 2};
    eq[20] = (SqlJoinPredicate){.mask = 7, .lhs = 3, .rhs = 4};
    eq[21] = (SqlJoinPredicate){.mask = 3, .subquery = true};
    CHECK(!mvcc_join_step(eq, 23, 1, 1, 64, 19, false, false, &out));
    CHECK(!mvcc_join_step(eq, 23, 1, 1, 0, 19, false, false, &out));
    CHECK(mvcc_join_step(eq, 23, 1, 1, 1, 19, false, false, &out));
    CHECK(out.count == 16 && out.driver == 0 && out.keys[0] == 19 && !out.swapped[0]);
    CHECK(out.residual == 4 && eq[15].slot == 0 && eq[18].slot == 3);
    CHECK(!eq[20].used && !eq[21].used && !eq[22].used);
    CHECK(mvcc_join_step(eq, 23, 3, 3, 2, -1, false, false, &out));
    CHECK(out.count == 1 && out.keys[0] == 20 && out.driver == -1 && out.residual == 0);
    eq[20].used = false;
    CHECK(mvcc_join_step(eq, 23, 3, 1, 2, 20, false, false, &out));
    CHECK(out.count == 0 && out.residual == 1 && eq[20].slot == 0);

    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table a(k integer primary key);"
                           "create table b(k integer primary key,j int);"
                           "insert into a values(1),(2),(3),(4);"
                           "insert into b values(1,0),(2,1),(3,1);", NULL, NULL, NULL) == SQLITE_OK);
    const char *sql[] = {
        "select a.k from a left join b on b.k=a.k and b.j=1 and a.k!=3"
        " where a.k>0 and b.k is null order by a.k",
        "select a.k,count(*) over () from a left join b on b.k=a.k and b.j=1 and a.k!=3"
        " where a.k>0 and b.k is null order by a.k"
    };
    const int expected[] = {1, 3, 4};
    for (int i = 0; i < 2; ++i) {
        sqlite3_stmt *s;
        CHECK(sqlite3_prepare_v2(db, sql[i], -1, &s, NULL) == SQLITE_OK);
        for (int k = 0; k < 3; ++k) {
            CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == expected[k]);
            if (i) CHECK(sqlite3_column_int(s, 1) == 3);
        }
        CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == (i ? 0 : 2));
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void join_costs(void) {
    enum { SCAN, PK_LOOKUP, INDEX_LOOKUP, HASH_JOIN, NESTED_LOOP };
    SqlJoinSource s;
    SqlJoinAccess a = {0};
    CHECK(mvcc_join_estimate(&s, 100, 0, &a));
    CHECK(s.filtered == 100 && s.scan_cost == 100 && s.stream);
    CHECK(mvcc_join_estimate(&s, 100, 2, &a));
    CHECK(s.filtered == 25 && s.scan_cost == 100 && s.stream);
    /* Wide access can improve the estimate without winning the scan. */
    a = (SqlJoinAccess){.indexed = true, .index_rows = 50, .index_covered = true};
    CHECK(mvcc_join_estimate(&s, 100, 1, &a));
    CHECK(s.filtered == 50 && s.scan_cost == 100 && s.stream);
    a.forced = true;
    CHECK(mvcc_join_estimate(&s, 100, 1, &a));
    CHECK(s.filtered == 50 && s.scan_cost == 92 && !s.stream);
    a.forced = false;
    a.index_rows = INT64_MAX / 4 + 1;
    CHECK(mvcc_join_estimate(&s, INT64_MAX, 1, &a) && s.stream);
    a = (SqlJoinAccess){.point = true};
    CHECK(!mvcc_join_estimate(&s, 100, 1, &a));
    a.pk_rows = 1;
    CHECK(mvcc_join_estimate(&s, 100, 1, &a));
    CHECK(s.filtered == 1 && s.scan_cost == 1.5 && !s.stream);
    a = (SqlJoinAccess){.probed = true, .keys = 3};
    CHECK(!mvcc_join_estimate(&s, 100, 1, &a));
    a.probe_pk = true;
    CHECK(mvcc_join_estimate(&s, 100, 1, &a) && s.scan_cost == 6);
    a = (SqlJoinAccess){.unioned = true, .union_rows = 10, .branches = 2, .union_covered = true};
    CHECK(mvcc_join_estimate(&s, 100, 2, &a));
    CHECK(s.filtered == 5 && s.scan_cost == 22 && !s.stream);

    SqlJoinAction step;
    SqlJoinTerms keys = {.count = 1, .driver = 0};
    s = (SqlJoinSource){.rows = 256, .filtered = 80, .stream = true};
    mvcc_join_action(&step, &s, &keys, INDEX_LOOKUP, true, 100, 128, 50, false);
    CHECK(step.method == HASH_JOIN && step.stream && !step.build_right);
    mvcc_join_action(&step, &s, &keys, INDEX_LOOKUP, true, -1, 128, 50, true);
    CHECK(step.method == INDEX_LOOKUP && !step.stream && step.build_right);
    keys.driver = -1;
    mvcc_join_action(&step, &s, &keys, PK_LOOKUP, true, -1, 257, 100, false);
    CHECK(step.method == HASH_JOIN && !step.stream && step.build_right);
    keys.count = 0;
    mvcc_join_action(&step, &s, &keys, HASH_JOIN, true, -1, 1, 100, false);
    CHECK(step.method == NESTED_LOOP && !step.stream);
}

static void join_order(void) {
    enum { SCAN, PK_LOOKUP, INDEX_LOOKUP, HASH_JOIN, NESTED_LOOP };
    SqlJoinSource tables[65] = {0};
    SqlJoinStep out[65] = {0};
    SqlJoinEdge edges[64] = {0};
    SqlJoinPredicate pred = {.mask = 3};
    for (unsigned i = 0; i < 64; ++i) {
        tables[i] = (SqlJoinSource){1000, 1000, 1000.0, true};
        if (i > 0) {
            edges[i - 1] = (SqlJoinEdge){.dst = i, .required = UINT64_C(1) << (i - 1),
                .predicate = (int)i, .pk = true, .unique = true, .fanout = 1.0};
        }
    }
    tables[0] = (SqlJoinSource){1, 1, 1.0, true};
    const unsigned sizes[] = {1, 2, 10, 11, 24, 25, 63, 64};
    for (unsigned j = 0; j < sizeof(sizes) / sizeof(*sizes); ++j) {
        unsigned n = sizes[j];
        CHECK(mvcc_sql_order_joins(tables, n, edges, n - 1, &pred, 0, out));
        for (unsigned i = 0; i < n; ++i) {
            CHECK(out[i].table == i && out[i].rows == 1);
            CHECK(out[i].method == (i == 0 ? SCAN : PK_LOOKUP));
            if (i) CHECK(out[i].edge == i - 1 && out[i].cost == 1.5);
        }
    }
    CHECK(!mvcc_sql_order_joins(tables, 0, edges, 0, &pred, 0, out));
    CHECK(!mvcc_sql_order_joins(tables, 65, edges, 0, &pred, 0, out));
    CHECK(!mvcc_sql_order_joins(tables, 2, edges, 2, &pred, 0, out));
    edges[0] = (SqlJoinEdge){.dst = 1, .required = 1, .indexed = true, .index_fanout = 2, .fanout = 2};
    CHECK(mvcc_sql_order_joins(tables, 2, edges, 1, &pred, 1, out));
    CHECK(out[1].method == INDEX_LOOKUP && out[1].edge == 0 && out[1].rows == 2);
    edges[0].indexed = false;
    CHECK(mvcc_sql_order_joins(tables, 2, edges, 1, &pred, 1, out));
    CHECK(out[1].method == HASH_JOIN && out[1].rows == 2);
    CHECK(mvcc_sql_order_joins(tables, 2, edges, 0, &pred, 1, out));
    CHECK(out[1].method == NESTED_LOOP && out[1].rows == 500);
    pred.used = true;
    CHECK(mvcc_sql_order_joins(tables, 2, edges, 0, &pred, 1, out));
    CHECK(out[1].method == NESTED_LOOP && out[1].rows == 1000);
}

static void join_lookup(void) {
    SqlJoinLookup q;
    mvcc_join_lookup(&q, 4, INTEGER_AFF, NOCASE, 1, TEXT_AFF, RTRIM, false);
    CHECK(!q.sound && q.column == 4 && q.coll == NOCASE);
    CHECK(!mvcc_join_candidate(&q, 3, 2, NOCASE, true));
    CHECK(q.fanout == 3 && q.width == 0);

    mvcc_join_lookup(&q, 3, TEXT_AFF, NOCASE, 1, TEXT_AFF, RTRIM, true);
    CHECK(q.sound && q.coll == RTRIM && q.fanout < 0);
    CHECK(!mvcc_join_candidate(&q, 1, 1, NOCASE, true));
    CHECK(mvcc_join_candidate(&q, 5, 2, RTRIM, false));
    CHECK(!mvcc_join_candidate(&q, 7, 1, RTRIM, true));
    CHECK(mvcc_join_candidate(&q, 5, 3, RTRIM, true));
    CHECK(mvcc_join_candidate(&q, 5, 2, RTRIM, true));
    CHECK(!mvcc_join_candidate(&q, 5, 2, RTRIM, true));
    CHECK(q.fanout == 1 && q.selected == 5 && q.width == 2 && q.unique);
    CHECK(mvcc_join_candidate(&q, 2, 3, RTRIM, false));
    CHECK(q.fanout == 1 && q.selected == 2 && q.width == 3 && !q.unique);

    mvcc_join_lookup(&q, 2, REAL_AFF, BINARY, 2, NUMERIC_AFF, NOCASE, true);
    CHECK(q.sound && q.coll == BINARY);
    CHECK(!mvcc_join_candidate(&q, 3, 0, BINARY, true));
    CHECK(!mvcc_join_candidate(&q, NAN, 1, BINARY, true));
    mvcc_join_lookup(&q, 2, BLOB_AFF, BINARY, 0, REAL_AFF, RTRIM, false);
    CHECK(q.sound && q.coll == RTRIM);
}

static void join_columns(void) {
    SqlJoinLayout layout;
    SqlJoinNames *s = mvcc_join_names();
    uint8_t key[] = {'K'};
    mvcc_join_column(s, false, key, 1, true, LITERAL("a"), true, INTEGER_AFF, NOCASE);
    key[0] = 'z'; /* The staged column owns its name. */
    mvcc_join_column(s, false, LITERAL("k"), true, LITERAL("b"), true, TEXT_AFF, BINARY);
    mvcc_join_column(s, false, LITERAL("x"), false, LITERAL("a"), true, INTEGER_AFF, BINARY);
    mvcc_join_column(s, true, LITERAL("X"), true, LITERAL("c"), true, INTEGER_AFF, BINARY);
    mvcc_join_column(s, true, LITERAL("k"), true, LITERAL("c"), true, INTEGER_AFF, NOCASE);
    mvcc_join_layout(s, true, false, 1, &layout);
    CHECK(layout.fast && layout.pk_match == 0 && layout.missing == -1);
    CHECK(layout.count == 1 && layout.skip == 2 && layout.omitted == 1);
    CHECK(layout.pairs[0].left == 0 && layout.pairs[0].right == 1 && layout.pairs[0].coll == NOCASE);

    s = mvcc_join_names();
    mvcc_join_column(s, false, LITERAL("k"), true, LITERAL("a"), true, REAL_AFF, BINARY);
    mvcc_join_column(s, true, LITERAL("K"), true, LITERAL("A"), true, TEXT_AFF, BINARY);
    mvcc_join_using(s, LITERAL("k"));
    mvcc_join_using(s, LITERAL("K"));
    mvcc_join_layout(s, false, false, 0, &layout);
    CHECK(!layout.fast && layout.pk_match == -1); /* qualified name would bind to the left */
    CHECK(layout.count == 2 && layout.skip == 1 && layout.omitted == 1);
    CHECK(layout.pairs[0].norm_l == BLOB_AFF && layout.pairs[0].norm_r == NUMERIC_AFF);

    s = mvcc_join_names();
    mvcc_join_column(s, false, LITERAL(""), true, LITERAL(""), false, TEXT_AFF, BINARY);
    mvcc_join_column(s, true, LITERAL(""), true, LITERAL("c"), true, INTEGER_AFF, BINARY);
    mvcc_join_using(s, LITERAL(""));
    mvcc_join_using(s, LITERAL("absent"));
    mvcc_join_layout(s, false, true, -1, &layout);
    CHECK(!layout.fast && layout.count == 1 && layout.missing == 1);

    for (int bounded = 0; bounded <= 1; ++bounded) {
        s = mvcc_join_names();
        mvcc_join_column(s, false, LITERAL("a"), true, LITERAL("t"), true, TEXT_AFF, BINARY);
        for (int i = 0; i < 64; i++)
            mvcc_join_column(s, true, LITERAL("a"), true, LITERAL("u"), true, TEXT_AFF, BINARY);
        mvcc_join_layout(s, true, bounded, -1, &layout);
        CHECK(!layout.fast && layout.count == 32 && layout.omitted == (bounded ? 32 : 64));
        CHECK(layout.skip == (bounded ? UINT32_MAX : UINT64_MAX));
    }

    int32_t map[68];
    CHECK(mvcc_join_map((UINT64_C(1) << 63) | 1, 3, map, 68) == 66);
    CHECK(map[0] == 0 && map[2] == 2 && map[3] == 4 && map[64] == 65 && map[65] == 67);
    CHECK(mvcc_join_map(0, -1, map, 68) == -1);
    CHECK(mvcc_join_map(0, 4, map, 3) == -1);
    int32_t order[] = {2, 0, 1}, widths[] = {2, 3, 1};
    CHECK(mvcc_restore_columns(order, widths, 3, map, 6));
    CHECK(memcmp(map, (int32_t[]){2, 3, 4, 5, 0, 1}, 6 * sizeof(*map)) == 0);
    CHECK(!mvcc_restore_columns(order, widths, 3, map, 5));
    CHECK(!mvcc_restore_columns(order, widths, 3, map, 7));
    order[1] = 2;
    CHECK(!mvcc_restore_columns(order, widths, 3, map, 6));
    order[1] = -1;
    CHECK(!mvcc_restore_columns(order, widths, 3, map, 6));
}

static void streaming_join_admission(void) {
    enum { JOIN_INNER = 1, JOIN_LEFT = 2 };
    SqlJoinInput inputs[65] = {0};
    SqlJoinShape shape;
    CHECK(!mvcc_join_shape(inputs, 1, false, false, false, false, &shape));
    CHECK(!mvcc_join_shape(inputs, 65, false, false, false, false, &shape));
    CHECK(!mvcc_join_shape(inputs, 2, false, true, false, false, &shape));
    CHECK(mvcc_join_shape(inputs, 2, false, true, false, true, &shape));
    inputs[1] = (SqlJoinInput){.base = true, .kind = JOIN_INNER};
    CHECK(mvcc_join_shape(inputs, 2, false, true, true, false, &shape));
    CHECK(shape.bases == 2 && shape.allowed == UINT64_MAX && !shape.nullable && shape.distinct);
    inputs[1].kind = JOIN_LEFT;
    CHECK(!mvcc_join_shape(inputs, 2, false, false, false, false, &shape));
    /* An unbounded ORDER BY needs its driving table first in a LEFT join. */
    CHECK(!mvcc_join_shape(inputs, 2, true, true, true, false, &shape));
    CHECK(mvcc_join_shape(inputs, 2, true, true, true, true, &shape));
    CHECK(shape.allowed == 2 && shape.nullable == 2 && !shape.merged);
    inputs[0].base = true;
    inputs[63] = (SqlJoinInput){.base = true, .kind = JOIN_LEFT, .merged = true};
    CHECK(mvcc_join_shape(inputs, 64, true, true, false, false, &shape));
    CHECK(shape.allowed == ((UINT64_C(1) << 63) | 3));
    CHECK(shape.nullable == ((UINT64_C(1) << 63) | 2) && shape.merged);
}

static void streaming_join_order(void) {
    enum { SCAN, PK_LOOKUP, INDEX_LOOKUP, HASH_JOIN, NESTED_LOOP };
    SqlJoinSource estimates[65] = {
        {.filtered = 8}, {.filtered = 100}, {.filtered = 100}, {.filtered = 500}
    };
    SqlJoinStep base[65] = {{.method = SCAN}, {.method = HASH_JOIN}};
    SqlJoinStep out[65] = {0};
    SqlJoinEdge edges[257] = {
        {.dst = 2, .required = 1, .pk = true},
        {.dst = 1, .required = 1, .pk = true},
        {.dst = 3, .required = 6, .indexed = true, .index_fanout = 2},
    };
    CHECK(!mvcc_stream_joins(estimates, 0, edges, 3, base, -1, false, true, 0, 1, out));
    CHECK(!mvcc_stream_joins(estimates, 65, edges, 3, base, -1, false, true, 0, 1, out));
    CHECK(!mvcc_stream_joins(estimates, 3, edges, 3, base, 0, true, true, 0, 1, out));
    CHECK(!mvcc_stream_joins(estimates, 4, edges, 3, base, 4, true, true, 0, 1, out));
    /* Tied primary keys preserve table order, even if predicate order differs. */
    CHECK(mvcc_stream_joins(estimates, 4, edges, 3, base, 0, true, false, 0, UINT64_MAX, out));
    CHECK(out[0].table == 0 && out[0].method == SCAN && out[0].edge == 3);
    CHECK(out[1].table == 1 && out[1].method == PK_LOOKUP && out[1].edge == 1);
    CHECK(out[2].table == 2 && out[2].method == PK_LOOKUP && out[2].edge == 0);
    CHECK(out[3].table == 3 && out[3].method == INDEX_LOOKUP && out[3].edge == 2);
    CHECK(!mvcc_stream_joins(estimates, 4, edges, 3, base, -1, false, true, 499, 2, out));
    CHECK(!mvcc_stream_joins(estimates, 4, edges, 3, base, -1, true, true, 0, 1, out));
    CHECK(mvcc_stream_joins(estimates, 4, edges, 3, base, -1, false, true, 499, 1, out));
    CHECK(out[3].method == INDEX_LOOKUP);
    /* Without another edge the 500-row Cartesian input requires a bound. */
    CHECK(!mvcc_stream_joins(estimates, 4, edges, 2, base, 0, true, false, 0, UINT64_MAX, out));
    CHECK(mvcc_stream_joins(estimates, 4, edges, 2, base, 0, true, true, 0, 1, out));
    CHECK(out[3].method == NESTED_LOOP && out[3].table == 3);
    /* The ordinary cost solver considers 256 edges. Streaming alternatives
     * may still use a later equality, including bit 63 of a source mask. */
    for (int i = 0; i < 256; ++i)
        edges[i] = (SqlJoinEdge){.dst = 0, .required = 2};
    edges[256] = (SqlJoinEdge){.dst = 1, .required = 1, .pk = true};
    CHECK(mvcc_stream_joins(estimates, 2, edges, 257, base, -1, false, false, 0, UINT64_MAX, out));
    CHECK(out[1].edge == 256 && out[1].method == PK_LOOKUP);
    for (unsigned i = 0; i < 63; ++i) {
        estimates[i].filtered = i + 1;
        edges[i] = (SqlJoinEdge){.dst = i, .required = UINT64_C(2) << i, .pk = true};
    }
    CHECK(mvcc_stream_joins(estimates, 64, edges, 63, base, -1, false, false, 0, UINT64_MAX, out));
    for (unsigned i = 0; i < 64; ++i) CHECK(out[i].table == 63 - i);
}

static int bound_destroys;

static void release_bound_bytes(void *data) {
    ++bound_destroys;
    memset(data, 0, 4);
    free(data);
}

static void *bound_bytes(void) {
    unsigned char *s = malloc(4);
    CHECK(s);
    memcpy(s, "a'\0b", 4);
    return s;
}

static void parameter_storage(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL, *dst = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT ?1,:v,?3,?4,:v", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT ?1", -1, &dst, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_parameter_count(s) == 4);
    CHECK(sqlite3_bind_text64(s, 1, bound_bytes(), 4, release_bound_bytes, SQLITE_UTF8) == SQLITE_OK);
    CHECK(sqlite3_bind_blob64(s, 2, bound_bytes(), 4, release_bound_bytes) == SQLITE_OK);
    CHECK(sqlite3_bind_zeroblob64(s, 3, 0) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 4, NULL, 0, release_bound_bytes) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 5, bound_bytes(), 4, release_bound_bytes) == SQLITE_RANGE);
    CHECK(bound_destroys == 3);
    char *expanded = sqlite3_expanded_sql(s);
    CHECK(expanded && !strcmp(expanded, "SELECT 'a''',X'61270062',X'',NULL,X'61270062'"));
    sqlite3_free(expanded);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_bind_blob(s, 2, bound_bytes(), 4, release_bound_bytes) == SQLITE_MISUSE);
    CHECK(bound_destroys == 4);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_TEXT && sqlite3_column_bytes(s, 0) == 4);
    CHECK(!memcmp(sqlite3_column_text(s, 0), "a'\0b\0", 5));
    CHECK(sqlite3_column_type(s, 1) == SQLITE_BLOB && sqlite3_column_bytes(s, 1) == 4);
    CHECK(!memcmp(sqlite3_column_blob(s, 1), "a'\0b", 4));
    CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 0);
    CHECK(sqlite3_column_type(s, 3) == SQLITE_NULL);
    CHECK(sqlite3_bind_value(dst, 1, sqlite3_column_value(s, 4)) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_bind_int(s, 1, 42) == SQLITE_MISUSE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 1, "WXYZ", 4, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "qrst", 4, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_double(s, 3, NAN) == SQLITE_OK);
    CHECK(sqlite3_bind_zeroblob(s, 4, 5) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_BLOB && !memcmp(sqlite3_column_blob(s, 0), "WXYZ", 4));
    CHECK(sqlite3_column_type(s, 1) == SQLITE_TEXT && !strcmp((const char *)sqlite3_column_text(s, 1), "qrst"));
    CHECK(sqlite3_column_type(s, 2) == SQLITE_NULL);
    CHECK(sqlite3_column_bytes(s, 3) == 5 && !memcmp(sqlite3_column_blob(s, 3), "\0\0\0\0", 5));
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    CHECK(sqlite3_clear_bindings(s) == SQLITE_OK);
    CHECK(sqlite3_step(dst) == SQLITE_ROW);
    CHECK(sqlite3_column_bytes(dst, 0) == 4 && !memcmp(sqlite3_column_blob(dst, 0), "a'\0b", 4));
    CHECK(sqlite3_finalize(dst) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 1, 9) == SQLITE_OK);
    int limit = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 3);
    CHECK(sqlite3_bind_blob64(s, 1, bound_bytes(), UINT64_MAX, release_bound_bytes) == SQLITE_TOOBIG);
    CHECK(sqlite3_bind_text64(s, -1, bound_bytes(), UINT64_MAX, release_bound_bytes, SQLITE_UTF8) == SQLITE_RANGE);
    CHECK(bound_destroys == 6);
    CHECK(sqlite3_expanded_sql(s) == NULL);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, limit);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    for (int i = 0; i < 5; ++i) CHECK(sqlite3_column_type(s, i) == SQLITE_NULL);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void sql_buffers(void) {
    Bytes b = {0};
    mvcc_text_append(&b, LITERAL("a\0b"));
    mvcc_text_push(&b, 'c');
    CHECK(b.data.len == 4 && b.data.cap >= 5 && !memcmp(bytes_ptr(&b), "a\0bc", 5));
    mvcc_text_value(&b, true, SQLITE_FLOAT, 0, INFINITY, LITERAL(""));
    CHECK(b.data.len == 7 && !memcmp(bytes_ptr(&b), "a\0bcInf", 8));
    mvcc_buffer_free(&b);
    CHECK(!bytes_ptr(&b) && !b.data.len && !b.data.cap);
    mvcc_buffer_free(&b);
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    const char *q = "select ?2 as [?], :v, ?, :v, 'it''s ?' /* :v ? */, ?1";
    CHECK(sqlite3_prepare_v2(db, q, -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int64(s, 1, INT64_MIN) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "a'b", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 3, "\0\xff", 2, SQLITE_STATIC) == SQLITE_OK);
    char *expanded = sqlite3_expanded_sql(s);
    CHECK(expanded && !strcmp(expanded,
        "select 'a''b' as [?], X'00FF', NULL, X'00FF', 'it''s ?' /* :v ? */, -9223372036854775808"));
    sqlite3_free(expanded);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    char *fmt = sqlite3_mprintf("%q|%Q|%w", "a'b", "c'd", "e\"f");
    CHECK(fmt && !strcmp(fmt, "a''b|'c''d'|e\"\"f"));
    sqlite3_free(fmt);
}

static void pipeline_plan(void) {
    enum { SCAN, PK_LOOKUP, INDEX_LOOKUP };
    SqlPipelineSource sources[] = {{.id = 11, .width = 2, .mask = 1},
                                   {.id = 12, .width = 64, .mask = 1},
                                   {.id = 13, .width = 2, .mask = 3}};
    SqlPipelineLookup order[] = {{.source = 2, .method = SCAN},
                                 {.source = 0, .method = PK_LOOKUP, .driver = 1},
                                 {.source = 1, .method = INDEX_LOOKUP, .driver = 3,
                                  .index_id = 7, .column = 63, .coll = 1, .desc = true}};
    SqlJoinPredicate original[] = {{.mask = 2, .target = 1, .used = true},
                                   {.mask = 5, .lhs = 1, .rhs = 4},
                                   {.mask = 4, .target = 2, .used = true},
                                   {.mask = 3, .lhs = 1, .rhs = 2},
                                   {.mask = 5}, {.mask = 7}, {.mask = 7}};
    SqlJoinPredicate p[7];
    SqlPipeline plan;
    memcpy(p, original, sizeof(p));
    CHECK(mvcc_pipeline(sources, order, 3, p, 7, 32, 500.0, &plan));
    CHECK(plan.width == 68 && plan.count == 3 && plan.items == 32 && plan.predicates == 7);
    CHECK(plan.steps[0].offset == 66 && plan.steps[0].table_id == 13 && plan.steps[0].pushed == 1);
    CHECK(plan.pushed[0] == 2 && plan.pushed[1] == 0);
    CHECK(!plan.steps[1].offset && plan.steps[1].terms.swapped[0]);
    CHECK(plan.steps[1].terms.keys[0] == 1 && plan.steps[1].terms.residual == 1);
    CHECK(plan.steps[2].offset == 2 && plan.steps[2].index_id == 7 && plan.steps[2].desc);
    CHECK(plan.steps[2].mask == ((UINT64_C(1) << 63) | 1));
    CHECK(plan.steps[2].terms.residual == 2 && plan.steps[2].res_start == 1);
    CHECK(plan.residual[0] == 4 && plan.residual[1] == 5 && plan.residual[2] == 6);
    CHECK(mvcc_pipeline_bind(&plan, true, 1, 1, 3, 0, 0) && plan.steps[1].direct == -1);
    CHECK(mvcc_pipeline_bind(&plan, true, 1, 2, 0, 3, 1) && plan.steps[1].direct == 66);
    CHECK(mvcc_pipeline_bind(&plan, false, 31, 1, 63, 0, 0) && plan.columns[31] == 65);
    CHECK(!mvcc_pipeline_bind(&plan, false, 32, 1, 0, 0, 0));
    CHECK(!mvcc_pipeline_bind(&plan, true, 0, 1, 0, 0, 0));
    CHECK(mvcc_pipeline_bind(&plan, false, 0, 1, 64, 0, 0) && plan.leaf_scope);
    SqlPipelineCache k = {.catalog = 17, .sequence = 20, .estimate = 4,
                          .equal = 1, .covered = true, .index_id = 55, .column = 1, .rhs_left = true};
    CHECK(mvcc_pipeline_cache(&plan, &k));
    SqlPipeline *saved = mvcc_pipeline_save(&plan);
    k.estimate = 0;
    CHECK(!mvcc_pipeline_cache(&plan, &k));
    k.unique_key = true;
    CHECK(mvcc_pipeline_cache(&plan, &k));
    k.sequence++;
    CHECK(!mvcc_pipeline_cache(&plan, &k));
    memset(&plan, 0, sizeof(plan));
    CHECK(saved->steps[0].index_id == 55 && saved->rhs_left && saved->columns[31] == 65);
    CHECK(mvcc_pipeline_valid(saved, 17, 20, 3, 32));
    CHECK(!mvcc_pipeline_valid(saved, 17, 22, 3, 32));
    CHECK(!mvcc_pipeline_valid(saved, 18, 20, 3, 32));
    CHECK(!mvcc_pipeline_valid(saved, 17, 20, 2, 32));
    mvcc_pipeline_free(saved);

    memcpy(p, original, sizeof(p));
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 33, 1, &plan));
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 32, 501, &plan));
    p[0].subquery = true;
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 32, 1, &plan));
    p[0].subquery = false;
    order[2].source = 0;
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 32, 1, &plan));
    order[2].source = 1;
    order[2].column = 64;
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 32, 1, &plan));
    order[2].column = 63;
    order[1].driver = 5;
    CHECK(!mvcc_pipeline(sources, order, 3, p, 7, 32, 1, &plan));
}

static void refresh_schema(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    int *remaining = sqlite3_user_data(ctx);
    (void)argc;
    (void)argv;
    if (*remaining > 0 && --*remaining == 0) {
        sqlite3 *db = sqlite3_context_db_handle(ctx);
        CHECK(sqlite3_exec(db, "alter table c add column extra integer default 12;"
                           "select extra from c where k=3", NULL, NULL, NULL) == SQLITE_OK);
    }
    sqlite3_result_int(ctx, 7);
}

static void pipeline_rebind(void) {
    sqlite3 *db;
    sqlite3_stmt *s;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table a(k integer primary key, name text collate nocase unique, b integer);"
        "create table b(k integer primary key, name text collate nocase unique, payload blob);"
        "create table c(k integer primary key, name text collate nocase unique);"
        "with recursive n(i) as (values(1) union all select i+1 from n where i<128)"
        " insert into a select i,'v'||i,i from n;"
        "insert into b select k,name,zeroblob(1200) from a;"
        "insert into c select k,name from a;", NULL, NULL, NULL) == SQLITE_OK);

    /* A qualified schema exercises the materializing join path. Step
       through PK and secondary probes, a pushed term and a residual. */
    const char *q = "select a.name as head,b.name,c.k+1,length(b.payload)"
                    " from main.a join b on b.k=a.b and b.k>0"
                    " join c on b.name=c.name and c.k+b.k>0 where ?1=a.name";
    CHECK(sqlite3_prepare_v2(db, q, -1, &s, NULL) == SQLITE_OK);
    for (int i = 1; i <= 8; ++i) {
        if (i == 4)
            CHECK(sqlite3_exec(db, "update a set b=9 where k=4", NULL, NULL, NULL) == SQLITE_OK);
        if (i == 6)
            CHECK(sqlite3_exec(db, "alter table c add column z integer default 17",
                               NULL, NULL, NULL) == SQLITE_OK);
        if (i == 3) {
            CHECK(sqlite3_bind_null(s, 1) == SQLITE_OK);
        } else {
            char key[16];
            snprintf(key, sizeof(key), "V%d", i);
            CHECK(sqlite3_bind_text(s, 1, key, -1, SQLITE_TRANSIENT) == SQLITE_OK);
            CHECK(sqlite3_step(s) == SQLITE_ROW);
            CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == 0);
            CHECK(!strcmp(sqlite3_column_name(s, 0), "head"));
            CHECK(sqlite3_column_int(s, 2) == (i == 4 ? 10 : i + 1));
            CHECK(sqlite3_column_int(s, 3) == 1200);
        }
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);

    /* The subquery shares the execution environment with its parent,
       but its two-column schedule cannot serve the outer scalar count. */
    q = "select count(*) from (select a.name,b.k from main.a join b on b.k=a.b where a.name=?1)";
    CHECK(sqlite3_prepare_v2(db, q, -1, &s, NULL) == SQLITE_OK);
    for (int i = 0; i < 4; ++i) {
        CHECK(sqlite3_bind_text(s, 1, i == 2 ? "missing" : "V17", -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_count(s) == 1);
        CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER && sqlite3_column_int(s, 0) == (i != 2));
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    /* A nested statement can refresh the connection catalog on either
       the initial execution or a cached lookup. Both outer plans keep
       their own column names until the last expression is evaluated. */
    int remaining = 0;
    CHECK(sqlite3_create_function(db, "refresh_schema", 0, SQLITE_UTF8, &remaining,
                                  refresh_schema, NULL, NULL) == SQLITE_OK);
    q = "select refresh_schema(),c.k+1,c.name from main.a join b on b.k=a.b"
        " join c on b.name=c.name where a.name=?1";
    for (int when = 1; when <= 2; ++when) {
        remaining = when;
        CHECK(sqlite3_prepare_v2(db, q, -1, &s, NULL) == SQLITE_OK);
        for (int i = 0; i < 3; ++i) {
            CHECK(sqlite3_bind_text(s, 1, "v2", -1, SQLITE_STATIC) == SQLITE_OK);
            CHECK(sqlite3_step(s) == SQLITE_ROW);
            CHECK(sqlite3_column_int(s, 0) == 7 && sqlite3_column_int(s, 1) == 3);
            CHECK(!strcmp((const char *)sqlite3_column_text(s, 2), "v2"));
            CHECK(sqlite3_step(s) == SQLITE_DONE);
            CHECK(sqlite3_reset(s) == SQLITE_OK);
        }
        CHECK(remaining == 0);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
        if (when == 1)
            CHECK(sqlite3_exec(db, "alter table c rename column extra to first_extra",
                               NULL, NULL, NULL) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void index_coverage(void) {
    enum { TEXT = 1, NUMERIC = 2, INTEGER = 3, REAL = 4 };
    SqlIndexColumn idx[] = {
        {.col = 63, .aff = INTEGER, .desc = true},
        {.col = 2, .aff = TEXT, .coll = 1},
        {.col = 2, .aff = TEXT},
        {.col = 4, .aff = REAL, .default_tag = SQLITE_INTEGER},
        {.col = 5, .aff = TEXT, .default_tag = SQLITE_FLOAT},
        {.col = 6, .aff = INTEGER, .default_tag = SQLITE_FLOAT},
        {.col = 7, .aff = NUMERIC},
        {.col = 8, .aff = REAL, .default_tag = SQLITE_FLOAT}
    };
    CHECK(mvcc_column_lossless(&idx[0]));
    CHECK(!mvcc_column_lossless(&idx[1]));
    CHECK(mvcc_index_coverage(idx, 8, 64, 0) == (UINT64_C(1) << 63 | 257));
    CHECK(mvcc_index_coverage(idx, 8, 4, -1) == (UINT64_MAX << 4));
    CHECK(mvcc_index_coverage(idx + 2, 1, 4, 3) == (UINT64_MAX << 2));
    CHECK(!mvcc_index_coverage(idx, 0, 65, 0));
    CHECK(!mvcc_index_coverage(idx, 0, 64, -1));
}

static void plan_ownership(void) {
    SqlPlan *p = mvcc_plan_new();
    CHECK(mvcc_plan_table(p, 0, -1));
    CHECK(mvcc_plan_column(p, 1, 0, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(!p->table.has_defaults && p->table.def_cells.len == 0);
    uint8_t blob[] = {'x', 0};
    CHECK(mvcc_plan_column(p, 0, 0, SQLITE_BLOB, 0, 0, blob, sizeof(blob)));
    memset(blob, 0xff, sizeof(blob));
    CHECK(p->table.has_defaults && p->table.def_cells.len == 2);
    const BvCell *cells = p->table.def_cells.ptr;
    CHECK(cells[0].tag == SQLITE_NULL && cells[1].tag == SQLITE_BLOB && cells[1].len == 2);
    CHECK(!memcmp(bytes_ptr(&p->table.def_slab), "x\0", 3));
    CHECK(mvcc_plan_scan(p, INT64_MIN, INT64_MAX, 0, false, 3));
    CHECK(!p->table.def_cells.len && !p->table.def_slab.data.len);
    CHECK(mvcc_plan_value(p, SQLITE_FLOAT, 0, NAN, LITERAL("")));
    CHECK(mvcc_plan_value(p, SQLITE_INTEGER, -2, 0, LITERAL("")));
    cells = p->values.cells.ptr;
    CHECK(cells[0].tag == SQLITE_NULL && cells[1].tag == SQLITE_INTEGER && cells[1].ival == -2);
    CHECK(mvcc_plan_values(p, 2, 1));
    CHECK(mvcc_plan_union(p, 2, 2, false));
    CHECK(mvcc_plan_output(p, &(int32_t){0}, 0, LITERAL(""), false, false, false, 1, 0));
    bool ok = false;
    SqlStream *plan = mvcc_plan_finish(p, 2, &ok);
    CHECK(ok && plan->plan.ncols == 2);
    mvcc_bv_plan_free(plan);

    p = mvcc_plan_new();
    CHECK(!mvcc_plan_output(p, &(int32_t){0}, 0, LITERAL(""), false, false, false, 1, 0)); /* missing child */
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_empty(p, 1));
    CHECK(mvcc_plan_empty(p, 1));
    plan = mvcc_plan_finish(p, 1, &ok);
    CHECK(!ok); /* extra child */
    mvcc_bv_plan_free(plan);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_empty(p, 1));
    CHECK(mvcc_plan_value(p, SQLITE_INTEGER, 1, 0, LITERAL("")));
    plan = mvcc_plan_finish(p, 1, &ok);
    CHECK(!ok); /* partial materialized input */
    mvcc_bv_plan_free(plan);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_table(p, 1, 1));
    CHECK(mvcc_plan_column(p, 0, 0, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(!mvcc_plan_scan(p, 0, 10, 0, false, 1)); /* bad primary key column */
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_empty(p, 1));
    CHECK(!mvcc_plan_remap(p, (int32_t[]){1}, 1, false));
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_empty(p, 1));
    CHECK(!mvcc_plan_output(p, (int32_t[]){-1}, 1, LITERAL(""), false, false, false, UINT64_MAX, 0));
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_value(p, SQLITE_TEXT, 0, 0, LITERAL("partial")));
    CHECK(!mvcc_plan_values(p, 2, UINT64_MAX));
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_table(p, 1, 0));
    for (int i = 0; i < 64; ++i) CHECK(mvcc_plan_column(p, 0, 0, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(!mvcc_plan_column(p, 0, 0, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(!mvcc_plan_index(p, 0, false, &(SqlIndexColumn){.coll = 3}, 1));
    mvcc_plan_discard(p);
}

/* A transaction boundary drains a borrowed cursor without the reader
 * stepping. Addresses already returned for the current row must survive
 * that drain, whether backed by a pinned leaf or by computed storage. */
static void ordered_scans(void) {
    const int32_t ids[17] = {0, 1, 2, 3};
    const bool dirs[17] = {false, true, false, true};
    const uint8_t colls[17] = {BINARY, BINARY, NOCASE, RTRIM};
    const int32_t keys[] = {2, 3};
    const uint8_t coll[] = {NOCASE, RTRIM};
    const bool asc[] = {false, true}, desc[] = {true, false};
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, asc, coll, 2, 2, false) == 0);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, desc, coll, 2, 2, false) == 1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, desc, coll, 2, 1, false) == -1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, desc, coll, 2, 0, true) == 1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, asc, colls, 2, 2, true) == -1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, keys, (bool[]){0,0}, coll, 2, 2, true) == -1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, ids, dirs, colls, 2, 2, false) == 0);
    CHECK(mvcc_index_direction(ids, dirs, colls, 4, ids, dirs, colls, 0, 0, false) == -1);
    CHECK(mvcc_index_direction(ids, dirs, colls, 17, keys, asc, coll, 2, 0, true) == -1);

    SqlIndexOrder best = {0};
    CHECK(mvcc_order_full(&best, 3, false, true, false, true));
    CHECK(mvcc_order_full(&best, 4, true, false, true, true));
    CHECK(mvcc_order_full(&best, 5, true, true, true, true));
    CHECK(!mvcc_order_full(&best, 2, true, false, false, true));
    CHECK(mvcc_order_full(&best, 2, true, false, true, false));
    CHECK(mvcc_order_full(&best, 2, true, false, false, false));
    CHECK(!mvcc_order_full(&best, 2, true, false, false, false));
    CHECK(!mvcc_order_full(&best, 0, true, true, false, false));
    CHECK(best.width == 2 && best.covering && !best.reverse && !best.unique);

    best = (SqlIndexOrder){0};
    CHECK(!mvcc_order_range(&best, 1, 81, false, false, false, true, 10));
    CHECK(mvcc_order_range(&best, 2, 80, false, false, false, true, 10));
    CHECK(mvcc_order_range(&best, 3, 80, true, false, true, true, 10));
    CHECK(mvcc_order_range(&best, 4, 90, false, true, true, true, 10));
    CHECK(!mvcc_order_range(&best, 1, 1, true, false, true, true, 10));
    CHECK(best.width == 4 && best.empty && best.reverse && best.rows == 90);
    CHECK(!mvcc_order_prefer_table(63, 63, false, 0, UINT64_MAX));
    CHECK(!mvcc_order_prefer_table(100, 25, false, 0, 25));
    CHECK(mvcc_order_prefer_table(100, 26, false, 0, 26));
    CHECK(!mvcc_order_prefer_table(100, 80, true, 0, 80));
    CHECK(mvcc_order_prefer_table(100, 81, true, 0, 81));
    CHECK(!mvcc_order_prefer_table(100, 81, true, 1, 81));
    CHECK(!mvcc_order_prefer_table(100, 81, true, 0, 80));
    CHECK(mvcc_order_prefer_table(INT64_MAX, INT64_MAX, true, 0, UINT64_MAX));
    CHECK(!mvcc_order_selective(10, 80) && mvcc_order_selective(10, 81));
    CHECK(!mvcc_order_selective(INT64_MAX, INT64_MAX));
    CHECK(mvcc_order_selective(INT64_MAX / 8, INT64_MAX));
}

static void plan_admission(void) {
    SqlPlanFacts q = {.sources = 1, .items = 1};
    SqlPlanRoute route;
    CHECK(mvcc_plan_route(&q, &route) && route.prefer_pk && !route.probe_point);
    q.filtered = true;
    CHECK(mvcc_plan_route(&q, &route) && route.probe_point);
    q.aggregate = true;
    CHECK(!mvcc_plan_route(&q, &route) && route.ungrouped);
    q.ordering = 1;
    CHECK(!mvcc_plan_route(&q, &route) && !route.ungrouped);
    q.limited = true;
    CHECK(mvcc_plan_route(&q, &route) && route.aggregate);
    q.filtered = false;
    q.groups = 1;
    CHECK(mvcc_plan_route(&q, &route) && route.probe_loose && route.loose_group);
    q.sources = 64;
    q.outer = true;
    CHECK(mvcc_plan_route(&q, &route) && route.outer && !route.probe_loose);
    q.sources = 65;
    CHECK(!mvcc_plan_route(&q, &route));
    q = (SqlPlanFacts){.sources = 1, .items = 1, .distinct = true};
    CHECK(mvcc_plan_route(&q, &route) && route.probe_loose && !route.prefer_pk);
    q.window = true;
    CHECK(!mvcc_plan_route(&q, &route));
    q = (SqlPlanFacts){.compound = true, .ordering = 1};
    CHECK(!mvcc_plan_route(&q, &route));
    q.limited = true;
    CHECK(mvcc_plan_route(&q, &route));

    SqlPlanLimits lim;
    CHECK(!mvcc_plan_limits(0, 1, &lim));
    CHECK(mvcc_plan_limits(INT64_MIN, -1, &lim) && !lim.active && lim.limit == UINT64_MAX && !lim.offset);
    CHECK(mvcc_plan_limits(-1, 2, &lim) && lim.active && lim.offset == 2 && !lim.topk);
    CHECK(mvcc_plan_limits(65536, 0, &lim) && lim.topk);
    CHECK(mvcc_plan_limits(1, 65535, &lim) && lim.topk);
    CHECK(mvcc_plan_limits(65536, 1, &lim) && !lim.topk);
    CHECK(mvcc_plan_limits(INT64_MAX, 1, &lim) && !lim.topk);
    CHECK(mvcc_plan_limits(1, INT64_MAX, &lim) && !lim.topk);

    CHECK(mvcc_stream_error(SQLITE_INTERRUPT, 3) == SQLITE_INTERRUPT);
    CHECK(mvcc_stream_error(SQLITE_CORRUPT, 3) == SQLITE_BUSY);
    CHECK(mvcc_stream_error(SQLITE_BUSY, 1) == SQLITE_BUSY);
    CHECK(mvcc_stream_error(SQLITE_IOERR, 1) == SQLITE_CORRUPT);
    CHECK(mvcc_stream_error(SQLITE_TOOBIG, 2) == SQLITE_IOERR_READ);
    CHECK(mvcc_stream_error(SQLITE_TOOBIG, 0) == SQLITE_TOOBIG);
    CHECK(mvcc_stream_error(20, 0) == SQLITE_ERROR);
}

static void plan_output(void) {
    const int32_t map[] = {1};
    const uint8_t coll[] = {NOCASE};
    for (int mode = 0; mode < 5; mode++) {
        SqlPlan *p = mvcc_plan_new();
        CHECK(mvcc_plan_empty(p, 2));
        CHECK(mvcc_plan_order(p, false, 0, NOCASE));
        if (mode != 1) CHECK(mvcc_plan_order_col(p, 0, map, 0));
        bool accepted = mvcc_plan_output(p, map, 1, coll, mode == 2 ? 0 : 1, true,
                                         false, mode == 3, 2, mode == 4 ? 65535 : 1);
        CHECK(accepted == (mode == 0));
        if (accepted) {
            bool ok = false;
            SqlStream *s = mvcc_plan_finish(p, 1, &ok);
            CHECK(ok && s->plan.ncols == 1);
            mvcc_bv_plan_free(s);
        } else {
            mvcc_plan_discard(p);
        }
    }

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table x(n integer);insert into x values(4),(4),(2),(1);",
                       NULL, NULL, NULL) == SQLITE_OK);
    const char *queries[] = {
        "select distinct n from x order by 1 desc limit 1 offset 1",
        "select distinct n from x limit 1 offset 1",
        "select n+1 as s from x order by n limit 1",
        "select n+1 as s from x order by s limit 1",
        "select n from x union all select n from x order by 1 limit 1 offset 2",
        "select n from x union all select n from x limit 1 offset 6"
    };
    for (size_t i = 0; i < sizeof(queries)/sizeof(*queries); ++i) {
        sqlite3_stmt *s = NULL;
        CHECK(sqlite3_prepare_v2(db, queries[i], -1, &s, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == 2);
        CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
        CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void stream_columns(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(id integer primary key, a text, b blob);"
        "insert into t values(1,cast(X'410042' as text),X'00FF00'),"
        "(2,'',X''),(3,NULL,NULL);", NULL, NULL, NULL) == SQLITE_OK);
    for (int computed = 0; computed <= 1; ++computed) {
        const char *sql = computed
            ? "select id,a||'',b,a from t"
            : "select id,a,b,a from t";
        CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
        for (int pass = 0; pass < 3; ++pass) {
            CHECK(sqlite3_exec(db, "begin", NULL, NULL, NULL) == SQLITE_OK);
            CHECK(sqlite3_step(s) == SQLITE_ROW);
            CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
            const unsigned char *id = sqlite3_column_text(s, 0);
            const unsigned char *first = sqlite3_column_text(s, 1);
            const void *blob = sqlite3_column_blob(s, 2);
            sqlite3_value *last = sqlite3_column_value(s, 3);
            CHECK(id && first && blob && last);
            CHECK(sqlite3_column_text(s, 1) == first);
            CHECK(sqlite3_column_bytes(s, 1) == 3 && !memcmp(first, "A\0B", 4));
            CHECK(sqlite3_value_bytes(last) == 3 && !memcmp(sqlite3_value_text(last), "A\0B", 4));
            CHECK(sqlite3_exec(db, pass ? "commit" : "rollback", NULL, NULL, NULL) == SQLITE_OK);
            CHECK(!memcmp(id, "1", 2) && !memcmp(first, "A\0B", 4));
            CHECK(!memcmp(blob, "\x00\xff\x00", 3));
            CHECK(sqlite3_value_bytes(last) == 3 && !memcmp(sqlite3_value_text(last), "A\0B", 4));
            CHECK(!memcmp(sqlite3_column_text(s, 3), "A\0B", 4));
            if (pass == 2) break;  /* finalize while holding the first row */
            if (!pass) {
                CHECK(sqlite3_step(s) == SQLITE_ROW);
                CHECK(sqlite3_column_text(s, 1) && sqlite3_column_text(s, 1)[0] == 0);
                CHECK(sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 0);
                CHECK(sqlite3_step(s) == SQLITE_ROW);
                CHECK(!sqlite3_column_text(s, 1) && !sqlite3_column_blob(s, 2));
                CHECK(sqlite3_step(s) == SQLITE_DONE);
            }
            CHECK(sqlite3_reset(s) == SQLITE_OK);
        }
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void stream_ranges(void) {
    DbEngine *engine = mvcc_engine_new();
    int t = mvcc_engine_create_table(engine, LITERAL("t"), LITERAL(""));
    CHECK(t >= 0);
    int i = mvcc_engine_create_index(engine, t, LITERAL("k"));
    CHECK(i >= 0);
    TxState *tx = mvcc_tx_begin(engine, 0);
    bool ok = false;
    const SqlIndexColumn col = {.col = 0, .aff = REAL_AFF, .coll = BINARY, .desc = true};
    for (int mode = 0; mode < 5; ++mode) {
        SqlPlan *p = mvcc_plan_new();
        CHECK(mvcc_plan_table(p, t, -1));
        CHECK(mvcc_plan_column(p, REAL_AFF, mode == 1 ? NOCASE : BINARY, SQLITE_NULL, 0, 0, LITERAL("")));
        CHECK(mvcc_plan_index(p, i, false, &col, 1));
        CHECK(mvcc_plan_seek(p, LITERAL(""), LITERAL(""), mode == 2, false, true, 1));
        if (mode == 3) {
            CHECK(mvcc_plan_literal(p, SQLITE_INTEGER, 1, 0, LITERAL("")));
            CHECK(mvcc_plan_expr(p, 0));
            CHECK(mvcc_plan_filter(p)); /* fused residual */
        }
        SqlStream *s = mvcc_plan_finish(p, 1, &ok);
        CHECK(ok);
        if (mode == 4) {
            CHECK(mvcc_tx_put(tx, t, 1, LITERAL("row")) == 0);
            CHECK(mvcc_stream_rebind(s, tx, SQLITE_INTEGER, 1, 0, LITERAL(""),
                                    SQLITE_INTEGER, 2, 0, LITERAL("")) == -1);
        }
        CHECK(!mvcc_stream_range(s, tx, 0, 1, 2));
        CHECK(!mvcc_stream_range(s, tx, 1, 3, 2));
        CHECK(mvcc_stream_range(s, tx, 2, 1, 2) == (mode == 0));
        if (mode == 0) {
            CHECK(mvcc_stream_rebind(s, tx, SQLITE_TEXT, 0, 0, LITERAL("9007199254740993"),
                                    SQLITE_FLOAT, 0, 9007199254740992.0, LITERAL("")) == -1);
            CHECK(mvcc_stream_rebind(s, tx, SQLITE_INTEGER, 1, 0, LITERAL(""),
                                    SQLITE_NULL, 0, 0, LITERAL("")) == -1);
            CHECK(s->plan.ctx.rebinds == 0);
            CHECK(mvcc_stream_rebind(s, tx, SQLITE_TEXT, 0, 0, LITERAL("1"),
                                    SQLITE_INTEGER, 2, 0, LITERAL("")) == 0);
            CHECK(s->plan.ctx.rebinds == 1);
        }
        mvcc_bv_plan_free(s);
    }
    mvcc_tx_free(tx);
    mvcc_engine_free(engine);
}

static void compile_expressions(void) {
    /* Incomplete input and unsupported operators must discard the entire
       expression, including literals and any already emitted instructions. */
    enum { LIT = 0, COL = 2, BIN = 4, FUNC = 14, PLUS = 7 };
    enum { OUTPUT = 1 };
    SqlExprTerm plus = {.kind = BIN, .op = PLUS};
    SqlExprTerm col = {.kind = COL, .arg = 63, .direct = true};
    SqlPlan *p = mvcc_plan_new();
    CHECK(!mvcc_plan_term(p, &(SqlExprTerm){.kind = LIT, .arg = -1}));
    CHECK(mvcc_plan_term(p, &plus));
    CHECK(mvcc_plan_literal(p, SQLITE_TEXT, 0, 0, LITERAL("temp")));
    CHECK(!mvcc_plan_expr(p, OUTPUT) && !p->outputs.code.len);
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_term(p, &(SqlExprTerm){.kind = FUNC, .op = -1}));
    CHECK(!mvcc_plan_expr(p, OUTPUT));
    mvcc_plan_discard(p);
    p = mvcc_plan_new();
    CHECK(mvcc_plan_term(p, &col) && mvcc_plan_term(p, &col));
    CHECK(!mvcc_plan_expr(p, OUTPUT) && !p->outputs.code.len && !p->outputs.mask);
    mvcc_plan_discard(p);

    p = mvcc_plan_new();
    CHECK(mvcc_plan_empty(p, 64));
    CHECK(mvcc_plan_term(p, &plus) && mvcc_plan_term(p, &col));
    uint8_t borrowed[] = {'a', 0, 'b'};
    CHECK(mvcc_plan_literal(p, SQLITE_TEXT, 0, 0, borrowed, sizeof(borrowed)));
    memset(borrowed, 0xff, sizeof(borrowed));
    CHECK(mvcc_plan_expr(p, OUTPUT) && p->outputs.code.len == 1);
    CHECK(p->outputs.mask == (UINT64_C(1) << 63) && !p->outputs.rowid);
    BvExprProg *program = p->outputs.code.ptr;
    CHECK(program->ops.len == 3 && program->lits.len == 1 && program->lit_slab.data.len == 4);
    CHECK(!memcmp(bytes_ptr(&program->lit_slab), "a\0b", 4));
    BvCell *lit = program->lits.ptr;
    CHECK(lit->tag == SQLITE_TEXT && lit->slab_id == 1 && lit->off == 0 && lit->len == 3);
    const int32_t cols[] = {63, -1, 63};
    CHECK(mvcc_plan_output(p, cols, 3, LITERAL(""), false, true, false, UINT64_MAX, 0));
    CHECK(!p->outputs.code.len && !p->compiler.program.ops.len);
    bool ok = false;
    SqlStream *plan = mvcc_plan_finish(p, 3, &ok);
    CHECK(ok && plan->plan.ncols == 3);
    mvcc_bv_plan_free(plan);

    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table x(a integer); insert into x values(3),(NULL);",
                       NULL, NULL, NULL) == SQLITE_OK);
    char sql[8192];
    for (int n = 32; n <= 33; ++n) {
        strcpy(sql, "select ");
        for (int i = 1; i < n; ++i) strcat(sql, "1 + (");
        strcat(sql, "a");
        for (int i = 1; i < n; ++i) strcat(sql, ")");
        strcat(sql, " from x");
        CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == n + 2);
        CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == (n == 32 ? 2 : 0));
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 0) == SQLITE_NULL);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    strcpy(sql, "select case a ");
    for (int i = 99; i >= 0; --i)
        snprintf(sql + strlen(sql), sizeof(sql) - strlen(sql), "when %d then %d ", i, i + 10);
    strcat(sql, "end, a in (null");
    for (int i = 299; i >= 0; --i)
        snprintf(sql + strlen(sql), sizeof(sql) - strlen(sql), ",%d", i);
    strcat(sql, "), (a % 2 = 1 and 3 <= a) or 1 = a, case when a > 0 then 2 else 3 end from x");
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_stmt_status(s, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
    CHECK(sqlite3_column_int(s, 0) == 13 && sqlite3_column_int(s, 1) == 1);
    CHECK(sqlite3_column_int(s, 2) == 1 && sqlite3_column_int(s, 3) == 2);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    for (int i = 0; i < 3; ++i) CHECK(sqlite3_column_type(s, i) == SQLITE_NULL);
    CHECK(sqlite3_column_int(s, 3) == 3);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static int by_length(void *ctx, int an, const void *a, int bn, const void *b) {
    CHECK(a && b && an >= 0 && bn >= 0);
    (*(int *)ctx)++;
    return an - bn;
}

static void secondary_ranges(void) {
    enum { EQ = 15, LT = 17, LE, GT, GE };
    SqlRangeInfo info;
    Bytes lo = {0}, hi = {0};
    for (int desc = 0; desc <= 1; ++desc) {
        SqlBounds *s = mvcc_bounds_new();
        uint8_t text[] = {'A', 0, 'B'};
        CHECK(mvcc_bounds_add(s, EQ, false, 0, NOCASE, SQLITE_TEXT, 0, 0, text, 3));
        memset(text, 'x', 3);
        CHECK(mvcc_bounds_add(s, EQ, false, 1, NOCASE, SQLITE_TEXT, 0, 0, LITERAL("a\0b")));
        CHECK(mvcc_bounds_column(s, NOCASE, false));
        CHECK(mvcc_bounds_add(s, LE, true, 2, BINARY, SQLITE_FLOAT, 0, 1.0, LITERAL("")));
        CHECK(mvcc_bounds_add(s, GT, false, 3, BINARY, SQLITE_INTEGER, 1, 0, LITERAL("")));
        CHECK(mvcc_bounds_add(s, LE, false, 4, BINARY, SQLITE_INTEGER, 6, 0, LITERAL("")));
        CHECK(mvcc_bounds_add(s, GE, true, 5, BINARY, SQLITE_INTEGER, 4, 0, LITERAL("")));
        CHECK(!mvcc_bounds_column(s, BINARY, desc));
        CHECK(mvcc_bounds_finish(s, 6, 2, false, 1, true, &lo, &hi, &info));
        CHECK(info.equal == 1 && info.ranged && info.complete && info.covered == 63);
        CHECK(!info.empty && info.last == !desc && info.score == 1500);
        const uint8_t pref[] = {0x20, 'a', 0, 255, 'b', 0, 0};
        CHECK(lo.data.len == (desc ? 17 : 26) && hi.data.len == lo.data.len);
        CHECK(!memcmp(bytes_ptr(&lo), pref, sizeof(pref)) && !memcmp(bytes_ptr(&hi), pref, sizeof(pref)));
        uint8_t key[32];
        uint64_t n;
        CHECK(!mvcc_key_encode_val(SQLITE_INTEGER, desc ? 4 : 1, 0, LITERAL(""),
                                   BINARY, desc, key, sizeof(key), &n));
        CHECK(n == 10 && !memcmp(key, bytes_ptr(&lo) + 7, n));
        CHECK(!mvcc_key_encode_val(SQLITE_INTEGER, desc ? 1 : 4, 0, LITERAL(""),
                                   BINARY, desc, key, sizeof(key), &n));
        CHECK(n == 10 && !memcmp(key, bytes_ptr(&hi) + 7, n));
        for (size_t i = 17; i < lo.data.len; ++i) CHECK(bytes_ptr(&lo)[i] == 255 && bytes_ptr(&hi)[i] == 255);
        s = mvcc_bounds_new();
        CHECK(!mvcc_bounds_column(s, BINARY, desc));
        CHECK(mvcc_bounds_finish(s, 0, 1, true, 0, false, &lo, &hi, &info));
        CHECK(info.last == desc && !info.empty && !info.ranged);
        if (desc) CHECK(!lo.data.len && hi.data.len == 1 && bytes_ptr(&hi)[0] == 0xf9);
        else CHECK(lo.data.len == 1 && bytes_ptr(&lo)[0] == 6 && hi.data.len == 9);
    }
    SqlBounds *s = mvcc_bounds_new();
    CHECK(mvcc_bounds_add(s, GE, false, -1, RTRIM, SQLITE_TEXT, 0, 0, LITERAL("ab ")));
    CHECK(!mvcc_bounds_column(s, RTRIM, false));
    CHECK(mvcc_bounds_finish(s, 1, 1, false, -1, false, &lo, &hi, &info));
    CHECK(info.ranged && !info.complete && !info.covered && !info.empty);
    s = mvcc_bounds_new();
    CHECK(mvcc_bounds_add(s, LT, false, 63, BINARY, SQLITE_INTEGER, 1, 0, LITERAL("")));
    CHECK(!mvcc_bounds_column(s, BINARY, false));
    CHECK(!mvcc_bounds_finish(s, 64, 1, false, 0, false, &lo, &hi, &info));
    s = mvcc_bounds_new();
    for (int i = 0; i < 64; ++i)
        CHECK(mvcc_bounds_add(s, EQ, false, i, BINARY, SQLITE_INTEGER, 1, 0, LITERAL("")));
    CHECK(mvcc_bounds_column(s, BINARY, false));
    CHECK(mvcc_bounds_finish(s, 64, 1, true, -1, false, &lo, &hi, &info));
    CHECK(info.complete && info.covered == UINT64_MAX && !info.ranged && info.score == 10000);
    s = mvcc_bounds_new();
    CHECK(mvcc_bounds_add(s, GE, false, 0, RTRIM, SQLITE_TEXT, 0, 0, LITERAL("ab ")));
    CHECK(mvcc_bounds_add(s, GT, true, 1, RTRIM, SQLITE_TEXT, 0, 0, LITERAL("ab")));
    CHECK(!mvcc_bounds_column(s, RTRIM, true));
    CHECK(mvcc_bounds_finish(s, 2, 1, true, 0, true, &lo, &hi, &info));
    CHECK(info.empty && !lo.data.len && !hi.data.len);
    s = mvcc_bounds_new();
    CHECK(!mvcc_bounds_add(s, LE, false, 0, BINARY, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(mvcc_bounds_finish(s, 1, 1, false, -1, false, &lo, &hi, &info) && info.empty);
    mvcc_buffer_free(&lo);
    mvcc_buffer_free(&hi);
}

static void scan_ranges(void) {
    enum { EQ = 15, NE, LT, LE, GT, GE, BETWEEN = 99 };
    enum { EMPTY, POINT, PK_RANGE, SECONDARY, IN_LIST, DISJUNCTION, FULL };
    enum { EXPR_BIN = 4, EXPR_BETWEEN = 7, EXPR_IN_LIST, EXPR_IN_SUBQ };
    SqlScanKinds kinds = {0};
    mvcc_scan_term(&kinds, EXPR_BIN, NE, false);
    mvcc_scan_term(&kinds, EXPR_BETWEEN, 0, true);
    mvcc_scan_term(&kinds, EXPR_IN_LIST, 0, true);
    CHECK(!kinds.comparison && !kinds.disjunction && !kinds.probes);
    mvcc_scan_term(&kinds, EXPR_BIN, EQ, false);
    mvcc_scan_term(&kinds, EXPR_IN_SUBQ, 0, false);
    CHECK(kinds.comparison && !kinds.disjunction && kinds.probes);
    mvcc_scan_term(&kinds, EXPR_BIN, 66, false); /* OR */
    CHECK(kinds.comparison && kinds.disjunction && kinds.probes);

    bool covered[128] = {[1] = true, [127] = true};
    for (int mode = EMPTY; mode <= FULL; ++mode) {
        covered[1] = covered[127] = true;
        mvcc_scan_coverage(covered, 128, mode, true, 64, 100, true);
        for (int i = 0; i < 128; ++i) {
            bool pk = mode == POINT || mode == PK_RANGE || mode == FULL;
            CHECK(covered[i] == (mode == SECONDARY || (pk && (i == 1 || i == 127))
                                 || (mode == IN_LIST && i == 64) || (mode == DISJUNCTION && i == 100)));
        }
        mvcc_scan_coverage(covered, 128, DISJUNCTION, true, 64, 100, false);
        for (int i = 0; i < 128; ++i) CHECK(!covered[i]);
    }
    PkRange r;
    mvcc_pk_begin(&r, true);
    CHECK(!mvcc_pk_finish(&r, 57) && r.all_covered && !r.empty_range && r.est_rows == 57);
    CHECK(mvcc_scan_mode(&r, false, false, -1, false, -1, false, 0, -1, 0) == FULL);
    CHECK(mvcc_pk_bound(&r, LT, true, INT64_MIN, 0));
    CHECK(mvcc_pk_bound(&r, GT, true, INT64_MAX, 0));
    CHECK(mvcc_pk_finish(&r, 57) && r.lo == INT64_MIN + 1 && r.hi == INT64_MAX - 1);
    CHECK(mvcc_pk_bound(&r, BETWEEN, false, -8, 13));
    CHECK(mvcc_pk_bound(&r, GE, false, -10, 0) && mvcc_pk_bound(&r, LE, false, 7, 0));
    CHECK(mvcc_pk_finish(&r, 57) && r.has_lo && r.lo == -8 && r.has_hi && r.hi == 7);
    CHECK(!mvcc_pk_bound(&r, NE, false, 4, 0) && !r.all_covered);
    r.est_rows = 12;
    CHECK(mvcc_scan_mode(&r, false, false, 7, false, 8, false, 3, 9, 2) == PK_RANGE);
    CHECK(mvcc_scan_mode(&r, false, false, 7, true, 8, false, 3, 9, 2) == SECONDARY);
    CHECK(mvcc_scan_mode(&r, false, false, 7, true, 8, true, 3, 9, 2) == IN_LIST);
    CHECK(mvcc_scan_mode(&r, false, false, 7, true, 8, true, 3, 1, 1) == DISJUNCTION);
    CHECK(mvcc_scan_mode(&r, false, true, 7, false, -1, true, 3, 1, 1) == SECONDARY);
    CHECK(mvcc_scan_mode(&r, false, false, INT64_MAX, false, -1, false, 0, -1, 0) == PK_RANGE);
    CHECK(mvcc_pk_bound(&r, EQ, true, 7, 0));
    CHECK(!mvcc_pk_finish(&r, 57) && r.is_point && r.point_key == 7 && r.est_rows == 1);
    CHECK(mvcc_scan_mode(&r, false, false, 0, true, 0, false, 0, 0, 0) == POINT);
    CHECK(mvcc_pk_bound(&r, EQ, false, 6, 0));
    CHECK(!mvcc_pk_finish(&r, 57) && r.empty_range && r.est_rows == 0);
    CHECK(mvcc_scan_mode(&r, false, false, -1, false, -1, false, 0, -1, 0) == EMPTY);
    mvcc_pk_begin(&r, true);
    CHECK(mvcc_pk_bound(&r, LT, false, INT64_MIN, 0) && r.empty_range);
    mvcc_pk_begin(&r, true);
    CHECK(mvcc_pk_bound(&r, GT, false, INT64_MAX, 0) && r.empty_range);
    mvcc_pk_begin(&r, true);
    CHECK(mvcc_pk_bound(&r, EQ, false, 1, 0) && mvcc_pk_bound(&r, GT, false, 1, 0));
    CHECK(!mvcc_pk_finish(&r, 5) && r.empty_range);
}

static void membership(void) {
    enum { NO_AFF = 5 };
    CHECK(mvcc_compare_affinity(NO_AFF, TEXT_AFF) == TEXT_AFF);
    CHECK(mvcc_compare_affinity(BLOB_AFF, TEXT_AFF) == BLOB_AFF);
    CHECK(mvcc_compare_affinity(TEXT_AFF, INTEGER_AFF) == INTEGER_AFF);
    CHECK(mvcc_compare_affinity(INTEGER_AFF, NUMERIC_AFF) == BLOB_AFF);
    SqlInSet *s = mvcc_in_new(INTEGER_AFF, TEXT_AFF, NOCASE, 1);
    CHECK(mvcc_in_test(s, false, SQLITE_NULL, 0, 0, LITERAL("")) == 0);
    CHECK(mvcc_in_test(s, true, SQLITE_NULL, 0, 0, LITERAL("")) == 1);
    mvcc_in_add(s, SQLITE_TEXT, 0, 0, LITERAL("00012"));
    mvcc_in_add(s, SQLITE_FLOAT, 0, 12.0, LITERAL(""));
    mvcc_in_add(s, SQLITE_TEXT, 0, 0, LITERAL("A\0b"));
    mvcc_in_add(s, SQLITE_TEXT, 0, 0, LITERAL("a\0B"));
    mvcc_in_add(s, SQLITE_FLOAT, 0, -0x1p63, LITERAL(""));
    CHECK(mvcc_in_count(s) == 3);
    CHECK(mvcc_in_test(s, true, SQLITE_INTEGER, 12, 0, LITERAL("")) == 0);
    CHECK(mvcc_in_test(s, false, SQLITE_TEXT, 0, 0, LITERAL("a\0b")) == 1);
    CHECK(mvcc_in_test(s, true, SQLITE_BLOB, 0, 0, LITERAL("A\0b")) == 1);
    mvcc_in_add(s, SQLITE_NULL, 0, 0, LITERAL(""));
    CHECK(mvcc_in_test(s, false, SQLITE_INTEGER, 13, 0, LITERAL("")) == -1);
    CHECK(mvcc_in_test(s, true, SQLITE_INTEGER, 13, 0, LITERAL("")) == -1);
    CHECK(mvcc_in_test(s, false, SQLITE_NULL, 0, 0, LITERAL("")) == -1);
    CHECK(mvcc_in_test(s, false, SQLITE_INTEGER, INT64_MIN, 0, LITERAL("")) == 1);
    SqlProbes *pk = mvcc_probes_new(true, BINARY, false, 1);
    mvcc_probes_import(pk, s, NO_AFF);
    mvcc_probes_add(pk, SQLITE_TEXT, 0, 0, LITERAL("012"));
    mvcc_probes_add(pk, SQLITE_FLOAT, 0, 1.25, LITERAL(""));
    mvcc_probes_add(pk, SQLITE_FLOAT, 0, 0x1p63, LITERAL(""));
    mvcc_probes_add(pk, SQLITE_NULL, 0, 0, LITERAL(""));
    CHECK(mvcc_probes_finish(pk) == 2);
    int64_t id;
    CHECK(mvcc_probe_rowid(pk, 0, &id) && id == INT64_MIN);
    CHECK(mvcc_probe_rowid(pk, 1, &id) && id == 12);
    CHECK(!mvcc_probe_rowid(pk, 2, &id) && id == 12);
    Bytes code = {0};
    CHECK(!mvcc_probe_bounds(pk, 0, &code) && !code.data.len);
    SqlPlan *plan = mvcc_plan_new();
    CHECK(mvcc_plan_table(plan, 0, 0));
    CHECK(mvcc_plan_column(plan, 3, BINARY, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(mvcc_plan_probes(plan, pk, false, 1));
    mvcc_probes_free(pk);
    bool ok = false;
    SqlStream *built = mvcc_plan_finish(plan, 1, &ok);
    CHECK(ok && built->plan.ncols == 1);
    mvcc_bv_plan_free(built);
    mvcc_buffer_free(&code);

    SqlProbes *idx = mvcc_probes_new(false, NOCASE, true, 0);
    mvcc_probes_import(idx, s, NUMERIC_AFF);
    mvcc_in_free(s);
    mvcc_probes_add(idx, SQLITE_TEXT, 0, 0, LITERAL("a\0B"));
    mvcc_probes_add(idx, SQLITE_INTEGER, 12, 0, LITERAL(""));
    CHECK(mvcc_probes_finish(idx) == 3);
    CHECK(!mvcc_probe_rowid(idx, 0, &id));
    Bytes key = {0};
    CHECK(mvcc_probe_bounds(idx, 2, &key) == 7 && key.data.len == 16);
    const uint8_t expected[] = {0xdf, ~'a' & 255, 255, 0, ~'b' & 255, 255, 255};
    CHECK(!memcmp(bytes_ptr(&key), expected, 7));
    for (int i = 7; i < 16; ++i) CHECK(bytes_ptr(&key)[i] == 255);
    CHECK(mvcc_probe_bounds(idx, 0, &key) == 10 && key.data.len == 19);
    CHECK(!mvcc_probe_bounds(idx, 3, &key));
    plan = mvcc_plan_new();
    const SqlIndexColumn col = {.col = 0, .aff = 1, .coll = NOCASE, .desc = true};
    CHECK(mvcc_plan_table(plan, 0, -1));
    CHECK(mvcc_plan_column(plan, 1, NOCASE, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(mvcc_plan_index(plan, 0, false, &col, 1));
    CHECK(mvcc_plan_probes(plan, idx, false, 1));
    mvcc_buffer_free(&key);
    mvcc_probes_free(idx);
    built = mvcc_plan_finish(plan, 1, &ok);
    CHECK(ok && built->plan.ncols == 1);
    mvcc_bv_plan_free(built);

    idx = mvcc_probes_new(false, RTRIM, false, UINT64_MAX);
    for (int j = 255; j >= 0; --j) mvcc_probes_add(idx, SQLITE_INTEGER, j, 0, LITERAL(""));
    CHECK(mvcc_probes_finish(idx) == 256);
    mvcc_probes_add(idx, SQLITE_INTEGER, 256, 0, LITERAL(""));
    plan = mvcc_plan_new();
    CHECK(mvcc_plan_table(plan, 0, -1));
    CHECK(mvcc_plan_column(plan, 1, RTRIM, SQLITE_NULL, 0, 0, LITERAL("")));
    CHECK(mvcc_plan_index(plan, 0, false, &col, 1));
    CHECK(mvcc_probes_finish(idx) == -1 && !mvcc_plan_probes(plan, idx, false, 1));
    mvcc_plan_discard(plan);
    mvcc_probes_free(idx);

    s = mvcc_in_new(NO_AFF, TEXT_AFF, RTRIM, 0);
    mvcc_in_add(s, SQLITE_TEXT, 0, 0, LITERAL("1.25  "));
    CHECK(mvcc_in_test(s, false, SQLITE_FLOAT, 0, 1.25, LITERAL("")) == 1);
    mvcc_in_free(s);
}

static void materialized_keys(void) {
    const uint8_t colls[] = {NOCASE, RTRIM, BINARY};
    SqlRowSet *s = mvcc_rowset_new(colls, 3, 1);
    mvcc_rowset_key(s, SQLITE_TEXT, 0, 0, LITERAL("partial"));
    CHECK(mvcc_rowset_finish(s, true) == -2);
    /* Insert, probe without insertion, then find every key again with
       different but equivalent numeric, case and padding representations. */
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < 2048; ++i) {
            if (pass) {
                mvcc_rowset_key(s, SQLITE_TEXT, 0, 0, LITERAL("Ab\0C"));
                mvcc_rowset_key(s, SQLITE_TEXT, 0, 0, LITERAL("Hi  "));
                mvcc_rowset_key(s, SQLITE_FLOAT, 0, i + (pass == 1 ? 0.25 : 0), LITERAL(""));
            } else {
                mvcc_rowset_key(s, SQLITE_TEXT, 0, 0, LITERAL("aB\0c"));
                mvcc_rowset_key(s, SQLITE_TEXT, 0, 0, LITERAL("Hi"));
                mvcc_rowset_key(s, SQLITE_INTEGER, i, 0, LITERAL(""));
            }
            CHECK(mvcc_rowset_finish(s, pass != 1) == (pass == 2 ? i : -1));
        }
    }
    uint64_t ids[2048];
    int32_t column = 2;
    SqlOrder *order = mvcc_order_new(0, 1);
    mvcc_order_rule(order, true, 0, BINARY);
    CHECK(mvcc_rowset_order(s, order, &column, 1, ids, 2048));
    for (int i = 0; i < 2048; ++i) CHECK(ids[i] == (uint64_t)(2047 - i));
    column = 3;
    order = mvcc_order_new(0, 1);
    mvcc_order_rule(order, true, 0, BINARY);
    CHECK(!mvcc_rowset_order(s, order, &column, 1, ids, 2048));
    mvcc_rowset_free(s);

    int calls = 0;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "bylen", SQLITE_UTF8, &calls, by_length) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table x(s text);"
                          "insert into x values('a'),('bb'),('c'),(''),('dd'),('b');",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select length(s),count(*) from x group by s collate bylen "
                             "order by s collate bylen desc limit 2", -1, &stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 2 &&
          sqlite3_column_int(stmt, 1) == 2);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1 &&
          sqlite3_column_int(stmt, 1) == 3);
    CHECK(sqlite3_step(stmt) == SQLITE_DONE && calls > 0);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}

static void collation_registry(void) {
    SqlCollations r = {0};
    CHECK(mvcc_register_collation(&r, LITERAL("unknown"), false) == -1);
    for (int i = 0; i < 64; ++i) {
        uint8_t name[8];
        int n = snprintf((char *)name, sizeof name, "cmp%d", i);
        CHECK(mvcc_register_collation(&r, name, n, true) == i);
        name[0] = 'C';
        CHECK(mvcc_find_collation(&r, name, n) == i + 3);
    }
    CHECK(mvcc_register_collation(&r, LITERAL("cmp64"), true) == -2);
    CHECK(mvcc_register_collation(&r, LITERAL("cmp63"), false) == 63);
    CHECK(mvcc_find_collation(&r, LITERAL("cmp63")) == 255);
    CHECK(mvcc_register_collation(&r, LITERAL("CMP63"), true) == 63);
    CHECK(mvcc_find_collation(&r, LITERAL("cmp63")) == 66);
    mvcc_collations_clear(&r);
    CHECK(mvcc_find_collation(&r, LITERAL("cmp63")) == 255);
    mvcc_collations_clear(&r);
}

static void declared_collations(void) {
    sqlite3 *a = NULL, *b = NULL;
    int flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI;
    const char *uri = "file:custom?mode=memory&cache=shared";
    CHECK(sqlite3_open_v2(uri, &a, flags, NULL) == SQLITE_OK);
    CHECK(sqlite3_open_v2(uri, &b, flags, NULL) == SQLITE_OK);
    int calls[] = {0, 0}, other = 0;
    CHECK(sqlite3_create_collation(a, "bylen", SQLITE_UTF8, &calls[0], by_length) == SQLITE_OK);
    CHECK(sqlite3_create_collation(b, "other", SQLITE_UTF8, &other, by_length) == SQLITE_OK);
    CHECK(sqlite3_create_collation(b, "BYLEN", SQLITE_UTF8, &calls[1], by_length) == SQLITE_OK);
    CHECK(sqlite3_exec(a, "CREATE TABLE x(s TEXT COLLATE \"ByLen\");"
                           "INSERT INTO x VALUES('a'),('bb'),('c'),(''),('dd'),('b');",
                       NULL, NULL, NULL) == SQLITE_OK);
    for (int i = 0; i < 2; ++i) {
        sqlite3 *db = i ? b : a;
        const char *name = NULL;
        CHECK(sqlite3_table_column_metadata(db, NULL, "x", "s", NULL, &name, NULL, NULL, NULL)
              == SQLITE_OK);
        CHECK(name && !strcmp(name, "ByLen"));
        sqlite3_stmt *stmt = NULL;
        CHECK(sqlite3_prepare_v2(db, "SELECT length(s),count(*) FROM x GROUP BY s "
                                     "ORDER BY s DESC LIMIT 2", -1, &stmt, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 2 &&
              sqlite3_column_int(stmt, 1) == 2);
        CHECK(sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1 &&
              sqlite3_column_int(stmt, 1) == 3);
        CHECK(sqlite3_step(stmt) == SQLITE_DONE && calls[i] > 0 && !other);
        CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    }
    CHECK(sqlite3_create_collation(b, "bylen", SQLITE_UTF8, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(b, "CREATE TABLE y(s COLLATE ByLen)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(b), "no such collation sequence: ByLen"));
    CHECK(sqlite3_exec(b, "ALTER TABLE x ADD COLUMN t COLLATE ByLen", NULL, NULL, NULL)
          == SQLITE_ERROR);
    CHECK(sqlite3_exec(b, "SELECT * FROM x", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_create_collation(b, "bYLen", SQLITE_UTF8, &calls[1], by_length) == SQLITE_OK);
    CHECK(sqlite3_exec(b, "CREATE TABLE y(s COLLATE ByLen);"
                          "ALTER TABLE x ADD COLUMN t COLLATE ByLen", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(b) == SQLITE_OK);
    CHECK(sqlite3_close(a) == SQLITE_OK);
}

static void stable_order(void) {
    /* Hints must never determine the result size. Reject a partial last
       row without publishing any indices, even with a huge size hint. */
    SqlOrder *s = mvcc_order_new(UINT64_MAX, UINT64_MAX);
    mvcc_order_rule(s, false, 0, BINARY);
    mvcc_order_rule(s, true, 2, BINARY);
    mvcc_order_key(s, SQLITE_INTEGER, 1, 0, LITERAL(""));
    uint64_t ids[8] = {99, 98};
    CHECK(!mvcc_order_finish(s, ids, 2) && ids[0] == 99 && ids[1] == 98);

    s = mvcc_order_new(1, 1);
    mvcc_order_rule(s, true, 1, NOCASE);
    mvcc_order_rule(s, false, 2, BINARY);
    uint8_t key[3] = {'a', 0, 'Z'};
    mvcc_order_key(s, SQLITE_TEXT, 0, 0, key, sizeof(key));
    mvcc_order_key(s, SQLITE_INTEGER, INT64_C(9007199254740993), 0, LITERAL(""));
    memset(key, 'x', sizeof(key));
    for (int i = 1; i <= 2; ++i) {
        mvcc_order_key(s, SQLITE_TEXT, 0, 0, LITERAL("A\0z"));
        mvcc_order_key(s, SQLITE_FLOAT, 0, 0x1p53, LITERAL(""));
    }
    mvcc_order_key(s, SQLITE_NULL, 0, 0, LITERAL(""));
    mvcc_order_key(s, SQLITE_NULL, 0, 0, LITERAL(""));
    mvcc_order_key(s, SQLITE_BLOB, 0, 0, LITERAL("A\0z"));
    mvcc_order_key(s, SQLITE_INTEGER, 0, 0, LITERAL(""));
    CHECK(mvcc_order_finish(s, ids, 5));
    const uint64_t expected[] = {3, 4, 1, 2, 0};
    CHECK(!memcmp(ids, expected, sizeof(expected)));

    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int calls = 0;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "bylen", SQLITE_UTF8, &calls, by_length) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table x(id integer primary key,k text);"
                          "insert into x values(1,'b'),(2,null),(3,''),(4,'aa'),(5,'z');",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select id,rank() over(order by k collate bylen) from x "
                                 "order by k collate bylen desc nulls first",
                             -1, &stmt, NULL) == SQLITE_OK);
    const int rows[] = {2, 4, 1, 5, 3}, ranks[] = {1, 5, 3, 3, 2};
    for (int r = 0; r < 5; ++r) {
        CHECK(sqlite3_step(stmt) == SQLITE_ROW);
        CHECK(sqlite3_column_int(stmt, 0) == rows[r] && sqlite3_column_int(stmt, 1) == ranks[r]);
    }
    CHECK(sqlite3_step(stmt) == SQLITE_DONE && calls > 0);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void recursive_queue(void) {
    SqlQueue *q = mvcc_queue_new();
    CHECK(mvcc_queue_len(q) == 0 && mvcc_queue_pop(q) == -1);
    for (int i = 0; i < 129; ++i) CHECK(mvcc_queue_push(q) == i);
    for (int i = 0; i < 64; ++i) CHECK(mvcc_queue_pop(q) == i);
    for (int i = 0; i < 64; ++i) CHECK(mvcc_queue_push(q) == 63 - i);
    CHECK(mvcc_queue_len(q) == 129);
    for (int i = 64; i < 129; ++i) CHECK(mvcc_queue_pop(q) == i);
    for (int i = 63; i >= 0; --i) CHECK(mvcc_queue_pop(q) == i);
    CHECK(mvcc_queue_pop(q) == -1);
    mvcc_queue_free(q);

    q = mvcc_queue_new();
    mvcc_queue_rule(q, false, 2, NOCASE);
    CHECK(mvcc_queue_push(q) == -1 && !mvcc_queue_len(q));
    mvcc_queue_key(q, SQLITE_TEXT, 0, 0, LITERAL("a"));
    CHECK(mvcc_queue_push(q) == 0);
    mvcc_queue_key(q, SQLITE_TEXT, 0, 0, LITERAL("B"));
    CHECK(mvcc_queue_push(q) == 1);
    mvcc_queue_key(q, SQLITE_NULL, 0, 0, LITERAL(""));
    CHECK(mvcc_queue_push(q) == 2 && mvcc_queue_pop(q) == 0);
    mvcc_queue_key(q, SQLITE_TEXT, 0, 0, LITERAL("b"));
    CHECK(mvcc_queue_push(q) == 0);
    CHECK(mvcc_queue_pop(q) == 1 && mvcc_queue_pop(q) == 0 && mvcc_queue_pop(q) == 2);
    mvcc_queue_free(q);

    /* LIMIT leaves queued text keys and payload rows to be dropped. */
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "with recursive x(n,s) as (values(1,'start') union all "
        "select n*2+k,printf('%d',n%3) from x,(select 0 as k union all select 1) "
        "where n<50 order by 2 desc limit 8 offset 1) select n from x",
        -1, &stmt, NULL) == SQLITE_OK);
    const int expected[] = {2,4,5,10,11,22,23,46};
    for (int i = 0; i < 8; ++i) {
        CHECK(sqlite3_step(stmt) == SQLITE_ROW);
        CHECK(sqlite3_column_int(stmt, 0) == expected[i]);
    }
    CHECK(sqlite3_step(stmt) == SQLITE_DONE);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}

static void window_frames(void) {
    SqlWindowRow sorted[5] = {0};
    SqlOrder *s = mvcc_order_new(5, 2);
    mvcc_order_rule(s, false, 0, NOCASE);
    mvcc_order_rule(s, true, 0, BINARY);
    const uint8_t groups[] = {'b', 'A', 'B', 'a', 'A'};
    const int values[] = {2, 3, 2, 5, 3};
    for (int i = 0; i < 5; ++i) {
        mvcc_order_key(s, SQLITE_TEXT, 0, 0, &groups[i], 1);
        mvcc_order_key(s, SQLITE_INTEGER, values[i], 0, LITERAL(""));
    }
    CHECK(mvcc_window_order(s, true, 1, sorted, 5));
    const int source[] = {3, 1, 4, 0, 2};
    for (int i = 0; i < 5; ++i) {
        CHECK(sorted[i].orig_r == (uint64_t)source[i]);
        CHECK(sorted[i].part_end == (i < 3 ? 3u : 5u));
        CHECK(sorted[i].peer == (i == 2 || i == 4));
        if (!sorted[i].peer) CHECK(sorted[i].numeric && sorted[i].real == values[source[i]]);
    }
    CHECK(mvcc_window_order(mvcc_order_new(5, 0), true, 0, sorted, 5));
    for (int i = 0; i < 5; ++i)
        CHECK(sorted[i].orig_r == (uint64_t)i && sorted[i].part_end == 5 && sorted[i].peer == (i > 0));
    CHECK(!mvcc_window_order(mvcc_order_new(5, 2), false, 1, sorted, 5));
    s = mvcc_order_new(1, 0);
    mvcc_order_key(s, SQLITE_INTEGER, 1, 0, LITERAL(""));
    sorted[0].orig_r = 77;
    CHECK(!mvcc_window_order(s, true, 0, sorted, 1) && sorted[0].orig_r == 77);

    enum { ROWS = 1, RANGE, GROUPS };
    enum { PRECEDING = 1, CURRENT, FOLLOWING };
    enum { W_NULL, W_INTEGER, W_REAL, W_VALUE, W_DEFAULT, W_AGGREGATE };
    SqlWindowSpec w = {.func = mvcc_window_id(LITERAL("count"), true),
        .order = 1, .mode = RANGE, .desc = true, .start = PRECEDING, .end = FOLLOWING,
        .start_value = 2.5, .end_value = 0.5};
    SqlWindowRow rows[] = {
        {0}, {.numeric = true, .real = 7.0}, {.numeric = true, .real = 5.0},
        {.peer = true}, {.numeric = true, .real = 4.5}, {.numeric = true, .real = -2.0}
    };
    mvcc_window(&w, rows, 6);
    CHECK(rows[0].lo == 0 && rows[0].hi == 1);
    CHECK(rows[1].lo == 1 && rows[1].hi == 2);
    for (int i = 2; i <= 4; ++i)
        CHECK(rows[i].action == W_AGGREGATE && rows[i].lo == 1 && rows[i].hi == 5);
    CHECK(rows[5].lo == 5 && rows[5].hi == 6);
    w.mode = GROUPS;
    w.start_rows = 1;
    w.end = CURRENT;
    mvcc_window(&w, rows, 6);
    CHECK(rows[3].lo == 1 && rows[3].hi == 4 && rows[4].lo == 2 && rows[4].hi == 5);
    w.mode = ROWS;
    w.start_rows = INT64_MAX;
    w.end = PRECEDING;
    w.end_rows = 2;
    mvcc_window(&w, rows, 6);
    CHECK(rows[1].lo == rows[1].hi && rows[5].lo == 0 && rows[5].hi == 4);
    w.argc = 2;
    w.func = mvcc_window_id(LITERAL("nth_value"), false);
    rows[5].integer = 4;
    mvcc_window(&w, rows, 6);
    CHECK(rows[5].action == W_VALUE && rows[5].integer == 3);
    w.func = mvcc_window_id(LITERAL("lead"), false);
    w.argc = 3;
    rows[5].integer = INT64_MAX;
    mvcc_window(&w, rows, 6);
    CHECK(rows[5].action == W_DEFAULT);
    w.func = mvcc_window_id(LITERAL("NTILE"), false);
    w.argc = 1;
    for (int i = 0; i < 6; ++i) rows[i].integer = 4;
    mvcc_window(&w, rows, 6);
    const int buckets[] = {1, 1, 2, 2, 3, 4};
    for (int i = 0; i < 6; ++i)
        CHECK(rows[i].action == W_INTEGER && rows[i].integer == buckets[i]);
    w.func = mvcc_window_id(LITERAL("DENSE_rank"), false);
    mvcc_window(&w, rows, 6);
    CHECK(rows[3].integer == 3 && rows[4].integer == 4);
    w.func = mvcc_window_id(LITERAL("percent_rank"), false);
    mvcc_window(&w, rows, 6);
    CHECK(rows[3].action == W_REAL && rows[3].real == 0.4 && rows[5].real == 1.0);
    mvcc_window(&w, rows, 0);
}

static void add_column_boundary(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(a TEXT DEFAULT '(', UNIQUE(a)) /* ) */;"
                           "INSERT INTO t VALUES('x'); ALTER TABLE t ADD b INT DEFAULT 5 -- )\n;"
                           "ALTER TABLE t ADD c AS (a||b) VIRTUAL",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT * FROM t", -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_count(st) == 3);
    CHECK(sqlite3_column_int(st, 1) == 5 && !strcmp((const char *)sqlite3_column_text(st, 2), "x5"));
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "ALTER TABLE t ADD d, e", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "ALTER TABLE t ADD d INT", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "INSERT INTO t(a) VALUES('x')", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void rename_ddl(void) {
    enum { CREATE_NAME, ON_NAME, TABLE_COLUMN, INDEX_COLUMN, PARENT_COLUMN,
           PARENT_TABLE, TRIGGER_COLUMN };
#define EDIT(sql, mode, same, table, old, name, changed, expected) do { \
    Bytes result = {0}; \
    CHECK(mvcc_sql_rename(LITERAL(sql), mode, same, LITERAL(table), LITERAL(old), \
                          LITERAL(name), &result) == (changed)); \
    CHECK(result.data.len == sizeof(expected) && !memcmp(bytes_ptr(&result), expected, sizeof(expected))); \
    mvcc_buffer_free(&result); \
} while (0)
    EDIT("create table if not exists main.[old] (old integer)", CREATE_NAME, false,
         "", "", "a\"b", true, "create table if not exists main.\"a\"\"b\" (old integer)");
    EDIT("create index i on main.old(old)", ON_NAME, false, "", "", "new t", true,
         "create index i on main.\"new t\"(old)");
    EDIT("create table t([x] x default 'x', x2 check(x(X) > 0), /* x */ unique(x collate x))",
         TABLE_COLUMN, true, "t", "x", "select", true,
         "create table t(\"select\" x default 'x', x2 check(x(\"select\") > 0), /* x */ unique(\"select\" collate x))");
    EDIT("create table t(\"a\"\"b\" int, g as (cast(\"a\"\"b\" as int)))", TABLE_COLUMN,
         true, "t", "a\"b", "v", true, "create table t(v int, g as (cast(v as int)))");
    EDIT("create index x on t(x desc, y) where x != 'x'", INDEX_COLUMN, true, "t", "x",
         "z", true, "create index x on t(z desc, y) where z != 'x'");
    EDIT("create table u(x references T(x), y references u(x))", PARENT_COLUMN, false,
         "t", "x", "key2", true, "create table u(x references T(key2), y references u(x))");
    EDIT("create table u(x references other(x))", PARENT_TABLE, false, "t", "", "u", false,
         "create table u(x references other(x))");
    EDIT("create trigger g after update of x on t when old.x!=new.x begin "
         "insert into u(x) values(new.x); update t set x=old.x; end", TRIGGER_COLUMN,
         true, "t", "x", "v", true,
         "create trigger g after update of v on t when old.v!=new.v begin "
         "insert into u(x) values(new.v); update t set v=old.v; end");
    EDIT("create trigger g after update of x on u begin update t set x=old.x; end",
         TRIGGER_COLUMN, false, "t", "x", "v", true,
         "create trigger g after update of x on u begin update t set v=old.x; end");
#undef EDIT
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table e(id integer primary key, x text); create index ix on e(x);"
        "create table log(msg text);"
        "create trigger t after update of x on e when new.x != old.x begin "
        "insert into log(msg) values (new.x); end;"
        "insert into e values (1,'old'); alter table e rename column x to \"select\";"
        "alter table e rename to \"new table\"; update \"new table\" set \"select\" = 'changed';",
        NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select msg from log", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(!strcmp((const char *)sqlite3_column_text(s, 0), "changed"));
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static SqlTable *parse_table(const char *sql) {
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView v = {0};
    bedrock_sql_parse_table_schema(arena, (const uint8_t *)sql, strlen(sql), &v);
    CHECK(!v.err);
    SqlTable *t = mvcc_table_schema(arena, (const uint8_t *)sql, strlen(sql));
    bedrock_sql_arena_free(arena);
    return t;
}

static void reopen_snapshot(void) {
    DbEngine *eng = mvcc_engine_new();
    SqlDefinitions *triggers = mvcc_definitions_new(), *views = mvcc_definitions_new();
    const char *ddl = "CREATE TABLE __mvcc_view_user(k TEXT UNIQUE)";
    int tid = mvcc_engine_create_table(eng, LITERAL("__mvcc_view_user"),
                                       (const uint8_t *)ddl, strlen(ddl));
    CHECK(tid >= 0);
    CHECK(mvcc_engine_create_table(eng, LITERAL("__mvcc_view_v"),
                                   LITERAL("CREATE VIEW v AS SELECT 1")) >= 0);
    int auto_id = mvcc_engine_create_index(eng, tid, LITERAL("sqlite_autoindex___mvcc_view_user_1"));
    CHECK(auto_id >= 0);
    int iid = mvcc_engine_create_index_with_sql(eng, tid, LITERAL("ix"),
                                                LITERAL("CREATE INDEX ix ON __mvcc_view_user(k)"));
    CHECK(iid >= 0);
    SqlReopen *r = mvcc_reopen(eng);
    /* Reuse physical slots while the catalog reader is still open. */
    CHECK(mvcc_engine_drop_table(eng, LITERAL("__mvcc_view_user")) == 1);
    CHECK(mvcc_engine_create_table(eng, LITERAL("z"), LITERAL("CREATE TABLE z(v)")) >= 0);
    Bytes sql = {0};
    CHECK(mvcc_reopen_table(r, triggers, views, &sql) == tid);
    CHECK(!strcmp((const char *)bytes_ptr(&sql), ddl));
    SqlTable *t = parse_table((const char *)bytes_ptr(&sql));
    mvcc_buffer_free(&sql);
    SqlIndexes *indexes = mvcc_schema_indexes_new();
    mvcc_reopen_autos(r, eng, tid, t, indexes);
    CHECK(mvcc_schema_index_count(indexes) == 1);
    CHECK(mvcc_schema_index_at(indexes, 0)->engine_idx_id == auto_id);
    mvcc_schema_indexes_free(indexes);
    mvcc_table_schema_free(t);
    CHECK(mvcc_reopen_table(r, triggers, views, &sql) == -1);
    CHECK(mvcc_definition_find(views, LITERAL("v")) == 0);
    CHECK(mvcc_definitions_count(triggers) == 0);
    int parent = -1;
    SqlIndex *ix = mvcc_reopen_index(r, &parent);
    CHECK(parent == tid && ix->engine_idx_id == iid);
    CHECK(!strcmp((const char *)bytes_ptr(&ix->name), "ix"));
    mvcc_schema_index_free(ix);
    ix = mvcc_reopen_index(r, &parent);
    CHECK(ix->engine_idx_id == -1);
    mvcc_schema_index_free(ix);
    mvcc_reopen_free(r);
    mvcc_definitions_free(views);
    mvcc_definitions_free(triggers);
    mvcc_engine_free(eng);
}

static void table_index_snapshot(void) {
    SqlTable *t = parse_table("CREATE TABLE t(k INT)");
    SqlIndexes *all = mvcc_schema_indexes_new();
    for (int i = 0; i < 150; ++i) {
        uint8_t sql[80], err[40];
        int n = snprintf((char *)sql, sizeof sql, "CREATE INDEX ix%d ON %s(k)", i, i % 2 ? "T" : "u");
        SqlIndex *x = mvcc_schema_index_parse(sql, n, err, sizeof err);
        x->engine_idx_id = i;
        mvcc_schema_index_put(all, x);
    }
    SqlIndexes *subset = mvcc_table_indexes(all, t);
    mvcc_table_schema_free(t);
    mvcc_schema_indexes_free(all);
    CHECK(mvcc_schema_index_count(subset) == 75);
    for (int i = 0; i < 75; ++i)
        CHECK(mvcc_schema_index_at(subset, i)->engine_idx_id == 2 * i + 1);
    mvcc_schema_indexes_free(subset);
}

static void index_schema(void) {
    SqlTable *t = parse_table("CREATE TABLE t(a TEXT COLLATE NOCASE PRIMARY KEY, b INT UNIQUE,"
                              " UNIQUE(a), UNIQUE(a COLLATE BINARY), UNIQUE(a,b))");
    uint8_t err[5] = {0};
    SqlIndex *x = mvcc_schema_index_parse(LITERAL("create index ix on t(missing)"), err, sizeof err);
    CHECK(mvcc_schema_index_bind(x, t, err, sizeof err) == 1 && !strcmp((char *)err, "miss"));
    mvcc_schema_index_free(x);
    uint8_t sql[] = "CREATE UNIQUE INDEX iX ON T(a DESC, b COLLATE RTRIM)";
    x = mvcc_schema_index_parse(sql, sizeof sql - 1, err, sizeof err);
    memset(sql, 0xff, sizeof sql);
    CHECK(!mvcc_schema_index_bind(x, t, err, sizeof err));
    CHECK(x->ncols == 2 && x->is_unique && !x->is_autoindex);
    CHECK(x->colls[0] == NOCASE && x->desc[0] && !x->has_explicit_coll[0]);
    CHECK(x->colls[1] == RTRIM && !x->desc[1] && x->has_explicit_coll[1]);
    SqlIndexes *a = mvcc_schema_indexes_new(), *b = mvcc_schema_indexes_new();
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, LITERAL("t"), LITERAL(""));
    CHECK(tid >= 0);
    mvcc_autoindexes(a, t, eng, tid);
    uint8_t msg[20];
    for (size_t cap = 0; cap < sizeof msg; ++cap) {
        memset(msg, 0xff, sizeof msg);
        mvcc_unique_columns(x, t, msg, cap);
        CHECK(msg[cap] == 0xff);
        if (cap) {
            size_t n = cap < sizeof "t.a, t.b" ? cap - 1 : strlen("t.a, t.b");
            CHECK(!memcmp(msg, "t.a, t.b", n) && msg[n] == 0);
        }
    }
    CHECK(mvcc_schema_has_index(a, t, LITERAL("SQLITE_AUTOINDEX_T_1")));
    CHECK(!mvcc_schema_has_index(a, t, LITERAL("IX")));
    mvcc_table_schema_free(t);
    CHECK(mvcc_schema_index_count(a) == 4);
    mvcc_schema_index_put(a, x);
    CHECK(mvcc_schema_index_find(a, LITERAL("Ix")) == 4);
    CHECK(mvcc_schema_index_at(a, -1) == NULL && mvcc_schema_index_at(a, 5) == NULL);
    mvcc_schema_indexes_copy(b, a);
    CHECK(mvcc_schema_index_at(b, 0) == mvcc_schema_index_at(a, 0));
    t = parse_table("CREATE TABLE t(z TEXT COLLATE NOCASE PRIMARY KEY,b INT UNIQUE,"
                    " UNIQUE(z), UNIQUE(z COLLATE BINARY), UNIQUE(z,b))");
    mvcc_schema_index_rename(b, t, 0);
    mvcc_table_schema_free(t);
    const SqlIndex *old = mvcc_schema_index_at(a, 0), *updated = mvcc_schema_index_at(b, 0);
    CHECK(old != updated && old->is_pk_autoindex && updated->is_pk_autoindex);
    CHECK(old->engine_idx_id == updated->engine_idx_id);
    CHECK(!strcmp((const char *)bytes_ptr((Bytes *)old->cols.ptr), "a"));
    CHECK(!strcmp((const char *)bytes_ptr((Bytes *)updated->cols.ptr), "z"));
    CHECK(mvcc_schema_index_at(a, 1) == mvcc_schema_index_at(b, 1));
    CHECK(mvcc_schema_index_drop(b, LITERAL("ix"), false) == 1);
    CHECK(mvcc_schema_index_drop(b, LITERAL("T"), true) == 4);
    mvcc_schema_indexes_free(b);
    CHECK(mvcc_schema_index_count(a) == 5);
    mvcc_schema_indexes_free(a);
    mvcc_engine_free(eng);
}

static void long_autoindexes(void) {
    char name[283], sql[512], action[512];
    memset(name, 't', sizeof name - 1);
    name[sizeof name - 1] = 0;
    snprintf(sql, sizeof sql, "create table %s(a text primary key, b text unique)", name);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_stmt *list;
    snprintf(action, sizeof action, "pragma index_list(%s)", name);
    CHECK(sqlite3_prepare_v2(db, action, -1, &list, NULL) == SQLITE_OK);
    int pk = 0, uq = 0;
    while (sqlite3_step(list) == SQLITE_ROW) {
        const char *origin = (const char *)sqlite3_column_text(list, 3);
        pk += !strcmp(origin, "pk");
        uq += !strcmp(origin, "u");
    }
    CHECK(pk == 1 && uq == 1);
    CHECK(sqlite3_finalize(list) == SQLITE_OK);
    snprintf(action, sizeof action, "insert into %s values ('A','B')", name);
    CHECK(sqlite3_exec(db, action, NULL, NULL, NULL) == SQLITE_OK);
    snprintf(action, sizeof action, "insert into %s values ('C','B')", name);
    CHECK(sqlite3_exec(db, action, NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    snprintf(action, sizeof action, "alter table %s rename column a to c", name);
    CHECK(sqlite3_exec(db, action, NULL, NULL, NULL) == SQLITE_OK);
    snprintf(action, sizeof action, "insert into %s values ('A','D')", name);
    CHECK(sqlite3_exec(db, action, NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(sqlite3_extended_errcode(db) == SQLITE_CONSTRAINT_PRIMARYKEY);
    CHECK(sqlite3_close(db) == SQLITE_OK);

    /* Construct both on-disk variants of the former 255-byte name. */
    SqlTable *t = parse_table(sql);
    char slot[512];
    snprintf(slot, sizeof slot, "sqlite_autoindex_%s_1", name);
    for (int col = 0; col < 2; ++col) {
        DbEngine *eng = mvcc_engine_new();
        int tid = mvcc_engine_create_table(eng, (uint8_t *)name, strlen(name), (uint8_t *)sql, strlen(sql));
        int iid = mvcc_engine_create_index(eng, tid, (uint8_t *)slot, 255);
        CHECK(tid >= 0 && iid >= 0);
        TxState *tx = mvcc_tx_begin(eng, 0);
        const uint8_t row[] = {3, 15, 15, 'A', 'B'};
        CHECK(!mvcc_tx_put(tx, tid, 1, row, sizeof row));
        int tag = SQLITE_TEXT;
        int64_t i = 0;
        double real = 0;
        uint8_t zero = 0, key[64];
        uint64_t off = col, len = 1, size, ver;
        CHECK(!mvcc_key_encode_cols(&tag, &i, &real, LITERAL("AB"), &off, &len, &zero, &zero,
                                    1, 1, 1, key, sizeof key, &size));
        CHECK(!mvcc_tx_idx_put(tx, iid, key, size, 1));
        CHECK(!mvcc_tx_commit(eng, tx, &ver));
        mvcc_tx_free(tx);
        SqlIndexes *a = mvcc_schema_indexes_new();
        mvcc_autoindexes_reopen(a, t, eng, tid);
        CHECK(mvcc_schema_index_count(a) == 1);
        CHECK(mvcc_schema_index_at(a, 0)->col_idxs[0] == col);
        mvcc_schema_indexes_free(a);
        mvcc_engine_free(eng);
    }
    mvcc_table_schema_free(t);
}

static void table_schema(void) {
    uint8_t sql[] =
        "CREATE TABLE \"A\"\"B\"(id integer primary key, a numeric default '35e+6',"
        "b text default 123, c blob default X'610062', d text default '',"
        "e as (a+1), check(a>0), foreign key(a,b) references Parent(X,Y) "
        "on delete cascade deferrable initially deferred)";
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView view = {0};
    bedrock_sql_parse_table_schema(arena, sql, sizeof sql - 1, &view);
    CHECK(!view.err);
    SqlTable *t = mvcc_table_schema(arena, sql, sizeof sql - 1);
    bedrock_sql_arena_free(arena);
    memset(sql, 0xff, sizeof sql);
    CHECK(!strcmp((char *)bytes_ptr(&t->name), "A\"B"));
    CHECK(!strcmp((char *)bytes_ptr(&t->lower_name), "a\"b"));
    CHECK(t->cols.len == 6 && mvcc_table_column(t, LITERAL("D")) == 4);
    CHECK(mvcc_table_column(t, LITERAL("absent")) == -1);
    SqlField *cols = t->cols.ptr;
    CHECK(cols[0].is_int_pk && t->layout.int_pk_col == 0);
    CHECK(cols[1].default_val.tag == SQLITE_INTEGER && cols[1].default_val.i == 35000000);
    CHECK(cols[2].default_val.tag == SQLITE_TEXT && cols[2].default_val.data.len == 3 &&
          !strcmp((char *)cols[2].default_val.data.ptr, "123"));
    CHECK(cols[3].default_val.tag == SQLITE_BLOB && cols[3].default_val.data.len == 3 &&
          !memcmp(cols[3].default_val.data.ptr, "a\0b", 4));
    CHECK(cols[4].default_val.tag == SQLITE_TEXT && cols[4].default_val.data.len == 0 &&
          !strcmp((char *)cols[4].default_val.data.ptr, ""));
    CHECK(!cols[2].default_expr.ptr && cols[5].gen_expr.ptr);
    CHECK(t->layout.n_gen_cols == 1 && t->layout.gen_order[0] == 5);
    CHECK(t->checks.len == 1);
    SqlCheck *checks = t->checks.ptr;
    SqlExpr *expr = checks[0].expr.ptr;
    CHECK(expr && !strcmp((char *)expr->raw_sql.ptr, "a>0"));
    CHECK(expr->a.ptr && expr->b.ptr && ((SqlExpr *)expr->b.ptr)->lit.i == 0);
    CHECK(t->fks.len == 1);
    SqlForeignKey *fk = t->fks.ptr;
    CHECK(fk->deferrable && fk->initially_deferred && fk->n_cols == 2);
    CHECK(!strcmp((char *)bytes_ptr(&fk->parent_lower), "parent"));
    CHECK(fk->child_cols[0] == 1 && fk->child_cols[1] == 2 && fk->parent_cols.len == 2);
    CHECK(!strcmp((char *)bytes_ptr(&((Bytes *)fk->parent_cols.ptr)[1]), "Y"));
    BvTableMeta *meta = mvcc_write_table_new(17, 0);
    CHECK(mvcc_write_bind_table(meta, t));
    SqlWriteTargets targets = {0};
    int32_t ids[] = {2, 3, 5};
    CHECK(mvcc_bind_targets(&targets, t, ids, 0, true) == 0);
    CHECK(targets.width == 6 && targets.count == 5 && targets.generated == 32);
    CHECK(mvcc_bind_targets(&targets, t, ids, 3, false) == 2 && targets.count == 2);
    CHECK(mvcc_bind_targets(&targets, t, ids, 2, false) == 0 && targets.mask == 12);
    CString names[] = {{(uint8_t *) "C"}, {(uint8_t *) "b"}, {(uint8_t *) "E"}, {NULL}};
    int32_t rejected;
    CHECK(mvcc_bind_names(&targets, t, names, 0, true, &rejected) == 0 && targets.count == 5);
    CHECK(mvcc_bind_names(&targets, t, names, 2, false, &rejected) == 0);
    CHECK(targets.mask == 12 && targets.cols[0] == 3 && targets.cols[1] == 2 && rejected == -1);
    CHECK(mvcc_bind_names(&targets, t, names, 3, true, &rejected) == 2);
    CHECK(targets.count == 2 && rejected == 5);
    CHECK(mvcc_bind_names(&targets, t, names + 3, 1, false, &rejected) == 1);
    CHECK(!targets.count && rejected == -1);

    SqlWriteConflicts *hits = mvcc_conflicts_new();
    SqlUpsert clauses[] = {{.target_cols={names+3, 1}}, {.target_cols={names, 2}}, {.target_cols={NULL, 0}}};
    CHECK(mvcc_conflict_index(hits, 10, ids, 1));
    CHECK(mvcc_conflict_index(hits, 20, ids, 2));
    CHECK(mvcc_conflict_index(hits, 30, ids, 2));
    uint64_t which = 0, cursor = 0;
    int64_t id;
    CHECK(mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 1 && id == 20);
    CHECK(mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 1 && id == 30);
    CHECK(mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 2 && id == 10);
    CHECK(mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 2 && id == 20);
    CHECK(mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 2 && id == 30);
    CHECK(!mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id) && which == 3);
    CHECK(!mvcc_upsert_next(hits, t, clauses, 3, &which, &cursor, &id));
    mvcc_conflicts_free(hits);
    mvcc_table_schema_free(t);
    CHECK(meta->has_defaults && meta->ncols == 6 && meta->def_cells.len == 6);
    BvCell *d = meta->def_cells.ptr;
    CHECK(d[0].tag == SQLITE_NULL && d[1].ival == 35000000);
    CHECK(d[3].tag == SQLITE_BLOB && d[3].len == 3 &&
          !memcmp(bytes_ptr(&meta->def_slab) + d[3].off, "a\0b", 3));
    CHECK(d[4].tag == SQLITE_TEXT && !d[4].len && d[5].tag == SQLITE_NULL);
    mvcc_write_table_free(meta);
}

static void catalog_definitions(void) {
    SqlDefinitions *source = mvcc_definitions_new(), *copy = mvcc_definitions_new();
    uint8_t err[16] = {0};
    uint8_t input[] = "CREATE TEMP VIEW IF NOT EXISTS \"Q\"\"v\"(a,b) AS SELECT 1,2";
    SqlDefinition *view = mvcc_parse_definition(input, sizeof input - 1, true, err, sizeof err);
    memset(input, 'x', sizeof input);
    CHECK(view && view->name.data.len && !strcmp((char *)bytes_ptr(&view->name), "Q\"v"));
    CHECK(!strcmp((char *)bytes_ptr(&view->sql), "CREATE VIEW \"Q\"\"v\"(a,b) AS SELECT 1,2"));
    CHECK(view->slot.data.len == 15 && !memcmp(bytes_ptr(&view->slot), "__mvcc_view_q\"v", 15));
    CHECK(view->columns.len == 2 && !strcmp((char *)bytes_ptr(&((Bytes *)view->columns.ptr)[1]), "b"));
    mvcc_definition_put(source, view);
    mvcc_definitions_copy(copy, source);
    const SqlDefinition *old = mvcc_definition_at(copy, 0);
    CHECK(old && mvcc_definition_find(source, LITERAL("q\"V")) == 0);
    CHECK(!mvcc_definition_at(copy, -1) && !mvcc_definition_at(copy, 1));
    view = mvcc_parse_definition(LITERAL("CREATE VIEW \"q\"\"V\" AS SELECT 3"), true, NULL, 0);
    mvcc_definition_put(source, view);
    CHECK(mvcc_definitions_count(source) == 1);
    CHECK(!strcmp((char *)bytes_ptr(&mvcc_definition_at(source, 0)->body_sql), "SELECT 3"));
    CHECK(mvcc_definition_drop(source, LITERAL("Q\"V"), false) == 1);
    CHECK(mvcc_definition_drop(source, LITERAL("Q\"V"), false) == 0);
    CHECK(!strcmp((char *)bytes_ptr(&old->body_sql), "SELECT 1,2"));

    for (int i = 0; i < 27; ++i) {
        char sql[150];
        int n = snprintf(sql, sizeof sql,
                         "CREATE TRIGGER Tr_%d AFTER UPDATE OF a,b ON T%d "
                         "WHEN new.b > 1 BEGIN SELECT 1; END", i, i % 3);
        SqlDefinition *tr = mvcc_parse_definition((uint8_t *)sql, n, false, err, sizeof err);
        CHECK(tr->name.data.len && tr->columns.len == 2 && tr->when_sql.data.len);
        mvcc_definition_put(source, tr);
    }
    mvcc_definitions_copy(copy, source);
    CHECK(mvcc_definition_drop(source, LITERAL("t1"), true) == 9);
    CHECK(mvcc_definitions_count(source) == 18);
    CHECK(mvcc_definition_find(source, LITERAL("tr_2")) == 1);
    CHECK(mvcc_definition_find(source, LITERAL("Tr_25")) == -1);
    mvcc_definitions_free(source);
    CHECK(mvcc_definition_find(copy, LITERAL("Tr_25")) == 25);
    mvcc_definitions_free(copy);

    memset(err, 0xff, sizeof err);
    SqlDefinition *bad = mvcc_parse_definition(LITERAL("CREATE VIEW"), true, err, 2);
    CHECK(!bad->name.data.len && err[0] && !err[1] && err[2] == 0xff);
    mvcc_definition_free(bad);
}

static void trigger_sequence(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *rows = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, x, y);"
                           "CREATE TABLE trace(n INTEGER); INSERT INTO t VALUES(1,1,1);",
                       NULL, NULL, NULL) == SQLITE_OK);
    /* The column mask is 64 bits wide, but the number of matching trigger
       definitions is independent of the column count. */
    for (int i = 0; i < 73; ++i) {
        char sql[200];
        snprintf(sql, sizeof sql, "CREATE TRIGGER r%d AFTER UPDATE OF absent,X ON T"
                 " WHEN new.x <> old.x BEGIN INSERT INTO trace VALUES(%d); END", i, i);
        CHECK(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
    }
    CHECK(sqlite3_exec(db, "UPDATE t SET y=0; UPDATE t SET x=1; UPDATE t SET x=42;",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT n FROM trace ORDER BY rowid", -1, &rows, NULL) == SQLITE_OK);
    for (int i = 72; i >= 0; --i)
        CHECK(sqlite3_step(rows) == SQLITE_ROW && sqlite3_column_int(rows, 0) == i);
    CHECK(sqlite3_step(rows) == SQLITE_DONE);
    CHECK(sqlite3_finalize(rows) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void view_sources(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "ATTACH ':memory:' AS aux; CREATE TABLE aux.t(x);",
                       NULL, NULL, NULL) == SQLITE_OK);
    const struct { const char *body, *forbidden; } cases[] = {
        {"SELECT * FROM aux.t", "aux"},
        {"SELECT * FROM aUx.t", "aUx"},
        {"SELECT * FROM sqlite_temp_schema", "temp"},
        {"WITH x AS (SELECT 1 FROM aux.t) SELECT * FROM x", "aux"},
        {"SELECT * FROM (SELECT * FROM sqlite_temp_master)", "temp"},
        {"SELECT 1 WHERE EXISTS(SELECT * FROM \"a\"\"b\".t)", "a\"b"},
        {"SELECT 1 FROM main.t JOIN t ON 1 IN (SELECT * FROM aux.t)", "aux"},
        {"SELECT CASE WHEN 1 THEN (SELECT 1 FROM aux.t) ELSE 2 END", "aux"},
        {"SELECT 1 UNION ALL SELECT 2 FROM aux.t", "aux"},
        {"SELECT 1 ORDER BY (SELECT 2 FROM aux.t)", "aux"},
        {"VALUES (1), ((SELECT 2 FROM aux.t))", "aux"},
        {"SELECT count(*) OVER (ORDER BY (SELECT 2 FROM aux.t))", "aux"},
        {"SELECT * FROM MaIn.t", NULL},
        {"SELECT 'aux.t', (SELECT 1)", NULL},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        char sql[512], expected[256];
        snprintf(sql, sizeof sql, "CREATE VIEW v AS %s", cases[i].body);
        int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
        if (cases[i].forbidden) {
            snprintf(expected, sizeof expected, "view v cannot reference objects in database %s",
                     cases[i].forbidden);
            CHECK(rc == SQLITE_ERROR);
            CHECK(strcmp(sqlite3_errmsg(db), expected) == 0);
        } else {
            CHECK(rc == SQLITE_OK);
            CHECK(sqlite3_exec(db, "DROP VIEW v", NULL, NULL, NULL) == SQLITE_OK);
        }
    }
    CHECK(sqlite3_exec(db, "CREATE VIEW aux.va AS SELECT * FROM AuX.t;"
                       "CREATE TEMP VIEW vt AS SELECT * FROM aux.t",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void rowid_scopes(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "CREATE TABLE k(id TEXT PRIMARY KEY, v) WITHOUT ROWID;"
        "CREATE TABLE s(id TEXT PRIMARY KEY, rowid INT) WITHOUT ROWID;"
        "CREATE TABLE r(id INT);"
        "ATTACH ':memory:' AS aux; CREATE TABLE aux.r(id TEXT PRIMARY KEY) WITHOUT ROWID;",
        NULL, NULL, NULL) == SQLITE_OK);
    const struct { const char *sql, *missing; } cases[] = {
        {"SELECT oid FROM k", "oid"},
        {"SELECT k._ROWID_ FROM k", "k._ROWID_"},
        {"SELECT \"a\"\"b\".ROWID FROM k AS \"a\"\"b\"", "a\"b.ROWID"},
        {"SELECT coalesce(1,CASE WHEN 1 THEN oid ELSE 2 END) FROM k", "oid"},
        {"SELECT 1 FROM k t WHERE EXISTS(SELECT 1 FROM r WHERE t.oid=r.id)", "t.oid"},
        {"SELECT count(*) OVER(PARTITION BY _rowid_ ORDER BY id) FROM k", "_rowid_"},
        {"SELECT id FROM k UNION ALL SELECT 1 ORDER BY rowid", "rowid"},
        {"UPDATE k SET rowid=3", "rowid"},
        {"INSERT INTO k VALUES(1,2) ON CONFLICT(id) DO UPDATE SET v=oid", "oid"},
        {"DELETE FROM k RETURNING _rowid_", "_rowid_"},
        {"SELECT rowid FROM aux.r", "rowid"},
        {"WITH k AS (SELECT 1) SELECT rowid FROM main.k", "rowid"},
        {"SELECT rowid FROM s", NULL},
        {"SELECT rowid FROM k,r", NULL},
        {"SELECT rowid FROM r", NULL},
        {"WITH k(rowid) AS (VALUES(42)) SELECT rowid FROM k", NULL},
        {"SELECT k.rowid FROM (SELECT 1 AS rowid) AS k", NULL},
        {"SELECT (SELECT r.rowid FROM k) FROM r", NULL}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        sqlite3_stmt *s = NULL;
        int rc = sqlite3_prepare_v2(db, cases[i].sql, -1, &s, NULL);
        if (cases[i].missing) {
            char expected[96];
            snprintf(expected, sizeof expected, "no such column: %s", cases[i].missing);
            CHECK(rc == SQLITE_ERROR && !s && !strcmp(sqlite3_errmsg(db), expected));
            CHECK(sqlite3_error_offset(db) == -1);
        } else {
            CHECK(rc == SQLITE_OK && s && sqlite3_finalize(s) == SQLITE_OK);
        }
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void borrowed_operands(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT ?1||?2, CAST(?1 AS BLOB), length(?2),"
        " CAST(-12.5 AS TEXT)||?1, 120 LIKE '12%', 120 GLOB '1?0',"
        " NULL OR ?3, NULL AND ?3, 1 OR abs(-9223372036854775808),"
        " 0 AND abs(-9223372036854775808), length(zeroblob(0))", -1, &s, NULL) == SQLITE_OK);
    for (int i = 0; i < 4; ++i) {
        char input[] = {'a' + i, '\0', 'Z'};
        char expected[] = {input[0], '\0', 'Z', 0, 0, 0, 0};
        CHECK(sqlite3_bind_text(s, 1, input, 3, SQLITE_TRANSIENT) == SQLITE_OK);
        CHECK(sqlite3_bind_zeroblob(s, 2, i) == SQLITE_OK);
        CHECK(sqlite3_bind_int(s, 3, i % 2) == SQLITE_OK);
        input[0] = 'x';
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(sqlite3_column_type(s, 0) == SQLITE_TEXT && sqlite3_column_bytes(s, 0) == 3 + i);
        CHECK(!memcmp(sqlite3_column_text(s, 0), expected, 4 + i));
        CHECK(sqlite3_column_type(s, 1) == SQLITE_BLOB && sqlite3_column_bytes(s, 1) == 3);
        CHECK(!memcmp(sqlite3_column_blob(s, 1), expected, 3));
        CHECK(sqlite3_column_int(s, 2) == i);
        CHECK(sqlite3_column_bytes(s, 3) == 8);
        const unsigned char *text = sqlite3_column_text(s, 3);
        CHECK(!memcmp(text, "-12.5", 5) && !memcmp(text + 5, expected, 4));
        CHECK(sqlite3_column_int(s, 4) == 1 && sqlite3_column_int(s, 5) == 1);
        CHECK(sqlite3_column_type(s, 6) == (i % 2 ? SQLITE_INTEGER : SQLITE_NULL));
        CHECK(sqlite3_column_type(s, 7) == (i % 2 ? SQLITE_NULL : SQLITE_INTEGER));
        CHECK(sqlite3_column_int(s, 8) == 1 && sqlite3_column_int(s, 9) == 0);
        CHECK(sqlite3_column_type(s, 10) == SQLITE_INTEGER && sqlite3_column_int(s, 10) == 0);
        CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void numeric_expressions(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "CREATE TABLE numbers(v);"
        "INSERT INTO numbers VALUES('-9223372036854775808'),('2251799813685248.0'),"
        "('-2251799813685248.0'),('9223372036854775807suffix'),(X'2D3132'),('3e2'),(3.0);",
        NULL, NULL, NULL) == SQLITE_OK);
    /* Scan through the expression VM, then use the scalar evaluator. */
    CHECK(sqlite3_prepare_v2(db, "SELECT -v,CAST(v AS NUMERIC) FROM numbers ORDER BY rowid",
                             -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 0) == SQLITE_FLOAT);
    CHECK(sqlite3_column_double(s, 0) == 0x1p63);
    CHECK(sqlite3_column_type(s, 1) == SQLITE_INTEGER && sqlite3_column_int64(s, 1) == INT64_MIN);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_FLOAT);
    CHECK(sqlite3_column_double(s, 1) == 0x1p51);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int64(s, 1) == -(INT64_C(1) << 51));
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int64(s, 1) == INT64_MAX);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int(s, 1) == -12);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_INTEGER);
    CHECK(sqlite3_column_int(s, 1) == 300);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 1) == SQLITE_FLOAT);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);

    CHECK(sqlite3_prepare_v2(db, "SELECT -'-9223372036854775808', CAST(X'2D3132' AS NUMERIC),"
        "CAST('2251799813685248.0' AS NUMERIC), 9223372036854775807 % 3.0,"
        "-5 << -9223372036854775808, -5 >> -9223372036854775808, 1.0 / '0', '3e2' % 17",
        -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_FLOAT && sqlite3_column_double(s, 0) == 0x1p63);
    CHECK(sqlite3_column_type(s, 1) == SQLITE_INTEGER && sqlite3_column_int(s, 1) == -12);
    CHECK(sqlite3_column_type(s, 2) == SQLITE_FLOAT && sqlite3_column_double(s, 2) == 0x1p51);
    CHECK(sqlite3_column_type(s, 3) == SQLITE_FLOAT && sqlite3_column_double(s, 3) == 1.0);
    CHECK(sqlite3_column_int(s, 4) == -1 && sqlite3_column_int(s, 5) == 0);
    CHECK(sqlite3_column_type(s, 6) == SQLITE_NULL);
    CHECK(sqlite3_column_type(s, 7) == SQLITE_FLOAT && sqlite3_column_double(s, 7) == 3.0);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void expression_depth(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    char text[2010] = "SELECT 1";
    for (int i = 1; i < 1000; ++i) memcpy(text + 6 + 2 * i, "+1", 2);
    CHECK(sqlite3_prepare_v2(db, text, -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == 1000);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    memcpy(text + 2006, "+1", 2);
    CHECK(sqlite3_prepare_v2(db, text, -1, &s, NULL) == SQLITE_ERROR && !s);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void scalar_selection(void) {
    SqlResultCell a[3] = {0}, result = {0};
    CString name = {(uint8_t *)"replace"};
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("aaab"), &a[0]);
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("a"), &a[1]);
    mvcc_value_copy(SQLITE_BLOB, 0, LITERAL("xyz"), &a[2]);
    uint32_t id = mvcc_sql_fn_id(LITERAL("replace"));
    CHECK(mvcc_eval_builtin(id, &name, a, 3, BINARY, 9, &result) == -2);
    CHECK(mvcc_eval_builtin(id, &name, a, 3, BINARY, 10, &result) == 0);
    CHECK(result.tag == SQLITE_TEXT && result.data.len == 10);
    CHECK(!memcmp(result.data.ptr, "xyzxyzxyzb", 11));
    name.ptr = (uint8_t *)"concat_ws";
    CHECK(mvcc_eval_builtin(0, &name, a, 3, BINARY, 7, &result) == -2);
    CHECK(mvcc_eval_builtin(0, &name, a, 3, BINARY, 8, &result) == 0);
    CHECK(result.tag == SQLITE_TEXT && result.data.len == 8);
    CHECK(!memcmp(result.data.ptr, "aaaabxyz", 9));
    mvcc_value_clear(&result);
    for (int i = 0; i < 3; ++i) mvcc_value_clear(&a[i]);

    int calls = 0;
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "bylen", SQLITE_UTF8, &calls, by_length) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT min(1,1.0),max(1,1.0),min('aa','z' COLLATE bylen),"
                                 "max('aa' COLLATE bylen,'z'),nullif('A' COLLATE bylen,'b'),"
                                 "min(2,1,NULL),substr(x'410042',-9223372036854775808),"
                                 "substr('hello',-9223372036854775808),"
                                 "coalesce(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'nine')",
                             -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_FLOAT && sqlite3_column_type(s, 1) == SQLITE_INTEGER);
    CHECK(!strcmp((const char *)sqlite3_column_text(s, 2), "z"));
    CHECK(!strcmp((const char *)sqlite3_column_text(s, 3), "aa"));
    CHECK(sqlite3_column_type(s, 4) == SQLITE_NULL && sqlite3_column_type(s, 5) == SQLITE_NULL);
    CHECK(sqlite3_column_bytes(s, 6) == 3 && !memcmp(sqlite3_column_blob(s, 6), "A\0B", 3));
    CHECK(!strcmp((const char *)sqlite3_column_text(s, 7), "hello"));
    CHECK(!strcmp((const char *)sqlite3_column_text(s, 8), "nine"));
    CHECK(calls == 3);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void extension_values(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db,
        "SELECT json_array(json_object('v',json_array(2,3))->'v'),"
        "json('[3]')->>0,printf('%Q'),date(NULL),strftime('%s',0,'unixepoch'),"
        "format('%s%s%s%s%s%s%s%s%s','1','2','3','4','5','6','7','8','9'),"
        "printf('%300s',?1),json_quote(json(?2))", -1, &s, NULL) == SQLITE_OK);
    for (int i = 0; i < 3; ++i) {
        const char *text = i == 0 ? "a" : "b";
        CHECK(sqlite3_bind_text(s, 1, text, -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_bind_text(s, 2, "[1]", 3, SQLITE_TRANSIENT) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 0), "[[2,3]]"));
        CHECK(sqlite3_column_type(s, 1) == SQLITE_INTEGER && sqlite3_column_int(s, 1) == 3);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 2), "NULL"));
        CHECK(sqlite3_column_type(s, 3) == SQLITE_NULL);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 4), "0"));
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 5), "123456789"));
        CHECK(sqlite3_column_bytes(s, 6) == 300);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 6) + 299, text));
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 7), "[1]"));
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT sum(printf('%.0f',k)) FROM"
                             " (SELECT 1.25 k UNION ALL SELECT 3.75)", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER && sqlite3_column_int(s, 0) == 5);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "SELECT json_array(x'00')", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "JSON cannot hold BLOB values"));
    CHECK(sqlite3_exec(db, "SELECT 'bad'->>0", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "malformed JSON"));
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void scalar_buffers(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT upper(?), hex(?1), lower(''), "
                                 "replace(?1,'a','bc'), typeof(?1)", -1, &s, NULL) == SQLITE_OK);
    char buf[4096];
    memset(buf, 'a', sizeof buf);
    const int lengths[] = {0, 255, 256, 257, sizeof buf, 1};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; ++i) {
        int n = lengths[i];
        CHECK(sqlite3_bind_text(s, 1, buf, n, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        const unsigned char *upper = sqlite3_column_text(s, 0);
        const unsigned char *hex = sqlite3_column_text(s, 1);
        const unsigned char *replaced = sqlite3_column_text(s, 3);
        CHECK(upper && sqlite3_column_bytes(s, 0) == n && !upper[n]);
        CHECK(hex && sqlite3_column_bytes(s, 1) == n * 2 && !hex[n * 2]);
        CHECK(replaced && sqlite3_column_bytes(s, 3) == n * 2 && !replaced[n * 2]);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 2), ""));
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 4), "text"));
        for (int j = 0; j < n; ++j) {
            CHECK(upper[j] == 'A' && hex[2*j] == '6' && hex[2*j + 1] == '1');
            CHECK(replaced[2*j] == 'b' && replaced[2*j + 1] == 'c');
        }
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static int authorize_nested(void *ctx, int action, const char *a, const char *b,
                            const char *schema, const char *trigger) {
    CHECK(!trigger);
    if (action == SQLITE_SELECT) {
        CHECK(!a && !b && !strcmp(schema, "main"));
        return SQLITE_OK;
    }
    /* Re-enter the parser before reading the outer statement's names. */
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(ctx, "SELECT :x,?3,:X", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_parameter_index(s, ":x") == 1 && sqlite3_bind_parameter_index(s, ":X") == 4);
    CHECK(!sqlite3_bind_parameter_name(s, 2));
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    if (action == SQLITE_DROP_TEMP_VIEW) {
        CHECK(!strcmp(schema, "temp") && !strcmp(a, "view name") && !b);
    } else {
        CHECK(action == SQLITE_SAVEPOINT && !strcmp(schema, "main"));
        CHECK(!strcmp(a, "ROLLBACK") && !strcmp(b, "save one"));
    }
    return SQLITE_DENY;
}

static void prepare_metadata(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TEMP VIEW [view name] AS SELECT 1", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_set_authorizer(db, authorize_nested, db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "DROP VIEW [view name]", -1, &s, NULL) == SQLITE_AUTH && !s);
    CHECK(sqlite3_prepare_v2(db, "ROLLBACK TO [save one]", -1, &s, NULL) == SQLITE_AUTH && !s);
    CHECK(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
    const struct { const char *sql; int read_only, explain; } cases[] = {
        {"PRAGMA user_version", 1, 0}, {"PRAGMA user_version=8", 0, 0},
        {"PRAGMA wal_checkpoint", 0, 0}, {"PRAGMA PAGE_SIZE(8192)", 0, 0},
        {"SAVEPOINT p", 1, 0}, {"DELETE FROM t", 0, 0},
        {"EXPLAIN SELECT 42", 1, 1}, {"EXPLAIN QUERY PLAN SELECT 42", 1, 2}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        CHECK(sqlite3_prepare_v2(db, cases[i].sql, -1, &s, NULL) == SQLITE_OK);
        CHECK(sqlite3_stmt_readonly(s) == cases[i].read_only);
        CHECK(sqlite3_stmt_isexplain(s) == cases[i].explain);
        CHECK(sqlite3_finalize(s) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static int deny_constant(void *ctx, int action, const char *a, const char *b,
                         const char *db, const char *trigger) {
    CHECK(action == SQLITE_SELECT && !a && !b && !strcmp(db, "main") && !trigger);
    ++*(int *)ctx;
    return SQLITE_DENY;
}

static int cancel_constant(void *ctx) {
    ++*(int *)ctx;
    return 1;
}

static void literal_statements(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    int calls = 0;
    CHECK(sqlite3_set_authorizer(db, deny_constant, &calls) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "SELECT 'owned',x'1234'", -1, &s, NULL) == SQLITE_AUTH);
    CHECK(!s && calls == 1);
    CHECK(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
    char input[] = "  ;  /* hello */ SELECT 'a''b', 1.0, null, x'0001', (1)  ;SELECT 2";
    const char *text = "SELECT 'a''b', 1.0, null, x'0001', (1)";
    const char *labels[] = {"'a''b'", "1.0", "null", "x'0001'", "(1)"};
    const char *tail = NULL;
    CHECK(sqlite3_prepare_v2(db, input, sizeof input - 1, &s, &tail) == SQLITE_OK);
    CHECK(tail && !strcmp(tail, "SELECT 2"));
    memset(input, 0xa5, sizeof input);
    CHECK(sqlite3_exec(db, "SELECT ?1 + 2 AS v", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(!strcmp(sqlite3_sql(s), text));
    char *expanded = sqlite3_expanded_sql(s);
    CHECK(expanded && !strcmp(expanded, text));
    sqlite3_free(expanded);
    CHECK(sqlite3_stmt_readonly(s) && !sqlite3_stmt_isexplain(s));
    CHECK(sqlite3_column_count(s) == 5 && !sqlite3_bind_parameter_count(s));
    CHECK(!sqlite3_column_name(s, -1) && !sqlite3_column_name(s, 5));
    CHECK(!sqlite3_column_decltype(s, 0));
    sqlite3_progress_handler(db, 1, cancel_constant, &calls);
    CHECK(sqlite3_step(s) == SQLITE_INTERRUPT && calls == 2);
    sqlite3_progress_handler(db, 0, NULL, NULL);
    CHECK(sqlite3_reset(s) == SQLITE_INTERRUPT);
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < 5; ++i) CHECK(!strcmp(sqlite3_column_name(s, i), labels[i]));
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 0), "a'b"));
        CHECK(sqlite3_column_double(s, 1) == 1 && sqlite3_column_type(s, 2) == SQLITE_NULL);
        CHECK(sqlite3_column_bytes(s, 3) == 2 && !memcmp(sqlite3_column_blob(s, 3), "\0\1", 2));
        CHECK(sqlite3_column_int(s, 4) == 1 && sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);

    /* An embedded zero in a length-delimited label must not change
       the start of any later name. */
    const char nul[] = "SELECT 'a\0b', 8";
    CHECK(sqlite3_prepare_v2(db, nul, sizeof nul - 1, &s, NULL) == SQLITE_OK);
    CHECK(!strcmp(sqlite3_column_name(s, 1), "8"));
    CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_bytes(s, 0) == 3);
    CHECK(!memcmp(sqlite3_column_text(s, 0), "a\0b", 3));
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void statement_ownership(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    char text[] = "WITH x(a) AS (VALUES(:tag),('dummy')) "
                  "SELECT CASE a WHEN ?2 THEN x'410042' ELSE x'01' END AS [the value],"
                  " a||'!' FROM x UNION ALL SELECT NULL,'tail'";
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, text, -1, &s, NULL) == SQLITE_OK);
    memset(text, 0xa5, sizeof text);
    for (int i = 0; i < 3; ++i) {
        /* Reuse the same parser arena while the original statement and
           its bindings remain live. */
        CHECK(sqlite3_exec(db, "SELECT row_number() OVER(ORDER BY 1),"
                               " (SELECT 42) UNION ALL SELECT 1,2", NULL, NULL, NULL) == SQLITE_OK);
        CHECK(sqlite3_bind_parameter_count(s) == 2);
        CHECK(sqlite3_bind_parameter_index(s, ":tag") == 1);
        CHECK(!strcmp(sqlite3_bind_parameter_name(s, 2), "?2"));
        CHECK(sqlite3_bind_int(s, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_int(s, 2, 1) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(!strcmp(sqlite3_column_name(s, 0), "the value"));
        CHECK(sqlite3_column_bytes(s, 0) == (i == 1 ? 3 : 1));
        if (i == 1) CHECK(!memcmp(sqlite3_column_blob(s, 0), "A\0B", 3));
        CHECK(sqlite3_column_text(s, 1)[0] == '0' + i);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 1), "dummy!"));
        CHECK(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 0) == SQLITE_NULL);
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 1), "tail"));
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void syntax_facts(void) {
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView v = {0};
    const struct { const char *sql; unsigned scalar, aggregate; bool has_agg, window, nested; } exprs[] = {
        {"\"SuM\"(v)", 0, 3, true, false, false},
        {"min(v,2)", 18, 0, false, false, false},
        {"max(v)", 24, 7, true, false, false},
        {"group_concat(s,',')", 0, 8, true, false, false},
        {"COUNT(*)", 0, 2, true, false, false},
        {"[subsTRing](v,1)", 5, 0, false, false, false},
        {"CASE WHEN v THEN coalesce(min(v),1) ELSE 2 END", 0, 0, true, false, false},
        {"CASE v WHEN 1 THEN sum(v) OVER () ELSE 0 END", 0, 0, false, true, false},
        {"count(*) OVER(PARTITION BY (SELECT a FROM t))", 0, 0, false, true, true},
        {"(SELECT sum(v) FROM t)", 0, 0, false, false, true},
        {"v IN (SELECT max(v) OVER() FROM t)", 0, 0, false, false, true}
    };
    for (size_t i = 0; i < sizeof exprs / sizeof *exprs; i++) {
        const char *sql = exprs[i].sql;
        CHECK(!bedrock_sql_parse_expr(arena, (const uint8_t *)sql, strlen(sql), &v));
        CHECK(v.root_idx >= 0 && (uint64_t)v.root_idx < v.n_exprs);
        ExprFacts f = v.exprs[v.root_idx].facts;
        CHECK(f.scalar_id == exprs[i].scalar && f.aggregate_id == exprs[i].aggregate);
        CHECK(f.aggregate == exprs[i].has_agg && f.window == exprs[i].window);
        CHECK(f.subquery == exprs[i].nested);
    }
    const char *ext = "[JsOn_ExTrAcT]('{}', '$')";
    CHECK(!bedrock_sql_parse_expr(arena, (const uint8_t *)ext, strlen(ext), &v));
    CHECK(v.root_idx >= 0 && v.exprs[v.root_idx].facts.extension_id != 0);
    const struct { const char *sql; bool rowids, single_read, early_stop; } selects[] = {
        {"SELECT x FROM t", false, true, true},
        {"SELECT x FROM main.t", false, false, true},
        {"SELECT x FROM t WHERE x IN (SELECT 1)", false, false, true},
        {"SELECT x AS oid FROM t GROUP BY oid ORDER BY oid", false, true, false},
        {"SELECT x AS oid FROM t GROUP BY t.oid", true, true, true},
        {"SELECT x AS oid FROM t ORDER BY rowid", true, true, false},
        {"SELECT x AS rowid FROM t ORDER BY (SELECT rowid FROM z)", true, false, false},
        {"SELECT sum(x) OVER(ORDER BY rowid) FROM t", true, true, false},
        {"WITH x(a) AS (VALUES(rowid)) SELECT a FROM x", true, false, true},
        {"SELECT 1 UNION ALL SELECT _rowid_ FROM t", true, false, false},
        {"SELECT 1 LIMIT (SELECT count(*) FROM t)", false, false, false},
        {"SELECT * FROM (SELECT rowid FROM t)", true, false, true},
        {"SELECT * FROM t JOIN u ON u.id=t.oid", true, false, true}
    };
    for (size_t i = 0; i < sizeof selects / sizeof *selects; i++) {
        const char *sql = selects[i].sql;
        CHECK(!bedrock_sql_parse_select(arena, (const uint8_t *)sql, strlen(sql), &v));
        CHECK(v.root_idx >= 0 && (uint64_t)v.root_idx < v.n_selects);
        SelectFacts f = v.selects[v.root_idx].facts;
        CHECK(f.rowids == selects[i].rowids && f.single_read == selects[i].single_read);
        CHECK(f.early_stop == selects[i].early_stop);
    }
    bedrock_sql_arena_free(arena);
}

static void parser_slices(void) {
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView v = {0};
    CHECK(!bedrock_sql_parse_stmt(arena, NULL, 0, UINT64_MAX, &v));
    CHECK(v.eof && v.root_idx == -1 && v.sql_len == 0 && v.next_off == 0);
    int32_t (*const parsers[])(SqlAstArena *, const uint8_t *, uint64_t, AstView *) = {
        bedrock_sql_parse_select, bedrock_sql_parse_expr, bedrock_sql_parse_table_schema,
        bedrock_sql_parse_index_schema, bedrock_sql_parse_trigger_schema,
        bedrock_sql_parse_view_schema
    };
    for (size_t i = 0; i < sizeof(parsers)/sizeof(*parsers); ++i) {
        CHECK(parsers[i](arena, NULL, 0, &v) != 0);
        CHECK(v.err && v.errmsg && v.errmsg_len && !v.sql_len);
    }
    const uint8_t sql[] = {'?', ';', 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1'};
    CHECK(!bedrock_sql_parse_stmt(arena, sql, sizeof(sql), 2, &v));
    CHECK(!v.eof && v.sql == sql && v.sql_len == sizeof(sql) && !v.errmsg);
    CHECK(v.stmt_start_off == 2 && v.stmt_end_off == sizeof(sql) && v.next_off == sizeof(sql));
    CHECK(v.root_idx >= 0 && (uint64_t)v.root_idx < v.n_stmts);
    CHECK(!bedrock_sql_parse_stmt(arena, sql, sizeof(sql), v.next_off, &v));
    CHECK(v.eof && v.root_idx == -1 && v.next_off == sizeof(sql));
    bedrock_sql_arena_free(arena);
}

static void sql_input(void) {
    CHECK(sqlite3_complete(";"));
    CHECK(!sqlite3_complete("-- no sql"));
    CHECK(!sqlite3_complete("SELECT [a;b"));
    CHECK(!sqlite3_complete("SELECT 'a;''b' /* ; */"));
    CHECK(sqlite3_complete("SELECT [;], 'a;''b'; -- tail"));
    CHECK(!sqlite3_complete("SELECT 1; /* not done"));
    CHECK(sqlite3_complete("SELECT trigger FROM triggers;"));
    const char *body = "create temp trigger t after insert on d begin select case when 1 then 2 end;";
    CHECK(!sqlite3_complete(body));
    CHECK(sqlite3_complete("create temp trigger t after insert on d begin "
                           "select case when 1 then 2 end; /* ... */ end;"));
    uint8_t path[96] = {0};
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI;
    CHECK(!mvcc_file_uri(LITERAL("file://localhost/db%20x%3Fy?mode=ro&cache=shared#?mode=rw"),
                        path, sizeof(path), &flags));
    CHECK(!strcmp((char *)path, "/db x?y"));
    CHECK(flags == (SQLITE_OPEN_READONLY | SQLITE_OPEN_SHAREDCACHE | SQLITE_OPEN_URI));
    const int prev = flags;
    CHECK(mvcc_file_uri(LITERAL("file:abc?mode=rw&cache=bad"), path, sizeof(path), &flags)
          == SQLITE_ERROR && flags == prev);
    CHECK(mvcc_file_uri(LITERAL("file://remote/name"), path, sizeof(path), &flags)
          == SQLITE_CANTOPEN);
    CHECK(mvcc_file_uri(LITERAL("file:abc"), path, 3, &flags) == SQLITE_TOOBIG);
    CHECK(!mvcc_file_uri(LITERAL("file:///db%G1?other=ignored&cache=private&mode=rwc"),
                         path, sizeof(path), &flags));
    CHECK(!strcmp((char *)path, "/db%G1"));
    CHECK(flags == (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_URI));
}

static void planner_stats(void) {
    SqlStats *cache = mvcc_stats_new();
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, LITERAL("s"), LITERAL("CREATE TABLE s(v)"));
    int iid = mvcc_engine_create_index(eng, tid, LITERAL("by_v"));
    CHECK(tid >= 0 && iid >= 0);
    IdxSampleStats st;
    CHECK(!mvcc_stats_index(cache, eng, 1, 1, 0, iid + 64, false, &st));
    CHECK(!st.valid && mvcc_stats_fanout(&st) == 10.0);
    CHECK(mvcc_stats_table(cache, eng, 1, 1, 0, tid) == 0);
    CHECK(mvcc_stats_index(cache, eng, 1, 1, 0, iid, false, &st) && !st.total_rows);
    CHECK(mvcc_stats_fanout(&st) == 1.0);

    TxState *tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_stats_tx_index(cache, tx, 1, 1, iid, false, &st) && !st.total_rows);
    IndexSample *slot = &cache->indexes[iid & 63];
    CHECK(slot->key.transaction && slot->sample.valid);
    const uint8_t row[] = {2, 0};
    const uint8_t key[] = {5, 0x80, 0, 0, 0, 0, 0, 0, 1};
    CHECK(!mvcc_tx_put(tx, tid, 1, row, sizeof row));
    CHECK(!mvcc_tx_idx_put(tx, iid, key, sizeof key, 1));
    CHECK(mvcc_stats_tx_index(cache, tx, 1, 1, iid, false, &st) && st.total_rows == 1);
    CHECK(!slot->sample.total_rows); /* private overlay bypassed the clean entry */
    uint64_t ver;
    CHECK(!mvcc_tx_commit(eng, tx, &ver));
    mvcc_tx_free(tx);
    CHECK(mvcc_stats_table(cache, eng, 1, 1, 0, tid) == 1);
    CHECK(mvcc_stats_index(cache, eng, 1, 2, 0, iid, false, &st) && st.total_rows == 1);
    CHECK(!slot->key.transaction && slot->key.generation == 2 && slot->key.version == ver);
    CHECK(mvcc_stats_index(cache, eng, 3, 4, 1, iid, false, &st)); /* publishing */
    CHECK(slot->key.source == 1 && slot->key.generation == 2);
    CHECK(mvcc_stats_index(cache, eng, 3, 4, 2, iid, false, &st));
    CHECK(slot->key.source == 3 && slot->key.generation == 4);
    tx = mvcc_tx_begin(eng, 0);
    CHECK(!mvcc_tx_truncate_table(tx, tid));
    CHECK(mvcc_stats_tx_index(cache, tx, 3, 4, iid, false, &st) && !st.total_rows);
    CHECK(slot->sample.total_rows == 1);
    mvcc_tx_free(tx);
    mvcc_stats_reset(cache);
    CHECK(!slot->sample.valid && cache->tables[tid & 63].rows < 0);
    mvcc_stats_free(cache);
    mvcc_engine_free(eng);

    st = (IdxSampleStats){true, 256, 16, 251, 16};
    CHECK(mvcc_stats_estimate(&st, 256, 4, 1) == 11);
    CHECK(mvcc_stats_estimate(&st, 256, 1, 2) == 2);
    CHECK(mvcc_stats_estimate(&st, 255, 4, 1) == 0);
    CHECK(mvcc_stats_estimate(&st, 256, 0, 1) == 0);
    CHECK(mvcc_stats_skip(&st, true, 129) && !mvcc_stats_skip(&st, true, 128));
    CHECK(mvcc_stats_skip(&st, false, 0));
    st.avg_fanout_x100 = UINT64_MAX;
    CHECK(!mvcc_stats_estimate(&st, 256, 2, 1));
    st.max_sample_mult = UINT64_C(1) << 62;
    st.est_ndv = UINT64_C(1) << 63;
    CHECK(!mvcc_stats_estimate(&st, 256, 1, 1) && !mvcc_stats_skip(&st, false, 0));
}

static void planner_costs(void) {
    SqlIndexCost none = {.rows = -1}, a = {.rows = 0}, b = {.rows = 0};
    for (int n = 61; n <= 128; ++n) {
        for (a.rows = 0; a.rows <= n; ++a.rows) {
            a.covering = false;
            CHECK(mvcc_index_better(&none, &a, n, false, false)
                  == (n < 64 || 4 * a.rows <= n));
            a.covering = true;
            CHECK(mvcc_index_better(&none, &a, n, false, false)
                  == (n < 64 || 5 * a.rows <= 4 * n));
        }
    }
    a.rows = 10;
    b.rows = 5;
    CHECK(mvcc_index_better(&b, &a, 100, false, false)); /* same cost, index-only */
    a.rows = 11;
    a.complete = true;
    CHECK(!mvcc_index_better(&b, &a, 100, false, false));
    CHECK(mvcc_index_better(&b, &a, 100, true, false));
    a.rows = INT64_MAX;
    b.rows = INT64_MAX / 2 + 1;
    CHECK(mvcc_index_better(&b, &a, INT64_MAX, false, true));
    CHECK(!mvcc_index_better(&none, &a, INT64_MAX, false, false));

    SqlProbeCost pk = {20, 20, 1, true, true}, idx = {20, 20, 2, false, true};
    CHECK(mvcc_probe_better(&idx, &pk, 80, false));
    CHECK(!mvcc_probe_better(&idx, &pk, 79, false));
    CHECK(!mvcc_probe_better(&pk, &idx, 80, false));
    idx.keys = 1;
    CHECK(mvcc_probe_better(&pk, &idx, 80, false));

    SqlOrCost or_cost = {.complete = true};
    PkRange r = {.has_lo = true, .est_rows = 4, .all_covered = true};
    CHECK(!mvcc_prefer_secondary(&r, 2, false));
    CHECK(mvcc_prefer_secondary(&r, 1, false));
    CHECK(mvcc_or_add(&or_cost, &r, 100, 2, false, -1, false, 0, 1) == 2);
    CHECK(or_cost.total == 4 && or_cost.complete);
    CHECK(mvcc_or_add(&or_cost, &r, 100, 1, false, -1, false, 0, 1) == 3);
    CHECK(or_cost.total == 5 && !or_cost.complete);
    CHECK(mvcc_or_add(&or_cost, &r, 100, -1, false, 1, true, 1, 1) == 4);
    CHECK(or_cost.total == 6 && mvcc_or_better(&or_cost, 100, -1));
    CHECK(!mvcc_or_better(&or_cost, 100, 6) && !mvcc_or_better(&or_cost, 6, -1));
    or_cost.total = INT64_MAX - 1;
    CHECK(!mvcc_or_add(&or_cost, &r, 100, -1, false, -1, false, 0, 1));
    CHECK(or_cost.total == INT64_MAX - 1);
    r.is_point = true;
    CHECK(!mvcc_prefer_secondary(&r, 0, true));
}

static void schema_slot_conflicts(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    /* This explicit name used to let CREATE TABLE steal another
       table's index id. Fail after staging one successful constraint. */
    CHECK(sqlite3_exec(db, "CREATE TABLE busy(z); CREATE INDEX sqlite_autoindex_t_2 ON busy(z);"
                           "BEGIN; INSERT INTO busy VALUES(7)", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(a UNIQUE, b UNIQUE)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "SELECT * FROM t", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "SELECT z FROM busy INDEXED BY sqlite_autoindex_t_2 WHERE z=7;"
                           "CREATE TABLE t(a UNIQUE); INSERT INTO t VALUES(7); COMMIT",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "INSERT INTO t VALUES(7)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(sqlite3_exec(db, "CREATE VIEW v AS SELECT a FROM t", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE __mvcc_view_v(z)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "SELECT * FROM v", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void schema_transactions(void) {
    sqlite3 *db = NULL, *reader = NULL;
    const char *uri = "file:ddl?mode=memory&cache=shared";
    int flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI;
    CHECK(sqlite3_open_v2(uri, &db, flags, NULL) == SQLITE_OK);
    CHECK(sqlite3_open_v2(uri, &reader, flags, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, NULL) == SQLITE_TXN_NONE);
    CHECK(sqlite3_exec(db, "ATTACH ':memory:' AS aux; BEGIN; SAVEPOINT restore;"
                           "CREATE TABLE aux.p(x UNIQUE)", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, "aux") == SQLITE_TXN_WRITE);
    CHECK(sqlite3_txn_state(db, "main") == SQLITE_TXN_READ);
    CHECK(sqlite3_txn_state(db, NULL) == SQLITE_TXN_WRITE);
    CHECK(sqlite3_exec(db, "ROLLBACK TO restore", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, "aux") == SQLITE_TXN_READ);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(k INTEGER PRIMARY KEY AUTOINCREMENT, x UNIQUE)",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE);
    CHECK(sqlite3_exec(reader, "SELECT * FROM t", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "ROLLBACK TO restore", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, NULL) == SQLITE_TXN_READ);
    CHECK(sqlite3_exec(db, "SELECT * FROM sqlite_sequence", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "CREATE TABLE t(k INTEGER PRIMARY KEY AUTOINCREMENT, x UNIQUE);"
                           "INSERT INTO t(x) VALUES(7); COMMIT", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_txn_state(db, NULL) == SQLITE_TXN_NONE);
    CHECK(sqlite3_exec(reader, "SELECT * FROM t; SELECT * FROM sqlite_sequence",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(reader, "INSERT INTO t(x) VALUES(7)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(sqlite3_close(reader) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void exec_caches_and_scope(void) {
    /* 1. Checked execution cache: hoisted scalars, EXISTS, IN sets, and ScalarIndex */
    SqlExecCache *cache = mvcc_exec_cache_new();
    CHECK(cache != NULL);
    CHECK(!mvcc_cache_scalar_has(cache, 101));
    Val borrowed = {0};
    CHECK(!mvcc_cache_scalar_borrow(cache, 101, &borrowed));

    SqlResultCell txt = {0};
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"hello", 5, &txt);
    mvcc_cache_scalar_put(cache, 101, &txt);
    mvcc_value_clear(&txt);

    SqlResultCell empty_txt = {0};
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"", 0, &empty_txt);
    mvcc_cache_scalar_put(cache, 102, &empty_txt);
    mvcc_value_clear(&empty_txt);

    CHECK(mvcc_cache_scalar_has(cache, 101));
    CHECK(mvcc_cache_scalar_borrow(cache, 101, &borrowed));
    CHECK(borrowed.type == SQLITE_TEXT && borrowed.borrowed && borrowed.len == 5 &&
          memcmp(borrowed.s, "hello", 5) == 0);
    CHECK(mvcc_cache_scalar_borrow(cache, 102, &borrowed));
    CHECK(borrowed.type == SQLITE_TEXT && borrowed.borrowed && borrowed.len == 0 &&
          borrowed.s != NULL);

    CHECK(mvcc_cache_exists_find(cache, 201) == -1);
    mvcc_cache_exists_put(cache, 201, false);
    mvcc_cache_exists_put(cache, 202, true);
    CHECK(mvcc_cache_exists_find(cache, 201) == 0);
    CHECK(mvcc_cache_exists_find(cache, 202) == 1);

    /* Hoisted IN set built from checked SqlResultRows */
    SqlResultRows rows = {0};
    SqlResultRow r0 = {0}, r1 = {0};
    mvcc_result_row_init(&r0, 1);
    mvcc_result_row_init(&r1, 1);
    SqlResultCell *c0 = (SqlResultCell *)r0.values.ptr;
    SqlResultCell *c1 = (SqlResultCell *)r1.values.ptr;
    c0[0].tag = SQLITE_INTEGER;
    c0[0].i = 10;
    c1[0].tag = SQLITE_INTEGER;
    c1[0].i = 20;
    mvcc_results_push(&rows, &r0);
    mvcc_results_push(&rows, &r1);
    mvcc_cache_in_from_rows(cache, 301, 3, 0, 0, 3, 0, &rows);
    mvcc_results_drop(&rows);

    CHECK(mvcc_cache_in_has(cache, 301));
    SqlResultCell probe_v = { .tag = SQLITE_INTEGER, .i = 20 };
    int32_t ans = -99;
    CHECK(mvcc_cache_in_test(cache, 301, 3, 0, 0, false, &probe_v, &ans) && ans == 1);
    CHECK(mvcc_cache_in_test(cache, 301, 3, 0, 0, true, &probe_v, &ans) && ans == 0);
    /* Different affinity must miss the cached IN set */
    CHECK(!mvcc_cache_in_test(cache, 301, 2, 0, 0, false, &probe_v, &ans));
    SqlProbeFacts facts = {0};
    CHECK(mvcc_cache_in_probe_info(cache, 301, &facts) == 2 && facts.built_aff == 3);
    SqlProbes *probes = mvcc_probes_new(true, 0, false, 4);
    CHECK(mvcc_cache_in_probe_import(cache, 301, probes, 3));
    CHECK(mvcc_probes_finish(probes) == 2);
    mvcc_probes_free(probes);

    /* ScalarIndex lazy init, rehash across 128 -> 256 -> 512, hit, and done miss */
    CHECK(!mvcc_cache_scalar_index_ready(cache, 10, 20, 30, 0, 0));
    CHECK(mvcc_cache_scalar_index_ready(cache, 10, 20, 30, 0, 0));
    CHECK(!mvcc_cache_scalar_index_ready(cache, 11, 20, 30, 0, 0));
    int64_t hit_rowid = -1, next_lo = 0;
    SqlResultCell k150 = { .tag = SQLITE_INTEGER, .i = 150 };
    CHECK(mvcc_cache_scalar_index_probe(cache, &k150, 0, &hit_rowid, &next_lo) == 3);
    CHECK(next_lo == INT64_MIN);
    int matched_at = -1;
    for (int64_t i = 0; i < 200; i++) {
        SqlResultCell kv = { .tag = SQLITE_INTEGER, .i = i };
        int32_t vrc = mvcc_cache_scalar_index_visit(cache, 1000 + i, &kv);
        if (vrc == 1) matched_at = (int)i;
    }
    CHECK(matched_at == 150);
    CHECK(mvcc_cache_scalar_index_probe(cache, &k150, 0, &hit_rowid, &next_lo) == 1);
    CHECK(hit_rowid == 1150);
    mvcc_cache_scalar_index_done(cache);
    SqlResultCell k999 = { .tag = SQLITE_INTEGER, .i = 999 };
    CHECK(mvcc_cache_scalar_index_probe(cache, &k999, 0, &hit_rowid, &next_lo) == 2);
    SqlResultCell knull = { .tag = SQLITE_NULL };
    CHECK(mvcc_cache_scalar_index_probe(cache, &knull, 0, &hit_rowid, &next_lo) == 2);
    mvcc_exec_cache_free(cache);

    /* 2. Checked scope lookup & zero-alloc affinity comparison */
    SqlResultColumns cols = {0};
    mvcc_columns_init(&cols, 3);
    SqlResultColumn *col_ptr = (SqlResultColumn *)cols.values.ptr;
    CHECK(mvcc_column_set(col_ptr, 3, 0, LITERAL("t1"), true, LITERAL("id"), true, 3, 0, true, false));
    CHECK(mvcc_column_set(col_ptr, 3, 1, LITERAL("t1"), true, LITERAL("name"), true, 2, 1, false, false));
    CHECK(mvcc_column_set(col_ptr, 3, 2, LITERAL("t2"), true, LITERAL("x"), true, 4, 0, false, true));

    CString c_t1 = { .ptr = (uint8_t *)"T1" };
    CString c_null = { .ptr = NULL };
    CString c_name = { .ptr = (uint8_t *)"NAME" };
    CString c_rowid = { .ptr = (uint8_t *)"_ROWID_" };
    CString c_missing = { .ptr = (uint8_t *)"nope" };
    SqlScopeHit hit = {0};
    CHECK(mvcc_scope_find_col(col_ptr, 3, true, &c_t1, &c_name, &hit) == 1 &&
          hit.col_idx == 1 && hit.affinity == 2 && hit.collation == 1);
    CHECK(mvcc_scope_find_col(col_ptr, 3, true, &c_null, &c_rowid, &hit) == 1 &&
          hit.col_idx == 2);
    CHECK(mvcc_scope_find_col(col_ptr, 3, true, &c_t1, &c_rowid, &hit) == 1 &&
          hit.col_idx == -1);
    CHECK(mvcc_scope_find_col(col_ptr, 3, false, &c_t1, &c_rowid, &hit) == 0);
    CHECK(mvcc_scope_find_col(col_ptr, 3, true, &c_null, &c_missing, &hit) == 0);
    /* Two hidden rowids => ambiguous (-1) */
    CHECK(mvcc_column_set(col_ptr, 3, 0, LITERAL("t1"), true, LITERAL("h1"), true, 3, 0, false, true));
    CHECK(mvcc_scope_find_col(col_ptr, 3, true, &c_null, &c_rowid, &hit) == -1);
    mvcc_columns_drop(&cols);

    SqlResultCell s42 = {0};
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"42", 2, &s42);
    SqlResultCell i42 = { .tag = SQLITE_INTEGER, .i = 42 };
    SqlResultCell i9 = { .tag = SQLITE_INTEGER, .i = 9 };
    SqlResultCell s10 = {0};
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"10", 2, &s10);
    /* AFF_NUMERIC (2) vs AFF_NONE (5): "42" == 42 */
    CHECK(mvcc_cmp_cells_affinity(&i42, 2, &s42, 5, 0) == 0);
    CHECK(mvcc_cmp_cells_affinity(&s42, 5, &i42, 2, 0) == 0);
    /* AFF_TEXT (1) vs AFF_NONE (5): "10" vs 9 => "10" < "9" */
    CHECK(mvcc_cmp_cells_affinity(&s10, 1, &i9, 5, 0) < 0);
    CHECK(mvcc_cmp_cells_affinity(&i9, 5, &s10, 1, 0) > 0);
    mvcc_value_clear(&s42);
    mvcc_value_clear(&s10);
}

static void checked_row_pushers(void) {
    /* 1. Empty 0-width row (zero-alloc) */
    SqlResultRows empty = {0};
    mvcc_results_push_empty(&empty);
    CHECK(empty.rows.len == 1);
    SqlResultRow *er = (SqlResultRow *)empty.rows.ptr;
    CHECK(er[0].values.len == 0 && !er[0].has_rowid);
    mvcc_results_drop(&empty);

    /* 2. Clone single row & clone all rows (deep copy verified after drop) */
    SqlResultRows src = {0};
    SqlResultRow r = {0};
    mvcc_result_row_init(&r, 2);
    r.rowid = 77;
    r.has_rowid = true;
    SqlResultCell *rc = (SqlResultCell *)r.values.ptr;
    rc[0].tag = SQLITE_INTEGER;
    rc[0].i = 123;
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"hello", 5, &rc[1]);
    mvcc_results_push(&src, &r);

    SqlResultRows cloned_one = {0};
    CHECK(!mvcc_results_push_clone(&cloned_one, &src, 1, true));
    CHECK(mvcc_results_push_clone(&cloned_one, &src, 0, true));
    CHECK(mvcc_results_push_clone(&cloned_one, &src, 0, false));

    SqlResultRows cloned_all = {0};
    mvcc_results_clone_all(&cloned_all, &src);

    /* Drop source first; clones must own independent text buffers */
    mvcc_results_drop(&src);
    CHECK(cloned_one.rows.len == 2 && cloned_all.rows.len == 1);
    SqlResultRow *co = (SqlResultRow *)cloned_one.rows.ptr;
    CHECK(co[0].has_rowid && co[0].rowid == 77);
    CHECK(!co[1].has_rowid && co[1].rowid == 0);
    SqlResultCell *c0 = (SqlResultCell *)co[0].values.ptr;
    CHECK(c0[0].tag == SQLITE_INTEGER && c0[0].i == 123);
    CHECK(c0[1].tag == SQLITE_TEXT && c0[1].data.len == 5 &&
          memcmp(c0[1].data.ptr, "hello", 5) == 0);

    /* 3. Pair joins: INNER, USING skip mask, LEFT NULL with empty right, OOB */
    SqlResultRows right = {0};
    SqlResultRow rr = {0};
    mvcc_result_row_init(&rr, 2);
    SqlResultCell *rrc = (SqlResultCell *)rr.values.ptr;
    rrc[0].tag = SQLITE_INTEGER;
    rrc[0].i = 999;
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"world", 5, &rrc[1]);
    mvcc_results_push(&right, &rr);

    SqlResultRows joined = {0};
    CHECK(!mvcc_results_push_pair(&joined, &cloned_all, 5, &right, 0, false, 2, 0));
    CHECK(!mvcc_results_push_pair(&joined, &cloned_all, 0, &right, 5, false, 2, 0));
    CHECK(mvcc_results_push_pair(&joined, &cloned_all, 0, &right, 0, false, 2, 0));
    CHECK(mvcc_results_push_pair(&joined, &cloned_all, 0, &right, 0, false, 2, 1));
    SqlResultRows empty_right = {0};
    CHECK(mvcc_results_push_pair(&joined, &cloned_all, 0, &empty_right, 0, true, 2, 1));
    CHECK(joined.rows.len == 3);
    SqlResultRow *jr = (SqlResultRow *)joined.rows.ptr;
    CHECK(jr[0].values.len == 4 && ((SqlResultCell *)jr[0].values.ptr)[2].i == 999);
    CHECK(jr[1].values.len == 3 &&
          ((SqlResultCell *)jr[1].values.ptr)[2].tag == SQLITE_TEXT &&
          memcmp(((SqlResultCell *)jr[1].values.ptr)[2].data.ptr, "world", 5) == 0);
    CHECK(jr[2].values.len == 3 && ((SqlResultCell *)jr[2].values.ptr)[2].tag == SQLITE_NULL);

    /* 4. Left row + borrowed stack right values */
    char stack_txt[8] = "stack!!";
    SqlResultCell rvals[2] = {0};
    rvals[0].tag = SQLITE_INTEGER;
    rvals[0].i = -42;
    rvals[1].tag = SQLITE_TEXT;
    rvals[1].borrowed = true;
    rvals[1].data.ptr = (uint8_t *)stack_txt;
    rvals[1].data.len = 7;
    SqlResultRows lv_out = {0};
    CHECK(!mvcc_results_push_left_vals(&lv_out, &cloned_all, 3, rvals, 2));
    CHECK(mvcc_results_push_left_vals(&lv_out, &cloned_all, 0, rvals, 2));
    memset(stack_txt, 'X', sizeof(stack_txt));
    CHECK(lv_out.rows.len == 1);
    SqlResultRow *lr0 = (SqlResultRow *)lv_out.rows.ptr;
    CHECK(lr0->values.len == 4);
    SqlResultCell *lrc = (SqlResultCell *)lr0->values.ptr;
    CHECK(lrc[2].tag == SQLITE_INTEGER && lrc[2].i == -42);
    CHECK(lrc[3].tag == SQLITE_TEXT && !lrc[3].borrowed &&
          lrc[3].data.len == 7 && memcmp(lrc[3].data.ptr, "stack!!", 7) == 0);

    /* 5. Direct in-place alloc_row + pop */
    SqlResultRows ar = {0};
    mvcc_results_alloc_row(&ar, 2, 99, true);
    CHECK(ar.rows.len == 1);
    SqlResultRow *ar0 = (SqlResultRow *)ar.rows.ptr;
    CHECK(ar0->values.len == 2 && ar0->has_rowid && ar0->rowid == 99);
    SqlResultCell *arc = (SqlResultCell *)ar0->values.ptr;
    CHECK(arc[0].tag == SQLITE_NULL && arc[1].tag == SQLITE_NULL);
    mvcc_value_copy(SQLITE_TEXT, 0, (const uint8_t *)"temp", 4, &arc[0]);
    mvcc_results_pop(&ar);
    CHECK(ar.rows.len == 0);
    mvcc_results_drop(&ar);

    mvcc_results_drop(&lv_out);
    mvcc_results_drop(&joined);
    mvcc_results_drop(&right);
    mvcc_results_drop(&cloned_all);
    mvcc_results_drop(&cloned_one);
}

static void checked_repl_codec(void) {
    /* 1. Storage-value bit identity (+0.0 vs -0.0 must differ!) */
    SqlResultCell a = {0}, b = {0};
    a.tag = SQLITE_FLOAT; a.f = 0.0;
    b.tag = SQLITE_FLOAT; b.f = -0.0;
    CHECK(!mvcc_repl_same_storage_val(&a, &b));
    b.f = 0.0;
    CHECK(mvcc_repl_same_storage_val(&a, &b));
    a.tag = SQLITE_NULL; b.tag = SQLITE_NULL;
    CHECK(mvcc_repl_same_storage_val(&a, &b));
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("abc"), &a);
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("abc"), &b);
    CHECK(mvcc_repl_same_storage_val(&a, &b));
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("abd"), &b);
    CHECK(!mvcc_repl_same_storage_val(&a, &b));
    mvcc_value_copy(SQLITE_NULL, 0, LITERAL(""), &a);
    mvcc_value_copy(SQLITE_NULL, 0, LITERAL(""), &b);

    /* 2. FNV-1a 63-bit hash & log key round-trip */
    CHECK(mvcc_repl_fnv1a_63(LITERAL("slot_a")) > 0);
    CHECK(mvcc_repl_fnv1a_63(LITERAL("slot_a")) != mvcc_repl_fnv1a_63(LITERAL("slot_b")));
    int64_t lk = mvcc_repl_log_key(UINT64_C(0x123456789AB), 42);
    CHECK(mvcc_repl_log_key_lsn(lk) == UINT64_C(0x123456789AB));
    CHECK(mvcc_repl_log_key_chunk(lk) == 42);

    /* 3. Slot encode/decode + corrupt truncation */
    Bytes slot_buf = {0};
    mvcc_repl_slot_encode(10, 20, 7, LITERAL("my_slot"), &slot_buf);
    uint64_t c = 0, s = 0, noff = 0, nlen = 0;
    uint32_t fl = 0;
    CHECK(mvcc_repl_slot_decode(slot_buf.data.ptr, slot_buf.data.len, &c, &s, &fl, &noff, &nlen));
    CHECK(c == 10 && s == 20 && fl == 7 && nlen == 7);
    CHECK(memcmp(slot_buf.data.ptr + noff, "my_slot", 7) == 0);
    for (uint64_t cut = 0; cut < slot_buf.data.len; ++cut)
        CHECK(!mvcc_repl_slot_decode(slot_buf.data.ptr, cut, &c, &s, &fl, &noff, &nlen));
    mvcc_buffer_free(&slot_buf);

    /* 4. Record encode + validate across all integer widths, float, text, blob, null */
    SqlResultCell cells[12] = {0};
    cells[0].tag = SQLITE_NULL;
    cells[1].tag = SQLITE_INTEGER; cells[1].i = 0;
    cells[2].tag = SQLITE_INTEGER; cells[2].i = 1;
    cells[3].tag = SQLITE_INTEGER; cells[3].i = -42;
    cells[4].tag = SQLITE_INTEGER; cells[4].i = 20000;
    cells[5].tag = SQLITE_INTEGER; cells[5].i = -5000000;
    cells[6].tag = SQLITE_INTEGER; cells[6].i = 1000000000;
    cells[7].tag = SQLITE_INTEGER; cells[7].i = INT64_C(-100000000000);
    cells[8].tag = SQLITE_INTEGER; cells[8].i = INT64_C(0x123456789ABCDEF0);
    cells[9].tag = SQLITE_FLOAT;   cells[9].f = 3.25;
    mvcc_value_copy(SQLITE_TEXT, 0, LITERAL("hello"), &cells[10]);
    mvcc_value_copy(SQLITE_BLOB, 0, (const uint8_t *)"\x01\x00\xFF", 3, &cells[11]);

    Bytes rec = {0};
    mvcc_repl_encode_cells_record(cells, 12, &rec);
    CHECK(rec.data.len > 0);
    CHECK(mvcc_repl_validate_raw_record(rec.data.ptr, rec.data.len));
    for (uint64_t cut = 1; cut < rec.data.len; ++cut)
        CHECK(!mvcc_repl_validate_raw_record(rec.data.ptr, cut));

    /* 5. Row frame encode/parse/decode + corrupt rejection */
    Bytes pk_rec = {0};
    mvcc_repl_encode_cells_record(&cells[10], 1, &pk_rec);
    Bytes tx_stream = {0};
    mvcc_repl_append_begin(&tx_stream, 5, 99, 0);
    mvcc_repl_append_row(&tx_stream, DB_REPL_OP_UPDATE, 7, 700, 1234,
                         pk_rec.data.ptr, pk_rec.data.len, rec.data.ptr, rec.data.len);
    mvcc_repl_append_commit(&tx_stream, 5);

    Vec eps = {0};
    CHECK(mvcc_repl_collect_epochs(tx_stream.data.ptr, tx_stream.data.len, &eps) == 0);
    CHECK(eps.len == 1 && ((const uint64_t *)eps.ptr)[0] == 700);
    mvcc_repl_u64_vec_drop(&eps);
    CHECK(mvcc_repl_collect_epochs(tx_stream.data.ptr, tx_stream.data.len - 1, &eps) == -1);
    mvcc_repl_u64_vec_drop(&eps);

    /* Extract the REPL_REC_ROW payload (skip BEGIN 5+20=25 bytes, then 5-byte rec hdr) */
    const uint8_t *row_body = tx_stream.data.ptr + 30;
    uint64_t row_blen = tx_stream.data.len - 30 - 13; /* minus COMMIT 5+8=13 */
    SqlReplRowFrame frame = {0};
    CHECK(mvcc_repl_parse_row_frame(row_body, row_blen, &frame));
    CHECK(frame.op == DB_REPL_OP_UPDATE && frame.has_old_pk && frame.has_after);
    CHECK(frame.table_id == 7 && frame.table_epoch == 700 && frame.rowid == 1234);
    for (uint64_t cut = 0; cut < row_blen; ++cut)
        CHECK(!mvcc_repl_parse_row_frame(row_body, cut, &frame));

    SqlReplSchemaCache *cache = mvcc_repl_cache_new();
    CHECK(cache != NULL);
    /* Corrupt schema bytes must cleanly fail without leaking */
    CHECK(!mvcc_repl_cache_parse_put(cache, (const uint8_t *)"\x00\x01\x02", 3));
    SqlReplDecodedRow dec = {0};
    CHECK(mvcc_repl_decode_row_event(row_body, row_blen, &frame, cache, &dec));
    CHECK(dec.cols.len == 12 && dec.old_pk.len == 1);
    const SqlReplVal *dv = (const SqlReplVal *)dec.cols.ptr;
    CHECK(dv[0].type == SQLITE_NULL);
    CHECK(dv[1].type == SQLITE_INTEGER && dv[1].i == 0);
    CHECK(dv[2].type == SQLITE_INTEGER && dv[2].i == 1);
    CHECK(dv[3].type == SQLITE_INTEGER && dv[3].i == -42);
    CHECK(dv[4].type == SQLITE_INTEGER && dv[4].i == 20000);
    CHECK(dv[5].type == SQLITE_INTEGER && dv[5].i == -5000000);
    CHECK(dv[6].type == SQLITE_INTEGER && dv[6].i == 1000000000);
    CHECK(dv[7].type == SQLITE_INTEGER && dv[7].i == INT64_C(-100000000000));
    CHECK(dv[8].type == SQLITE_INTEGER && dv[8].i == INT64_C(0x123456789ABCDEF0));
    CHECK(dv[9].type == SQLITE_FLOAT   && dv[9].f == 3.25);
    CHECK(dv[10].type == SQLITE_TEXT && dv[10].data.len == 5 &&
          strcmp((const char *)dv[10].data.ptr, "hello") == 0);
    CHECK(dv[11].type == SQLITE_BLOB && dv[11].data.len == 3 &&
          memcmp(dv[11].data.ptr, "\x01\x00\xFF", 3) == 0);
    const SqlReplVal *pkv = (const SqlReplVal *)dec.old_pk.ptr;
    CHECK(pkv[0].type == SQLITE_TEXT && strcmp((const char *)pkv[0].data.ptr, "hello") == 0);
    mvcc_repl_decoded_row_drop(&dec);

    /* Corrupt DDL payloads must cleanly fail without leaking */
    SqlReplDdlEvent dev = {0};
    CHECK(!mvcc_repl_parse_ddl((const uint8_t *)"\x01\x00\x00", 3, cache, &dev));
    mvcc_repl_ddl_drop(&dev);
    CHECK(!mvcc_repl_parse_ddl((const uint8_t *)"\x7F", 1, cache, &dev));
    mvcc_repl_ddl_drop(&dev);
    mvcc_repl_cache_free(cache);

    /* 6. ALTER ADD COLUMN last-column extractor */
    CString col = {0};
    const char *sql1 = "CREATE TABLE t(id INTEGER PRIMARY KEY, \"a,b\" TEXT DEFAULT 'x,y)', z INT DEFAULT (1+2))";
    CHECK(mvcc_repl_extract_last_col_def((const uint8_t *)sql1, strlen(sql1), &col));
    CHECK(col.ptr != NULL && strcmp((const char *)col.ptr, "z INT DEFAULT (1+2)") == 0);
    mvcc_repl_cstring_drop(&col);
    CHECK(!mvcc_repl_extract_last_col_def(LITERAL("CREATE TABLE t(only_one INT)"), &col));
    mvcc_repl_cstring_drop(&col);

    /* 7. Checked scan list with limit */
    SqlReplScanList sl = {0};
    mvcc_repl_scan_init(&sl, 2, 0);
    CHECK(mvcc_repl_scan_push(&sl, 10, LITERAL("row1")));
    CHECK(mvcc_repl_scan_push(&sl, 20, LITERAL("row2")));
    CHECK(!mvcc_repl_scan_push(&sl, 30, LITERAL("row3")));
    CHECK(sl.rows.len == 2);
    const SqlReplRawRow *sr = (const SqlReplRawRow *)sl.rows.ptr;
    CHECK(sr[0].key == 10 && sr[0].data.data.len == 4 && memcmp(sr[0].data.data.ptr, "row1", 4) == 0);
    CHECK(sr[1].key == 20 && sr[1].data.data.len == 4 && memcmp(sr[1].data.data.ptr, "row2", 4) == 0);
    mvcc_repl_scan_drop(&sl);

    mvcc_buffer_free(&tx_stream);
    mvcc_buffer_free(&pk_rec);
    mvcc_buffer_free(&rec);
    mvcc_value_copy(SQLITE_NULL, 0, LITERAL(""), &cells[10]);
    mvcc_value_copy(SQLITE_NULL, 0, LITERAL(""), &cells[11]);
}

static void checked_stmt_meta_scan_and_exists_plans(void) {
    /* 1. Prepared statement column origin metadata (SqlStmtMeta) */
    SqlStmtMeta meta = {0};
    mvcc_stmt_meta_push(&meta, LITERAL("id"), true, LITERAL("INTEGER"), true,
                        LITERAL("main"), true, LITERAL("users"), true, LITERAL("id"), true);
    mvcc_stmt_meta_push(&meta, LITERAL("expr"), true, LITERAL(""), true,
                        LITERAL(""), false, LITERAL(""), false, LITERAL(""), false);
    CHECK(meta.items.len == 2);
    const SqlStmtColMeta *cm = (const SqlStmtColMeta *)meta.items.ptr;
    CHECK(strcmp((const char *)cm[0].name.ptr, "id") == 0);
    CHECK(strcmp((const char *)cm[0].decl_type.ptr, "INTEGER") == 0);
    CHECK(strcmp((const char *)cm[0].db_name.ptr, "main") == 0);
    CHECK(strcmp((const char *)cm[0].table_name.ptr, "users") == 0);
    CHECK(strcmp((const char *)cm[0].origin_name.ptr, "id") == 0);
    CHECK(strcmp((const char *)cm[1].name.ptr, "expr") == 0);
    CHECK(cm[1].decl_type.ptr == NULL && cm[1].db_name.ptr == NULL &&
          cm[1].table_name.ptr == NULL && cm[1].origin_name.ptr == NULL);
    CHECK(!mvcc_stmt_meta_set_name(&meta, 2, LITERAL("oob"), true));
    CHECK(mvcc_stmt_meta_set_name(&meta, 1, LITERAL("alias_col"), true));
    CHECK(strcmp((const char *)((const SqlStmtColMeta *)meta.items.ptr)[1].name.ptr, "alias_col") == 0);
    mvcc_stmt_meta_drop(&meta);
    CHECK(meta.items.len == 0 && meta.items.ptr == NULL);

    /* 2. Checked range scan collector (SqlScanCollector) */
    SqlScanCollector sc = {0};
    mvcc_scan_collector_push(&sc, 10, LITERAL("alpha"));
    mvcc_scan_collector_push(&sc, 20, LITERAL(""));
    mvcc_scan_collector_push(&sc, 30, LITERAL("beta"));
    CHECK(sc.rows.len == 3);
    const SqlScanRow *sr = (const SqlScanRow *)sc.rows.ptr;
    CHECK(sr[0].key == 10 && sr[0].len == 5 &&
          strcmp((const char *)(bytes_ptr(&sc.data) + sr[0].off), "alpha") == 0);
    CHECK(sr[1].key == 20 && sr[1].len == 0 && bytes_ptr(&sc.data)[sr[1].off] == 0);
    CHECK(sr[2].key == 30 && sr[2].len == 4 &&
          strcmp((const char *)(bytes_ptr(&sc.data) + sr[2].off), "beta") == 0);
    mvcc_scan_collector_drop(&sc);
    CHECK(sc.rows.len == 0 && sc.data.data.len == 0);

    /* 3. Heap-stable EXISTS fast plans inside SqlExecCache */
    SqlExecCache *ec = mvcc_exec_cache_new();
    CHECK(ec != NULL);
    uint8_t dummy_exprs[40] = {0};
    uint8_t dummy_sig = 0;
    CHECK(mvcc_cache_exists_plan_find(ec, &dummy_exprs[0], &dummy_sig) == NULL);
    SqlExistsPlan *p0 = mvcc_cache_exists_plan_push(ec, &dummy_exprs[0], &dummy_sig);
    CHECK(p0 != NULL && p0->expr == &dummy_exprs[0] && p0->outer_cols_sig == &dummy_sig && p0->tried_fast);
    p0->scope_id = 777;
    /* Force many Vec growths and verify p0 remains heap-stable (no nested-EXISTS UAF!) */
    for (uint64_t k = 1; k <= 32; ++k) {
        SqlExistsPlan *pk = mvcc_cache_exists_plan_push(ec, &dummy_exprs[k], &dummy_sig);
        CHECK(pk != NULL && pk->expr == &dummy_exprs[k]);
    }
    CHECK(mvcc_cache_exists_plan_find(ec, &dummy_exprs[0], &dummy_sig) == p0);
    CHECK(p0->scope_id == 777);
    /* Newest-first shadowing for recursive CTE scopes */
    SqlExistsPlan *p0_newer = mvcc_cache_exists_plan_push(ec, &dummy_exprs[0], &dummy_sig);
    CHECK(p0_newer != p0 && mvcc_cache_exists_plan_find(ec, &dummy_exprs[0], &dummy_sig) == p0_newer);
    /* Attach owned CTE columns and verify automatic drop on cache free */
    SqlResultColumns src_cols = {0};
    mvcc_columns_init(&src_cols, 1);
    mvcc_column_set((SqlResultColumn *)src_cols.values.ptr, 1, 0,
                    LITERAL("cte"), true, LITERAL("x"), true, INTEGER_AFF, BINARY, false, false);
    CHECK(mvcc_cache_exists_plan_cte_cols(p0_newer, (const SqlResultColumn *)src_cols.values.ptr,
                                          1, LITERAL("alias_cte")));
    CHECK(p0_newer->cols.values.len == 1);
    const SqlResultColumn *pc = (const SqlResultColumn *)p0_newer->cols.values.ptr;
    CHECK(strcmp((const char *)pc[0].table.ptr, "alias_cte") == 0 &&
          strcmp((const char *)pc[0].name.ptr, "x") == 0);
    mvcc_columns_drop(&src_cols);
    mvcc_exec_cache_free(ec);
}

static void checked_join_scratch(void) {
    /* 1. Checked pointer Vec (SqlExprVec) */
    SqlExprVec ev = {0};
    uint8_t dummy[8] = {0};
    for (int i = 0; i < 8; ++i)
        mvcc_expr_vec_push(&ev, &dummy[i]);
    CHECK(ev.items.len == 8);
    const NativeExprBinding *evp = (const NativeExprBinding *)ev.items.ptr;
    for (int i = 0; i < 8; ++i)
        CHECK(evp[i].node == &dummy[i]);
    mvcc_expr_vec_resize(&ev, 3);
    CHECK(ev.items.len == 3);
    mvcc_expr_vec_resize(&ev, 10);
    CHECK(ev.items.len == 10);
    evp = (const NativeExprBinding *)ev.items.ptr;
    for (int i = 0; i < 10; ++i)
        CHECK(evp[i].node == NULL);
    mvcc_expr_vec_drop(&ev);
    CHECK(ev.items.len == 0 && ev.items.ptr == NULL);

    /* 2. Checked join predicate facts Vec (SqlJoinFactsVec) */
    SqlJoinFactsVec fv = {0};
    mvcc_join_facts_resize(&fv, 6);
    CHECK(fv.items.len == 6 && fv.items.ptr != NULL);
    SqlJoinPredicate *fp = (SqlJoinPredicate *)fv.items.ptr;
    for (int i = 0; i < 6; ++i)
        CHECK(fp[i].mask == 0 && fp[i].target == 0 && !fp[i].used);
    mvcc_join_facts_drop(&fv);
    CHECK(fv.items.len == 0 && fv.items.ptr == NULL);

    /* 3. Packed per-table join pushdowns + remaining predicates (SqlJoinPushes) */
    NativeExprBinding exprs[5];
    for (int i = 0; i < 5; ++i) exprs[i].node = &dummy[i];
    SqlJoinPredicate facts[5] = {0};
    /* Pred 0: single-table for table 0 -> pushed to table 0 */
    facts[0].mask = 1ULL << 0;
    /* Pred 1: single-table for table 2 -> pushed to table 2 */
    facts[1].mask = 1ULL << 2;
    /* Pred 2: cross-table (0 & 1) -> goes to rem */
    facts[2].mask = (1ULL << 0) | (1ULL << 1);
    /* Pred 3: single-table for table 0 again -> pushed to table 0 */
    facts[3].mask = 1ULL << 0;
    /* Pred 4: single-table for table 1, which is not allowed (e.g. RIGHT of LEFT JOIN) -> rem */
    facts[4].mask = 1ULL << 1;

    SqlJoinPushes pushes = {0};
    SqlExprVec rem = {0};
    uint64_t allowed = (1ULL << 0) | (1ULL << 2);
    uint64_t nrem = mvcc_join_pushes_bind(facts, exprs, 5, 3, allowed, 0, &pushes, &rem, true);
    CHECK(nrem == 2 && rem.items.len == 2);
    const int32_t *counts = (const int32_t *)pushes.counts.ptr;
    const NativeExprListPtr *ptrs = (const NativeExprListPtr *)pushes.ptrs.ptr;
    CHECK(counts[0] == 2 && counts[1] == 0 && counts[2] == 1);
    CHECK(ptrs[0].ptr[0].node == &dummy[0] && ptrs[0].ptr[1].node == &dummy[3]);
    CHECK(ptrs[2].ptr[0].node == &dummy[1]);
    const NativeExprBinding *remp = (const NativeExprBinding *)rem.items.ptr;
    CHECK(remp[0].node == &dummy[2] && remp[1].node == &dummy[4]);
    mvcc_join_pushes_drop(&pushes);
    mvcc_expr_vec_drop(&rem);
    CHECK(pushes.exprs.len == 0 && pushes.ptrs.len == 0);

    /* 4. 8-byte aligned zeroed spill buffer (SqlScratchU64) */
    SqlScratchU64 scratch = {0};
    mvcc_scratch_u64_zero(&scratch, 35); /* ceil(35/8) = 5 words = 40 bytes */
    CHECK(scratch.words.len == 5 && ((uintptr_t)scratch.words.ptr % 8) == 0);
    uint64_t *wp = (uint64_t *)scratch.words.ptr;
    for (int i = 0; i < 5; ++i) {
        CHECK(wp[i] == 0);
        wp[i] = 0xDEADBEEF00000000ULL | (uint64_t)i;
    }
    mvcc_scratch_u64_zero(&scratch, 64); /* grow + re-zero */
    CHECK(scratch.words.len == 8);
    wp = (uint64_t *)scratch.words.ptr;
    for (int i = 0; i < 8; ++i) CHECK(wp[i] == 0);
    mvcc_scratch_u64_zero(&scratch, 0);
    CHECK(scratch.words.len == 1 && scratch.words.ptr != NULL && ((uint64_t *)scratch.words.ptr)[0] == 0);
    /* 5. Prefix-preserving grow for savepoints / reusable byte buffers */
    mvcc_scratch_u64_grow(&scratch, 24); /* 3 words */
    CHECK(scratch.words.len == 3);
    wp = (uint64_t *)scratch.words.ptr;
    wp[0] = 0x1111ULL; wp[1] = 0x2222ULL; wp[2] = 0x3333ULL;
    mvcc_scratch_u64_grow(&scratch, 48); /* 6 words; first 3 preserved, last 3 zeroed */
    CHECK(scratch.words.len == 6);
    wp = (uint64_t *)scratch.words.ptr;
    CHECK(wp[0] == 0x1111ULL && wp[1] == 0x2222ULL && wp[2] == 0x3333ULL);
    CHECK(wp[3] == 0 && wp[4] == 0 && wp[5] == 0);
    mvcc_scratch_u64_grow(&scratch, 8); /* no-op when already large enough */
    CHECK(scratch.words.len == 6 && ((uint64_t *)scratch.words.ptr)[2] == 0x3333ULL);
    mvcc_scratch_u64_drop(&scratch);
    CHECK(scratch.words.len == 0 && scratch.words.ptr == NULL);

    /* 6. Prefix-preserving pointer vec ensure (CatalogSnap.tables) */
    SqlExprVec pv = {0};
    mvcc_ptr_vec_ensure(&pv, 4);
    CHECK(pv.items.len == 4);
    NativeExprBinding *pvp = (NativeExprBinding *)pv.items.ptr;
    pvp[0].node = &dummy[0];
    pvp[3].node = &dummy[3];
    mvcc_ptr_vec_ensure(&pv, 16);
    CHECK(pv.items.len == 16);
    pvp = (NativeExprBinding *)pv.items.ptr;
    CHECK(pvp[0].node == &dummy[0] && pvp[1].node == NULL &&
          pvp[3].node == &dummy[3] && pvp[15].node == NULL);
    mvcc_expr_vec_drop(&pv);
    CHECK(pv.items.len == 0 && pv.items.ptr == NULL);

    /* 7. Checked CString copy, lowercase, join2, overwrite auto-drop, and drop */
    CString cs = {0};
    mvcc_cstring_copy(LITERAL("Hello_DB"), &cs);
    CHECK(cs.ptr != NULL && strcmp((const char *)cs.ptr, "Hello_DB") == 0);
    mvcc_cstring_lower(LITERAL("MyAlias_123Z"), &cs); /* auto-drops previous value */
    CHECK(cs.ptr != NULL && strcmp((const char *)cs.ptr, "myalias_123z") == 0);
    mvcc_cstring_join2(LITERAL("/var/db"), LITERAL("test.mvcc"), '/', &cs);
    CHECK(cs.ptr != NULL && strcmp((const char *)cs.ptr, "/var/db/test.mvcc") == 0);
    mvcc_cstring_join2((const uint8_t *)"\x01mem:", 5, LITERAL("shared1"), 0, &cs);
    CHECK(cs.ptr != NULL && memcmp(cs.ptr, "\x01mem:shared1", 13) == 0);
    mvcc_cstring_copy(NULL, 0, &cs);
    CHECK(cs.ptr == NULL);
    mvcc_cstring_drop(&cs);
    CHECK(cs.ptr == NULL);
}

int main(void) {
    checked_join_scratch();
    checked_stmt_meta_scan_and_exists_plans();
    checked_repl_codec();
    checked_row_pushers();
    exec_caches_and_scope();
    schema_transactions();
    schema_slot_conflicts();
    planner_costs();
    planner_stats();
    text_and_numbers();
    record_and_index();
    index_key_storage();
    scan_sets();
    hash_joins();
    projection_slots();
    returning_projection();
    join_predicates();
    join_costs();
    join_order();
    join_lookup();
    join_columns();
    streaming_join_admission();
    streaming_join_order();
    pipeline_plan();
    pipeline_rebind();
    index_coverage();
    plan_ownership();
    ordered_scans();
    plan_admission();
    plan_output();
    stream_columns();
    stream_ranges();
    compile_expressions();
    scan_ranges();
    secondary_ranges();
    membership();
    materialized_keys();
    collation_registry();
    declared_collations();
    stable_order();
    recursive_queue();
    window_frames();
    sql_buffers();
    parameter_storage();
    rename_ddl();
    add_column_boundary();
    table_schema();
    index_schema();
    table_index_snapshot();
    reopen_snapshot();
    long_autoindexes();
    catalog_definitions();
    trigger_sequence();
    view_sources();
    rowid_scopes();
    borrowed_operands();
    numeric_expressions();
    expression_depth();
    statement_ownership();
    literal_statements();
    prepare_metadata();
    scalar_buffers();
    scalar_selection();
    extension_values();
    syntax_facts();
    parser_slices();
    sql_input();
    puts("Checked SQL kernel tests passed");
    return 0;
}
