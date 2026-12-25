/* The checked aggregate owner takes temporary inputs and transfers its
 * result buffers to the SQL ABI. Test both sides of that contract. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mvcc_sqlite.h"
#include "../sqlite/core_api.h"

#define CHECK(ok) do { if (!(ok)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #ok); \
    exit(1); \
} } while (0)

enum { COUNT = 1, COUNT_STAR, SUM, TOTAL, AVG, MINIMUM, MAXIMUM, CONCAT };
static const uint8_t empty[] = "";

static bool step(SqlAggregates *a, uint64_t group, uint64_t column, int64_t times,
                 int type, int64_t i, double f, const uint8_t *p, uint64_t n) {
    return mvcc_aggs_step(a, group, column, times, type, 0, i, f, p, n,
                          0, 0, 0, empty, 0);
}

static SqlAggResult take(SqlAggregates *a, uint64_t group, uint64_t col, int type) {
    SqlAggResult r = {0};
    CHECK(mvcc_aggs_take(a, group, col, &r));
    CHECK(r.tag == type);
    return r;
}

static void weighted_sums(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false},
                          {TOTAL, 0, false}, {AVG, 0, false}};
    SqlAggregates *a = mvcc_aggs_new(specs, 4);
    mvcc_aggs_group(a, 7);
    mvcc_aggs_group(a, 91);
    CHECK(mvcc_aggs_representative(a, 1) == 91);
    CHECK(mvcc_aggs_representative(a, 2) == UINT64_MAX);
    CHECK(!step(a, 0, 4, 1, SQLITE_INTEGER, 6, 0, empty, 0));
    CHECK(!step(a, UINT64_MAX, 0, 1, SQLITE_INTEGER, 6, 0, empty, 0));
    CHECK(!step(a, 0, 0, 0, SQLITE_INTEGER, 6, 0, empty, 0));
    CHECK(step(a, 0, 0, 11, SQLITE_NULL, 0, 0, empty, 0));
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 11);
    CHECK(take(a, 1, 0, SQLITE_INTEGER).i == 0);
    CHECK(take(a, 1, 1, SQLITE_NULL).data.data.ptr == NULL);
    CHECK(take(a, 1, 2, SQLITE_FLOAT).f == 0.0);
    CHECK(take(a, 1, 3, SQLITE_NULL).data.data.ptr == NULL);
    for (int c = 1; c <= 3; ++c) {
        CHECK(step(a, 0, c, 2, SQLITE_INTEGER, INT64_MAX, 0, empty, 0));
    }
    take(a, 0, 1, 0);
    CHECK(take(a, 0, 2, SQLITE_FLOAT).f == 0x1p64);
    CHECK(take(a, 0, 3, SQLITE_FLOAT).f == 0x1p63);
    mvcc_aggs_reset(a);
    const uint8_t number[] = "  +13 ";
    CHECK(step(a, 0, 1, 5, SQLITE_TEXT, 0, 0, number, 6));
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 65);
    CHECK(step(a, 1, 1, 5, SQLITE_BLOB, 0, 0, number, 6));
    CHECK(take(a, 1, 1, SQLITE_FLOAT).f == 65.0);
    mvcc_aggs_free(a);
}

static void direct_records(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {MINIMUM, 0, false},
                          {MAXIMUM, 0, false}, {CONCAT, 0, false}, {SUM, 0, false},
                          {TOTAL, 0, false}};
    int32_t direct[] = {-2, -3, 1, 2, 2, -4, -5};
    SqlAggregates *a = mvcc_aggs_new(specs, 7);
    mvcc_aggs_group(a, 0);
    CHECK(!mvcc_aggs_direct(a, direct, 7, 2, 0));
    CHECK(mvcc_aggs_direct(a, direct, 7, 3, 0));
    memset(direct, 0xff, sizeof direct);
    uint8_t fallback[] = {0xc3, 0xa9, 'A'};
    mvcc_aggs_default(a, 2, SQLITE_TEXT, 'J', 0, 0, fallback, sizeof fallback);
    memset(fallback, 'x', sizeof fallback);
    uint8_t record[] = {3, 0, 19, 'a', 0, 'z'};
    const uint8_t explicit_null[] = {4, 0, 15, 0, 'b'};
    CHECK(!mvcc_aggs_record(a, 73, record, sizeof record - 1));
    CHECK(mvcc_aggs_record(a, 73, record, sizeof record));
    memset(record, 'x', sizeof record);
    CHECK(mvcc_aggs_record(a, -188, explicit_null, sizeof explicit_null));
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 6);
    SqlAggResult minimum = take(a, 0, 2, SQLITE_TEXT);
    SqlAggResult maximum = take(a, 0, 3, SQLITE_TEXT);
    SqlAggResult concat = take(a, 0, 4, SQLITE_TEXT);
    CHECK(take(a, 0, 5, SQLITE_INTEGER).i == 2);
    CHECK(take(a, 0, 6, SQLITE_FLOAT).f == 2.0);
    mvcc_aggs_free(a);
    CHECK(minimum.data.data.len == 3 && memcmp(minimum.data.data.ptr, "a\0z", 4) == 0);
    CHECK(maximum.data.data.len == 3 && maximum.subtype == 'J');
    CHECK(memcmp(maximum.data.data.ptr, "\xc3\xa9" "A", 4) == 0);
    CHECK(concat.data.data.len == 3 && memcmp(concat.data.data.ptr, maximum.data.data.ptr, 4) == 0);
    free(minimum.data.data.ptr);
    free(maximum.data.data.ptr);
    free(concat.data.data.ptr);
}

static void pinned_records(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {TOTAL, 0, false}};
    int32_t direct[] = {-2, 0, -4};
    CHECK(mvcc_aggs_direct_safe(specs, direct, 3, 2));
    CHECK(!mvcc_aggs_direct_safe(specs, direct, 3, 1));
    specs[1].coll = 3;
    CHECK(!mvcc_aggs_direct_safe(specs, direct, 3, 2));
    specs[1].coll = 0;
    direct[1] = -1;
    CHECK(!mvcc_aggs_direct_safe(specs, direct, 3, 2));
    direct[1] = 0;
    SqlAggregates *a = mvcc_aggs_new(specs, 3);
    mvcc_aggs_group(a, 0);
    CHECK(mvcc_aggs_direct(a, direct, 3, 2, 0));
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, (const uint8_t *)"t", 1, empty, 0);
    CHECK(tid >= 0);
    int iid = mvcc_engine_create_index(eng, tid, (const uint8_t *)"x", 1);
    CHECK(iid >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t record[] = {3, 0, 17, 'a', 'z'};
    for (int i = 1; i <= 3; ++i) {
        CHECK(mvcc_tx_put(tx, tid, i, record, sizeof record - (i == 3)) == 0);
        SqlIndexKey key = {0};
        CHECK(mvcc_index_key_value(&key, SQLITE_INTEGER, i, 0, empty, 0, 0, false));
        CHECK(mvcc_index_key_rowid(&key, i) && key.len <= sizeof key.local);
        CHECK(mvcc_tx_idx_put(tx, iid, key.local, key.len, i) == 0);
        mvcc_index_key_release(&key);
    }
    uint8_t first = 0, last = 0xff;
    Bytes lo = {{&first, 1, 1}}, hi = {{&last, 1, 1}};
    int32_t cancel = 1;
    SqlAggFilter *filter = mvcc_agg_filter_new();
    CHECK(mvcc_tx_agg_records(tx, tid, 1, 2, a, filter, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
    CHECK(mvcc_tx_agg_range(tx, iid, tid, &lo, &hi, a, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
    CHECK(mvcc_tx_agg_records(tx, tid, 1, 2, a, filter, NULL) == 0);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 3);
    CHECK(take(a, 0, 2, SQLITE_FLOAT).f == 4.0);
    mvcc_aggs_reset(a);
    CHECK(mvcc_agg_filter_range(filter, 0, 3, false, false, false, SQLITE_INTEGER, 2, 0,
                                false, SQLITE_INTEGER, 2, 0));
    CHECK(mvcc_tx_agg_records(tx, tid, 1, 3, a, filter, NULL) == 0);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 1);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 2);
    mvcc_aggs_reset(a);
    mvcc_agg_filter_clear(filter);
    CHECK(mvcc_tx_agg_range(tx, iid, tid, &lo, &hi, a, NULL) == -SQLITE_CORRUPT);
    mvcc_aggs_reset(a);
    CHECK(mvcc_engine_agg_records(eng, tid, 1, 3, a, filter, NULL) == 0);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 0);
    uint64_t version = 0;
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_agg_records(eng, tid, 1, 3, a, filter, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
    CHECK(mvcc_engine_agg_range(eng, iid, tid, &lo, &hi, a, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
    CHECK(mvcc_engine_agg_records(eng, tid, 1, 3, a, filter, NULL) == -SQLITE_CORRUPT);
    mvcc_aggs_reset(a);
    CHECK(mvcc_engine_agg_range(eng, iid, tid, &lo, &hi, a, NULL) == -SQLITE_CORRUPT);
    mvcc_aggs_reset(a);
    tx = mvcc_tx_begin(eng, 0);
    const uint8_t number[] = {3, 0, 1, 8};
    CHECK(mvcc_tx_put(tx, tid, 0, number, sizeof number) == 0);
    CHECK(mvcc_agg_filter_range(filter, 1, 3, false, false, false, SQLITE_INTEGER, 0, 0,
                                false, SQLITE_INTEGER, 10, 0));
    CHECK(mvcc_tx_agg_records(tx, tid, 0, 2, a, filter, NULL) == 1);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 0);
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_agg_records(eng, tid, 0, 2, a, filter, NULL) == 1);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 0);
    /* A PK-only filter with COUNT(*) never touches record bytes, even on a
     * damaged row whose rowid matches. */
    SqlAggSpec cspec[] = {{COUNT_STAR, 0, false}};
    int32_t cdirect[] = {-2};
    SqlAggregates *ca = mvcc_aggs_new(cspec, 1);
    mvcc_aggs_group(ca, 0);
    CHECK(mvcc_aggs_direct(ca, cdirect, 1, 2, 0));
    mvcc_agg_filter_clear(filter);
    CHECK(mvcc_agg_filter_range(filter, 0, 3, false, false, false, SQLITE_INTEGER, 3, 0,
                                false, SQLITE_INTEGER, 3, 0));
    CHECK(mvcc_engine_agg_records(eng, tid, 1, 3, ca, filter, NULL) == 0);
    CHECK(take(ca, 0, 0, SQLITE_INTEGER).i == 1);
    mvcc_aggs_free(ca);
    mvcc_aggs_free(a);
    mvcc_agg_filter_free(filter);
    mvcc_engine_free(eng);
}

static void cached_ranges(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {MINIMUM, 1, false}};
    int32_t direct[] = {-2, -4, 1};
    RangeAggPlan *p = mvcc_range_agg_new(42, 5, 2, 2, 0, specs, direct, 3);
    memset(specs, 0, sizeof specs);
    memset(direct, 0, sizeof direct);
    CHECK(mvcc_range_agg_slot(p, 42, 5, 3, 3) == 2);
    CHECK(mvcc_range_agg_slot(p, 43, 5, 3, 3) == -1);
    CHECK(mvcc_range_agg_slot(p, 42, 6, 3, 3) == -1);
    CHECK(mvcc_range_agg_slot(p, 42, 5, 2, 3) == -1);
    CHECK(mvcc_range_agg_slot(p, 42, 5, 3, 2) == -1);
    CHECK(mvcc_range_agg_match(p, 1, SUM, false));
    CHECK(!mvcc_range_agg_match(p, 1, SUM, true));
    CHECK(mvcc_range_agg_match(p, 2, MINIMUM, true));
    CHECK(!mvcc_range_agg_match(p, 2, MAXIMUM, false));
    CHECK(!mvcc_range_agg_match(p, UINT64_MAX, SUM, false));
    SqlAggregates *a = mvcc_range_agg_open(p);
    SqlAggregates *b = mvcc_range_agg_open(p);
    mvcc_range_agg_free(p);
    const uint8_t value[] = {3, 0, 15, 'a'}, cap[] = {3, 0, 15, 'B'};
    CHECK(mvcc_aggs_record(a, 11, value, sizeof value));
    CHECK(mvcc_aggs_record(a, 12, cap, sizeof cap));
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 2);
    SqlAggResult min = take(a, 0, 2, SQLITE_TEXT);
    CHECK(min.data.data.len == 1 && memcmp(min.data.data.ptr, "a", 2) == 0);
    free(min.data.data.ptr);
    CHECK(take(b, 0, 0, SQLITE_INTEGER).i == 0);
    mvcc_aggs_free(a);
    mvcc_aggs_free(b);
    p = mvcc_range_agg_new(42, 5, 2, 2, 0, specs, direct, 3);
    CHECK(mvcc_range_agg_slot(p, 42, 5, 3, 3) == -1);
    mvcc_range_agg_free(p);

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(k text collate nocase,v integer);"
        "insert into t values('a',1),('C',2),('M',4),('Y',8);"
        "alter table t add column d text default 'old';"
        "insert into t values('n',16,null);"
        "create index ix on t(k desc);", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db,
        "select count(*),sum(v),sum(length(d)) from t as x indexed by ix "
        "where x.k between ?1 and ?2||''", -1, &st, NULL) == SQLITE_OK);
    char long_key[1024];
    memset(long_key, 'm', sizeof long_key);
    for (int i = 0; i < 3; ++i) {
        CHECK(sqlite3_bind_text(st, 1, i ? "c" : "a", -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_bind_text(st, 2, i == 2 ? "N" : long_key,
                                i == 2 ? -1 : (int)sizeof long_key, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == (i == 1 ? 2 : 3));
        CHECK(sqlite3_column_int(st, 1) == (i == 2 ? 22 : 7 - i));
        CHECK(sqlite3_column_int(st, 2) == (i ? 6 : 9));
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void direct_keys(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {MINIMUM, 0, false}, {SUM, 0, false},
                          {MAXIMUM, 0, false}, {TOTAL, 0, false}};
    int32_t direct[] = {-2, 1, -5, 2, 0};
    int32_t columns[] = {1, 2};
    uint8_t affinities[] = {3, 1};
    bool desc[] = {false, true};
    SqlAggregates *a = mvcc_aggs_new(specs, 5);
    mvcc_aggs_group(a, 0);
    CHECK(mvcc_aggs_direct(a, direct, 5, 3, 0));
    CHECK(mvcc_aggs_index(a, columns, affinities, desc, 2));
    desc[1] = false;
    const uint8_t encoded[] = {'a', 0, 'b'};
    SqlIndexKey key = {0};
    CHECK(mvcc_index_key_value(&key, SQLITE_INTEGER, 37, 0, empty, 0, 0, false));
    CHECK(mvcc_index_key_value(&key, SQLITE_TEXT, 0, 0, encoded, 3, 0, true));
    CHECK(mvcc_aggs_key(a, 10, key.local, key.len - 1) == -1);
    CHECK(mvcc_aggs_key(a, 10, key.local, key.len) == 0);
    mvcc_index_key_truncate(&key, 0);
    CHECK(mvcc_index_key_value(&key, SQLITE_INTEGER, INT64_MIN, 0, empty, 0, 0, false));
    CHECK(mvcc_aggs_key(a, 20, key.local, key.len) == 1);
    mvcc_index_key_release(&key);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 1);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 37);
    CHECK(take(a, 0, 2, SQLITE_INTEGER).i == 1);
    SqlAggResult max = take(a, 0, 3, SQLITE_TEXT);
    CHECK(take(a, 0, 4, SQLITE_FLOAT).f == 10);
    mvcc_aggs_free(a);
    CHECK(max.data.data.len == 3 && memcmp(max.data.data.ptr, "a\0b", 4) == 0);
    free(max.data.data.ptr);
}

static void pinned_keys(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {MINIMUM, 0, false}};
    int32_t direct[] = {-2, 0, 1}, columns[] = {1};
    uint8_t affinity[] = {3}, end = 0xff;
    bool desc[] = {true};
    Bytes lo = {0}, hi = {{&end, 1, 1}};
    SqlAggregates *a = mvcc_aggs_new(specs, 3);
    mvcc_aggs_group(a, 0);
    CHECK(mvcc_aggs_direct(a, direct, 3, 2, 0));
    CHECK(mvcc_aggs_index(a, columns, affinity, desc, 1));
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, (const uint8_t *)"t", 1, empty, 0);
    CHECK(tid >= 0);
    int idx = mvcc_engine_create_index(eng, tid, (const uint8_t *)"x", 1);
    CHECK(idx >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    for (int rowid = 1; rowid <= 3; ++rowid) {
        SqlIndexKey key = {0};
        int64_t v = rowid == 3 ? INT64_MIN : 5 * rowid;
        CHECK(mvcc_index_key_value(&key, SQLITE_INTEGER, v, 0, empty, 0, 0, true));
        CHECK(mvcc_index_key_rowid(&key, rowid));
        CHECK(mvcc_tx_idx_put(tx, idx, key.local, key.len, rowid) == 0);
        mvcc_index_key_release(&key);
        if (rowid == 2) {
            int32_t cancel = 1;
            CHECK(mvcc_tx_agg_keys(tx, idx, &lo, &hi, a, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
            CHECK(mvcc_tx_agg_keys(tx, idx, &lo, &hi, a, NULL) == 0);
            CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
            CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 3);
            CHECK(take(a, 0, 2, SQLITE_INTEGER).i == 5);
            mvcc_aggs_reset(a);
        }
    }
    /* The ambiguous key sorts last. Earlier steps must be rolled back. */
    CHECK(mvcc_tx_agg_keys(tx, idx, &lo, &hi, a, NULL) == 1);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 0);
    uint64_t version = 0;
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_agg_keys(eng, idx, &lo, &hi, a, NULL) == 1);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 0);
    tx = mvcc_tx_begin(eng, 0);
    const uint8_t malformed[] = {0x10};
    CHECK(mvcc_tx_idx_put(tx, idx, malformed, sizeof malformed, 4) == 0);
    CHECK(mvcc_tx_agg_keys(tx, idx, &lo, &hi, a, NULL) == -SQLITE_CORRUPT);
    mvcc_tx_free(tx);
    mvcc_aggs_free(a);
    mvcc_engine_free(eng);
}

static void shared_reductions(void) {
    enum { PLUS = 7 };
    SqlAggSpec specs[] = {{SUM, 0, false}, {MINIMUM, 0, false}, {COUNT_STAR, 0, false}};
    SqlAggregates *a = mvcc_aggs_new(specs, 3);
    mvcc_aggs_group(a, 0);
    SqlAggTerm terms[] = {{0, PLUS, false, SQLITE_FLOAT, 0, 0.0},
                          {0, PLUS, false, SQLITE_FLOAT, 0, -0.0}, {.column = -2}};
    ScanAggregate *scan = mvcc_aggs_reduction(a, terms, 3, 2);
    CHECK(mvcc_reduction_column(scan) == -1);
    mvcc_reduction_free(scan);
    terms[1] = terms[0];
    terms[1].first = true;
    scan = mvcc_aggs_reduction(a, terms, 3, 2);
    CHECK(mvcc_reduction_column(scan) == -1);
    mvcc_reduction_free(scan);
    terms[0] = terms[1] = (SqlAggTerm){0, PLUS, false, SQLITE_INTEGER, 3, 0};
    scan = mvcc_aggs_reduction(a, terms, 3, 2);
    CHECK(mvcc_reduction_column(scan) == 0);
    CHECK(!mvcc_reduction_table(scan, 1, true));
    const int32_t columns[] = {0, 1, 0};
    const bool desc[] = {true, false, true};
    mvcc_reduction_index(scan, columns, desc, 3, 1, 4, 3);
    CHECK(mvcc_reduction_column(scan) == 2);
    mvcc_reduction_free(scan);

    DbEngine *eng = mvcc_engine_new();
    int table = mvcc_engine_create_table(eng, (const uint8_t *)"r", 1, empty, 0);
    CHECK(table >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t record[] = {2, 0};
    for (int i = 7; i < 10; ++i)
        CHECK(mvcc_tx_put(tx, table, i, record, sizeof record) == 0);
    for (int32_t stop = 1; stop >= 0; --stop) {
        scan = mvcc_aggs_reduction(a, terms, 3, 2);
        CHECK(mvcc_reduction_table(scan, 0, false));
        int64_t rows = mvcc_tx_agg_table(tx, table, 6, 10, scan, (uint8_t *)&stop);
        CHECK(rows == (stop ? -SQLITE_INTERRUPT : 3));
        CHECK(mvcc_reduction_finish(a, scan, rows));
        if (stop) CHECK(mvcc_aggs_count(a) == 0);
    }
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 33);
    CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 10);
    CHECK(take(a, 0, 2, SQLITE_INTEGER).i == 3);
    mvcc_aggs_group(a, 42);
    scan = mvcc_aggs_reduction(a, terms, 3, 2);
    CHECK(mvcc_reduction_column(scan) == -1);
    mvcc_reduction_free(scan);
    mvcc_aggs_free(a);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void format_codes(void) {
    SqlAggSpec spec = {SUM, 0, false};
    SqlAggregates *a = mvcc_aggs_new(&spec, 1);
    uint8_t fmt[] = "%.0f";
    int32_t stop = 1;
    mvcc_aggs_group(a, 0);
    CHECK(!mvcc_aggs_format(a, fmt, 4, 0));
    CHECK(!mvcc_aggs_format(a, (const uint8_t *)"%s", 2, 1));
    CHECK(mvcc_aggs_format(a, fmt, 4, 130));
    memset(fmt, 0xff, 4);
    CHECK(mvcc_aggs_formats(a, 2.25, 0, (uint8_t *)&stop) == UINT64_MAX);
    CHECK(mvcc_aggs_count(a) == 0);
    CHECK(mvcc_aggs_formats(a, 2.25, 63, (uint8_t *)&stop) == UINT64_MAX);
    CHECK(mvcc_aggs_count(a) == 1);
    stop = 0;
    CHECK(mvcc_aggs_formats(a, 3.25, 64, (uint8_t *)&stop) == 130);
    CHECK(mvcc_aggs_count(a) == 131);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 392);
    mvcc_aggs_free(a);
}

static void projected_product(void) {
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, (const uint8_t *)"t", 1, empty, 0);
    CHECK(tid >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t row[] = {3, 0, 1, 4};
    CHECK(mvcc_tx_put(tx, tid, 2, row, sizeof row) == 0);
    CHECK(mvcc_tx_put(tx, tid, 5, row, sizeof row) == 0);
    SqlColumn table = {tid, 2, 0, -1};
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {SUM, 0, false},
                          {MAXIMUM, 0, false}, {SUM, 0, false}};
    SqlAggregates *a = mvcc_aggs_new(specs, 5);
    mvcc_aggs_group(a, 0);
    const int32_t direct[] = {-2, 0, 2, 4, -3 - 4};
    for (int trial = 0; trial < 3; ++trial) {
        SqlProduct *p = mvcc_product_new(&table, 2);
        CHECK(mvcc_product_bind(p, a, 2, direct, 5) == UINT64_MAX);
        CHECK(mvcc_product_bind(p, a, 3, direct, 4) == UINT64_MAX);
        CHECK(mvcc_product_bind(p, a, 3, direct, 5) == 5);
        uint8_t data[] = {'x', 0, 'y'};
        mvcc_product_value(p, SQLITE_INTEGER, 0, 7, 0, empty, 0);
        mvcc_product_value(p, SQLITE_BLOB, 0, 0, 0, data, sizeof data);
        mvcc_product_value(p, SQLITE_NULL, 0, 0, 0, empty, 0);
        mvcc_product_value(p, SQLITE_TEXT, 0, 0, 0, (const uint8_t *)"ab", 2);
        memset(data, 0xff, sizeof data);
        if (!trial) {
            int32_t cancel = 1;
            CHECK(mvcc_tx_agg_product(tx, p, a, (uint8_t *)&cancel) == -SQLITE_INTERRUPT);
            CHECK(!mvcc_aggs_count(a));
            mvcc_product_free(p);
            continue;
        }
        if (trial == 1) {
            CHECK(mvcc_tx_agg_product(tx, p, a, NULL) == 0);
            uint64_t version = 0;
            CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
            mvcc_tx_free(tx);
        } else {
            CHECK(mvcc_engine_agg_product(eng, p, a, NULL) == 0);
        }
        mvcc_product_free(p);
        CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 4);
        CHECK(take(a, 0, 1, SQLITE_INTEGER).i == 14);
        CHECK(take(a, 0, 2, SQLITE_INTEGER).i == 14);
        SqlAggResult v = take(a, 0, 3, SQLITE_BLOB);
        CHECK(v.data.data.len == 3 && memcmp(v.data.data.ptr, "x\0y", 4) == 0);
        free(v.data.data.ptr);
        CHECK(take(a, 0, 4, SQLITE_INTEGER).i == 10);
        mvcc_aggs_reset(a);
    }
    mvcc_aggs_free(a);
    mvcc_engine_free(eng);

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(k integer primary key, x); insert into t values(1,3),(2,5);"
        "alter table t add column d text default 'ab'; insert into t values(3,'4',null);",
        NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db,
        "with rhs(num,s) as (values(4,'x'),(null,'ab')) "
        "select count(*),sum(t.x),sum(rhs.num),sum(length(t.d)),sum(length(s)) from t,rhs",
        -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 6 && sqlite3_column_int(st, 1) == 24);
    CHECK(sqlite3_column_int(st, 2) == 12 && sqlite3_column_int(st, 3) == 8);
    CHECK(sqlite3_column_int(st, 4) == 9);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* No right column is needed, but all pairs must still contribute. */
    CHECK(sqlite3_prepare_v2(db,
        "with rhs(n) as (values(1),(2),(3)) select count(*),sum(k) from t,rhs",
        -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 9);
    CHECK(sqlite3_column_int(st, 1) == 18);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* The last input needs general formatting after two numeric rows. */
    CHECK(sqlite3_prepare_v2(db,
        "with rhs(f) as (values('%.1f'),('%.2f')) select sum(printf(f,x)) from t,rhs",
        -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_double(st, 0) == 24.0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void owned_values(void) {
    SqlAggSpec specs[] = {{COUNT, 1, true}, {MINIMUM, 1, false},
                          {MAXIMUM, 1, false}, {CONCAT, 0, false}};
    SqlAggregates *a = mvcc_aggs_new(specs, 4);
    uint8_t data[] = {'x', 0, 'Y'};
    mvcc_aggs_group(a, 0);
    CHECK(step(a, 0, 0, 1, SQLITE_TEXT, 0, 0, data, 3));
    CHECK(step(a, 0, 1, 1, SQLITE_TEXT, 0, 0, data, 3));
    CHECK(mvcc_aggs_step(a, 0, 2, 1, SQLITE_TEXT, 'J', 0, 0, data, 3,
                         0, 0, 0, empty, 0));
    CHECK(step(a, 0, 3, 1, SQLITE_TEXT, 0, 0, data, 3));
    memset(data, 0xff, sizeof data);
    for (int r = 1; r < 257; ++r) mvcc_aggs_group(a, r + 1);
    CHECK(!step(a, 0, 0, 1, SQLITE_TEXT, 0, 0, (const uint8_t *)"X\0y", 3));
    CHECK(step(a, 0, 0, 1, SQLITE_INTEGER, 5, 0, empty, 0));
    CHECK(!step(a, 0, 0, 1, SQLITE_FLOAT, 0, 5.0, empty, 0));
    CHECK(step(a, 0, 1, 1, SQLITE_INTEGER, 5, 0, empty, 0));
    CHECK(mvcc_aggs_step(a, 0, 3, 1, SQLITE_INTEGER, 0, 8, 0, empty, 0,
                         SQLITE_NULL, 0, 0, empty, 0));
    CHECK(step(a, 0, 3, 1, SQLITE_TEXT, 0, 0, empty, 0));
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    SqlAggResult min = take(a, 0, 1, SQLITE_INTEGER);
    CHECK(min.i == 5 && !min.data.data.ptr);
    SqlAggResult max = take(a, 0, 2, SQLITE_TEXT);
    SqlAggResult concat = take(a, 0, 3, SQLITE_TEXT);
    mvcc_aggs_free(a);
    CHECK(max.subtype == 'J' && max.data.data.len == 3);
    CHECK(memcmp(max.data.data.ptr, "x\0Y", 4) == 0);
    CHECK(concat.data.data.len == 5);
    CHECK(memcmp(concat.data.data.ptr, "x\0Y8,", 6) == 0);
    free(max.data.data.ptr);
    free(concat.data.data.ptr);
}

static void aggregate_result_rows(void) {
    SqlAggSpec specs[] = {{MINIMUM, 0, false}, {MAXIMUM, 0, false}, {COUNT_STAR, 0, false}};
    SqlAggregates *a = mvcc_aggs_new(specs, 3);
    mvcc_aggs_group(a, 1);
    mvcc_aggs_group(a, 2);
    CHECK(mvcc_aggs_step(a, 0, 0, 1, SQLITE_TEXT, 'J', 0, 0, (const uint8_t *)"a\0b", 3,
                         0, 0, 0, empty, 0));
    CHECK(step(a, 0, 1, 1, SQLITE_BLOB, 0, 0, empty, 0));
    CHECK(step(a, 0, 2, 2, SQLITE_NULL, 0, 0, empty, 0));
    CHECK(step(a, 1, 0, 1, SQLITE_BLOB, 0, 0, (const uint8_t *)"second", 6));
    SqlResultRow row = {0};
    mvcc_result_row_init(&row, 2);
    CHECK(!mvcc_aggs_row(a, 0, &row, NULL, NULL));
    mvcc_result_row_init(&row, 3);
    SqlResultCell *v = row.values.ptr;
    CHECK(row.values.len == 3 && v[0].tag == SQLITE_NULL && v[2].tag == SQLITE_NULL);
    CHECK(mvcc_aggs_row(a, 0, &row, NULL, NULL));
    CHECK(v[0].tag == SQLITE_TEXT && v[0].subtype == 'J' && v[0].data.len == 3);
    CHECK(!v[0].raw && !v[0].borrowed && !memcmp(v[0].data.ptr, "a\0b", 4));
    CHECK(v[1].tag == SQLITE_BLOB && !v[1].data.len && v[1].data.ptr);
    CHECK(v[2].tag == SQLITE_INTEGER && v[2].i == 2);
    CHECK(!mvcc_aggs_row(a, UINT64_MAX, &row, NULL, NULL));
    CHECK(!memcmp(v[0].data.ptr, "a\0b", 4));
    CHECK(mvcc_aggs_row(a, 1, &row, NULL, NULL));
    mvcc_aggs_free(a);
    CHECK(row.values.ptr == v && v[0].tag == SQLITE_BLOB && v[0].data.len == 6);
    CHECK(!memcmp(v[0].data.ptr, "second", 7) && v[1].tag == SQLITE_NULL && v[2].i == 0);
    mvcc_aggs_count_row(&row, 11);
    for (int i = 0; i < 3; ++i)
        CHECK(v[i].tag == SQLITE_INTEGER && v[i].i == 11 && !v[i].data.ptr);
    mvcc_result_row_drop(&row);
    CHECK(!row.values.ptr && !row.values.len);
}

static void callback_state(void) {
    SqlUserState s = {0};
    mvcc_user_buffer(&s, 0);
    mvcc_user_buffer(&s, -1);
    CHECK(!s.buffer.ptr);
    mvcc_user_buffer(&s, 4);
    CHECK(s.buffer.len == 4 && !memcmp(s.buffer.ptr, "\0\0\0", 4));
    uint8_t *p = s.buffer.ptr;
    p[1] = 9;
    mvcc_user_buffer(&s, 64);
    CHECK(s.buffer.ptr == p && s.buffer.len == 4 && p[1] == 9);

    mvcc_user_result(&s, SQLITE_TEXT, 0, 0, 0, (const uint8_t *)"x\0z", 3);
    mvcc_user_subtype(&s, 0x14a);
    p = s.result.data.ptr;
    SqlResultCell v = {0};
    mvcc_user_take(&s, &v);
    CHECK(v.tag == SQLITE_TEXT && v.subtype == 'J' && v.data.ptr == p);
    CHECK(s.result.tag == SQLITE_NULL && !s.result.data.ptr);
    mvcc_user_zeros(&s, -1);
    CHECK(s.result.tag == SQLITE_BLOB && !s.result.data.len && s.result.data.ptr);
    mvcc_user_zeros(&s, 3);
    CHECK(s.result.data.len == 3 && !memcmp(s.result.data.ptr, "\0\0\0", 4));
    mvcc_user_reset(&s);
    CHECK(!s.buffer.ptr && !s.result.data.ptr && !s.aux.ptr);
    CHECK(v.data.len == 3 && !memcmp(v.data.ptr, "x\0z", 4));
    free(v.data.ptr);
}

typedef struct {
    sqlite3 *db;
    int steps, finals, drops, stop;
} CallbackCounts;

typedef struct {
    CallbackCounts *counts;
    int seen;
} CallbackData;

static void callback_drop(void *ptr) {
    CallbackData *d = ptr;
    ++d->counts->drops;
    free(d);
}

static void tracked_step(sqlite3_context *ctx, int n, sqlite3_value **args) {
    CallbackCounts *c = sqlite3_user_data(ctx);
    CHECK(sqlite3_context_db_handle(ctx) == c->db && (n == 1 || n == 9));
    for (int i = 0; i < n; ++i) CHECK(sqlite3_value_text(args[i]));
    int *seen = sqlite3_aggregate_context(ctx, sizeof *seen);
    CHECK(seen && sqlite3_aggregate_context(ctx, 99) == seen);
    CallbackData *prior = sqlite3_get_auxdata(ctx, 0);
    CHECK(*seen ? prior && prior->seen == *seen : !prior);
    CallbackData *d = malloc(sizeof *d);
    CHECK(d);
    *d = (CallbackData){c, ++*seen};
    sqlite3_set_auxdata(ctx, 0, d, callback_drop);
    CHECK(sqlite3_get_auxdata(ctx, 0) == d);
    sqlite3_result_text(ctx, "discarded", -1, SQLITE_STATIC);
    if (++c->steps == c->stop) sqlite3_result_error(ctx, "stopped", -1);
}

static void tracked_final(sqlite3_context *ctx) {
    CallbackCounts *c = sqlite3_user_data(ctx);
    int *seen = sqlite3_aggregate_context(ctx, 0);
    CallbackData *d = sqlite3_get_auxdata(ctx, 0);
    CHECK(seen ? d && d->seen == *seen : !d);
    ++c->finals;
    sqlite3_result_int(ctx, seen ? *seen : 0);
}

static void tracked_scalar(sqlite3_context *ctx, int n, sqlite3_value **args) {
    CHECK(n == 9);
    for (int i = 1; i < n; ++i) CHECK(sqlite3_value_text(args[i]));
    CallbackCounts *c = sqlite3_user_data(ctx);
    CallbackData *d = calloc(1, sizeof *d);
    CHECK(d && !sqlite3_get_auxdata(ctx, -1));
    d->counts = c;
    sqlite3_set_auxdata(ctx, -1, d, callback_drop);
    sqlite3_result_zeroblob(ctx, 8);
    sqlite3_result_value(ctx, args[0]);
}

static void callback_lifetimes(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CallbackCounts c = {.db = db};
    CHECK(sqlite3_create_function(db, "track", -1, SQLITE_UTF8, &c,
                                  NULL, tracked_step, tracked_final) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "echo9", 9, SQLITE_UTF8, &c,
                                  tracked_scalar, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(g, v);"
                           "with recursive r(i) as (values(0) union all select i+1 from r where i<95)"
                           "insert into t select i%32, i>=32 from r;",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select g, track(v,1,2,3,4,5,6,7,8),count(*),track(distinct v)"
                                " from t group by g order by g", -1, &st, NULL) == SQLITE_OK);
    for (int i = 0; i < 32; ++i) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == i);
        CHECK(sqlite3_column_int(st, 1) == 3 && sqlite3_column_int(st, 2) == 3);
        CHECK(sqlite3_column_int(st, 3) == 2);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
    CHECK(c.steps == 160 && c.finals == 64 && c.drops == c.steps);
    CHECK(sqlite3_prepare_v2(db, "select track(v),echo9(x'610062',1,2,3,4,5,6,7,8)"
                                " from t where 0", -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 0);
    CHECK(sqlite3_column_type(st, 1) == SQLITE_BLOB && sqlite3_column_bytes(st, 1) == 3);
    CHECK(!memcmp(sqlite3_column_blob(st, 1), "a\0b", 3));
    CHECK(sqlite3_finalize(st) == SQLITE_OK && c.drops == 161 && c.finals == 65);
    c = (CallbackCounts){.db = db};
    CHECK(sqlite3_prepare_v2(db, "select track(v),g from t group by g order by g desc limit 3",
                             -1, &st, NULL) == SQLITE_OK);
    for (int i = 0; i < 3; ++i) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 3);
        CHECK(sqlite3_column_int(st, 1) == 31 - i);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
    CHECK(c.steps == 96 && c.finals == 3 && c.drops == c.steps);
    c = (CallbackCounts){.db = db, .stop = 73};
    CHECK(sqlite3_prepare_v2(db, "select track(v) from t group by g", -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ERROR && !strcmp(sqlite3_errmsg(db), "stopped"));
    sqlite3_finalize(st);
    CHECK(c.steps == 73 && c.finals == 0 && c.drops == c.steps);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void count_all(sqlite3_context *ctx, int n, sqlite3_value **args) {
    CHECK(n == 1);
    int *state = sqlite3_aggregate_context(ctx, sizeof *state);
    CHECK(state);
    *state += sqlite3_value_type(args[0]) == SQLITE_NULL ? 10 : 1;
}

static void finish_count(sqlite3_context *ctx) {
    int *state = sqlite3_aggregate_context(ctx, 0);
    sqlite3_result_int(ctx, state ? *state : 0);
}

typedef struct {
    sqlite3 *db;
    int value, calls, drops, add_on_drop, closing, rejected;
} FunctionData;

static int null_drops;

static void constant_target(sqlite3_context *ctx, int n, sqlite3_value **args) {
    FunctionData *p = sqlite3_user_data(ctx);
    sqlite3_result_int(ctx, n + (p ? p->value : 100));
}

/* Build names in a single temporary buffer to exercise ownership across
 * repeated growth, both from a running callback and from xDestroy. */
static void grow_registry(sqlite3 *db, const char *prefix) {
    char name[32];
    for (int i = 0; i < 80; ++i) {
        snprintf(name, sizeof name, "%s_%d", prefix, i);
        CHECK(sqlite3_create_function(db, name, 0, SQLITE_UTF8, NULL,
                                      constant_target, NULL, NULL) == SQLITE_OK);
    }
}

static void function_drop(void *ptr) {
    if (!ptr) {
        ++null_drops;
        return;
    }
    FunctionData *p = ptr;
    CHECK(++p->drops == 1);
    if (p->add_on_drop) grow_registry(p->db, "destructor");
    if (p->closing) {
        CHECK(sqlite3_create_function(p->db, "too_late", 0, SQLITE_UTF8, NULL,
                                      constant_target, NULL, NULL) == SQLITE_MISUSE);
    }
}

static void rejected_drop(void *ptr) {
    ++((FunctionData *)ptr)->rejected;
}

static void growing_step(sqlite3_context *ctx, int n, sqlite3_value **args) {
    FunctionData *p = sqlite3_user_data(ctx);
    CHECK(p->db == sqlite3_context_db_handle(ctx));
    if (++p->calls == 1) {
        grow_registry(p->db, "inside");
        CHECK(sqlite3_create_function_v2(p->db, "gROW", 1, SQLITE_UTF8, p,
                                          constant_target, NULL, NULL, rejected_drop) == SQLITE_BUSY);
        CHECK(sqlite3_create_function(p->db, "grow", 1, SQLITE_UTF8, NULL,
                                      NULL, NULL, NULL) == SQLITE_BUSY);
        CHECK(!p->drops && p->rejected == 1 && p == sqlite3_user_data(ctx));
    }
    count_all(ctx, n, args);
}

/* A more specific overload installed during xStep applies to the next
 * query. The current aggregate retains its original step/final pair. */
static void install_exact_step(sqlite3_context *ctx, int n, sqlite3_value **args) {
    int *calls = sqlite3_user_data(ctx);
    if (++*calls == 1) {
        CHECK(sqlite3_create_function(sqlite3_context_db_handle(ctx), "late", 1, SQLITE_UTF8,
                                      NULL, NULL, count_all, finish_count) == SQLITE_OK);
    }
    count_all(ctx, n, args);
}

static void original_final(sqlite3_context *ctx) {
    int *value = sqlite3_aggregate_context(ctx, 0);
    CHECK(value);
    sqlite3_result_int(ctx, *value + 100);
}

static void check_integer_result(sqlite3 *db, const char *sql, int expected) {
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == expected);
    CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
}

/* Stock SQLite refuses these with the same words. */
static void check_nested_recursion(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_step(st);
    CHECK(rc == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "multiple recursive references: r"));
    sqlite3_finalize(st);
}

static void function_registration_transfer(void) {
    uint8_t name[] = "direct";
    SqlFunctions functions = {0}, closing = {0};
    FunctionData probe = {.value = 42};
    NativeDefinition incoming = {
        .target = {.data = (uint8_t *)&probe, .scalar = (uint8_t *)constant_target},
        .destroy = (uint8_t *)function_drop
    };
    NativeDefinition retired = {0};
    CHECK(mvcc_function_edit(&functions, name, 6, 0, SQLITE_UTF8, &incoming, &retired) == SQLITE_OK);
    CHECK(!incoming.target.data && !incoming.target.scalar && !incoming.destroy && !retired.destroy);
    name[0] = 'D';
    NativeTarget snapshot = {0};
    CHECK(mvcc_function_enter(&functions, name, 6, 0, false, &snapshot));
    CHECK(snapshot.data == (uint8_t *)&probe && snapshot.scalar == (uint8_t *)constant_target);
    CHECK(functions.active == 1 && !probe.drops);
    mvcc_function_leave(&functions);
    CHECK(!functions.active);
    mvcc_functions_close(&functions, &closing);
    CHECK(functions.closed && !functions.entries.len && !probe.drops);
    mvcc_functions_drop(&closing);
    CHECK(probe.drops == 1);
}

static void function_registry(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    FunctionData any = {.db = db, .value = 10, .closing = 1};
    FunctionData exact = {.db = db, .value = 20, .add_on_drop = 1};
    FunctionData aggregate = {.db = db}, removed = {.db = db}, bad = {.db = db};
    FunctionData growing = {.db = db};
    CHECK(sqlite3_create_function_v2(db, "mux", -1, SQLITE_UTF8, &any, constant_target,
                                     NULL, NULL, function_drop) == SQLITE_OK);
    CHECK(sqlite3_create_function_v2(db, "MuX", 1, SQLITE_UTF8, &exact, constant_target,
                                     NULL, NULL, function_drop) == SQLITE_OK);
    check_integer_result(db, "select mUx(2) + mux(3,4)", 33);
    CHECK(sqlite3_create_function_v2(db, "MUX", 1, SQLITE_UTF8, &aggregate, NULL,
                                     count_all, finish_count, function_drop) == SQLITE_OK);
    CHECK(exact.drops == 1 && !any.drops);
    check_integer_result(db, "select destructor_79()", 100);
    CHECK(sqlite3_exec(db, "create table t(v);insert into t values(1),(NULL),(3);",
                       NULL, NULL, NULL) == SQLITE_OK);
    check_integer_result(db, "select mux(v) from t", 12);
    CHECK(sqlite3_create_function_v2(db, "mux", 1, SQLITE_UTF8, &removed, NULL,
                                     NULL, NULL, function_drop) == SQLITE_OK);
    CHECK(aggregate.drops == 1 && removed.drops == 1);
    check_integer_result(db, "select mux(2)", 11);
    CHECK(sqlite3_create_function_v2(db, "mix", 1, SQLITE_UTF8, &bad, constant_target,
                                     count_all, finish_count, function_drop) == SQLITE_MISUSE);
    CHECK(bad.drops == 1);
    CHECK(sqlite3_create_function_v2(db, "missing", 1, SQLITE_UTF8, NULL, NULL,
                                     NULL, NULL, function_drop) == SQLITE_OK);
    CHECK(sqlite3_create_function_v2(db, "null_app", 1, SQLITE_UTF8, NULL, constant_target,
                                     NULL, NULL, function_drop) == SQLITE_OK);
    CHECK(null_drops == 1);
    CHECK(sqlite3_create_function_v2(db, "grow", 1, SQLITE_UTF8, &growing, NULL,
                                     growing_step, finish_count, function_drop) == SQLITE_OK);
    check_integer_result(db, "select grow(v) from t", 12);
    CHECK(growing.calls == 3 && !growing.drops);
    check_integer_result(db, "select inside_73() + destructor_11()", 200);
    int late_calls = 0;
    CHECK(sqlite3_create_function(db, "late", -1, SQLITE_UTF8, &late_calls, NULL,
                                  install_exact_step, original_final) == SQLITE_OK);
    check_integer_result(db, "select late(v) from t", 112);
    check_integer_result(db, "select late(v) from t", 12);
    CHECK(late_calls == 3);
    CHECK(sqlite3_create_function(db, "late", -1, SQLITE_UTF8, NULL,
                                  NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    CHECK(growing.drops == 1 && any.drops == 1 && null_drops == 2);
}

/* Repeated references to one expression reuse its slot. Two distinct
 * objects with the same SQL still own separate accumulator positions. */
static void aggregate_bindings(void) {
    enum { BINARY_EXPR = 4, FUNC_EXPR = 14, WINDOW_EXPR = 15 };
    uint8_t name[] = "sum";
    SqlExpr a = {.kind = FUNC_EXPR, .col = {name}, .facts = {.aggregate_id = SUM}};
    SqlExpr b = a, having = a, ordering = a;
    SqlExpr pair = {.kind = BINARY_EXPR, .a = {&a}, .b = {&b}};
    OptionalBox args[] = {{&pair}};
    SqlExpr win = {.kind = WINDOW_EXPR, .args = {args, 1}};
    NativeExprBinding fixed[2] = {0};
    int32_t used = 0;
    CHECK(mvcc_collect_fixed(&a, fixed, 1, &used) && used == 1);
    CHECK(mvcc_collect_fixed(&a, fixed, 1, &used) && used == 1);
    CHECK(!mvcc_collect_fixed(&pair, fixed, 1, &used) && used == 1);
    CHECK(fixed[0].node == (uint8_t *)&a && !fixed[1].node);
    CHECK(mvcc_collect_fixed(&pair, fixed, 2, &used) && used == 2);
    CHECK(fixed[1].node == (uint8_t *)&b);
    CHECK(!mvcc_collect_fixed(&win, fixed, 2, &used) && used == 2);
    CHECK(!mvcc_collect_fixed(&a, fixed, 1, &used) && used == 2);
    used = -1;
    CHECK(!mvcc_collect_fixed(&a, fixed, 2, &used) && used == -1);

    SqlFunctions functions = {0};
    SqlProjected projs[] = {{.expr = {&win}}, {.expr = {&a}}, {.expr = {&win}}};
    SqlCore core = {.having_expr = {&having}};
    SqlTerm order[] = {{.expr = {&ordering}}, {.expr = {&win}}};
    Vec aggs = {0}, windows = {0};
    CHECK(mvcc_collect_aggregates(&functions, projs, 3, &core, order, 2, &aggs, &windows));
    CHECK(aggs.len == 4 && windows.len == 1);
    NativeExprBinding *slots = aggs.ptr;
    CHECK(slots[0].node == (uint8_t *)&a && slots[1].node == (uint8_t *)&b);
    CHECK(slots[2].node == (uint8_t *)&having && slots[3].node == (uint8_t *)&ordering);
    CHECK(((NativeExprBinding *)windows.ptr)->node == (uint8_t *)&win);
    mvcc_bindings_drop(&aggs);
    mvcc_bindings_drop(&windows);
    CHECK(!aggs.ptr && !windows.ptr);
    b.distinct = true;
    CHECK(!mvcc_collect_aggregates(&functions, projs, 3, &core, order, 2, &aggs, &windows));
    CHECK(aggs.len == 1 && !windows.len);
    mvcc_bindings_drop(&aggs);
    mvcc_bindings_drop(&windows);
}

static void aggregate_discovery(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(v);insert into t values(1),(NULL),(3);",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "probe", -1, SQLITE_UTF8, NULL,
                                  NULL, count_all, finish_count) == SQLITE_OK);
    check_integer_result(db, "select case when 1 then probe(v) else 0 end from t", 12);
    check_integer_result(db, "select count(*) from t having probe(v)=12", 3);
    check_integer_result(db, "select row_number() over(partition by probe(v)) from t", 1);
    check_integer_result(db, "select row_number() over(order by probe(v)) from t", 1);
    check_integer_result(db, "select count(*) from t where (select probe(v) from t)=12", 3);
    check_integer_result(db, "with s as (select probe(v) c from t) select c from s", 12);

    /* Neither builtin SUM nor a variadic aggregate can turn a scalar
     * registration at the exact arity into a grouped projection. */
    CHECK(sqlite3_create_function(db, "sum", 1, SQLITE_UTF8, NULL,
                                  constant_target, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "probe", 1, SQLITE_UTF8, NULL,
                                  constant_target, NULL, NULL) == SQLITE_OK);
    const char *queries[] = {"select sum(1) from t", "select probe(v) from t"};
    for (int q = 0; q < 2; ++q) {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, queries[q], -1, &st, NULL) == SQLITE_OK);
        for (int i = 0; i < 3; ++i) {
            CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 101);
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
    }
    check_integer_result(db, "select count(*) + sum(1) from t", 104);
    CHECK(sqlite3_create_function(db, "probe", 1, SQLITE_UTF8, NULL,
                                  NULL, NULL, NULL) == SQLITE_OK);
    check_integer_result(db, "select probe(v) from t", 12);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void fail_final(sqlite3_context *ctx) {
    int *calls = sqlite3_user_data(ctx);
    ++*calls;
    sqlite3_result_error(ctx, "final failed", -1);
}

static void aggregate_final_errors(void) {
    sqlite3 *db = NULL;
    int calls = 0;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "bad_final", 1, SQLITE_UTF8, &calls,
                                  NULL, count_all, fail_final) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(v);insert into t values(9223372036854775807),(1);",
                       NULL, NULL, NULL) == SQLITE_OK);
    const char *sql[] = {"select group_concat(v),bad_final(v),sum(v) from t",
                         "select sum(v),bad_final(v),group_concat(v) from t"};
    for (int i = 0; i < 2; ++i) {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, sql[i], -1, &st, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ERROR);
        CHECK(!strcmp(sqlite3_errmsg(db), i ? "integer overflow" : "final failed"));
        CHECK(calls == i + 1);
        sqlite3_finalize(st);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static int by_length(void *unused, int n, const void *s, int m, const void *t) {
    (void)unused; (void)s; (void)t;
    return n - m;
}

static void group_descriptors(void) {
    enum { CUSTOM = 9 };
    SqlAggregates *a = mvcc_aggs_begin(1);
    CHECK(mvcc_aggs_spec(a, CUSTOM, 0, true));
    CHECK(mvcc_aggs_spec(a, SUM, 0, true));
    CHECK(mvcc_aggs_spec(a, TOTAL, 0, false));
    for (int i = 3; i <= 96; ++i) CHECK(mvcc_aggs_spec(a, AVG, 0, false));
    CHECK(mvcc_aggs_custom(a, 0) && !mvcc_aggs_custom(a, 1));
    CHECK(!mvcc_aggs_custom(a, UINT64_MAX));
    CHECK(!mvcc_aggs_numeric(a, 0) && !mvcc_aggs_numeric(a, 1));
    CHECK(mvcc_aggs_numeric(a, 2) && mvcc_aggs_numeric(a, 96));
    CHECK(!mvcc_aggs_numeric(a, 97));
    SqlUserGroups *callbacks = mvcc_user_groups(a);
    CHECK(callbacks->positions.len == 97 && callbacks->width == 1);
    CHECK(!mvcc_user_call(callbacks, 0, 1, NULL));
    CHECK(!mvcc_user_call(callbacks, 0, UINT64_MAX, NULL));
    CHECK(!mvcc_user_call(callbacks, 1, 0, NULL));
    CHECK(!mvcc_user_call(callbacks, UINT64_MAX, 0, NULL));
    CHECK(!callbacks->states.len);
    CHECK(!mvcc_user_call(callbacks, 0, 0, NULL));
    SqlFunctions registry = {0};
    mvcc_user_groups_free(callbacks, &registry);
    mvcc_aggs_group(a, 9);
    CHECK(!mvcc_aggs_spec(a, COUNT, 0, false));
    mvcc_aggs_group(a, 12);
    CHECK(step(a, 1, 96, 1, SQLITE_INTEGER, 19, 0, empty, 0));
    CHECK(take(a, 1, 96, SQLITE_FLOAT).f == 19.0);
    CHECK(take(a, 0, 96, SQLITE_NULL).data.data.ptr == NULL);
    mvcc_aggs_free(a);
}

static void grouped_order(void) {
    SqlAggSpec spec = {COUNT_STAR, 0, false};
    SqlAggregates *a = mvcc_aggs_new(&spec, 1);
    SqlGroups *g = mvcc_groups_new(4);
    mvcc_groups_rule(g, 1);
    mvcc_groups_rule(g, 0);
    CHECK(mvcc_groups_route(g, a, 0) == UINT64_MAX);
    const uint8_t keys[] = {'c', 'B', 'C', 'a', 'b'};
    const int values[] = {2, 8, 2, 8, 1};
    const int groups[] = {0, 1, 0, 2, 3};
    for (int i = 0; i < 5; ++i) {
        mvcc_groups_key(g, SQLITE_TEXT, 0, 0, keys + i, 1);
        mvcc_groups_key(g, SQLITE_INTEGER, values[i], 0, empty, 0);
        uint64_t id = mvcc_groups_route(g, a, i + 10);
        CHECK(id == (uint64_t)groups[i]);
        CHECK(step(a, id, 0, 1, SQLITE_NULL, 0, 0, empty, 0));
    }
    CHECK(mvcc_groups_at(g, 0, 0) == UINT64_MAX);
    CHECK(!mvcc_groups_order(g, -1, false, 0, false, 0));
    CHECK(!mvcc_groups_order(g, 2, false, 0, false, 0));
    CHECK(mvcc_groups_order(g, 1, true, 0, false, 0));
    CHECK(mvcc_groups_order(g, 0, false, 0, false, 0));
    CHECK(mvcc_groups_finish(g, a, 1, 1));
    CHECK(!mvcc_groups_finish(g, a, 1, 1));
    CHECK(mvcc_groups_route(g, a, 0) == UINT64_MAX);
    CHECK(mvcc_groups_at(g, 0, 0) == 2);
    CHECK(mvcc_groups_at(g, 1, 0) == 1);
    CHECK(mvcc_groups_at(g, 2, 1) == 0);
    CHECK(mvcc_groups_at(g, 3, 1) == 3);
    CHECK(mvcc_groups_at(g, 3, 2) == UINT64_MAX);
    CHECK(mvcc_groups_at(g, 4, 0) == UINT64_MAX);
    CHECK(mvcc_aggs_representative(a, 0) == 10);
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    mvcc_groups_free(g);
    mvcc_aggs_free(a);
    for (int keys = 0; keys <= 1; ++keys) {
        g = mvcc_groups_new(0);
        a = mvcc_aggs_new(&spec, 1);
        if (keys) mvcc_groups_rule(g, 0);
        CHECK(mvcc_groups_finish(g, a, -1, 0));
        CHECK(mvcc_groups_at(g, 0, 0) == (keys ? UINT64_MAX : 0));
        CHECK(mvcc_groups_at(g, 1, 0) == UINT64_MAX);
        mvcc_groups_free(g);
        mvcc_aggs_free(a);
    }

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(g text collate nocase,v integer);"
        "insert into t values('z',9223372036854775807),('Z',9),"
        "('c',4),('a',1),('C',6),('b',3);", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db,
        "select g,sum(v) from t group by g having sum(v)>1 order by g limit 1 offset 1",
        -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 1) == 10);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void grouped_callbacks(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "bylen", SQLITE_UTF8, NULL, by_length) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "count_all", 1, SQLITE_UTF8, NULL,
                                  NULL, count_all, finish_count) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(g, v);"
                           "insert into t values (0, NULL),(0,'x'),(1,'a'),(1,'b'),"
                           "(0,'y'),(0,NULL),(0,'zz'),(1,NULL);",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select g, count(distinct v collate bylen),"
                                "count_all(distinct v collate bylen),"
                                "group_concat(distinct v collate bylen),"
                                "max(v collate bylen) from t group by g order by g",
                             -1, &st, NULL) == SQLITE_OK);
    for (int i = 0; i < 2; ++i) {
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == i);
        CHECK(sqlite3_column_int(st, 1) == 2 - i);
        CHECK(sqlite3_column_int(st, 2) == 12 - i);
        CHECK(strcmp((const char *)sqlite3_column_text(st, 3), i ? "a" : "x,zz") == 0);
        CHECK(strcmp((const char *)sqlite3_column_text(st, 4), i ? "a" : "zz") == 0);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select count_all(distinct v), count(*), sum(v) from t where 0",
                             -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 0 && sqlite3_column_int(st, 1) == 0);
    CHECK(sqlite3_column_type(st, 2) == SQLITE_NULL);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

/* The cursor borrows Val and materialized rows own SqlResultCell. */
_Static_assert(sizeof(Val) == sizeof(SqlResultCell), "cell size");
_Static_assert(offsetof(Val, type) == offsetof(SqlResultCell, tag), "cell tag");
_Static_assert(offsetof(Val, borrowed) == offsetof(SqlResultCell, borrowed), "borrowed");
_Static_assert(offsetof(Val, subtype) == offsetof(SqlResultCell, subtype), "subtype");
_Static_assert(offsetof(Val, not_nul_terminated) == offsetof(SqlResultCell, raw), "raw");
_Static_assert(offsetof(Val, i) == offsetof(SqlResultCell, i), "integer");
_Static_assert(offsetof(Val, f) == offsetof(SqlResultCell, f), "real");
_Static_assert(offsetof(Val, s) == offsetof(SqlResultCell, data), "bytes");
_Static_assert(offsetof(Val, len) == offsetof(SqlResultCell, data) + offsetof(BoxedSlice, len),
               "byte count");

/* ColDesc is also borrowed by stack and arena scopes in the SQL ABI. */
typedef struct {
    uint8_t *table, *name;
    uint8_t affinity, collation;
    bool rowid, hidden;
} ColumnLayout;

_Static_assert(sizeof(ColumnLayout) == sizeof(SqlResultColumn), "column layout");
_Static_assert(sizeof(CString) == sizeof(void *), "C string layout");
_Static_assert(offsetof(ColumnLayout, table) == offsetof(SqlResultColumn, table), "table pointer");
_Static_assert(offsetof(ColumnLayout, name) == offsetof(SqlResultColumn, name), "column pointer");
_Static_assert(offsetof(ColumnLayout, affinity) == offsetof(SqlResultColumn, affinity), "affinity");
_Static_assert(offsetof(ColumnLayout, collation) == offsetof(SqlResultColumn, collation), "collation");
_Static_assert(offsetof(ColumnLayout, rowid) == offsetof(SqlResultColumn, rowid), "rowid");
_Static_assert(offsetof(ColumnLayout, hidden) == offsetof(SqlResultColumn, hidden), "hidden");

static void result_columns(void) {
    SqlResultColumns src = {0}, dst = {0};
    mvcc_columns_init(&src, 0);
    CHECK(src.values.ptr && !src.values.len);
    mvcc_columns_init(&src, 3);
    mvcc_columns_init(&dst, 4);
    SqlResultColumn *a = src.values.ptr, *b = dst.values.ptr;
    CHECK(a && b && src.values.len == 3 && dst.values.len == 4);
    CHECK(!a[0].table.ptr && !a[0].name.ptr);
    const uint8_t schema[] = "create table t(id integer primary key, s text collate nocase)";
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView v = {0};
    bedrock_sql_parse_table_schema(arena, schema, sizeof schema - 1, &v);
    CHECK(!v.err);
    SqlTable *t = mvcc_table_schema(arena, schema, sizeof schema - 1);
    bedrock_sql_arena_free(arena);
    uint8_t label[] = "tmp";
    SqlCollations registry = {0};
    CHECK(!mvcc_columns_table(a, 3, 1, t, label, 3, true, &registry));
    CHECK(!a[1].table.ptr && !a[2].table.ptr);
    CHECK(mvcc_columns_table(a, 3, 0, t, label, 3, true, &registry));
    mvcc_table_schema_free(t);
    label[0] = 's';
    CHECK(!strcmp((char *)a[0].name.ptr, "id") && a[0].rowid && !a[0].hidden);
    CHECK(!strcmp((char *)a[1].name.ptr, "s") && a[1].collation == 1);
    CHECK(!a[2].name.ptr && a[2].hidden && !strcmp((char *)a[2].table.ptr, "tmp"));
    CHECK(!mvcc_columns_copy(b, 4, 2, a, 3, 0));
    CHECK(!mvcc_columns_copy(b, 4, UINT64_MAX, a, 3, 1));
    CHECK(!b[2].name.ptr && !b[3].name.ptr);
    CHECK(mvcc_columns_copy(b, 4, 1, a, 3, 2));
    CHECK(b[1].name.ptr != a[0].name.ptr && b[1].rowid && b[2].hidden);
    SqlResultColumn inline_cols[3] = {0};
    mvcc_columns_cte(inline_cols, a, 3, label, 3);
    mvcc_columns_drop(&src);
    CHECK(!inline_cols[0].rowid && !inline_cols[2].hidden && !inline_cols[2].name.ptr);
    CHECK(!strcmp((char *)inline_cols[0].name.ptr, "id"));
    CHECK(!strcmp((char *)inline_cols[1].table.ptr, "smp"));
    mvcc_columns_clear(inline_cols, 3);
    CHECK(!inline_cols[0].name.ptr && !inline_cols[1].table.ptr);
    CHECK(!src.values.ptr && !src.values.len && !strcmp((char *)b[1].name.ptr, "id"));
    CHECK(!mvcc_column_name(b, 4, 4, empty, 0, true));
    CHECK(mvcc_column_name(b, 4, 1, empty, 0, true));
    CHECK(b[1].name.ptr && !b[1].name.ptr[0]);
    CHECK(mvcc_column_name(b, 4, 1, empty, 0, false) && !b[1].name.ptr);
    CHECK(mvcc_column_set(b, 4, 3, empty, 0, false, label, 3, true, 3, 2, true, false));
    CHECK(!b[3].table.ptr && !strcmp((char *)b[3].name.ptr, "smp"));
    mvcc_columns_qualify(b, 4, label, 3, true);
    for (int i = 0; i < 4; ++i)
        CHECK(!b[i].rowid && !b[i].hidden && !strcmp((char *)b[i].table.ptr, "smp"));
    mvcc_columns_drop(&dst);
    mvcc_columns_drop(&dst);
}

static void restore_columns(void) {
    SqlResultColumns schema = {0};
    SqlResultRows rows = {0};
    const int32_t order[] = {2,0,1}, invalid[] = {2,0,0};
    const int32_t widths[] = {2,1,2}, short_widths[] = {2,1,1};
    const int expected[] = {2,3,4,0,1};
    uint8_t *names[5];
    SqlResultCell *cells[3];
    mvcc_columns_init(&schema, 5);
    SqlResultColumn *cols = schema.values.ptr;
    for (int i = 0; i < 5; ++i) {
        uint8_t name[] = {'a' + i};
        CHECK(mvcc_column_name(cols, 5, i, name, 1, true));
        names[i] = cols[i].name.ptr;
    }
    for (int r = 0; r < 3; ++r) {
        cells[r] = calloc(5, sizeof *cells[r]);
        CHECK(cells[r]);
        for (int i = 0; i < 5; ++i) {
            SqlResultCell *cell = &cells[r][i];
            cell->tag = SQLITE_BLOB;
            cell->data = (BoxedSlice){calloc(2, 1), 1};
            CHECK(cell->data.ptr);
            *(uint8_t *)cell->data.ptr = 10 * r + i;
        }
        SqlResultRow row = {{cells[r], 5}, r, true};
        mvcc_results_push(&rows, &row);
    }
    CHECK(!mvcc_columns_restore(&schema, &rows, invalid, widths, 3));
    CHECK(!mvcc_columns_restore(&schema, &rows, order, short_widths, 3));
    SqlResultRow hole = {0};
    CHECK(mvcc_results_take(&rows, 2, &hole));
    CHECK(!mvcc_columns_restore(&schema, &rows, order, widths, 3));
    CHECK(mvcc_results_put(&rows, 2, &hole));
    for (int i = 0; i < 5; ++i) CHECK(cols[i].name.ptr == names[i]);
    CHECK(mvcc_columns_restore(&schema, &rows, order, widths, 3));
    CHECK(schema.values.ptr == cols);
    for (int i = 0; i < 5; ++i) {
        CHECK(cols[i].name.ptr == names[expected[i]]);
        for (int r = 0; r < 3; ++r) {
            CHECK(((SqlResultRow *)rows.rows.ptr)[r].values.ptr == cells[r]);
            CHECK(*(uint8_t *)cells[r][i].data.ptr == 10 * r + expected[i]);
        }
    }
    mvcc_results_drop(&rows);
    mvcc_columns_drop(&schema);
}

static void materialized_rows(void) {
    SqlResultRows s = {0};
    mvcc_results_reserve(&s, 3);
    CHECK(s.rows.len == 0 && s.rows.cap >= 3);
    for (int i = 0; i < 48; ++i) {
        SqlResultCell *cells = calloc(2, sizeof *cells);
        CHECK(cells);
        cells[0].tag = SQLITE_INTEGER;
        cells[0].i = i;
        cells[1].tag = SQLITE_BLOB;
        cells[1].data = (BoxedSlice){calloc(4, 1), 3};
        CHECK(cells[1].data.ptr);
        ((uint8_t *)cells[1].data.ptr)[2] = i;
        SqlResultRow row = {{cells, 2}, i + 10, true};
        CHECK(!mvcc_results_put(&s, UINT64_MAX, &row) && row.values.ptr == cells);
        CHECK(mvcc_results_put(&s, i, &row) && !row.values.ptr);
    }
    CHECK(!mvcc_results_swap(&s, 7, 48));
    CHECK(!mvcc_results_limit(&s, UINT64_MAX, 2));
    CHECK(!mvcc_results_limit(&s, 1, UINT64_MAX));
    CHECK(mvcc_results_limit(&s, 1, 43) && s.rows.len == 43);
    SqlOrder *order = mvcc_order_new(43, 1);
    mvcc_order_rule(order, true, 0, 0);
    for (int i = 0; i < 43; ++i)
        mvcc_order_key(order, SQLITE_INTEGER, i, 0, empty, 0);
    CHECK(mvcc_results_sort(&s, order));
    SqlResultRow out = {0};
    CHECK(!mvcc_results_take(&s, 43, &out));
    CHECK(mvcc_results_take(&s, 0, &out));
    CHECK(out.rowid == 53 && out.has_rowid && out.values.len == 2);
    const SqlResultCell *cells = out.values.ptr;
    CHECK(cells[0].i == 43 && ((const uint8_t *)cells[1].data.ptr)[2] == 43);
    CHECK(mvcc_results_put(&s, 0, &out) && !out.values.ptr);
    SqlResultRows queue = {0};
    CHECK(!mvcc_results_transfer(&queue, 1, &s, 0));
    CHECK(!mvcc_results_transfer(&queue, 0, &s, 43));
    CHECK(!mvcc_results_append(&queue, &s, 44, true));
    CHECK(!queue.rows.len && s.rows.len == 43);
    CHECK(mvcc_results_transfer(&queue, 0, &s, 0));
    CHECK(mvcc_results_transfer(&queue, 0, &s, 1));
    CHECK(!mvcc_results_recycle(&s, &out));
    CHECK(mvcc_results_recycle(&queue, &out));
    CHECK(!out.rowid && !out.has_rowid && !queue.rows.len && out.values.len == 2);
    cells = out.values.ptr;
    CHECK(cells[0].tag == SQLITE_NULL && cells[1].tag == SQLITE_NULL && !cells[1].data.ptr);
    CHECK(mvcc_results_put(&queue, 0, &out));
    CHECK(mvcc_results_append(&queue, &s, 3, true) && queue.rows.len == 41);
    CHECK(!s.rows.len && s.rows.cap >= 48);
    CHECK(mvcc_results_take(&queue, 1, &out) && out.rowid == 50 && out.has_rowid);
    CHECK(mvcc_results_put(&queue, 1, &out));
    CHECK(mvcc_results_append(&s, &queue, 1, false) && !queue.rows.len);
    CHECK(mvcc_results_take(&s, 0, &out) && !out.rowid && !out.has_rowid);
    CHECK(((SqlResultCell *)out.values.ptr)[0].i == 40);
    CHECK(mvcc_results_put(&s, 0, &out));
    mvcc_results_drop(&queue);
    CHECK(mvcc_results_limit(&s, 0, 0) && !s.rows.len && s.rows.cap >= 48);
    mvcc_results_drop(&s);
    CHECK(!s.rows.ptr && !s.rows.len && !s.rows.cap);
    mvcc_results_drop(&s);
}

static SqlResultRows text_rows(const char *values) {
    SqlResultRows s = {0};
    for (size_t i = 0; values[i]; ++i) {
        SqlResultCell *v = calloc(1, sizeof *v);
        CHECK(v);
        v->tag = SQLITE_TEXT;
        v->data = (BoxedSlice){calloc(2, 1), 1};
        CHECK(v->data.ptr);
        ((char *)v->data.ptr)[0] = values[i];
        SqlResultRow row = {{v, 1}, i, true};
        CHECK(mvcc_results_put(&s, i, &row));
    }
    return s;
}

static char recursive_value(const SqlResultRows *rows, size_t i) {
    CHECK(i < rows->rows.len);
    const SqlResultRow *row = &((const SqlResultRow *)rows->rows.ptr)[i];
    CHECK(!row->has_rowid && row->values.len == 1);
    const SqlResultCell *v = row->values.ptr;
    CHECK(v->tag == SQLITE_TEXT && v->data.len == 1);
    return *(const char *)v->data.ptr;
}

_Static_assert(sizeof(SqlOwnedValue) == sizeof(NativeValue), "sqlite3_value handle size");
_Static_assert(offsetof(SqlOwnedValue, text) == offsetof(NativeValue, text), "converted bytes");
_Static_assert(offsetof(SqlOwnedValue, owned) == offsetof(NativeValue, owned), "handle ownership");

static void value_cache(void) {
    SqlColumnCache cache = {0};
    SqlResultCell number = {.tag = SQLITE_INTEGER, .i = -123};
    uint64_t len = 42;
    CHECK(!mvcc_column_cache_text(&cache, 2, UINT64_MAX, &number, &len) && len == 0);
    CHECK(!mvcc_column_cache_value(&cache, 2, 2, &number));
    CHECK(!cache.values.ptr && !cache.texts.ptr);
    const uint8_t *text = mvcc_column_cache_text(&cache, 2, 0, &number, &len);
    CHECK(text && len == 4 && !memcmp(text, "-123", 5));
    CHECK(!cache.values.ptr && cache.texts.len == 2);
    uint8_t bytes[] = {'a', 0, 'b', '!'};
    SqlResultCell raw = {.tag = SQLITE_TEXT, .subtype = 0x4a, .borrowed = true, .raw = true,
                         .data = {bytes, 3}};
    NativeValue *view = mvcc_column_cache_value(&cache, 2, 1, &raw);
    CHECK(view && !view->owned && view->value.borrowed && view->value.s == bytes);
    sqlite3_value *v = (sqlite3_value *)view;
    CHECK(sqlite3_value_bytes(v) == 3 && sqlite3_value_blob(v) == bytes);
    const unsigned char *terminated = sqlite3_value_text(v);
    CHECK(terminated && terminated != bytes && !memcmp(terminated, "a\0b", 4));
    sqlite3_value *copy = sqlite3_value_dup(v);
    CHECK(copy && sqlite3_value_subtype(copy) == 0x4a);
    CHECK(mvcc_column_cache_value(&cache, 2, 0, &number) != view);
    CHECK(mvcc_column_cache_text(&cache, 2, 0, &number, &len) == text);
    CHECK(!memcmp(terminated, "a\0b", 4));
    mvcc_column_cache_clear(&cache);
    CHECK(!view->text.data.ptr && !view->value.s);
    bytes[0] = 'x';
    mvcc_column_cache_drop(&cache);
    CHECK(!cache.values.ptr && !cache.texts.ptr);
    CHECK(sqlite3_value_bytes(copy) == 3 && !memcmp(sqlite3_value_text(copy), "a\0b", 4));
    sqlite3_value_free(copy);

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select -123,1.25,x'610062' union all select 42,3.5,null",
                             -1, &st, NULL) == SQLITE_OK);
    for (int pass = 0; pass < 3; ++pass) {
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        const char *span = NULL;
        size_t count = 0;
        text = sqlite3_column_text(st, 0);
        CHECK(text && sqlite3_column_bytes(st, 0) == 4);
        CHECK(sqlite3_column_text_span(st, 0, &span, &count));
        CHECK(text == (const uint8_t *)span && count == 4);
        CHECK(!strcmp((const char *)sqlite3_value_text(sqlite3_column_value(st, 1)), "1.25"));
        copy = sqlite3_value_dup(sqlite3_column_value(st, 2));
        CHECK(copy && !strcmp((const char *)text, "-123"));
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 0), "42"));
        CHECK(sqlite3_value_type(sqlite3_column_value(st, 2)) == SQLITE_NULL);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
        CHECK(sqlite3_value_bytes(copy) == 3 && !memcmp(sqlite3_value_blob(copy), "a\0b", 3));
        sqlite3_value_free(copy);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void synthetic_select_terms(void) {
    const uint8_t ddl[] = "create table t(k text,v integer,primary key(v desc,k)) without rowid";
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView view = {0};
    bedrock_sql_parse_table_schema(arena, ddl, sizeof ddl - 1, &view);
    CHECK(!view.err);
    SqlTable *table = mvcc_table_schema(arena, ddl, sizeof ddl - 1);
    bedrock_sql_arena_free(arena);
    uint8_t label[] = "source";
    SqlFrom from = {.table_name = {(uint8_t *)"t"}, .alias = {label}};
    BoxedSlice order = {0};
    CHECK(mvcc_primary_order(table, &from, &order));
    CHECK(order.len == 2 && order.ptr);
    label[0] = 'X';
    /* Reject a bad column after building the first key, leaving the
     * existing order intact and releasing the temporary prefix. */
    table->layout.pk_cols[1] = 5;
    CHECK(!mvcc_primary_order(table, &from, &order));
    mvcc_table_schema_free(table);
    SqlTerm *terms = order.ptr;
    CHECK(order.len == 2 && terms[0].desc && !terms[1].desc);
    SqlExpr *first = terms[0].expr.ptr, *second = terms[1].expr.ptr;
    CHECK(first && second && first->height == 1 && second->height == 1);
    CHECK(!strcmp((const char *)first->tbl.ptr, "source"));
    CHECK(!strcmp((const char *)first->col.ptr, "v"));
    CHECK(!strcmp((const char *)second->col.ptr, "k"));
    mvcc_primary_order_drop(&order);
    CHECK(!order.ptr && !order.len);

    SqlSelect select = {0};
    mvcc_select_zero_limit(&select);
    select.offset_expr = select.limit_expr;
    select.limit_expr = (OptionalBox){0};
    mvcc_select_zero_limit(&select);
    mvcc_select_zero_limit(&select);
    const SqlExpr *limit = select.limit_expr.ptr;
    CHECK(!select.offset_expr.ptr && limit && limit->lit.tag == SQLITE_INTEGER && limit->lit.i == 0);
    mvcc_clear_expression(&select.limit_expr);
}

static void cte_planning(void) {
    enum { CTE_UNION = 1, CTE_UNION_ALL = 2, CTE_EXCEPT = 4 };
    SqlFunctions f = {0};
    SqlFrom from = {.table_name = {(uint8_t *)"rec"}};
    SqlCore arms[] = {{.next_op = CTE_UNION}, {.from = {&from, 1}}};
    SqlSelect body = {.cores = {arms, 2}};
    SqlCte def = {.name = {(uint8_t *)"Rec"}, .query = {&body}};
    SqlCtePlan plan = {0};
    CHECK(mvcc_cte_plan(&def, &plan) && plan.first == 1 && plan.valid && plan.dedup);
    mvcc_cte_step(&f, &body, &plan);
    CHECK(plan.batch && plan.direct && plan.fifo);
    SqlFrom pair[] = {from, {.table_name = {(uint8_t *)"extra"}}};
    arms[1].from = (BoxedSlice){pair, 2};
    mvcc_cte_step(&f, &body, &plan);
    CHECK(!plan.batch && plan.direct && plan.fifo);
    arms[1].from = (BoxedSlice){&from, 1};
    arms[0].next_op = CTE_EXCEPT;
    CHECK(mvcc_cte_plan(&def, &plan) && !plan.valid);
    arms[0].next_op = CTE_UNION_ALL;
    CHECK(mvcc_cte_plan(&def, &plan) && plan.valid && !plan.dedup);
    SqlExpr nested = {.facts.subquery = true};
    arms[1].where_expr.ptr = &nested;
    mvcc_cte_step(&f, &body, &plan);
    CHECK(!plan.batch && plan.direct && !plan.fifo);
    arms[1].where_expr.ptr = NULL;
    from.not_indexed = true;
    mvcc_cte_step(&f, &body, &plan);
    CHECK(plan.batch && !plan.direct);
    from.not_indexed = false;
    from.schema_name.ptr = (uint8_t *)"main";
    CHECK(!mvcc_cte_plan(&def, &plan));
    from.schema_name.ptr = NULL;
    arms[0].from = (BoxedSlice){&from, 1};
    CHECK(mvcc_cte_plan(&def, &plan) && plan.first == 0 && !plan.valid);
    arms[0].from = (BoxedSlice){0};

    SqlSelect outer = {.cores = {arms + 1, 1}, .ctes = {&def, 1},
                       .recursive = true, .limit_expr = {&nested}};
    CHECK(mvcc_cte_lazy(&f, &outer));
    outer.limit_expr.ptr = NULL;
    CHECK(!mvcc_cte_lazy(&f, &outer));
    CHECK(mvcc_cte_budget(-1, 0) == -1 && mvcc_cte_budget(2, -8) == 68);
    CHECK(mvcc_cte_budget(INT64_MAX, INT64_MAX) == INT64_MAX);
    CHECK(mvcc_cte_budget(2, 6) == 80 && mvcc_cte_retry(80, 2, 1, true) == 320);
    CHECK(mvcc_cte_retry(80, 2, 1, false) == -1 && mvcc_cte_retry(80, 2, 2, true) == -1);
    CHECK(mvcc_cte_retry(INT64_MAX / 2, 2, 1, true) == INT64_MAX);
}

static int stop_recursion(void *data) {
    return ++*(int *)data == 65;
}

static void cte_scope(void) {
    uint8_t alias[] = "column";
    CString names[] = {{alias}, {(uint8_t *)"extra"}};
    uint8_t key[] = "Data";
    SqlCte defs[] = {
        {.name = {key}, .cols = {names, 1}},
        {.name = {(uint8_t *)"DATA"}},
        {.name = {(uint8_t *)"future"}, .cols = {names, 2}},
    };
    const uint8_t lower[] = "data";
    SqlCteScope *scope = mvcc_cte_scope(defs, 3);
    key[0] = 'X'; /* The scope retains its own identifiers. */
    SqlResultColumns cols = {0};
    SqlResultRows rows = text_rows("ab");
    mvcc_columns_init(&cols, 1);
    CHECK(!mvcc_cte_publish(scope, &cols, &rows));
    CHECK(!mvcc_cte_lookup(scope, lower, 4));
    NativeCteView *first = mvcc_cte_begin(scope, false);
    CHECK(first && !first->rows && !mvcc_cte_begin(scope, false));
    CHECK(!mvcc_cte_lookup(scope, lower, 4));
    CHECK(!mvcc_cte_rename(&defs[2], cols.values.ptr, 1));
    CHECK(mvcc_cte_rename(&defs[0], cols.values.ptr, 1));
    alias[0] = 'X';
    SqlResultRow *saved = rows.rows.ptr;
    CHECK(mvcc_cte_publish(scope, &cols, &rows));
    CHECK(!cols.values.ptr && !rows.rows.ptr && first->rows == saved);
    CHECK(first->nrows == 2 && first->borrowed_rows && first->ncols == 1);
    CHECK(!strcmp((const char *)first->cols[0].name.ptr, "column"));
    CHECK(mvcc_cte_lookup(scope, lower, 4) == first);
    CHECK(!mvcc_cte_lookup(scope, lower, 3));

    NativeCteView *second = mvcc_cte_begin(scope, true);
    CHECK(second && second != first && !second->rows);
    CHECK(mvcc_cte_lookup(scope, lower, 4) == second);
    mvcc_columns_init(&cols, 1);
    CHECK(mvcc_cte_columns(&defs[1], cols.values.ptr, first->cols, 1));
    CHECK(mvcc_cte_publish(scope, &cols, &rows));
    CHECK(first->rows == saved && second->cols != first->cols);
    CHECK(second->cols[0].name.ptr != first->cols[0].name.ptr);
    CHECK(!strcmp((const char *)second->cols[0].name.ptr, "column"));

    const uint8_t future[] = "future";
    CHECK(!mvcc_cte_lookup(scope, future, 6));
    CHECK(mvcc_cte_begin(scope, false));
    CHECK(mvcc_cte_lookup(scope, lower, 4) == second);
    CHECK(mvcc_cte_publish(scope, &cols, &rows));
    CHECK(mvcc_cte_lookup(scope, future, 6) && !mvcc_cte_begin(scope, true));
    CHECK(!mvcc_cte_publish(scope, &cols, &rows));
    mvcc_cte_scope_free(scope);

    /* Check lazy retries, and that a subquery may not read the active input. */
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    check_integer_result(db,
        "with recursive d(x) as (values(0),(1)), r(n) as (values(1) union all "
        "select 2*n+x from r,d where n<4) select group_concat(n)='1,2,3,4,5,6,7' from r", 1);
    int ticks = 0;
    sqlite3_progress_handler(db, 1, stop_recursion, &ticks);
    CHECK(sqlite3_exec(db, "with recursive d(x) as (values(0),(1)), r(n) as (values(1) union all "
                            "select 2*n+x from r,d where n<256) select count(*) from r",
                       NULL, NULL, NULL) == SQLITE_INTERRUPT);
    CHECK(ticks == 65);
    sqlite3_progress_handler(db, 0, NULL, NULL);
    check_integer_result(db,
        "with recursive r(n) as (values(0) union all select n+1 from r) "
        "select n from r where n%100=7 limit 1 offset 10", 1007);
    check_nested_recursion(db,
        "with recursive r(n) as (values(1) union all "
        "select (select n+1 from r) from r where n<3 limit 5) select sum(n) from r");
    check_nested_recursion(db,
        "with recursive r(n) as (values(1) union all "
        "select n+1 from r where exists(select n from r where n<3) limit 5) select sum(n) from r");
    check_nested_recursion(db,
        "with recursive r(v,n) as (values(0,1) union all "
        "select (select count(*) from r),n+1 from r where n<3 limit 5) select sum(v) from r");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void recursive_priority(void) {
    SqlResultColumn col = {.collation = 1};
    SqlResultRows input = text_rows("cABad"), work = {0}, output = {0};
    SqlExpr position = {.kind = 0, .lit = {.tag = SQLITE_INTEGER, .i = 1}};
    SqlTerm term = {.expr = {&position}};
    SqlRecursion *q = mvcc_recursion_new(&col, 1, 5, true, 100, -1, 0, -1);
    /* Positional priority and UNION both use the seed collation. No
     * execution scope is needed to evaluate a positional term. */
    CHECK(!mvcc_cte_enqueue(q, &input, &term, 1, &col, 1, true, NULL, NULL));
    CHECK(!input.rows.ptr && mvcc_recursion_len(q) == 4);
    const char *expected = "ABcd";
    for (size_t i = 0; i < 4; ++i) {
        CHECK(mvcc_recursion_next(q, &work, true) == 1);
        CHECK(work.rows.len == 1 && recursive_value(&work, 0) == expected[i]);
        CHECK(mvcc_recursion_finish(q, &work, &output));
    }
    mvcc_recursion_free(q);
    mvcc_results_drop(&work);
    mvcc_results_drop(&output);

    input = text_rows("xyz");
    term.expr.ptr = NULL;
    q = mvcc_recursion_new(&col, 1, 3, false, 100, -1, 0, -1);
    CHECK(mvcc_cte_enqueue(q, &input, &term, 1, &col, 1, true, NULL, NULL) == -1);
    CHECK(!input.rows.ptr && !mvcc_recursion_len(q));
    mvcc_recursion_free(q);
}

static void recursive_rows(void) {
    SqlResultColumn col = {.collation = 1};
    SqlResultRows input = text_rows("aAbcd"), work = {0}, result = {0};
    SqlRecursion *q = mvcc_recursion_new(&col, 1, input.rows.len, true, 100, 2, 1, -1);
    SqlResultRow invalid = {0};
    CHECK(mvcc_recursion_accept(q, &invalid) == -1 && !mvcc_recursion_push(q, &invalid));
    for (size_t i = 0; i < input.rows.len; ++i) {
        SqlResultRow *row = &((SqlResultRow *)input.rows.ptr)[i];
        CHECK(mvcc_recursion_accept(q, row) == (i != 1));
        if (i != 1) CHECK(mvcc_recursion_push(q, row) && !row->values.ptr);
    }
    CHECK(mvcc_recursion_bytes(q) == 4 * 102 * 2);
    CHECK(mvcc_recursion_len(q) == 4 && !mvcc_recursion_fifo(q, &result));
    CHECK(mvcc_recursion_next(q, &work, true) == 2 && work.rows.len == 3);
    CHECK(mvcc_recursion_next(q, &work, true) == -1);
    CHECK(recursive_value(&work, 0) == 'a' && recursive_value(&work, 2) == 'c');
    CHECK(mvcc_recursion_finish(q, &work, &result));
    CHECK(!work.rows.len && result.rows.len == 2 && recursive_value(&result, 0) == 'b');
    CHECK(mvcc_recursion_bytes(q) == 7 * 102);
    /* The discarded prefix still participates in UNION deduplication. */
    CHECK(!mvcc_recursion_accept(q, &((SqlResultRow *)input.rows.ptr)[1]));
    CHECK(!mvcc_recursion_finish(q, &work, &result));
    CHECK(!mvcc_recursion_next(q, &work, true) && mvcc_recursion_len(q) == 1);
    mvcc_recursion_free(q);
    mvcc_results_drop(&input);
    mvcc_results_drop(&result);

    input = text_rows("dba");
    q = mvcc_recursion_new(&col, 1, 0, false, 100, -1, 1, 1);
    mvcc_recursion_rule(q, false, 0, 0);
    for (size_t i = 0; i < input.rows.len; ++i) {
        SqlResultRow *row = &((SqlResultRow *)input.rows.ptr)[i];
        const SqlResultCell *v = row->values.ptr;
        CHECK(mvcc_recursion_accept(q, row) == 1);
        CHECK(!mvcc_recursion_push(q, row) && row->values.ptr);
        mvcc_recursion_key(q, v->tag, 0, 0, v->data.ptr, v->data.len);
        CHECK(mvcc_recursion_push(q, row));
    }
    CHECK(mvcc_recursion_next(q, &work, true) == 1 && work.rows.len == 1);
    CHECK(recursive_value(&work, 0) == 'a');
    CHECK(mvcc_recursion_finish(q, &work, &result) && !result.rows.len);
    CHECK(mvcc_recursion_next(q, &work, true) == 1 && recursive_value(&work, 0) == 'b');
    CHECK(mvcc_recursion_finish(q, &work, &result) && result.rows.len == 1);
    CHECK(mvcc_recursion_next(q, &work, true) == 3 && !work.rows.len);
    mvcc_recursion_free(q);
    mvcc_results_drop(&input);
    mvcc_results_drop(&result);

    input = text_rows("xy");
    q = mvcc_recursion_new(&col, 1, 0, false, 100, -1, 0, -1);
    SqlResultRow *rows = input.rows.ptr;
    void *cells = rows[0].values.ptr;
    BoxedSlice descriptors = {0};
    mvcc_cte_pair_init(&descriptors, 2);
    Val *pair = descriptors.ptr;
    CHECK(pair && descriptors.len == 2 && pair[0].type == SQLITE_NULL);
    CHECK(!mvcc_cte_borrow(pair, 2, UINT64_MAX, &rows[0]));
    CHECK(!mvcc_cte_borrow(pair, 2, 2, &rows[0]));
    CHECK(mvcc_cte_borrow(pair, 2, 0, &rows[0]) && mvcc_cte_borrow(pair, 2, 1, &rows[1]));
    CHECK(pair[0].borrowed && pair[0].type == SQLITE_TEXT && pair[0].len == 1);
    CHECK(pair[0].s == ((SqlResultCell *)cells)->data.ptr && *pair[1].s == 'y');
    CHECK(!((SqlResultCell *)cells)->borrowed);
    mvcc_cte_pair_drop(&descriptors);
    CHECK(!descriptors.ptr && !descriptors.len);
    for (size_t i = 0; i < 2; ++i) {
        CHECK(mvcc_recursion_accept(q, &rows[i]) == 1 && mvcc_recursion_push(q, &rows[i]));
    }
    CHECK(mvcc_recursion_fifo(q, &result) && !mvcc_recursion_len(q));
    mvcc_recursion_free(q);
    CHECK(((SqlResultRow *)result.rows.ptr)->values.ptr == cells);
    CHECK(result.rows.len == 2 && recursive_value(&result, 1) == 'y');
    mvcc_results_drop(&input);
    mvcc_results_drop(&work);
    mvcc_results_drop(&result);
}

static void result_sets(void) {
    const SqlResultColumn nocase[] = {{.collation = 1}, {.collation = 1}};
    SqlResultRows left = text_rows("aaAbBcDdD"), right = text_rows("bBD");
    CHECK(!mvcc_results_distinct(&left, nocase, 2, true));
    CHECK(mvcc_results_filter(&left, &right, nocase, 2, true) < 0);
    CHECK(mvcc_results_filter(&left, &right, nocase, 1, true) == 1);
    CHECK(left.rows.len == 2 && right.rows.len == 3);
    SqlResultRow *xs = left.rows.ptr;
    CHECK(xs[0].rowid == 3 && xs[1].rowid == 6);
    mvcc_results_drop(&left);
    left = text_rows("CabAcbd");
    CHECK(mvcc_results_filter(&left, &right, nocase, 1, false) == 0);
    CHECK(left.rows.len == 2 && right.rows.len == 3);
    xs = left.rows.ptr;
    CHECK(xs[0].rowid == 0 && xs[1].rowid == 1);
    mvcc_results_drop(&left);
    mvcc_results_drop(&right);

    /* Positional keys compare owned values in place, including DISTINCT.
     * A key that addresses a missing result column fails without moving cells. */
    left = text_rows("AaBcaCb");
    SqlOrder *direct = mvcc_order_new(0, 1);
    CHECK(mvcc_order_output(direct, 2, 2) == 1);
    mvcc_order_rule(direct, true, 0, 1);
    CHECK(mvcc_order_row_width(direct) == 2);
    CHECK(!mvcc_results_sort(&left, direct) && left.rows.len == 7);
    direct = mvcc_order_new(0, 1);
    CHECK(mvcc_order_output(direct, 1, 1) == 0);
    mvcc_order_rule(direct, true, 0, 1);
    CHECK(mvcc_order_row_width(direct) == 1);
    CHECK(mvcc_results_ordered_distinct(&left, nocase, 1, direct) && left.rows.len == 3);
    CHECK(mvcc_results_sort(&left, direct));
    xs = left.rows.ptr;
    CHECK(xs[0].rowid == 3 && xs[1].rowid == 2 && xs[2].rowid == 0);
    mvcc_results_drop(&left);
    left = text_rows("AaBcaCb");
    CHECK(mvcc_results_distinct(&left, nocase, 1, true) && left.rows.len == 3);
    xs = left.rows.ptr;
    CHECK(xs[0].rowid == 4 && xs[1].rowid == 6 && xs[2].rowid == 5);
    mvcc_results_drop(&left);
    left = text_rows("AaBcaCb");
    SqlOrder *order = mvcc_order_new(7, 1);
    mvcc_order_rule(order, true, 0, 0);
    for (int i = 0; i < 7; ++i)
        mvcc_order_key(order, SQLITE_INTEGER, i, 0, empty, 0);
    CHECK(mvcc_results_ordered_distinct(&left, nocase, 1, order) && left.rows.len == 3);
    CHECK(mvcc_results_sort(&left, order));
    xs = left.rows.ptr;
    CHECK(xs[0].rowid == 3 && xs[1].rowid == 2 && xs[2].rowid == 0);
    mvcc_results_drop(&left);
}

static void fail_after_filter(sqlite3_context *ctx, int argc, sqlite3_value **args) {
    int *calls = sqlite3_user_data(ctx);
    CHECK(argc == 2 && args && calls);
    ++*calls;
    if (*calls == 3) sqlite3_result_error(ctx, "predicate failed", -1);
    else sqlite3_result_int(ctx, *calls == 2);
}

static void result_errors(void) {
    sqlite3 *db = NULL;
    int calls = 0;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "fail_after_filter", 2, SQLITE_UTF8, &calls,
                                  fail_after_filter, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(x); insert into t values('a'),('b'),('c'),('d')",
                       NULL, NULL, NULL) == SQLITE_OK);
    const char *queries[] = {
        "select a.x,b.x from t a left join t b on a.x=b.x "
        "where fail_after_filter(a.x,b.x) order by 1",
        "with r(x) as (select x from t) select a.x,b.x from r a,t b "
        "where a.x=b.x and fail_after_filter(a.x,a.x) order by 1",
        "with recursive r(k,v) as (select 0,x from t union all "
        "select k+1,v from r where k<2 order by fail_after_filter(k,v)) select * from r",
        "with recursive r(k,v) as (select 0,x from t union all "
        "select k+1,v from r where k<2 order by 1,v||k,fail_after_filter(k,v),k) select * from r",
        "with recursive r(k,v) as (select 0,x from t union all "
        "select k+1,v from r where k<2 and fail_after_filter(k,v) order by 1) select * from r",
        "with recursive r(k,v) as (select 0,x from t union all "
        "select k+1,v from r where k<2 and fail_after_filter(k,v)) select * from r",
        "with recursive d(x) as (values('a'),('b'),('c')), "
        "r(v,k) as (values('seed',0) union all select v||x,fail_after_filter(k,v) "
        "from r,d where k=0) select * from r",
    };
    for (size_t i = 0; i < sizeof queries / sizeof queries[0]; ++i) {
        calls = 0;
        CHECK(sqlite3_exec(db, queries[i], NULL, NULL, NULL) == SQLITE_ERROR);
        CHECK(calls == 3);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void order_moves(void) {
    /* Two cycles, ties and one fixed point. */
    const int keys[] = {3, 2, 1, 0, 4, 6, 5, 2};
    const int expected[] = {3, 2, 1, 7, 0, 4, 6, 5};
    int rows[] = {0, 1, 2, 3, 4, 5, 6, 7};
    SqlOrder *s = mvcc_order_new(8, 1);
    mvcc_order_rule(s, false, 0, 0);
    for (int i = 0; i < 8; ++i)
        mvcc_order_key(s, SQLITE_INTEGER, keys[i], 0, empty, 0);
    SqlOrderMoves *moves = mvcc_order_moves(s, 8);
    for (int i = 0; i < 8; ++i) CHECK(mvcc_order_source(moves, i) == (uint64_t)expected[i]);
    CHECK(mvcc_order_source(moves, 8) == UINT64_MAX);
    SqlRowSwap pair;
    int steps = 0;
    int rc;
    while ((rc = mvcc_order_next(moves, &pair)) > 0) {
        CHECK(++steps < 8 && pair.a < 8 && pair.b < 8 && pair.a != pair.b);
        int tmp = rows[pair.a];
        rows[pair.a] = rows[pair.b];
        rows[pair.b] = tmp;
    }
    CHECK(rc == 0 && mvcc_order_next(moves, &pair) == 0);
    CHECK(mvcc_order_source(moves, 0) == UINT64_MAX);
    CHECK(!memcmp(rows, expected, sizeof rows));
    mvcc_order_moves_free(moves);
    moves = mvcc_order_moves(mvcc_order_new(0, 0), UINT64_MAX);
    CHECK(mvcc_order_next(moves, &pair) < 0);
    mvcc_order_moves_free(moves);
}

static void projected_order(void) {
    SqlOrder *s = mvcc_order_new(0, 2);
    CHECK(mvcc_order_output(s, 2, 2) == 1);
    CHECK(mvcc_order_output(s, INT64_MAX, 2) == -1);
    CHECK(!mvcc_order_input(s, 0, 2, 2));
    CHECK(mvcc_order_input(s, 0, 0, 2));
    CHECK(mvcc_order_column(s, 0, true) == 0);
    CHECK(mvcc_order_column(s, 0, false) == 1);
    CHECK(mvcc_order_column(s, 2, false) == -1);
    mvcc_order_rule(s, false, 0, 1);
    mvcc_order_rule(s, true, 0, 0);
    CHECK(mvcc_order_coll(s, 0) == 1);
    uint8_t name[] = "a";
    for (int i = 0; i < 5; ++i) {
        name[0] = "BxaAb"[i];
        mvcc_order_key(s, SQLITE_TEXT, 0, 0, name, 1);
        mvcc_order_key(s, SQLITE_INTEGER, i, 0, empty, 0);
    }
    CHECK(!mvcc_order_keep(s, 0, 1) && !mvcc_order_keep(s, UINT64_MAX, 0));
    CHECK(!mvcc_order_trim(s, 6));
    CHECK(mvcc_order_keep(s, 2, 1) && mvcc_order_keep(s, 3, 2));
    CHECK(mvcc_order_keep(s, 4, 3) && mvcc_order_trim(s, 4));
    uint64_t ids[4];
    CHECK(mvcc_order_finish(s, ids, 4));
    CHECK(ids[0] == 2 && ids[1] == 1 && ids[2] == 3 && ids[3] == 0);

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(x text collate nocase, y int);"
        "insert into t values('b',1),('B',7),('c',3),('a',2),('C',0);",
        NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select distinct x from t order by y desc, 1",
                             -1, &st, NULL) == SQLITE_OK);
    const char *expected[] = {"c", "a", "b"};
    for (int i = 0; i < 3; ++i) {
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 0), expected[i]));
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* LIMIT applies after sorting the output alias, even if that alias
     * has the same spelling as a different grouping column. */
    CHECK(sqlite3_prepare_v2(db,
        "with a(t,i) as (values('a',9),('b',8),('c',1)) "
        "select i as t from a group by t order by t desc limit 1",
        -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 9);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* Sorting the second subquery must leave the shared CTE in input order. */
    CHECK(sqlite3_prepare_v2(db,
        "with r(k) as (values(1),(3),(2)) "
        "select (select k from r limit 1),"
        "(select (select a.k) from r a order by a.k desc limit 1),"
        "(select k from r limit 1)", -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1 &&
          sqlite3_column_int(st, 1) == 3 && sqlite3_column_int(st, 2) == 1);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

/* The registered comparison comes from the column, even through a
 * projection. A COLLATE on one expression still overrides the schema. */
static void declared_collation(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "bylen", SQLITE_UTF8, NULL, by_length) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table t(k integer primary key, v text collate bylen);"
                           "insert into t(v) values('aaaa'),('zz'),('q'),('bx'),('ccc');",
                       NULL, NULL, NULL) == SQLITE_OK);
    for (int indexed = 0; indexed <= 1; ++indexed) {
        if (indexed)
            CHECK(sqlite3_exec(db, "create index tv on t(v)", NULL, NULL, NULL) == SQLITE_OK);
        CHECK(sqlite3_prepare_v2(db, "select min(v),max(v),count(distinct v),"
                                    "min(v collate binary) from t", -1, &st, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 0), "q"));
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 1), "aaaa"));
        CHECK(sqlite3_column_int(st, 2) == 4);
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 3), "aaaa"));
        CHECK(sqlite3_finalize(st) == SQLITE_OK);

        CHECK(sqlite3_prepare_v2(db,
            "select k, count(*) over (partition by v), rank() over (order by v),"
            "min(v) over (), max(v) over () from (select k,v from t) order by v,k",
            -1, &st, NULL) == SQLITE_OK);
        const int order[] = {3, 2, 4, 5, 1}, ranks[] = {1, 2, 2, 4, 5};
        for (int i = 0; i < 5; ++i) {
            CHECK(sqlite3_step(st) == SQLITE_ROW);
            CHECK(sqlite3_column_int(st, 0) == order[i]);
            CHECK(sqlite3_column_int(st, 1) == 1 + (ranks[i] == 2));
            CHECK(sqlite3_column_int(st, 2) == ranks[i]);
            CHECK(!strcmp((const char *)sqlite3_column_text(st, 3), "q"));
            CHECK(!strcmp((const char *)sqlite3_column_text(st, 4), "aaaa"));
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_finalize(st) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void window_partition(void) {
    SqlWindows *w = mvcc_win_new(2, 2);
    SqlResultRow group = {0}, out = {0};
    CHECK(!mvcc_win_sequence(w, 1));
    CHECK(!mvcc_win_argument(w, SQLITE_NULL, 0, 0, 0, empty, 0));
    CHECK(!mvcc_win_group(w, 10, &group));
    mvcc_result_row_init(&group, 2);
    SqlResultCell *g = group.values.ptr;
    void *bytes[3];
    for (int r = 0; r < 3; ++r) {
        g[0].tag = SQLITE_INTEGER;
        g[0].i = r;
        g[1].tag = SQLITE_TEXT;
        g[1].subtype = 'J';
        g[1].data.ptr = bytes[r] = malloc(4);
        g[1].data.len = 3;
        memcpy(bytes[r], "a\0b", 4);
        CHECK(mvcc_win_group(w, r + 10, &group));
        CHECK(g[0].tag == SQLITE_NULL && g[1].tag == SQLITE_NULL && !g[1].data.ptr);
    }
    CHECK(!mvcc_win_exchange(w, 3, &group));
    CHECK(!mvcc_win_exchange(w, 0, &out));
    for (int i = 0; i < 2; ++i) {
        CHECK(mvcc_win_exchange(w, 1, &group));
        CHECK(g[0].i == 1 && g[1].subtype == 'J' && g[1].data.ptr == bytes[1]);
        CHECK(mvcc_win_exchange(w, 1, &group));
        CHECK(!g[1].data.ptr);
    }
    CHECK(mvcc_win_joined(w, 1) == 11);
    CHECK(mvcc_win_order(w, mvcc_order_new(3, 0), true, 0));
    SqlWindowInput input = {0};
    CHECK(mvcc_win_len(w) == 3);
    CHECK(mvcc_win_bind(w, 2, SUM, 1, 1, 3, 3, 0, false) < 0);
    CHECK(mvcc_win_bind(w, 0, SUM, 1, 1, 3, 3, 0, false) == 3);
    CHECK(!mvcc_win_offset(w, true, SQLITE_NULL, 0, 0, empty, 0));
    CHECK(!mvcc_win_offset(w, true, SQLITE_FLOAT, 0, -0.25, empty, 0));
    CHECK(mvcc_win_offset(w, true, SQLITE_TEXT, 0, 0, (const uint8_t *)"1", 1));
    CHECK(!mvcc_win_offset(w, true, SQLITE_INTEGER, 1, 0, empty, 0));
    CHECK(mvcc_win_next(w, &input) < 0);
    CHECK(mvcc_win_offset(w, false, SQLITE_INTEGER, 1, 0, empty, 0));
    CHECK(mvcc_win_next(w, &input) == 0 && input.row == 0 && input.argc == 1);
    CHECK(mvcc_win_next(w, &input) < 0);
    CHECK(mvcc_win_argument(w, SQLITE_FLOAT, 0, 0, 0.25, empty, 0));
    CHECK(!mvcc_win_argument(w, SQLITE_NULL, 0, 0, 0, empty, 0));
    CHECK(mvcc_win_next(w, &input) == 0 && input.row == 1 && input.argc == 1);
    CHECK(mvcc_win_argument(w, SQLITE_INTEGER, 0, 7, 0, empty, 0));
    CHECK(mvcc_win_next(w, &input) == 0 && input.row == 2 && input.argc == 1);
    CHECK(mvcc_win_argument(w, SQLITE_INTEGER, 0, 11, 0, empty, 0));
    CHECK(mvcc_win_next(w, &input) == 0 && input.argc == 0);
    CHECK(mvcc_win_order(w, mvcc_order_new(3, 0), true, 0));
    uint32_t lag = mvcc_window_id((const uint8_t *)"lag", 3, false);
    CHECK(mvcc_win_bind(w, 1, lag, 3, 0, 0, 0, 0, false) == 0);
    for (int i = 0; i < 3; ++i) {
        CHECK(mvcc_win_next(w, &input) == 0 && input.row == (uint64_t)i && input.argc == 3);
        uint8_t arg[] = {'x', 0, 'a' + i};
        CHECK(mvcc_win_argument(w, SQLITE_TEXT, 'J', 0, 0, arg, 3));
        CHECK(mvcc_win_argument(w, SQLITE_TEXT, 0, 0, 0, (const uint8_t *)"1", 1));
        CHECK(mvcc_win_argument(w, SQLITE_INTEGER, 0, -10 - i, 0, empty, 0));
    }
    CHECK(mvcc_win_next(w, &input) == 0 && input.argc == 0);
    CHECK(!mvcc_win_project(w, 0, &group, &out));
    mvcc_result_row_init(&out, 2);
    CHECK(!mvcc_win_project(w, 3, &group, &out));
    SqlResultCell *v = out.values.ptr;
    for (int i = 0; i < 3; ++i) {
        CHECK(mvcc_win_project(w, i, &group, &out));
        CHECK(g[0].tag == SQLITE_INTEGER && g[0].i == i && g[1].data.ptr == bytes[i]);
        if (i == 2) CHECK(v[0].tag == SQLITE_NULL);
        else CHECK(v[0].tag == SQLITE_FLOAT && v[0].f == (i ? 11 : 7));
        if (i == 0) CHECK(v[1].tag == SQLITE_INTEGER && v[1].i == -10);
        else CHECK(v[1].tag == SQLITE_TEXT && v[1].subtype == 'J');
    }
    mvcc_win_free(w);
    CHECK(v[1].data.len == 3 && !memcmp(v[1].data.ptr, "x\0b", 4));
    CHECK(g[1].data.len == 3 && !memcmp(g[1].data.ptr, "a\0b", 4));
    mvcc_result_row_drop(&group);
    mvcc_result_row_init(&out, 1);
    v = out.values.ptr;

    /* No argument callbacks are needed, even across multiple partitions. */
    w = mvcc_win_new(0, 1);
    CHECK(mvcc_win_sequence(w, 5));
    CHECK(!mvcc_win_sequence(w, 1));
    SqlOrder *sort = mvcc_order_new(5, 1);
    mvcc_order_rule(sort, false, 0, 0);
    for (int i = 0; i < 5; ++i)
        mvcc_order_key(sort, SQLITE_INTEGER, i % 2, 0, empty, 0);
    CHECK(mvcc_win_order(w, sort, true, 1));
    CHECK(mvcc_win_bind(w, 0, COUNT_STAR, 0, 0, 0, 0, 0, false) == 0);
    CHECK(mvcc_win_next(w, &input) == 0 && input.argc == 0);
    for (int i = 0; i < 5; ++i) {
        CHECK(mvcc_win_joined(w, i) == (uint64_t)i);
        CHECK(mvcc_win_project(w, i, &group, &out) && v[0].i == 3 - i % 2);
    }
    mvcc_win_free(w);
    mvcc_result_row_drop(&out);
}

static void grouped_windows(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "create table a(k, v);"
                           "insert into a values (2,'a'),(1,'b'),(3,'c'),(2,'d');",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select k, group_concat(v),"
                                "lag(group_concat(v),1,'start') over (order by k),"
                                "sum(count(*)) over (order by k desc) "
                                "from a group by k order by k",
                             -1, &st, NULL) == SQLITE_OK);
    const char *values[] = {"start", "b", "a,d", "c"};
    const int sums[] = {4, 3, 1};
    for (int r = 0; r < 3; ++r) {
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == r + 1);
        CHECK(strcmp((const char *)sqlite3_column_text(st, 1), values[r + 1]) == 0);
        CHECK(strcmp((const char *)sqlite3_column_text(st, 2), values[r]) == 0);
        CHECK(sqlite3_column_int(st, 3) == sums[r]);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

/* One match against a two-column record: {NULL, INTEGER v}, {NULL, REAL v},
 * or {NULL, NULL}. */
static int match_int(const SqlAggFilter *f, int64_t v) {
    uint8_t rec[11] = {3, 0, 6};
    for (int i = 0; i < 8; ++i) rec[3 + i] = (uint8_t)((uint64_t)v >> (56 - 8 * i));
    return mvcc_agg_match(f, 10, 0, rec, sizeof rec);
}

static int match_real(const SqlAggFilter *f, double v) {
    uint8_t rec[11] = {3, 0, 7};
    uint64_t bits;
    memcpy(&bits, &v, sizeof bits);
    for (int i = 0; i < 8; ++i) rec[3 + i] = (uint8_t)(bits >> (56 - 8 * i));
    return mvcc_agg_match(f, 10, 0, rec, sizeof rec);
}

static int match_null(const SqlAggFilter *f) {
    const uint8_t rec[] = {3, 0, 0};
    return mvcc_agg_match(f, 10, 0, rec, sizeof rec);
}

static void numeric_filter(void) {
    SqlAggFilter *f = mvcc_agg_filter_new();
    const uint8_t record[] = {3, 0, 1, 43};
    CHECK(mvcc_agg_match(f, 10, 0, record, sizeof record) == 0);
    CHECK(mvcc_agg_filter_range(f, 1, 3, false, false, false, SQLITE_INTEGER, 43, 0,
                                false, SQLITE_INTEGER, 44, 0));
    CHECK(mvcc_agg_match(f, 10, 0, record, sizeof record) == 1);
    CHECK(mvcc_agg_match(f, 10, 0, record, sizeof record - 1) == 0);
    CHECK(mvcc_agg_match(f, 10, 1, record, sizeof record) == -1);
    /* A row can be rejected by what comes before the damage. */
    CHECK(mvcc_agg_match(f, 10, 1, record, sizeof record - 1) == -1);
    const uint8_t damaged[] = {4, 0, 1, 2, 42, 7};
    CHECK(mvcc_agg_filter_range(f, 2, 3, false, false, false, SQLITE_INTEGER, 0, 0,
                                false, SQLITE_NULL, 0, 0));
    CHECK(mvcc_agg_match(f, 10, 0, damaged, sizeof damaged) == -1);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_range(f, 1, 3, false, false, false, SQLITE_INTEGER, 43, 0,
                                false, SQLITE_INTEGER, 44, 0));
    CHECK(match_int(f, 42) == -1 && match_int(f, 44) == 1 && match_int(f, 45) == -1);
    CHECK(match_real(f, 42.9) == -1 && match_real(f, 43.5) == 1 && match_real(f, 44.1) == -1);
    CHECK(match_null(f) == -1 && match_real(f, 0.0 / 0.0) == -1);

    /* TEXT and other affinities belong to the evaluator. */
    const uint8_t text[] = {3, 0, 15, 'x'};
    CHECK(mvcc_agg_match(f, 10, 0, text, sizeof text) == 0);
    mvcc_agg_filter_clear(f);
    CHECK(!mvcc_agg_filter_range(f, 1, 1, false, false, false, SQLITE_INTEGER, 1, 0,
                                 false, SQLITE_INTEGER, 1, 0));
    CHECK(!mvcc_agg_filter_range(f, 1, 3, false, false, false, SQLITE_TEXT, 0, 0,
                                 false, SQLITE_NULL, 0, 0));

    /* A NULL may stand for a default, and open ends exclude the bound. */
    CHECK(mvcc_agg_filter_range(f, 1, 3, false, true, true, SQLITE_INTEGER, INT64_MAX - 1, 0,
                                false, SQLITE_NULL, 0, 0));
    CHECK(match_null(f) == 0);
    CHECK(match_int(f, INT64_MAX) == 1 && match_int(f, INT64_MAX - 1) == -1);
    CHECK(match_real(f, 9223372036854775808.0) == 1);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_range(f, 1, 4, false, false, false, SQLITE_NULL, 0, 0,
                                true, SQLITE_INTEGER, INT64_C(9007199254740993), 0));
    CHECK(match_real(f, 9007199254740992.0) == 1 && match_real(f, 9007199254740994.0) == -1);
    CHECK(match_int(f, INT64_C(9007199254740992)) == 1);
    CHECK(match_int(f, INT64_C(9007199254740993)) == -1);

    /* The types for 0 and 1 may be padded to a longer varint. */
    const uint8_t zero[] = {4, 0, 0x80, 8}, one[] = {5, 0, 0x80, 0x80, 9};
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_range(f, 1, 3, false, false, false, SQLITE_INTEGER, 1, 0,
                                false, SQLITE_INTEGER, 1, 0));
    CHECK(mvcc_agg_match(f, 10, 0, zero, sizeof zero) == -1);
    CHECK(mvcc_agg_match(f, 10, 0, one, sizeof one) == 1);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_range(f, 1, 4, false, false, false, SQLITE_NULL, 0, 0,
                                true, SQLITE_INTEGER, INT64_C(9007199254740993), 0));

    /* Tests are a conjunction. */
    CHECK(mvcc_agg_filter_range(f, 1, 3, true, false, false, SQLITE_INTEGER, 7, 0,
                                false, SQLITE_INTEGER, 7, 0));
    CHECK(match_int(f, 6) == 1 && match_int(f, 7) == -1 && match_real(f, 7.0) == -1);
    mvcc_agg_filter_clear(f);

    SqlInSet *in = mvcc_in_new(3, 0, 0, 4);
    for (int neg = 0; neg < 2; ++neg) {
        mvcc_agg_filter_clear(f);
        CHECK(mvcc_agg_filter_in(f, 1, 3, neg, false, in));
        CHECK(match_int(f, 3) == (neg ? 1 : -1) && match_null(f) == (neg ? 0 : -1));
    }
    mvcc_in_add(in, SQLITE_FLOAT, 0, 3.0, empty, 0);
    mvcc_in_add(in, SQLITE_FLOAT, 0, 2.5, empty, 0);
    mvcc_in_add(in, SQLITE_INTEGER, 0, 0, empty, 0);
    for (int neg = 0; neg < 2; ++neg) {
        const int hit = neg ? -1 : 1;
        mvcc_agg_filter_clear(f);
        CHECK(mvcc_agg_filter_in(f, 1, 3, neg, false, in));
        CHECK(match_int(f, 3) == hit && match_real(f, 3.0) == hit && match_real(f, 2.5) == hit);
        CHECK(match_real(f, -0.0) == hit && match_int(f, 2) == -hit && match_real(f, 3.5) == -hit);
        CHECK(match_null(f) == -1);
    }
    /* x NOT IN (..., NULL) is never true. */
    mvcc_in_add(in, SQLITE_NULL, 0, 0, empty, 0);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_in(f, 1, 3, true, false, in));
    CHECK(match_int(f, 3) == -1 && match_int(f, 4) == -1 && match_null(f) == -1);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_in(f, 1, 3, false, false, in));
    CHECK(match_int(f, 3) == 1 && match_int(f, 4) == -1);
    mvcc_in_free(in);

    /* A NaN member acts as NULL in [NOT] IN. */
    SqlInSet *nan_in = mvcc_in_new(3, 0, 0, 2);
    mvcc_in_add(nan_in, SQLITE_FLOAT, 0, 0.0 / 0.0, empty, 0);
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_in(f, 1, 3, true, false, nan_in));
    CHECK(match_int(f, 3) == -1 && match_real(f, 3.5) == -1 && match_null(f) == -1);
    mvcc_in_free(nan_in);

    /* A PK test does not read the record payload even when damaged. */
    mvcc_agg_filter_clear(f);
    CHECK(mvcc_agg_filter_range(f, 1, 3, false, false, false, SQLITE_INTEGER, 43, 0,
                                false, SQLITE_INTEGER, 44, 0));
    CHECK(mvcc_agg_match(f, 43, 1, record, sizeof record - 1) == 1);
    mvcc_agg_filter_free(f);
}

/* A record under construction. */
typedef struct { uint8_t head[16], body[1024]; size_t nh, nb; } RecordText;

/* Append the low bytes of v as the given serial type, and return the value
 * that the column then has. Types 8 and 9 are 0 and 1 without a body. */
static int64_t put_int(RecordText *t, int type, int64_t v) {
    static const int widths[] = {0, 1, 2, 3, 4, 6, 8, 0, 0, 0};
    const int w = widths[type];
    t->head[t->nh++] = (uint8_t)type;
    for (int i = w - 1; i >= 0; --i) t->body[t->nb++] = (uint8_t)((uint64_t)v >> (8 * i));
    if (w == 0) return type - 8;
    return (int64_t)((uint64_t)v << (64 - 8 * w)) >> (64 - 8 * w);
}

static void put_text(RecordText *t, size_t len) {
    const size_t type = 13 + 2 * len;
    if (type > 127) t->head[t->nh++] = (uint8_t)(0x80 | type >> 7);
    t->head[t->nh++] = (uint8_t)(type & 127);
    memset(t->body + t->nb, 'x', len);
    t->nb += len;
}

/* Step a record without its last `cut` bytes. It has its own allocation, so
 * that a sanitizer sees any read past the end. */
static bool step_text(SqlAggregates *a, const RecordText *t, size_t cut) {
    uint8_t all[1 + sizeof t->head + sizeof t->body];
    all[0] = (uint8_t)(1 + t->nh);
    memcpy(all + 1, t->head, t->nh);
    memcpy(all + 1 + t->nh, t->body, t->nb);
    const size_t n = 1 + t->nh + t->nb - cut;
    uint8_t *rec = malloc(n);
    CHECK(rec);
    memcpy(rec, all, n);
    const bool ok = mvcc_aggs_record(a, 1, rec, n);
    free(rec);
    return ok;
}

/* Scans remember what the headers of their records mean. Compare with values
 * kept here while the records share one header (0), a few (1), or hardly any,
 * with types of one byte (2) or two (3). */
static void record_layouts(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {MINIMUM, 0, false},
                          {MAXIMUM, 0, false}, {COUNT, 0, false}};
    static const int32_t direct[] = {-2, 3, 3, 1, 2};
    static const int types[] = {1, 2, 3, 4, 5, 6, 8, 9};
    static const int lengths[] = {1, 5, 40, 3000};
    for (int c = 0; c < 16; ++c) {
        const int variety = c / 4, rows = lengths[c % 4];
        SqlAggregates *a = mvcc_aggs_new(specs, 5);
        mvcc_aggs_group(a, 0);
        CHECK(mvcc_aggs_direct(a, direct, 5, 6, 0));
        int64_t sum = 0, low = INT64_MAX, high = INT64_MIN;
        uint64_t seed = 77;
        for (int i = 0; i < rows; ++i) {
            seed = seed * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            const unsigned pick = (unsigned)(seed >> 40);
            const int64_t small = (int64_t)seed >> 20;
            RecordText t = {0};
            put_int(&t, 8, 0);
            const int64_t x = put_int(&t, variety ? types[pick % 8] : 2, small);
            if (variety < 2) put_int(&t, 9, 0);
            else put_text(&t, (pick >> 3) % (variety == 2 ? 58 : 500));
            const int64_t y = put_int(&t, variety ? types[(pick >> 13) % 6] : 6, small >> 3);
            put_int(&t, 1, 5);
            /* The header can be a familiar one, but the third value is cut. */
            CHECK(!step_text(a, &t, 2));
            CHECK(step_text(a, &t, 0));
            sum += y;
            if (y < low) low = y;
            if (x > high) high = x;
        }
        CHECK(take(a, 0, 0, SQLITE_INTEGER).i == rows);
        CHECK(take(a, 0, 1, SQLITE_INTEGER).i == sum);
        CHECK(take(a, 0, 2, SQLITE_INTEGER).i == low);
        CHECK(take(a, 0, 3, SQLITE_INTEGER).i == high);
        CHECK(take(a, 0, 4, SQLITE_INTEGER).i == rows);
        mvcc_aggs_free(a);
    }
    /* Narrow 10-column records (n < 16, header size 0x0b) and extended types
     * (serial type 11 = BOOLEAN true) mixed with serial type 10 (BOOLEAN false). */
    {
        SqlAggSpec nspecs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {MINIMUM, 0, false}, {MAXIMUM, 0, false}};
        const int32_t ndirect[] = {-2, 9, 9, 9};
        SqlAggregates *na = mvcc_aggs_new(nspecs, 4);
        mvcc_aggs_group(na, 0);
        CHECK(mvcc_aggs_direct(na, ndirect, 4, 10, 0));
        const uint8_t narrow11[] = {11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};     /* n=11, col9=1 */
        const uint8_t narrow12[] = {11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7};  /* n=12, col9=7 */
        for (int i = 0; i < 200; ++i) {
            CHECK(mvcc_aggs_record(na, i + 1, i & 1 ? narrow12 : narrow11, i & 1 ? sizeof narrow12 : sizeof narrow11));
        }
        CHECK(take(na, 0, 0, SQLITE_INTEGER).i == 200);
        CHECK(take(na, 0, 1, SQLITE_INTEGER).i == 800);
        CHECK(take(na, 0, 2, SQLITE_INTEGER).i == 1);
        CHECK(take(na, 0, 3, SQLITE_INTEGER).i == 7);
        mvcc_aggs_free(na);

        const int32_t bdirect[] = {-2, 2, 2, 2};
        SqlAggregates *ba = mvcc_aggs_new(nspecs, 4);
        mvcc_aggs_group(ba, 0);
        CHECK(mvcc_aggs_direct(ba, bdirect, 4, 3, 0));
        const uint8_t bfalse[] = {4, 0, 10, 1, 5};    /* col1=false (type 10), col2=5 */
        const uint8_t btrue[]  = {5, 0, 11, 0, 1, 9}; /* col1=true (type 11,0), col2=9 */
        for (int i = 0; i < 200; ++i) {
            CHECK(mvcc_aggs_record(ba, i + 1, i & 1 ? btrue : bfalse, i & 1 ? sizeof btrue : sizeof bfalse));
        }
        CHECK(take(ba, 0, 0, SQLITE_INTEGER).i == 200);
        CHECK(take(ba, 0, 1, SQLITE_INTEGER).i == 1400);
        CHECK(take(ba, 0, 2, SQLITE_INTEGER).i == 5);
        CHECK(take(ba, 0, 3, SQLITE_INTEGER).i == 9);
        mvcc_aggs_free(ba);
    }
}

/* A stored NaN reads as NULL. */
static void nan_records(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {SUM, 0, false}, {COUNT, 0, false}};
    const int32_t direct[] = {-2, 1, 1};
    SqlAggregates *a = mvcc_aggs_new(specs, 3);
    mvcc_aggs_group(a, 0);
    CHECK(mvcc_aggs_direct(a, direct, 3, 2, 0));
    uint8_t rec[11] = {3, 0, 7, 0x7f, 0xf8};
    CHECK(mvcc_aggs_record(a, 1, rec, sizeof rec));
    CHECK(take(a, 0, 1, SQLITE_NULL).i == 0);
    rec[3] = 0x40, rec[4] = 0;
    CHECK(mvcc_aggs_record(a, 2, rec, sizeof rec));
    CHECK(take(a, 0, 0, SQLITE_INTEGER).i == 2);
    CHECK(take(a, 0, 1, SQLITE_FLOAT).f == 2.0);
    CHECK(take(a, 0, 2, SQLITE_INTEGER).i == 1);
    mvcc_aggs_free(a);
}

static void single_column(void) {
    DbEngine *eng = mvcc_engine_new();
    int id = mvcc_engine_create_table(eng, (const uint8_t *)"t", 1, empty, 0);
    CHECK(id >= 0);
    SqlColumn col = {(uint32_t)id, 3, 0, 1};
    SqlAggResult v = {0};
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t record[] = {3, 0, 19, 'x', 0, 'z'};
    CHECK(mvcc_tx_put(tx, id, 73, record, sizeof record) == 0);
    CHECK(mvcc_tx_put(tx, id, 74, record, sizeof record - 1) == 0);
    uint8_t large[8193];
    memset(large, 'x', sizeof large);
    CHECK(mvcc_tx_put(tx, id, 75, large, sizeof large) == 0);
    Bytes point = {0};
    CHECK(mvcc_tx_agg_point(tx, id, 75, &point) == 1);
    CHECK(point.data.len == sizeof large && memcmp(point.data.ptr, large, sizeof large) == 0);
    CHECK(mvcc_engine_agg_point(eng, id, 75, &point) == 0 && point.data.len == 0);
    CHECK(mvcc_engine_column(eng, &col, 73, &v) == 0 && v.tag == SQLITE_NULL);
    CHECK(mvcc_tx_column(tx, &col, 73, &v) == 1 && v.tag == SQLITE_TEXT);
    CHECK(v.data.data.len == 3 && memcmp(v.data.data.ptr, "x\0z", 4) == 0);
    CHECK(mvcc_tx_column(tx, &col, 74, &v) == -SQLITE_CORRUPT);
    uint64_t version = 0;
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_agg_point(eng, id, 75, &point) == 1);
    CHECK(point.data.len == sizeof large && memcmp(point.data.ptr, large, sizeof large) == 0);
    mvcc_buffer_free(&point);
    col.column = 0;
    CHECK(mvcc_engine_column(eng, &col, 73, &v) == 1 && v.i == 73);
    col.column = 2;
    CHECK(mvcc_engine_column(eng, &col, 73, &v) == 2 && v.tag == SQLITE_NULL);
    col.column = 1;
    CHECK(mvcc_engine_column(eng, &col, 73, &v) == 1 && v.tag == SQLITE_TEXT);
    mvcc_engine_free(eng);
    CHECK(v.data.data.len == 3 && memcmp(v.data.data.ptr, "x\0z", 4) == 0);
    free(v.data.data.ptr);
}

static void prefix_plans(void) {
    SqlAggSpec specs[] = {{COUNT_STAR, 0, false}, {MINIMUM, 0, false}, {AVG, 0, false}};
    int32_t columns[] = {-2, 1, 1};
    CHECK(mvcc_aggs_class(specs, 1) == 1);
    CHECK(mvcc_aggs_class(specs, 2) == 2);
    CHECK(mvcc_aggs_class(specs, 3) == 0);
    CHECK(mvcc_prefix_column(specs, columns, 1) == -1);
    CHECK(mvcc_prefix_column(specs, columns, 3) == 1);
    columns[2] = 2;
    CHECK(mvcc_prefix_column(specs, columns, 3) == -2);
    specs[1].distinct = true;
    CHECK(mvcc_aggs_class(specs, 2) == -1);
    CHECK(mvcc_prefix_column(specs, columns, 2) == -2);
    IdxSampleStats st = {.valid = true, .total_rows = 256, .est_ndv = 16};
    CHECK(mvcc_stats_skip(&st, true, 129));
    CHECK(!mvcc_stats_skip(&st, true, 128));
    st.est_ndv = 17;
    CHECK(!mvcc_stats_skip(&st, true, 256));
    st.total_rows = 255;
    st.est_ndv = 1;
    CHECK(!mvcc_stats_skip(&st, true, 256));
    st.total_rows = 256;
    st.est_ndv = UINT64_C(1) << 61;
    CHECK(!mvcc_stats_skip(&st, true, 256));

    SqlSkipIndex best = {.slot = -1};
    SqlSkipIndex cand = {.slot = 1, .width = 3, .ndv = 4, .total = 256};
    mvcc_loose_index(&best, &cand, true, true);
    CHECK(best.slot == 1);
    cand.slot = 2;
    cand.desc = true;
    mvcc_loose_index(&best, &cand, true, true);
    CHECK(best.slot == 2);
    cand.slot = 3;
    cand.desc = false;
    cand.lossless = true;
    mvcc_loose_index(&best, &cand, true, true);
    CHECK(best.slot == 3);

    SqlSkipSpec spec = {.column = {1, 2, 0, 1}, .need_count = true};
    SqlSkip *s = mvcc_skip_new(&spec);
    for (int slot = 1; slot <= 3; ++slot) {
        Bytes lo = {{malloc(1), 1, 1}}, hi = {{malloc(1), 1, 1}};
        CHECK(lo.data.ptr && hi.data.ptr);
        *(uint8_t *)lo.data.ptr = 0;
        *(uint8_t *)hi.data.ptr = 0xff;
        cand.slot = slot;
        cand.ndv = slot == 2 ? 1 : 4;
        mvcc_skip_index(s, &cand, &lo, &hi);
        CHECK(!lo.data.ptr && !hi.data.ptr);
    }
    mvcc_skip_best(s, &best);
    CHECK(best.slot == 2 && best.ndv == 1);
    mvcc_skip_free(s);
}

static void count_probes(DbEngine *eng, TxState *tx, int table, int idx) {
    PkRange pk = {.all_covered = true, .lo = 2, .hi = 4};
    SqlCountPlan plan;
    uint8_t end = 0xff;
    Bytes lo = {0}, hi = {{&end, 1, 1}};
    CHECK(!mvcc_count_plan(&plan, table, &pk, 0, false) && plan.full);
    CHECK(mvcc_engine_agg_count(eng, &plan, &lo, &hi) == 0);
    CHECK(mvcc_tx_agg_count(tx, &plan, &lo, &hi) == 5);
    CHECK(!mvcc_count_plan(&plan, table, &pk, 1, false) && plan.primary);
    CHECK(mvcc_tx_agg_count(tx, &plan, &lo, &hi) == 3);
    pk.is_point = true;
    pk.point_key = 3;
    CHECK(!mvcc_count_plan(&plan, table, &pk, 1, false));
    CHECK(mvcc_tx_agg_count(tx, &plan, &lo, &hi) == 1);
    pk.empty_range = true;
    CHECK(!mvcc_count_plan(&plan, table, &pk, 2, false) && plan.empty);
    CHECK(mvcc_tx_agg_count(tx, &plan, &lo, &hi) == 0);
    pk.empty_range = pk.all_covered = false;
    CHECK(!mvcc_count_plan(&plan, table, &pk, 2, false));
    CHECK(!plan.full && !plan.primary && !plan.secondary && !plan.empty);
    pk.is_point = false;
    CHECK(!mvcc_count_plan(&plan, table, &pk, 2, true));
    CHECK(mvcc_count_plan(&plan, table, &pk, 2, false));
    CHECK(!mvcc_count_index(&plan, idx, true, false, false, false, 16, 64));
    CHECK(mvcc_count_index(&plan, idx, true, false, false, false, 17, 64));
    CHECK(!mvcc_count_index(&plan, idx, true, false, false, true, 17, 64));
    CHECK(mvcc_count_index(&plan, idx, true, false, false, false, INT64_MAX, INT64_MAX));
    CHECK(!mvcc_count_index(&plan, idx, true, true, false, false, 40, 64));
    CHECK(plan.secondary && !plan.empty);
    CHECK(mvcc_engine_agg_count(eng, &plan, &lo, &hi) == 0);
    CHECK(mvcc_tx_agg_count(tx, &plan, &lo, &hi) == 5);
}

static void loose_projection(SqlSkip *s) {
    SqlLooseProjection p = {0};
    CHECK(!mvcc_loose_item(&p, false, SUM, false, false));
    CHECK(!mvcc_loose_item(&p, false, COUNT_STAR, true, false));
    CHECK(mvcc_loose_item(&p, true, 0, false, false));
    CHECK(mvcc_loose_item(&p, false, COUNT_STAR, false, false));
    CHECK(mvcc_loose_item(&p, false, 0, false, true));
    CHECK(mvcc_loose_item(&p, true, 0, false, false));
    CHECK(p.width == 4 && p.columns == 9 && p.counts == 2);
    CHECK(mvcc_loose_column(&p, 1) && mvcc_loose_column(&p, 4));
    CHECK(!mvcc_loose_column(&p, 2) && !mvcc_loose_column(&p, 5));
    CHECK(!mvcc_loose_column(&p, INT64_MIN) && !mvcc_loose_column(&p, INT64_MAX));
    uint8_t literal[] = {0, 'q', 0xff};
    CHECK(mvcc_skip_literal(s, 2, SQLITE_BLOB, 0, 0, 0, literal, sizeof literal));
    CHECK(!mvcc_skip_literal(s, 16, SQLITE_BLOB, 0, 0, 0, literal, sizeof literal));
    memset(literal, 0, sizeof literal);
    SqlResultRows rows = {0};
    SqlLooseProjection invalid[] = {{0, 0, 0}, {17, 0, 1}, {4, 9, 3}, {4, 25, 2}, {5, 9, 2}, {4, 8, 2}, {4, 13, 2}};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
        CHECK(!mvcc_skip_rows(s, &invalid[i], true, &rows) && !rows.rows.len);
    CHECK(mvcc_skip_rows(s, &p, true, &rows) && rows.rows.len == 2);
    SqlResultRow *rs = rows.rows.ptr;
    for (int i = 0; i < 2; ++i) {
        CHECK(rs[i].values.len == 4);
        SqlResultCell *v = rs[i].values.ptr;
        CHECK(v[1].tag == SQLITE_INTEGER && v[1].i == 3 - i);
        CHECK(v[0].tag == SQLITE_TEXT && v[3].tag == SQLITE_TEXT);
        CHECK(v[0].subtype == 'J' && v[3].subtype == 'J');
        CHECK(v[0].data.ptr != v[3].data.ptr && v[0].data.len == 3 && v[3].data.len == 3);
        CHECK(!memcmp(v[0].data.ptr, "x\0y", 4) && !memcmp(v[3].data.ptr, "x\0y", 4));
        CHECK(v[2].tag == SQLITE_BLOB && v[2].data.len == 3 && !memcmp(v[2].data.ptr, "\0q\xff", 4));
    }
    mvcc_results_drop(&rows);
    for (int i = 4; i < 16; ++i) CHECK(mvcc_loose_item(&p, true, 0, false, false));
    CHECK(!mvcc_loose_item(&p, true, 0, false, false));
    CHECK(mvcc_loose_column(&p, 16));
}

static void prefix_groups(void) {
    DbEngine *eng = mvcc_engine_new();
    int table = mvcc_engine_create_table(eng, (const uint8_t *)"t", 1, empty, 0);
    CHECK(table >= 0);
    int idx = mvcc_engine_create_index(eng, table, (const uint8_t *)"x", 1);
    CHECK(idx >= 0);
    SqlSkipSpec spec = {.column = {table, 2, 0, 1}, .index_id = idx,
                        .need_count = true, .need_value = true};
    SqlSkip *s = mvcc_skip_new(&spec);
    uint8_t fallback[] = {'x', 0, 'y'};
    mvcc_skip_default(s, SQLITE_TEXT, 'J', 0, 0, fallback, 3);
    memset(fallback, 'z', sizeof fallback);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t old_record[] = {2, 0};
    for (int rowid = 1; rowid <= 5; ++rowid) {
        CHECK(mvcc_tx_put(tx, table, rowid, old_record, sizeof old_record) == 0);
        SqlIndexKey key = {0};
        CHECK(mvcc_index_key_value(&key, SQLITE_INTEGER, rowid % 2, 0, empty, 0, 0, false));
        CHECK(mvcc_index_key_rowid(&key, rowid) && key.len <= sizeof key.local);
        CHECK(mvcc_tx_idx_put(tx, idx, key.local, key.len, rowid) == 0);
        mvcc_index_key_release(&key);
    }
    count_probes(eng, tx, table, idx);
    CHECK(mvcc_engine_loose(eng, s) == 0 && mvcc_skip_len(s) == 0);
    CHECK(mvcc_tx_loose(tx, s) == 0 && mvcc_skip_len(s) == 2);
    loose_projection(s);
    CHECK(mvcc_tx_loose(tx, s) == 0 && mvcc_skip_len(s) == 2);
    SqlAggResult v = {0};
    CHECK(mvcc_skip_take(s, UINT64_MAX, true, &v) == -1);
    CHECK(mvcc_skip_take(s, 0, true, &v) == 3);
    CHECK(mvcc_skip_take(s, 0, false, &v) == 2);
    SqlExtrema *probes = mvcc_extrema_new(table, 2, 0, true);
    mvcc_extrema_table(probes, false, false, false, INT64_MIN, INT64_MAX);
    CHECK(!mvcc_extrema_snapshot(probes));
    mvcc_extrema_table(probes, true, false, false, INT64_MIN, INT64_MAX);
    CHECK(mvcc_extrema_snapshot(probes));
    const bool desc[] = {false, true};
    SqlExtremeInfo info = {.index_id = idx, .slot = 7, .column = 1, .position = 0,
                           .affinity = 3, .lossless = true, .last = true};
    for (int width = 2; width >= 1; --width) {
        Bytes lo = {0}, hi = {{malloc(1), 1, 1}};
        CHECK(hi.data.ptr);
        *(uint8_t *)hi.data.ptr = 0xff;
        info.slot = width;
        CHECK(mvcc_extrema_index(probes, 2, &info, desc, width, &lo, &hi) == 3 - width);
        CHECK(!lo.data.ptr && !hi.data.ptr);
    }
    CHECK(!mvcc_extrema_info(probes, 1, &info));
    CHECK(mvcc_extrema_info(probes, 2, &info) && info.slot == 1);
    CHECK(mvcc_engine_extrema(eng, probes) == 0);
    CHECK(mvcc_extrema_take(probes, 0, &v) && v.tag == SQLITE_NULL);
    CHECK(mvcc_extrema_take(probes, 1, &v) && v.i == 0);
    CHECK(mvcc_tx_extrema(tx, probes) == 0);
    CHECK(mvcc_extrema_take(probes, 0, &v) && v.tag == SQLITE_INTEGER && v.i == 1);
    CHECK(mvcc_extrema_take(probes, 1, &v) && v.tag == SQLITE_INTEGER && v.i == 5);
    CHECK(mvcc_extrema_take(probes, 2, &v) && v.tag == SQLITE_INTEGER && v.i == 1);
    CHECK(!mvcc_extrema_take(probes, 3, &v));
    mvcc_extrema_free(probes);
    CHECK(mvcc_tx_loose(tx, s) == 0 && mvcc_skip_take(s, 0, false, &v) == 2);
    const uint8_t malformed[] = {0x10};
    CHECK(mvcc_tx_idx_put(tx, idx, malformed, 1, 7) == 0);
    CHECK(mvcc_tx_loose(tx, s) == -2);
    mvcc_skip_free(s);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
    CHECK(v.tag == SQLITE_TEXT && v.subtype == 'J' && v.data.data.len == 3);
    CHECK(memcmp(v.data.data.ptr, "x\0y", 4) == 0);
    free(v.data.data.ptr);
}

static void counted_queries(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table a(k integer primary key, g int, x int);"
        "with recursive r(k) as (values(0) union all select k+1 from r where k<1023) "
        "insert into a select k,k%4,k/4 from r;"
        "create index agx on a(g desc,x);",
        NULL, NULL, NULL) == SQLITE_OK);
    for (int tx = 0; tx <= 1; ++tx) {
        if (tx) {
            CHECK(sqlite3_exec(db, "begin; delete from a where k=128;"
                                   "insert into a values(1024,2,47);",
                               NULL, NULL, NULL) == SQLITE_OK);
        }
        CHECK(sqlite3_prepare_v2(db,
            "select g,g,99,count(*) from a group by g order by g",
            -1, &st, NULL) == SQLITE_OK);
        for (int i = 0; i < 4; ++i) {
            CHECK(sqlite3_step(st) == SQLITE_ROW);
            CHECK(sqlite3_column_int(st, 0) == i && sqlite3_column_int(st, 1) == i);
            CHECK(sqlite3_column_int(st, 2) == 99);
            CHECK(sqlite3_column_int(st, 3) == 256 + tx * ((i == 2) - (i == 0)));
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_finalize(st) == SQLITE_OK);
        CHECK(sqlite3_prepare_v2(db,
            "select count(*),sum(g),min(g),max(g),avg(g) from a where x between 32 and 63",
            -1, &st, NULL) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == 128);
        CHECK(sqlite3_column_int(st, 1) == 192 + tx * 2);
        CHECK(sqlite3_column_int(st, 2) == 0 && sqlite3_column_int(st, 3) == 3);
        CHECK(sqlite3_column_double(st, 4) == 1.5 + tx / 64.0);
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_finalize(st) == SQLITE_OK);
    }
    CHECK(sqlite3_exec(db, "rollback", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void mixed_extrema(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db,
        "create table t(k integer primary key, g int, h int, v text, n int);"
        "insert into t values(0,4,7,'a',-9223372036854775808.0),"
        "(1,4,7,'b',2),(2,4,7,null,3),(3,4,1,'z',-2),(4,3,7,'zz',9);"
        "alter table t add column d text collate nocase default 'Initial';"
        "create index wide on t(g desc,h,v desc,n);"
        "create index narrow on t(g desc,h,v desc);"
        "create index by_n on t(n); create index by_d on t(d);",
        NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select count(*),min(v),max(v) from t where g=4 and h=7",
                             -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 3);
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), "a") == 0);
    CHECK(strcmp((const char *)sqlite3_column_text(st, 2), "b") == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_prepare_v2(db, "select min(n),min(k),max(rowid),max(d),count(*) from t",
                             -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_FLOAT);
    CHECK(sqlite3_column_double(st, 0) == -0x1p63);
    CHECK(sqlite3_column_int(st, 1) == 0 && sqlite3_column_int(st, 2) == 4);
    CHECK(strcmp((const char *)sqlite3_column_text(st, 3), "Initial") == 0);
    CHECK(sqlite3_column_int(st, 4) == 5);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

int main(void) {
    weighted_sums();
    owned_values();
    aggregate_result_rows();
    callback_state();
    callback_lifetimes();
    function_registration_transfer();
    function_registry();
    aggregate_discovery();
    aggregate_bindings();
    aggregate_final_errors();
    format_codes();
    projected_product();
    shared_reductions();
    direct_records();
    pinned_records();
    cached_ranges();
    direct_keys();
    pinned_keys();
    group_descriptors();
    grouped_order();
    grouped_callbacks();
    result_columns();
    restore_columns();
    materialized_rows();
    result_sets();
    cte_planning();
    value_cache();
    synthetic_select_terms();
    cte_scope();
    recursive_priority();
    recursive_rows();
    result_errors();
    order_moves();
    projected_order();
    declared_collation();
    window_partition();
    grouped_windows();
    single_column();
    numeric_filter();
    record_layouts();
    nan_records();
    prefix_groups();
    prefix_plans();
    counted_queries();
    mixed_extrema();
    puts("Checked aggregate tests passed");
    return 0;
}
