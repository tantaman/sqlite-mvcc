/* Correctness of SELECT fast paths and the reads they register with SSI. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "mvcc_sqlite.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #x); \
    exit(1); \
} } while (0)

static void exec(sqlite3 *db, const char *sql) {
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "%s\n%s\n", sql, sqlite3_errmsg(db));
        exit(1);
    }
}

static sqlite3_stmt *prepare(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "%s\n%s\n", sql, sqlite3_errmsg(db));
        exit(1);
    }
    return st;
}

static void expect_text(sqlite3_stmt *st, const char *expected) {
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    const char *actual = (const char *)sqlite3_column_text(st, 0);
    if (!actual || strcmp(actual, expected)) {
        fprintf(stderr, "Expected %s, got %s\n", expected, actual ? actual : "NULL");
        exit(1);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
}

static void query(sqlite3 *db, const char *sql, const char *expected) {
    sqlite3_stmt *st = prepare(db, sql);
    expect_text(st, expected);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

static void nullable_membership(sqlite3 *db) {
    /* A NULL in the set leaves both nonmatches unknown, even when
     * descending index order puts that NULL last. */
    exec(db, "CREATE TABLE membership(id INTEGER PRIMARY KEY, v INTEGER);"
             "INSERT INTO membership VALUES(1,NULL),(2,2),(3,4)");
    const char *sql = "SELECT count(*) FROM membership WHERE id NOT IN "
                      "(SELECT v FROM membership)";
    query(db, sql, "0");
    exec(db, "CREATE INDEX membership_v ON membership(v DESC)");
    query(db, sql, "0");
    query(db, "SELECT count(*) FROM membership WHERE "
              "(id NOT IN (SELECT v FROM membership)) IS NULL", "2");
    query(db, "SELECT count(*) FROM membership WHERE id NOT IN "
              "(SELECT v FROM membership WHERE v IS NOT NULL)", "2");
}

static void probe_reads(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE seek_values(id INTEGER PRIMARY KEY,k INTEGER,s TEXT COLLATE NOCASE,pad BLOB);"
             "CREATE INDEX seek_values_s ON seek_values(s DESC);"
             "CREATE INDEX seek_values_k ON seek_values(k);"
             "INSERT INTO seek_values VALUES(1,10,'a',zeroblob(8193)),"
             "(2,20,'A',x'01'),(3,30,'b',zeroblob(4097)),(4,NULL,NULL,NULL);"
             "CREATE TABLE seek_requests(v);"
             "INSERT INTO seek_requests VALUES('a'),('A'),('b'),(NULL)");
    /* Sort and deduplicate values after applying affinity. The primary
     * probes cross several record sizes, including an oversize payload. */
    sqlite3_stmt *st = prepare(db, "SELECT sum(length(pad)) FROM seek_values "
                                   "WHERE id IN (1,1.0,'01',2,NULL,?1)");
    CHECK(sqlite3_bind_text(st, 1, "3", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "12291");
    CHECK(sqlite3_bind_double(st, 1, 3.5) == SQLITE_OK);
    expect_text(st, "8194");
    exec(db, "BEGIN; UPDATE seek_values SET pad=zeroblob(16384) WHERE id=1");
    expect_text(st, "16385");
    exec(db, "ROLLBACK");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT sum(id) FROM seek_values INDEXED BY seek_values_k "
              "WHERE k IN ('10',10.0,NULL,2*10)", "3");
    query(db, "SELECT sum(id) FROM seek_values INDEXED BY seek_values_s "
              "WHERE s IN (SELECT v FROM seek_requests)", "6");
    query(db, "SELECT count(*) FROM seek_values INDEXED BY seek_values_s "
              "WHERE s IN ('b',NULL,'B','b') AND k IN (NULL)", "0");

    /* An exact count of zero is snapshot-specific. Both absent index
     * ranges must remain in the transaction's read set. */
    const char *missing = "SELECT count(*) FROM seek_values INDEXED BY seek_values_s "
                          "WHERE s IN ('left','RIGHT','right',NULL)";
    exec(db, "BEGIN");
    query(db, missing, "0");
    exec(writer, "INSERT INTO seek_values VALUES(5,50,'Right',NULL)");
    query(db, missing, "0");
    exec(db, "INSERT INTO seek_values VALUES(6,60,'x',NULL)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, missing, "1");
}

static void disjunctive_reads(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE branch_rows(id INTEGER PRIMARY KEY,k INT,v INT,pad BLOB);"
             "CREATE INDEX branch_k ON branch_rows(k);"
             "CREATE INDEX branch_v ON branch_rows(v DESC);"
             "WITH RECURSIVE r(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM r WHERE i<150) "
             "INSERT INTO branch_rows SELECT i,i,i*2,zeroblob(CASE WHEN i=3 THEN 8193 ELSE 1 END) FROM r");
    const char *where = "id=3 OR v=6 OR id BETWEEN 2 AND 4 OR k IN (6,7,7) "
                        "OR v IN (8,10,NULL) OR (id=42 AND id=43)";
    char sql[384];
    snprintf(sql, sizeof sql, "EXPLAIN QUERY PLAN SELECT id FROM branch_rows WHERE %s", where);
    sqlite3_stmt *st = prepare(db, sql);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(strstr((const char *)sqlite3_column_text(st, 3), "MULTI-INDEX OR ON branch_rows (6 branches"));
    /* The contradictory branch contributes no read. All five live
     * paths share a single rowid set, including overlapping ranges. */
    for (int i = 0; i < 5; ++i) CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    snprintf(sql, sizeof sql, "SELECT sum(id),count(*),sum(length(pad)) FROM branch_rows WHERE %s", where);
    st = prepare(db, sql);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 27 && sqlite3_column_int(st, 1) == 6);
    CHECK(sqlite3_column_int(st, 2) == 8198);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT sum(id) FROM branch_rows WHERE id=3 OR (v=6 AND k=11) "
              "OR (id BETWEEN 2 AND 4 AND k>=3) OR k IN (6,7,7) OR v IN (8,10,NULL)", "25");

    const char *missing = "SELECT count(*) FROM branch_rows "
                          "WHERE id BETWEEN 400 AND 410 OR v BETWEEN 900 AND 908";
    exec(db, "BEGIN");
    query(db, missing, "0");
    exec(writer, "INSERT INTO branch_rows VALUES(500,500,901,NULL)");
    query(db, missing, "0");
    exec(db, "INSERT INTO branch_rows VALUES(600,600,1200,NULL)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, missing, "1");
}

static void typed_index_reads(sqlite3 *db, sqlite3 *writer) {
    /* These values share an index key, but SUM must see the REAL and
     * prepared statements must recover the type in their own snapshot. */
    exec(db, "CREATE TABLE boundary(id INTEGER PRIMARY KEY, n INTEGER, name TEXT);"
             "INSERT INTO boundary VALUES(1,-9223372036854775808.0,'a'),"
             "(2,-9223372036854775808,'b'),(3,4,'c');"
             "CREATE INDEX boundary_n ON boundary(n);"
             "CREATE INDEX boundary_pair ON boundary(name DESC,n DESC)");
    sqlite3_stmt *s = prepare(db, "SELECT n FROM boundary INDEXED BY boundary_n "
                                 "WHERE n=-9223372036854775808 ORDER BY id");
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_FLOAT && sqlite3_column_double(s, 0) == -0x1p63);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER && sqlite3_column_int64(s, 0) == INT64_MIN);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    query(db, "SELECT typeof(sum(n))='real' AND sum(n)=-1.8446744073709552e19 "
              "FROM boundary INDEXED BY boundary_n WHERE n<=0", "1");
    query(db, "SELECT typeof(n) FROM boundary INDEXED BY boundary_pair WHERE name='a'", "real");
    s = prepare(db, "SELECT typeof(n) FROM boundary INDEXED BY boundary_n "
                    "WHERE n=-9223372036854775808 AND id=1");
    exec(db, "BEGIN");
    expect_text(s, "real");
    exec(writer, "UPDATE boundary SET n=-9223372036854775808 WHERE id=1");
    expect_text(s, "real");
    exec(db, "COMMIT");
    expect_text(s, "integer");
    exec(db, "BEGIN; SAVEPOINT edit; UPDATE boundary SET n=-9223372036854775808.0 WHERE id=1");
    expect_text(s, "real");
    exec(db, "ROLLBACK TO edit; RELEASE edit; COMMIT");
    expect_text(s, "integer");
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

static void index_intervals(sqlite3 *db) {
    exec(db, "CREATE TABLE spans(id INTEGER PRIMARY KEY,k INT,v TEXT COLLATE NOCASE,edge TEXT);"
             "CREATE INDEX spans_kv ON spans(k,v DESC);"
             "INSERT INTO spans VALUES(1,1,'a','A'),(2,1,'B','b'),(3,1,'b','c'),"
             "(4,1,'C',NULL),(5,1,'d','e'),(6,2,'b','b')");
    /* Grow the scalar buffer between the lower and upper operands.
     * Both encoded ends also exceed the inline scan key capacity. */
    char lo[300], hi[4097];
    memset(lo, 'a', sizeof lo);
    memset(hi, 'c', sizeof hi);
    sqlite3_stmt *st = prepare(db, "SELECT sum(id) FROM spans INDEXED BY spans_kv "
                                   "WHERE '1'=k AND v BETWEEN ?1 AND ?2");
    CHECK(sqlite3_bind_text(st, 1, lo, sizeof lo, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(st, 2, hi, sizeof hi, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "9");
    CHECK(sqlite3_bind_text(st, 1, "b", 1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(st, 2, "B", 1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "5");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    /* A constant half can narrow a scan even when the other half still
     * needs a row, including the row with an unknown comparison. */
    query(db, "SELECT sum(id) FROM spans INDEXED BY spans_kv "
              "WHERE k=1 AND v BETWEEN edge AND 'c'", "3");
    query(db, "SELECT sum(id) FROM spans INDEXED BY spans_kv "
              "WHERE k=1 AND v BETWEEN 'b' AND edge", "10");
    query(db, "SELECT count(*) FROM spans INDEXED BY spans_kv "
              "WHERE k=1 AND v BETWEEN edge AND NULL", "0");
    query(db, "SELECT sum(id) FROM spans INDEXED BY spans_kv "
              "WHERE k=1 AND 'b' COLLATE BINARY = v COLLATE NOCASE", "3");

    /* The SQL text for infinities uses a capital I. BINARY keys must
     * match the row evaluator for both leaf bindings and expressions. */
    exec(db, "CREATE TABLE infinity_text(k TEXT);"
             "CREATE INDEX infinity_key ON infinity_text(k);"
             "INSERT INTO infinity_text VALUES('Inf'),('inf'),('-Inf'),('-inf')");
    st = prepare(db, "SELECT k FROM infinity_text INDEXED BY infinity_key WHERE k=?1");
    CHECK(sqlite3_bind_double(st, 1, INFINITY) == SQLITE_OK);
    expect_text(st, "Inf");
    CHECK(sqlite3_bind_double(st, 1, -INFINITY) == SQLITE_OK);
    expect_text(st, "-Inf");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT k FROM infinity_text INDEXED BY infinity_key WHERE k=(1e999+0)", "Inf");
}

static void order_positions(sqlite3 *db) {
    /* A position already selects a projection expression. Its physical
     * column name may itself be an alias for a different expression. */
    exec(db, "CREATE TABLE positions(id INTEGER PRIMARY KEY, a INTEGER, b INTEGER);"
             "CREATE INDEX positions_a ON positions(a);"
             "CREATE INDEX positions_b ON positions(b DESC);"
             "INSERT INTO positions VALUES(1,20,1),(2,10,3),(3,30,2)");
    query(db, "SELECT b AS a,a AS b FROM positions ORDER BY 1 LIMIT 1", "1");
    query(db, "SELECT b AS a,a AS b FROM positions ORDER BY 2 LIMIT 1", "3");
    query(db, "SELECT b AS a,a AS b FROM positions ORDER BY b LIMIT 1", "3");
    query(db, "SELECT id AS a,a AS id FROM positions ORDER BY 2 LIMIT 1", "2");
    query(db, "SELECT id AS a,a AS id FROM positions ORDER BY id LIMIT 1", "2");
    query(db, "SELECT id AS a,a AS id FROM positions ORDER BY 2 DESC NULLS LAST LIMIT 1", "3");
}

static void ordered_filters(sqlite3 *db) {
    exec(db, "CREATE TABLE ordered_rows(id INTEGER PRIMARY KEY, score INT, label TEXT);"
             "CREATE INDEX by_score ON ordered_rows(score);"
             "INSERT INTO ordered_rows VALUES(1,5,'a'),(2,8,NULL),(3,4,'c'),"
             "(4,1,'d'),(5,2,'e'),(6,7,'x'),(7,3,'g');"
             "CREATE TABLE wanted(id INTEGER PRIMARY KEY);"
             "INSERT INTO wanted VALUES(1),(2),(3),(5),(7)");

    /* Mixing a correlated term with more than 64 primary bounds exercises
     * both predicate partitions. The late label test needs a table fetch,
     * even though the secondary index supplies the projected id. */
    char predicates[2048] = "EXISTS(SELECT 1 FROM wanted AS w WHERE w.id=x.id)";
    for (int i = 0; i < 129; ++i) strcat(predicates, " AND x.id>0");
    strcat(predicates, " AND x.label IS NOT NULL");
    char sql[2304];
    snprintf(sql, sizeof sql, "SELECT x.id FROM ordered_rows AS x "
             "WHERE %s ORDER BY x.id DESC LIMIT 1 OFFSET 1", predicates);
    query(db, sql, "5");
    snprintf(sql, sizeof sql, "SELECT x.id FROM ordered_rows AS x INDEXED BY by_score "
             "WHERE %s ORDER BY x.score LIMIT 1 OFFSET 1", predicates);
    query(db, sql, "7");

    /* A nested ordered query has to retain projected values after the
     * cursor closes. Repeat with a private update to the ordering key. */
    const char *labels = "SELECT group_concat(label) FROM "
                         "(SELECT label FROM ordered_rows INDEXED BY by_score "
                         "WHERE score BETWEEN 1 AND 7 ORDER BY score DESC LIMIT 3 OFFSET 1)";
    const char *ids = "SELECT group_concat(id) FROM "
                      "(SELECT id FROM ordered_rows INDEXED BY by_score "
                      "WHERE score BETWEEN 1 AND 7 ORDER BY score DESC LIMIT 3 OFFSET 1)";
    query(db, labels, "a,c,g");
    query(db, ids, "1,3,7");
    exec(db, "BEGIN; UPDATE ordered_rows SET score=6 WHERE id=7");
    query(db, labels, "g,a,c");
    query(db, ids, "7,1,3");
    exec(db, "ROLLBACK");
}

static void base_scan_filters(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE base_rows(id INTEGER PRIMARY KEY,k INT,m INT,p BLOB);"
             "CREATE INDEX base_k ON base_rows(k DESC,m);"
             "INSERT INTO base_rows VALUES(1,3,1,zeroblob(5123)),(2,3,2,x'00'),"
             "(3,3,NULL,x'01'),(4,4,1,zeroblob(2)),(5,4,2,zeroblob(8193)),"
             "(6,4,3,x''),(7,7,4,zeroblob(513));"
             "CREATE TABLE base_wanted(id INTEGER PRIMARY KEY);"
             "INSERT INTO base_wanted VALUES(1),(2),(4),(5),(7)");
    /* Keep the correlated predicate and the late filter in syntax order
     * after exhausting the inline bitmap. A selected record can be larger
     * than both the callback frame and a storage page. */
    char filters[2304] = "k BETWEEN 3 AND 4 AND EXISTS "
                         "(SELECT 1 FROM base_wanted w WHERE w.id=base_rows.id)";
    for (int i = 0; i < 129; ++i) strcat(filters, " AND id>=1");
    strcat(filters, " AND m IS NOT NULL");
    char sql[2560];
    snprintf(sql, sizeof sql, "SELECT sum(length(p)) FROM base_rows INDEXED BY base_k "
             "WHERE %s", filters);
    query(db, sql, "13319");
    exec(db, "BEGIN");
    snprintf(sql, sizeof sql, "UPDATE base_rows SET m=71 WHERE %s", filters);
    exec(db, sql);
    query(db, "SELECT sum(id) FROM base_rows WHERE m=71", "12");
    query(db, "SELECT count(*) FROM base_rows INDEXED BY base_k WHERE k=4 AND m=71", "2");
    query(db, "SELECT sum(length(p)) FROM base_rows WHERE id=5 AND m=71", "8193");
    exec(db, "ROLLBACK");

    /* An observed empty secondary range still protects the predicate.
     * The partial match must retain the filter on the payload. */
    const char *missing = "SELECT count(*) FROM base_rows INDEXED BY base_k "
                          "WHERE k=8 AND length(p)>5";
    exec(db, "BEGIN");
    query(db, missing, "0");
    exec(writer, "INSERT INTO base_rows VALUES(8,8,3,zeroblob(7))");
    query(db, missing, "0");
    exec(db, "INSERT INTO base_rows VALUES(9,9,0,NULL)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, missing, "1");
}

static void limited_subqueries(sqlite3 *db) {
    exec(db, "CREATE TABLE outer_rows(id INTEGER PRIMARY KEY, x INT);"
             "INSERT INTO outer_rows VALUES(1,10),(2,20),(3,30);"
             "CREATE TABLE amounts(k INT,v INT);"
             "INSERT INTO amounts VALUES(10,8),(20,9223372036854775807),(20,1),(30,9)");
    /* Only the middle row overflows. Neither skipping it nor ending
     * before it should evaluate its correlated aggregate. */
    const char *base = "SELECT id AS key, (SELECT sum(v) FROM amounts WHERE k=o.x) AS s "
                       "FROM outer_rows AS o ";
    static const struct { const char *tail; int id, sum; } cases[] = {
        {"LIMIT 1", 1, 8},
        {"LIMIT -1 OFFSET 2", 3, 9},
        {"ORDER BY 1 LIMIT 1", 1, 8},
        {"ORDER BY key DESC LIMIT 1", 3, 9},
        {"ORDER BY o.id LIMIT 1 OFFSET 2", 3, 9},
        {"ORDER BY o.x DESC, 1 LIMIT 1 OFFSET 2", 1, 8},
        {"ORDER BY 1 DESC LIMIT 1 OFFSET 1", 0, 0},
        {"ORDER BY s LIMIT 1", 0, 0},
        {"ORDER BY 2 LIMIT 1", 0, 0}
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        char sql[256];
        snprintf(sql, sizeof sql, "%s%s", base, cases[i].tail);
        sqlite3_stmt *s = prepare(db, sql);
        if (cases[i].id) {
            CHECK(sqlite3_step(s) == SQLITE_ROW);
            CHECK(sqlite3_column_int(s, 0) == cases[i].id);
            CHECK(sqlite3_column_int(s, 1) == cases[i].sum);
            CHECK(sqlite3_step(s) == SQLITE_DONE);
        } else {
            CHECK(sqlite3_step(s) == SQLITE_ERROR);
            CHECK(strstr(sqlite3_errmsg(db), "integer overflow"));
        }
        sqlite3_finalize(s);
    }
}

static void scalar_lookups(sqlite3 *db, sqlite3 *writer) {
    exec(db,
        "CREATE TABLE outer_keys(k INTEGER);"
        "CREATE TABLE pairs(id INTEGER PRIMARY KEY, k INTEGER, v TEXT);"
        "INSERT INTO outer_keys VALUES(7),(5),(7),(100),(6),(NULL),(8),(7);"
        "INSERT INTO pairs VALUES(-9,4,'a'),(-1,6,'b'),(0,4,'later'),"
        "(1,NULL,'null'),(9,5,'c'),(9223372036854775807,7,'d');");
    sqlite3_stmt *st = prepare(db,
        "SELECT group_concat(coalesce((SELECT v FROM pairs AS p "
        "WHERE o.k = p.k + ?1),'-')) FROM outer_keys AS o");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    expect_text(st, "b,a,b,-,c,-,d,b");
    CHECK(sqlite3_bind_int(st, 1, 0) == SQLITE_OK);
    expect_text(st, "d,c,d,-,b,-,-,d");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    exec(db, "BEGIN; INSERT INTO pairs VALUES(-10,6,'first');");
    expect_text(st, "first,a,first,-,c,-,d,first");
    exec(db, "ROLLBACK");
    expect_text(st, "b,a,b,-,c,-,d,b");

    CHECK(sqlite3_extended_result_codes(db, 1) == SQLITE_OK);
    exec(db, "BEGIN");
    expect_text(st, "b,a,b,-,c,-,d,b");
    exec(writer, "INSERT INTO pairs VALUES(17,99,'new')");
    expect_text(st, "b,a,b,-,c,-,d,b");
    exec(db, "INSERT INTO outer_keys VALUES(5)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    expect_text(st, "b,a,b,new,c,-,d,b");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    /* Adjacent integers above 2^53 have the same canonical numeric hash. */
    exec(db,
        "CREATE TABLE large_keys(k);"
        "INSERT INTO large_keys VALUES(9007199254740995),(9007199254740993),"
        "(9007199254740992),(9007199254740993);"
        "CREATE TABLE large_pairs(k, v);"
        "INSERT INTO large_pairs VALUES(9007199254740992,'a'),(9007199254740993,'b');");
    query(db, "SELECT group_concat(coalesce((SELECT v FROM large_pairs p "
              "WHERE p.k=o.k), '-')) FROM large_keys o", "-,b,a,b");

    exec(db,
        "CREATE TABLE words(k TEXT COLLATE NOCASE, v TEXT);"
        "INSERT INTO words VALUES('Aa','a'),('BB','b'),('aA','later'),('1','one');"
        "CREATE TABLE probes(k);"
        "INSERT INTO probes VALUES('bb'),('AA'),(1),('aa'),(NULL),('BB');");
    /* The untyped probe column has BLOB affinity. SQLite leaves its
     * integer 1 distinct from the TEXT '1', even under NOCASE. */
    query(db, "SELECT group_concat(coalesce((SELECT v FROM words p "
              "WHERE p.k=o.k), '-')) FROM probes o", "b,a,-,a,-,b");
    query(db, "SELECT count(*) FROM words WHERE k=1", "1");
}

static void expect_join(sqlite3_stmt *st, int lo, int hi, int count, int sum) {
    CHECK(sqlite3_bind_int(st, 1, lo) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, hi) == SQLITE_OK);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        count--;
        sum -= sqlite3_column_int(st, 0);
    }
    CHECK(rc == SQLITE_DONE);
    CHECK(count == 0 && sum == 0);
    CHECK(!sqlite3_stmt_busy(st));
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_ROWS, 0) == 0);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
}

static void rebind_joins(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE orders(n INTEGER, k INTEGER);"
             "CREATE INDEX orders_n ON orders(n DESC);"
             "CREATE TABLE products(k INTEGER UNIQUE, cost INTEGER);"
             "CREATE TABLE flags(id INTEGER PRIMARY KEY, v INTEGER);"
             "BEGIN;");
    sqlite3_stmt *ins = prepare(db, "INSERT INTO orders VALUES(?1,?1)");
    sqlite3_stmt *prices = prepare(db, "INSERT INTO products VALUES(?1,?1*10)");
    for (int i = 1; i <= 256; i++) {
        CHECK(sqlite3_bind_int(ins, 1, i) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
        CHECK(sqlite3_bind_int(prices, 1, i) == SQLITE_OK);
        CHECK(sqlite3_step(prices) == SQLITE_DONE);
        CHECK(sqlite3_reset(prices) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    CHECK(sqlite3_finalize(prices) == SQLITE_OK);
    exec(db, "INSERT INTO orders VALUES(257,257); COMMIT; BEGIN");
    sqlite3_stmt *st = prepare(db,
        "SELECT p.cost FROM orders o, products p WHERE o.n BETWEEN ?1 AND ?2 AND p.k=o.k");
    for (int i = 0; i < 48; i++) {
        expect_join(st, 2, 4, 3, 90);
        expect_join(st, 257, 257, 0, 0);
    }
    exec(writer, "INSERT INTO products VALUES(257,2570)");
    expect_join(st, 257, 257, 0, 0);
    exec(db, "INSERT INTO flags VALUES(2,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK; BEGIN");
    expect_join(st, 257, 257, 1, 2570);
    for (int i = 0; i < 48; i++) expect_join(st, 10, 10, 1, 100);
    exec(writer, "UPDATE products SET cost=999 WHERE k=10");
    expect_join(st, 10, 10, 1, 100);
    exec(db, "INSERT INTO flags VALUES(2,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK; BEGIN");
    expect_join(st, 10, 10, 1, 999);
    for (int i = 0; i < 48; i++) expect_join(st, 2, 4, 3, 90);
    expect_join(st, 2, 4, 3, 90);
    expect_join(st, 254, 256, 3, 7650);
    expect_join(st, 4, 4, 1, 40);
    expect_join(st, 25, 12, 0, 0);
    expect_join(st, 2, 4, 3, 90);
    CHECK(sqlite3_bind_null(st, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    expect_join(st, 2, 4, 3, 90);
    CHECK(sqlite3_bind_text(st, 1, "3", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW); /* abort before consuming all rows */
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    expect_join(st, 2, 4, 3, 90);
    exec(db, "SAVEPOINT s; UPDATE products SET cost = 1 WHERE k=3;");
    expect_join(st, 2, 4, 3, 61);
    exec(db, "ROLLBACK TO s; RELEASE s;");
    expect_join(st, 2, 4, 3, 90);

    /* The second range must be tracked even when execution reuses a plan. */
    exec(db, "COMMIT; BEGIN");
    for (int i = 0; i < 48; i++) expect_join(st, 1, 1, 1, 10);
    expect_join(st, 250, 251, 2, 5010);
    exec(writer, "INSERT INTO orders VALUES(251,2)");
    expect_join(st, 250, 251, 2, 5010);
    exec(db, "INSERT INTO flags VALUES(1,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK; BEGIN;");
    expect_join(st, 250, 251, 3, 5030);
    exec(db, "COMMIT");
    exec(writer, "UPDATE products SET cost=123 WHERE k=3");
    exec(db, "BEGIN");
    expect_join(st, 2, 4, 3, 183);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "COMMIT");

    /* Only cache an index-only probe once exhaustion proves a single match.
     * Repeated outer keys, mixed multiplicities and early reset exercise the
     * lifetime of a pending match. Composite uniqueness is not prefix uniqueness. */
    exec(db, "CREATE TABLE bundle(k INTEGER,seq INTEGER,PRIMARY KEY(k,seq));"
             "CREATE INDEX bundle_key ON bundle(k);"
             "INSERT INTO bundle VALUES (2,1),(3,1),(3,2),(4,1); BEGIN");
    st = prepare(db, "SELECT p.k FROM orders o, bundle p INDEXED BY bundle_key "
                     "WHERE o.n BETWEEN ?1 AND ?2 AND p.k=o.k");
    for (int i = 0; i < 48; i++) {
        expect_join(st, 2, 4, 4, 12);
        CHECK(sqlite3_bind_int(st, 1, 3) == SQLITE_OK);
        CHECK(sqlite3_bind_int(st, 2, 3) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    for (int i = 0; i < 48; i++) expect_join(st, 2, 4, 4, 12);
    exec(writer, "INSERT INTO bundle VALUES (4,2)");
    expect_join(st, 2, 4, 4, 12);
    exec(db, "INSERT INTO flags VALUES(3,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK; BEGIN");
    expect_join(st, 2, 4, 5, 16);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "COMMIT; DROP INDEX bundle_key; BEGIN");
    st = prepare(db, "SELECT p.seq FROM orders o, bundle p "
                     "WHERE o.n BETWEEN ?1 AND ?2 AND p.k=o.k");
    for (int i = 0; i < 48; i++) expect_join(st, 2, 4, 5, 7);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "COMMIT");
}

/* Each equality contributes two directed edges. The cost solver sees
 * at most 256, but a streaming plan may still drive its lookup with the
 * last equality. The earlier keys require the left operand's collation. */
static void late_join_key(sqlite3 *db) {
    exec(db, "CREATE TABLE jl(id INTEGER PRIMARY KEY, s TEXT COLLATE NOCASE, k INTEGER);"
             "CREATE TABLE jr(id INTEGER PRIMARY KEY, s TEXT, k INTEGER);"
             "CREATE INDEX jr_s ON jr(s); CREATE UNIQUE INDEX jr_k ON jr(k DESC);"
             "INSERT INTO jl VALUES(1,'a',10),(2,'A',20),(3,'a',NULL);"
             "INSERT INTO jr VALUES(7,'A',10),(8,NULL,20),(9,'a',90);");
    for (int n = 127; n <= 129; ++n) {
        char sql[2048] = "SELECT b.id FROM jl a JOIN jr b ON ";
        for (int i = 0; i < n; ++i) strcat(sql, "a.s=b.s AND ");
        strcat(sql, "b.k=a.k ORDER BY a.id LIMIT 5");
        sqlite3_stmt *st = prepare(db, sql);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == 7);
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0) == 0);
        CHECK(sqlite3_finalize(st) == SQLITE_OK);
    }
}

/* A real column named rowid on one side takes precedence over the
 * implicit rowid on another. Lookup keys must retain the left operand's
 * collation even after a derived table moves into the streaming plan. */
static void join_source_names(sqlite3 *db) {
    exec(db, "CREATE TABLE src_base(id INTEGER PRIMARY KEY,v TEXT COLLATE NOCASE);"
             "CREATE TABLE src_shadow(id INTEGER PRIMARY KEY,rowid INTEGER,v TEXT);"
             "INSERT INTO src_base VALUES(1,'a'),(2,'B'),(3,'c');"
             "INSERT INTO src_shadow VALUES(10,2,'b'),(11,1,'a'),(12,1,'A'),(13,NULL,'c');"
             "CREATE INDEX src_shadow_rowid ON src_shadow(rowid);"
             "CREATE INDEX src_shadow_v ON src_shadow(v)");
    query(db, "SELECT sum(x.id) FROM src_base x JOIN src_shadow y ON rowid=x.id", "4");
    query(db, "SELECT sum(x.id) FROM src_base x JOIN src_shadow y "
              "ON x.rowid=y.rowid AND y.v=x.v", "1");
    query(db, "SELECT sum(x.id) FROM src_base x JOIN src_shadow y "
              "ON x.rowid=y.rowid AND x.v=y.v", "4");
    query(db, "SELECT sum(x.id) FROM src_base x JOIN src_shadow y "
              "ON x.id=y.rowid AND CAST(x.v AS TEXT) COLLATE NOCASE=y.v", "4");
    query(db, "SELECT sum(x.id) FROM src_base x LEFT JOIN (SELECT id,rowid,v FROM src_shadow) y "
              "ON rowid=x.id AND x.v=y.v", "7");
    sqlite3_stmt *st = prepare(db, "SELECT sum(x.id) FROM (SELECT id,v FROM src_base) x "
                                   "LEFT JOIN src_shadow y ON rowid=x.id AND x.v=y.v "
                                   "WHERE y.id IS NULL");
    for (int i = 0; i < 12; i++) expect_text(st, "3");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

/* Each ON clause has its own pushdown and residual ordinals. The final
 * WHERE applies after null extension and the merged columns of USING. */
static void outer_join_steps(sqlite3 *db) {
    exec(db, "CREATE TABLE left_key(id INTEGER PRIMARY KEY, s TEXT COLLATE NOCASE, k INTEGER);"
             "CREATE TABLE right_key(bk INTEGER, v INTEGER);"
             "CREATE INDEX right_ix ON right_key(bk);"
             "CREATE TABLE merged_key(s TEXT COLLATE NOCASE, k INTEGER, label TEXT);"
             "CREATE INDEX merged_ix ON merged_key(k);"
             "CREATE TABLE extra_key(di INTEGER PRIMARY KEY, dv INTEGER);"
             "INSERT INTO left_key VALUES (1,'a',11),(2,'a',10),(3,'A',20),(4,'b',20),(5,NULL,30);"
             "INSERT INTO right_key VALUES (10,2),(10,99),(20,4),(30,NULL);"
             "INSERT INTO merged_key VALUES ('A',10,'one'),('A',20,'two'),"
             "('A',99,'wrong'),('b',20,'three'),(NULL,30,'null');"
             "INSERT INTO extra_key VALUES (2,4),(3,5),(4,3)");
    sqlite3_stmt *st = prepare(db,
        "SELECT a.id,b.v,c.label,d.dv FROM left_key a "
        "LEFT JOIN right_key b ON b.bk=a.k AND b.v>=?1 AND b.v<a.id+10 "
        "LEFT JOIN merged_key c USING (s,k) "
        "LEFT JOIN extra_key d ON d.di=a.id AND d.dv>b.v "
        "WHERE a.id>=2 AND d.dv IS NULL ORDER BY a.id LIMIT 5");
    const char *labels[] = {"one", "two", "three"};
    for (int lo = 1; lo <= 5; lo += 2) {
        CHECK(sqlite3_bind_int(st, 1, lo) == SQLITE_OK);
        for (int id = 2; id <= 5; ++id) {
            if ((id == 2 && lo <= 2) || (id == 3 && lo <= 4)) continue;
            CHECK(sqlite3_step(st) == SQLITE_ROW);
            CHECK(sqlite3_column_int(st, 0) == id);
            if (id == 4 && lo <= 4) CHECK(sqlite3_column_int(st, 1) == 4);
            else CHECK(sqlite3_column_type(st, 1) == SQLITE_NULL);
            if (id == 5) CHECK(sqlite3_column_type(st, 2) == SQLITE_NULL);
            else {
                const unsigned char *label = sqlite3_column_text(st, 2);
                CHECK(label && !strcmp((const char *)label, labels[id-2]));
            }
            CHECK(sqlite3_column_type(st, 3) == SQLITE_NULL);
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0) == 0);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

/* Sorted groups can discard an overflowing SUM before finalization.
 * UNION ALL must still validate every branch before returning row one. */
static void select_shapes(sqlite3 *db) {
    exec(db, "CREATE TABLE group_rows(g TEXT COLLATE NOCASE, v INTEGER);"
             "INSERT INTO group_rows VALUES ('a',3),('A',5),('b',9223372036854775807),('B',2);"
             "CREATE TABLE group_labels(g TEXT COLLATE NOCASE, k INTEGER PRIMARY KEY);"
             "INSERT INTO group_labels VALUES ('a',1),('B',2)");
    sqlite3_stmt *st = prepare(db, "SELECT g,sum(v) FROM group_rows GROUP BY 1 ORDER BY 1 LIMIT ?1");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 1) == 8);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 1, 2) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "integer overflow"));
    sqlite3_finalize(st);

    for (int n = 64; n <= 65; ++n) {
        char sql[1024] = "SELECT g";
        for (int i = 0; i < n; ++i) strcat(sql, ",count(v)");
        strcat(sql, " FROM group_rows LEFT JOIN group_labels USING(g) GROUP BY 1 ORDER BY 1 LIMIT 1");
        st = prepare(db, sql);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_count(st) == n + 1);
        for (int i = 1; i <= n; ++i) CHECK(sqlite3_column_int(st, i) == 2);
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == (n == 64 ? 2 : 0));
        CHECK(sqlite3_finalize(st) == SQLITE_OK);
    }
    query(db, "SELECT g,v FROM group_rows UNION ALL "
              "SELECT t.* FROM group_labels t JOIN group_labels u ON t.k=u.k LIMIT 1", "a");
    st = prepare(db, "SELECT g,v FROM group_rows UNION ALL SELECT t.*,u.k "
                     "FROM group_labels t JOIN group_labels u ON t.k=u.k LIMIT 1");
    CHECK(sqlite3_step(st) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "UNION ALL"));
    sqlite3_finalize(st);
}

/* An index join uses the Bedrock codec in both directions. Exercise NULs
 * at either end of an unescaped run and on either side of a SIMD block. */
static void binary_join_keys(sqlite3 *db) {
    exec(db, "CREATE TABLE lhs(n INTEGER UNIQUE, k TEXT);"
             "CREATE TABLE rhs(k TEXT UNIQUE); BEGIN");
    sqlite3_stmt *lhs = prepare(db, "INSERT INTO lhs VALUES(?1,?2)");
    sqlite3_stmt *rhs = prepare(db, "INSERT INTO rhs VALUES(?1)");
    char keys[128][64];
    for (int i = 0; i < 128; i++) {
        char *k = keys[i];
        memset(k, 'z', 64);
        k[0] = (char)('A'+i/64);
        k[i%64] = '\0';
        k[31] = (char)(i+1);
        CHECK(sqlite3_bind_int(lhs, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_text(lhs, 2, k, 64, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(lhs) == SQLITE_DONE);
        CHECK(sqlite3_reset(lhs) == SQLITE_OK);
        CHECK(sqlite3_bind_text(rhs, 1, k, 64, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(rhs) == SQLITE_DONE);
        CHECK(sqlite3_reset(rhs) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(lhs) == SQLITE_OK);
    CHECK(sqlite3_finalize(rhs) == SQLITE_OK);
    exec(db, "COMMIT; BEGIN");
    sqlite3_stmt *st = prepare(db,
        "SELECT a.n,b.k FROM lhs a JOIN rhs b ON a.k=b.k WHERE a.n BETWEEN ?1 AND ?2");
    for (int r = 0; r < 96; r++) {
        int i = r * 4 % 128;
        CHECK(sqlite3_bind_int(st, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_int(st, 2, i+3) == SQLITE_OK);
        unsigned seen = 0;
        for (int j = 0; j < 4; j++) {
            CHECK(sqlite3_step(st) == SQLITE_ROW);
            int n = sqlite3_column_int(st, 0);
            CHECK(n >= i && n < i+4);
            seen |= 1u << (n-i);
            CHECK(sqlite3_column_bytes(st, 1) == 64);
            CHECK(memcmp(keys[n], sqlite3_column_text(st, 1), 64) == 0);
        }
        CHECK(seen == 15 && sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "COMMIT");
}

static void expect_empty(sqlite3_stmt *st) {
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
}

static void point_reads(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE names(k TEXT COLLATE NOCASE PRIMARY KEY, v) WITHOUT ROWID;"
             "INSERT INTO names VALUES('aA','mixed'),(42,'numeric');");
    char key[800];
    memset(key, 'a', sizeof(key));
    key[400] = 0;
    sqlite3_stmt *ins = prepare(db, "INSERT INTO names VALUES(?1,'long')");
    CHECK(sqlite3_bind_text(ins, 1, key, sizeof(key), SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(ins) == SQLITE_DONE);
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    sqlite3_stmt *st = prepare(db, "SELECT p.v AS label FROM names AS p WHERE ?1=p.k");
    CHECK(sqlite3_bind_text(st, 1, "AA", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "mixed");
    CHECK(!strcmp(sqlite3_column_name(st, 0), "label"));
    CHECK(sqlite3_bind_int(st, 1, 42) == SQLITE_OK);
    expect_text(st, "numeric");
    CHECK(sqlite3_bind_text(st, 1, key, sizeof(key), SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "long");
    CHECK(sqlite3_bind_text(st, 1, key, 400, SQLITE_STATIC) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_blob(st, 1, "AA", 2, SQLITE_STATIC) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_null(st, 1) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_text(st, 1, "AA", -1, SQLITE_STATIC) == SQLITE_OK);
    exec(db, "BEGIN; UPDATE names SET v='dirty' WHERE k='aA'");
    expect_text(st, "dirty");
    exec(db, "ROLLBACK");
    expect_text(st, "mixed");
    exec(writer, "UPDATE names SET v='published' WHERE k='aA'");
    expect_text(st, "published");

    CHECK(sqlite3_bind_text(st, 1, "new", -1, SQLITE_STATIC) == SQLITE_OK);
    exec(db, "BEGIN");
    expect_empty(st);
    exec(writer, "INSERT INTO names VALUES('new','committed')");
    expect_empty(st);
    exec(db, "INSERT INTO flags VALUES(5,9)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    expect_text(st, "committed");
    exec(writer, "DROP TABLE names; CREATE TABLE names(v, k TEXT);"
                 "INSERT INTO names VALUES('fresh','new'),('both','new');");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    exec(db, "INSERT INTO flags VALUES(-5,4),(9223372036854775807,7)");
    st = prepare(db, "SELECT id,v,v FROM flags WHERE id=?1");
    CHECK(sqlite3_bind_int64(st, 1, 9223372036854775807LL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int64(st, 0) == 9223372036854775807LL);
    CHECK(sqlite3_column_int(st, 1) == 7 && sqlite3_column_int(st, 2) == 7);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 1, -5) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == -5 && sqlite3_column_int(st, 2) == 4);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    /* Retain only the empty point-read cells across resets. Neither a miss
     * nor an interrupted step may expose the previous row's payload. */
    exec(db, "CREATE TABLE point_cells(id INTEGER PRIMARY KEY, v);"
             "INSERT INTO point_cells VALUES(1,'text'),(2,x'610062'),(3,NULL)");
    st = prepare(db, "SELECT v,v FROM point_cells WHERE id=?1");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    /* The autocommit lookup has left its read epoch. Both projections
     * must still belong to this statement after a writer replaces v. */
    exec(writer, "UPDATE point_cells SET v='changed' WHERE id=1");
    CHECK(!strcmp((const char *)sqlite3_column_text(st, 0), "text"));
    CHECK(!strcmp((const char *)sqlite3_column_text(st, 1), "text"));
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    expect_text(st, "changed");
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 1, 4) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_int(st, 1, 2) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_bytes(st, 0) == 3);
    CHECK(!memcmp(sqlite3_column_blob(st, 1), "a\0b", 3));
    sqlite3_interrupt(db);
    CHECK(sqlite3_step(st) == SQLITE_INTERRUPT);
    CHECK(sqlite3_reset(st) == SQLITE_INTERRUPT);
    CHECK(sqlite3_bind_int(st, 1, 3) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL);
    CHECK(sqlite3_column_text(st, 1) == NULL);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* Distinguish a physically absent ALTER default from a stored NULL.
     * Reusing long descending bounds must not retain any of the prior key. */
    exec(db, "CREATE TABLE point_defaults(k TEXT COLLATE RTRIM PRIMARY KEY DESC, n);"
             "INSERT INTO point_defaults VALUES('abc ',7);"
             "ALTER TABLE point_defaults ADD COLUMN d BLOB DEFAULT x'780079';"
             "INSERT INTO point_defaults VALUES('second',8,NULL)");
    st = prepare(db, "SELECT x.d AS payload, x.n, x.d FROM point_defaults x WHERE ?3=x.k");
    for (int pass = 0; pass < 3; ++pass) {
        CHECK(sqlite3_bind_text(st, 3, key, sizeof(key), SQLITE_STATIC) == SQLITE_OK);
        expect_empty(st);
        CHECK(sqlite3_bind_text(st, 3, "abc", -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(!strcmp(sqlite3_column_name(st, 0), "payload"));
        CHECK(sqlite3_column_int(st, 1) == 7);
        CHECK(sqlite3_column_bytes(st, 0) == 3 && sqlite3_column_bytes(st, 2) == 3);
        CHECK(!memcmp(sqlite3_column_blob(st, 0), "x\0y", 3));
        CHECK(!memcmp(sqlite3_column_blob(st, 2), "x\0y", 3));
        CHECK(sqlite3_reset(st) == SQLITE_OK);
        CHECK(sqlite3_bind_text(st, 3, "second   ", -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 1) == 8 && sqlite3_column_type(st, 0) == SQLITE_NULL);
        CHECK(sqlite3_column_type(st, 2) == SQLITE_NULL);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

static void index_row_aggregates(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE amounts_by_key(id INTEGER PRIMARY KEY,k INTEGER,v);"
             "CREATE INDEX amount_key ON amounts_by_key(k);"
             "INSERT INTO amounts_by_key VALUES(1,1,4),(2,1,NULL),(3,2,3.5),"
             "(4,3,11),(5,4,'2'),(6,5,'tail');");
    /* v lives only in the table. The IN list includes a duplicate key
     * and empty ranges before and after the matching keys. */
    sqlite3_stmt *st = prepare(db,
        "SELECT count(*),count(v),sum(v),total(v),avg(v),min(v),max(v) "
        "FROM amounts_by_key INDEXED BY amount_key WHERE k IN (4,1,0,2,1,?1)");
    CHECK(sqlite3_bind_int(st, 1, 6) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 4 && sqlite3_column_int(st, 1) == 3);
    CHECK(sqlite3_column_double(st, 2) == 9.5 && sqlite3_column_double(st, 3) == 9.5);
    CHECK(sqlite3_column_double(st, 4) == 9.5 / 3.0);
    CHECK(sqlite3_column_double(st, 5) == 3.5 && sqlite3_column_type(st, 6) == SQLITE_TEXT);
    CHECK(!strcmp((const char *)sqlite3_column_text(st, 6), "2"));
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    exec(db, "BEGIN; UPDATE amounts_by_key SET v=1 WHERE k=2");
    CHECK(sqlite3_bind_int(st, 1, 5) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 5 && sqlite3_column_int(st, 1) == 4);
    CHECK(sqlite3_column_double(st, 2) == 7.0 && sqlite3_column_int(st, 5) == 1);
    CHECK(!strcmp((const char *)sqlite3_column_text(st, 6), "tail"));
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "ROLLBACK");

    st = prepare(db, "SELECT sum(v),count(*) FROM amounts_by_key INDEXED BY amount_key "
                     "WHERE k BETWEEN ?1 AND ?2");
    CHECK(sqlite3_bind_int(st, 1, 12) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, 15) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL && sqlite3_column_int(st, 1) == 0);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    exec(db, "BEGIN");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, 2) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_double(st, 0) == 7.5 && sqlite3_column_int(st, 1) == 3);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(writer, "UPDATE amounts_by_key SET v=7 WHERE id=1");
    exec(db, "INSERT INTO amounts_by_key VALUES(7,9,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
}

static void range_aggregates(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE runs(id INTEGER PRIMARY KEY,k INTEGER,v TEXT);"
             "CREATE INDEX by_key ON runs(k);"
             "INSERT INTO runs VALUES(9223372036854775806,1,'a'),(9223372036854775807,2,'b'),"
             "(-9223372036854775807-1,3,'c'),(-9223372036854775807,4,'d'),"
             "(-1,5,'e'),(0,6,'f'),(1,7,'g'),(3,8,'h'),(2,9,'i'); BEGIN");
    sqlite3_stmt *ins = prepare(db, "INSERT INTO runs VALUES(?1,?1,'v')");
    for (int i = 10; i < 210; i++) {
        CHECK(sqlite3_bind_int(ins, 1, i) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    exec(db, "COMMIT; BEGIN");
    sqlite3_stmt *st = prepare(db, "SELECT group_concat(v) AS list FROM runs INDEXED BY by_key "
                                  "WHERE k BETWEEN ?1 AND ?2");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, 9) == SQLITE_OK);
    expect_text(st, "a,b,c,d,e,f,g,h,i");
    CHECK(sqlite3_bind_text(st, 1, "05", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "e,f,g,h,i");
    CHECK(!strcmp(sqlite3_column_name(st, 0), "list"));
    exec(db, "SAVEPOINT s; DELETE FROM runs WHERE id=0; UPDATE runs SET v='dirty' WHERE id=1");
    expect_text(st, "e,dirty,h,i");
    exec(db, "ROLLBACK TO s; RELEASE s");
    expect_text(st, "e,f,g,h,i");
    CHECK(sqlite3_bind_int(st, 2, 3) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, 7) == SQLITE_OK);
    CHECK(sqlite3_bind_null(st, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 1, 5) == SQLITE_OK);
    expect_text(st, "e,f,g");
    exec(db, "COMMIT; BEGIN");
    const char *sum = "SELECT sum(length(v)) FROM runs INDEXED BY by_key WHERE k BETWEEN 10 AND 209";
    query(db, sum, "200");
    /* No index key changed. The base-table read must still cause a conflict. */
    exec(writer, "UPDATE runs SET v='published' WHERE id=105");
    query(db, sum, "200");
    exec(db, "INSERT INTO flags VALUES(6,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, sum, "208");
    exec(writer, "DROP INDEX by_key; CREATE INDEX by_key ON runs(k DESC)");
    expect_text(st, "g,f,e");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

static int stop_scan(void *arg) {
    return ++*(int *)arg == 2;
}

static void covering_aggregates(sqlite3 *db, sqlite3 *writer) {
    exec(db, "CREATE TABLE readings(k INTEGER, v REAL);"
             "CREATE INDEX readings_ix ON readings(k DESC, v DESC); BEGIN");
    sqlite3_stmt *ins = prepare(db, "INSERT INTO readings VALUES(?1,?1 * 0.5)");
    for (int i = 0; i < 320; i++) {
        CHECK(sqlite3_bind_int(ins, 1, i) == SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        CHECK(sqlite3_reset(ins) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(ins) == SQLITE_OK);
    exec(db, "COMMIT");

    /* Partial leaves at both ends, and multiple full leaves in between. */
    const char *range = "SELECT sum(v) FROM readings INDEXED BY readings_ix WHERE k BETWEEN 17 AND 293";
    query(db, range, "21467.5");
    exec(db, "BEGIN; SAVEPOINT s; UPDATE readings SET v=NULL WHERE k=66;"
             "UPDATE readings SET v='nonnumeric' WHERE k=120;"
             "DELETE FROM readings WHERE k=121; INSERT INTO readings VALUES(200,-0.25)");
    query(db, range, "21313.75");
    query(db, "SELECT count(v) FROM readings INDEXED BY readings_ix WHERE k BETWEEN 17 AND 293", "276");
    exec(db, "ROLLBACK TO s; RELEASE s;");
    query(db, range, "21467.5");
    exec(writer, "INSERT INTO readings VALUES(111,0.25)");
    query(db, range, "21467.5");
    exec(db, "INSERT INTO flags VALUES(7,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, range, "21467.75");
    query(db, "SELECT group_concat(k) FROM readings INDEXED BY readings_ix WHERE k BETWEEN 110 AND 113",
          "113,112,111,111,110");

    /* A wide integer prefix and text prefixes are variable-width keys. */
    exec(db, "INSERT INTO readings VALUES(9007199254740993,1.5),('hi',2.75),('there',NULL)");
    query(db, "SELECT sum(v) FROM readings INDEXED BY readings_ix "
              "WHERE k BETWEEN 9007199254740992 AND 9007199254740994", "1.5");
    query(db, "SELECT sum(v) FROM readings INDEXED BY readings_ix WHERE k BETWEEN 'g' AND 'z'", "2.75");

    int calls = 0;
    sqlite3_stmt *st = prepare(db, range);
    sqlite3_progress_handler(db, 1, stop_scan, &calls);
    CHECK(sqlite3_step(st) == SQLITE_INTERRUPT);
    sqlite3_progress_handler(db, 0, NULL, NULL);
    (void)sqlite3_finalize(st);
    query(db, range, "21467.75");
}

static void covering_aggregate_values(sqlite3 *db) {
    /* The value follows both a numeric and a variable-width DESC key.
     * Keep the integer's low bit through cancellation and BLOB promotion.
     * A later string or BLOB maximum must outlive the pinned key. */
    exec(db, "CREATE TABLE mixed(k INTEGER, prefix TEXT, v INTEGER);"
             "CREATE INDEX mixed_ix ON mixed(k, prefix DESC, v DESC);"
             "INSERT INTO mixed VALUES(1,'a',9007199254740993),"
             "(2,'alphabet',-9007199254740992),(3,'q',NULL),"
             "(4,'xx',x'322E350078'),(5,'xyz','nonnumeric'),(6,'y',1.25)");
    sqlite3_stmt *st = prepare(db,
        "SELECT sum(v),avg(v),count(*),count(v),total(v),min(v),max(v) "
        "FROM mixed INDEXED BY mixed_ix WHERE k BETWEEN 1 AND 6");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_FLOAT);
    CHECK(sqlite3_column_double(st, 0) == 4.75 && sqlite3_column_double(st, 1) == 4.75 / 5);
    CHECK(sqlite3_column_int(st, 2) == 6 && sqlite3_column_int(st, 3) == 5);
    CHECK(sqlite3_column_double(st, 4) == 4.75);
    CHECK(sqlite3_column_int64(st, 5) == -9007199254740992LL);
    CHECK(sqlite3_column_type(st, 6) == SQLITE_BLOB && sqlite3_column_bytes(st, 6) == 5);
    CHECK(memcmp(sqlite3_column_blob(st, 6), "2.5\0x", 5) == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    /* DESC text values are decoded into scratch storage. Retain both
     * extrema across subsequent scratch resets, including an embedded NUL. */
    exec(db, "INSERT INTO mixed VALUES(7,CAST(x'610062' AS TEXT),NULL),"
             "(8,'z',NULL),(9,'middle',NULL)");
    st = prepare(db, "SELECT min(prefix),max(prefix),count(prefix) "
                     "FROM mixed INDEXED BY mixed_ix WHERE k BETWEEN 7 AND 9");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_TEXT && sqlite3_column_bytes(st, 0) == 3);
    CHECK(memcmp(sqlite3_column_text(st, 0), "a\0b", 3) == 0);
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), "z") == 0);
    CHECK(sqlite3_column_int(st, 2) == 3);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    st = prepare(db, "SELECT sum(v),total(v),avg(v),min(v),max(v),count(*),count(v) "
                     "FROM mixed INDEXED BY mixed_ix WHERE k BETWEEN 7 AND 9");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 1) == SQLITE_FLOAT && sqlite3_column_double(st, 1) == 0.0);
    for (int i = 0; i < 5; ++i) if (i != 1) CHECK(sqlite3_column_type(st, i) == SQLITE_NULL);
    CHECK(sqlite3_column_int(st, 5) == 3 && sqlite3_column_int(st, 6) == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    /* The integer subtotal overflows, but a later REAL changes the
     * result class and cancellation exposes the retained low bits. */
    exec(db, "INSERT INTO mixed VALUES(10,'a',9223372036854775807),(11,'a',1),"
             "(12,'a',-9223372036854775807),(13,'a',0.5)");
    st = prepare(db, "SELECT sum(v),total(v),avg(v) FROM mixed INDEXED BY mixed_ix "
                     "WHERE k BETWEEN 10 AND 13");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_double(st, 0) == 1.5 && sqlite3_column_double(st, 1) == 1.5);
    CHECK(sqlite3_column_double(st, 2) == 0.375);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

static void aggregate_expressions(sqlite3 *db) {
    exec(db, "CREATE TABLE ax(k INTEGER PRIMARY KEY, v INTEGER);"
             "INSERT INTO ax VALUES(1,14),(2,2),(3,0),(4,NULL),"
             "(5,9223372036854775807),(6,'1e2tail'),(7,x'33');"
             "CREATE INDEX ax_ix ON ax(k,v DESC)");
    /* Rebinding the same expression changes both storage class and value.
     * COUNT(*) remains independent of NULL arithmetic results. */
    sqlite3_stmt *st = prepare(db,
        "SELECT sum(?1-v),avg(?1-v),count(?1-v),count(*),max(?1-v) "
        "FROM ax INDEXED BY ax_ix WHERE k BETWEEN 1 AND 4");
    CHECK(sqlite3_bind_int(st, 1, 6) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_INTEGER && sqlite3_column_int(st, 0) == 2);
    CHECK(sqlite3_column_double(st, 1) == 2.0 / 3 && sqlite3_column_int(st, 2) == 3);
    CHECK(sqlite3_column_int(st, 3) == 4 && sqlite3_column_int(st, 4) == 6);
    CHECK(sqlite3_reset(st) == SQLITE_OK && sqlite3_bind_double(st, 1, 2.5) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_FLOAT && sqlite3_column_double(st, 0) == -8.5);
    CHECK(sqlite3_reset(st) == SQLITE_OK && sqlite3_bind_null(st, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL && sqlite3_column_int(st, 2) == 0);
    CHECK(sqlite3_column_int(st, 3) == 4);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    query(db, "SELECT sum(28/v) FROM ax NOT INDEXED WHERE k BETWEEN 1 AND 4", "16");
    query(db, "SELECT count(1%v) FROM ax NOT INDEXED WHERE k BETWEEN 1 AND 4", "2");
    query(db, "SELECT sum(v*2) FROM ax INDEXED BY ax_ix WHERE k BETWEEN 6 AND 7", "206.0");
    query(db, "SELECT typeof(sum(v+1)) FROM ax NOT INDEXED WHERE k BETWEEN 4 AND 5", "real");
    /* Different inputs cannot share a reduction. */
    query(db, "SELECT sum(v+2)-sum(v+1) FROM ax INDEXED BY ax_ix WHERE k BETWEEN 1 AND 4", "3");
    query(db, "SELECT sum(v*2)-sum(v) FROM ax NOT INDEXED WHERE k BETWEEN 1 AND 4", "16");
}

static void table_aggregate_values(sqlite3 *db, sqlite3 *writer) {
    /* Only the requested column is decoded, including when a preceding
     * serial type spans multiple bytes. Missing fields after ALTER TABLE
     * may use NULL or a synthesized default. */
    exec(db, "CREATE TABLE ta(k INTEGER PRIMARY KEY, prefix BLOB, v);"
             "INSERT INTO ta VALUES(1,zeroblob(130),9007199254740993),"
             "(2,zeroblob(8200),-9007199254740992),(4,x'',NULL),"
             "(5,x'00','12'),(6,NULL,x'312E350078');"
             "ALTER TABLE ta ADD COLUMN extra INTEGER;"
             "ALTER TABLE ta ADD COLUMN def INTEGER DEFAULT 9");
    query(db, "SELECT sum(k) FROM ta", "18");
    query(db, "SELECT count(extra) FROM ta", "0");
    query(db, "SELECT sum(def) FROM ta", "45");
    sqlite3_stmt *st = prepare(db,
        "SELECT count(*),count(v),sum(v),total(v),avg(v),min(v),max(v) FROM ta NOT INDEXED");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int(st, 0) == 5 && sqlite3_column_int(st, 1) == 4);
    CHECK(sqlite3_column_type(st, 2) == SQLITE_FLOAT && sqlite3_column_double(st, 2) == 14.5);
    CHECK(sqlite3_column_double(st, 3) == 14.5 && sqlite3_column_double(st, 4) == 14.5 / 4);
    CHECK(sqlite3_column_int64(st, 5) == -9007199254740992LL);
    CHECK(sqlite3_column_type(st, 6) == SQLITE_BLOB && sqlite3_column_bytes(st, 6) == 5);
    CHECK(memcmp(sqlite3_column_blob(st, 6), "1.5\0x", 5) == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);

    const char *range = "SELECT sum(v) FROM ta NOT INDEXED WHERE k BETWEEN 1 AND 4";
    exec(db, "BEGIN; SAVEPOINT s; UPDATE ta SET v=10.25 WHERE k=4");
    query(db, range, "11.25");
    exec(db, "ROLLBACK TO s; RELEASE s");
    query(db, range, "1");
    exec(writer, "INSERT INTO ta(k,v) VALUES(3,4)");
    query(db, range, "1");
    exec(db, "INSERT INTO flags VALUES(8,1)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
    exec(db, "ROLLBACK");
    query(db, range, "5");
}

static void comparison_affinities(sqlite3 *db) {
    exec(db, "CREATE TABLE cmp_raw(k BLOB); INSERT INTO cmp_raw VALUES(1),('1');"
             "CREATE TABLE cmp_text(k TEXT UNIQUE); INSERT INTO cmp_text VALUES(1);");
    /* BLOB columns preserve their storage class. Expressions without an
     * affinity, including the RHS of an IN list, inherit TEXT on comparison. */
    for (int indexed = 0; indexed <= 1; indexed++) {
        if (indexed) exec(db, "CREATE INDEX raw_keys ON cmp_raw(k)");
        query(db, "SELECT count(*) FROM cmp_raw r JOIN cmp_text t ON r.k=t.k", "1");
        query(db, "SELECT count(*) FROM cmp_raw WHERE k IN (SELECT k FROM cmp_text)", "1");
        query(db, "SELECT count(*) FROM cmp_raw r CROSS JOIN cmp_text t WHERE t.k IN (r.k)", "2");
        query(db, "SELECT count(*) FROM cmp_text WHERE k=(SELECT k FROM cmp_raw WHERE rowid=1)", "0");
        query(db, "SELECT count(*) FROM cmp_text WHERE k=(SELECT (SELECT k FROM cmp_raw WHERE rowid=1))", "0");
        query(db, "SELECT (SELECT k FROM cmp_raw WHERE rowid=1) IN (SELECT k FROM cmp_text)", "0");
        query(db, "SELECT count(*) FROM cmp_text WHERE k=(SELECT 1)", "1");
        query(db, "SELECT count(*) FROM cmp_text WHERE k IN (VALUES (1))", "1");
        query(db, "SELECT count(*) FROM cmp_text WHERE k=(SELECT count(*) FROM cmp_raw WHERE rowid=1)", "1");
    }

    /* REAL storage rounds integers to binary64. Comparison affinity must
     * preserve an exact text integer even on a reused indexed statement. */
    exec(db, "CREATE TABLE cmp_real(k REAL UNIQUE, v TEXT);"
             "INSERT INTO cmp_real VALUES(9007199254740992,'a'),(9223372036854775807,'b')");
    sqlite3_stmt *st = prepare(db, "SELECT v FROM cmp_real WHERE k=?1");
    CHECK(sqlite3_bind_text(st, 1, "9007199254740993", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_text(st, 1, "9007199254740992", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "a");
    CHECK(sqlite3_bind_text(st, 1, "9223372036854775807", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_empty(st);
    CHECK(sqlite3_bind_double(st, 1, 9223372036854775808.0) == SQLITE_OK);
    expect_text(st, "b");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    st = prepare(db, "SELECT count(v) FROM cmp_real WHERE k BETWEEN ?1 AND ?2");
    CHECK(sqlite3_bind_text(st, 1, "9007199254740992", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(st, 2, "9223372036854775807", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "1");
    CHECK(sqlite3_bind_text(st, 1, "9007199254740993", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "0");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT count(v) FROM cmp_real NOT INDEXED "
              "WHERE k BETWEEN '9007199254740993' AND '9223372036854775807'", "0");
    query(db, "SELECT sum(k='9223372036854775807') FROM cmp_real", "0");
}

static void override_scalar(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    (void)argv;
    sqlite3_result_int(ctx, 99);
}

static void literal_rows(sqlite3 *db) {
    char sql[] = "SELECT 77  , 0.25 /* fraction */ , 'x,''y', x'0041', NULL, "
                 "TRUE, FALSE, 0,1,2,3,4,5,6,7,8 ; SELECT 9";
    sqlite3_stmt *st = NULL;
    const char *tail = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &st, &tail) == SQLITE_OK);
    CHECK(tail && !strcmp(tail, " SELECT 9"));
    memset(sql, '!', sizeof(sql));
    for (int i = 0; i < 3; i++) {
        CHECK(sqlite3_column_count(st) == 16);
        CHECK(!strcmp(sqlite3_column_name(st, 0), "77"));
        CHECK(!strcmp(sqlite3_column_name(st, 1), "0.25 /* fraction */"));
        CHECK(!strcmp(sqlite3_column_name(st, 2), "'x,''y'"));
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(!strcmp((const char *)sqlite3_column_text(st, 2), "x,'y"));
        CHECK(sqlite3_column_bytes(st, 3) == 2 && !memcmp(sqlite3_column_blob(st, 3), "\0A", 2));
        CHECK(sqlite3_column_type(st, 4) == SQLITE_NULL);
        CHECK(sqlite3_column_int(st, 15) == 8);
        if (i != 1) CHECK(sqlite3_step(st) == SQLITE_DONE);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    /* An expression or a wider row falls back to the ordinary parser. */
    query(db, "SELECT 'literal',x'FF',9+1", "literal");
    query(db, "SELECT 'wide',x'FF',0,1,2,3,4,5,6,7,8,9,10,11,12,13,14", "wide");
}

static void decimal_rounding(sqlite3 *db) {
    /* Compare the binary result directly. Text conversion can hide a
     * double-rounding error or a lost low bit on a large integer. */
    static const struct { double value; int digits; double want; } cases[] = {
        {2.675, 2, 2.67}, {-0.145, 2, -0.14}, {1.125, 2, 1.13},
        {-1.5, -1, -2}, {0x1.0000000000001p52, 0, 0x1.0000000000001p52},
        {DBL_MAX, 1, DBL_MAX}, {1.2345678901234567, 18, 1.2345678901234567},
        {1e-30, 31, 1e-30}, {1e-31, 31, 0}
    };
    sqlite3_stmt *st = prepare(db, "SELECT round(?1,?2)");
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        CHECK(sqlite3_bind_double(st, 1, cases[i].value) == SQLITE_OK);
        CHECK(sqlite3_bind_int(st, 2, cases[i].digits) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_type(st, 0) == SQLITE_FLOAT);
        CHECK(sqlite3_column_double(st, 0) == cases[i].want);
        CHECK(sqlite3_reset(st) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT round('NaN')=0 AND round('0x12')=0 AND round('-Inf')=0 "
              "AND round(x'312e313235',2)=1.13 AND round(NULL,2) IS NULL "
              "AND round('00000000000000000000000000000000000000000000000000000000000000001.50x')=2", "1");
    query(db, "SELECT typeof(CAST('9223372036854775808x' AS NUMERIC))='real' "
              "AND typeof(CAST('1e999x' AS NUMERIC))='real' "
              "AND CAST(1e999 AS INTEGER)=9223372036854775807 "
              "AND CAST(-1e999 AS INTEGER)=-9223372036854775808", "1");
    /* Only the exact, negated integer token denotes INT64_MIN. Several
     * distinct literals round to the same double before unary minus. */
    query(db, "SELECT typeof(-9223372036854775808)='integer' "
              "AND typeof(- (0009223372036854775808))='integer' "
              "AND typeof(-(+9223372036854775808))='integer' "
              "AND typeof(9223372036854775808)='real' "
              "AND typeof(-9223372036854775809)='real' "
              "AND typeof(-9223372036854775808.0)='real' "
              "AND typeof(-9223372036854775808e0)='real' "
              "AND typeof(-(-9223372036854775808))='real'", "1");
    exec(db, "CREATE TABLE signed_min(id INTEGER PRIMARY KEY, v DEFAULT -9223372036854775808);"
             "INSERT INTO signed_min(id) VALUES(-9223372036854775808)");
    query(db, "SELECT typeof(v)='integer' AND v=id AND id=-9223372036854775807-1 "
              "FROM signed_min WHERE id=-9223372036854775808", "1");
    query(db, "SELECT count(*) FROM signed_min WHERE id=-9223372036854775808.0", "1");
    query(db, "SELECT CAST('9007199254740993x' AS NUMERIC)=9007199254740993 "
              "AND typeof(CAST('2251799813685248.0' AS NUMERIC))='real' "
              "AND typeof(CAST('-2251799813685248.0' AS NUMERIC))='integer' "
              "AND CAST(x'31322e35' AS NUMERIC)=12.5 "
              "AND CAST(x'31322e35' AS INTEGER)=12 "
              "AND CAST(x'31322e35' AS REAL)=12.5", "1");
}

static void formatted_aggregates(sqlite3 *db) {
    exec(db, "CREATE TABLE fmt_values(id INTEGER PRIMARY KEY, x, p);"
             "INSERT INTO fmt_values VALUES(1,1.25,1),(2,-2.25,2),(3,4,0)");
    query(db, "SELECT sum(round(x,p)+round(x)) FROM fmt_values", "6.05");
    query(db, "WITH c(k,fmt) AS (VALUES('a','%.0f'),('b','%g')) "
              "SELECT sum(printf(c.fmt,t.x)) FROM fmt_values t,c", "6.0");
    query(db, "WITH c(fmt) AS (VALUES('%.0f'),('%.0g')) "
              "SELECT avg(format(fmt,x)) FROM fmt_values,c", "1.0");
    query(db, "WITH c(fmt) AS (VALUES('%.0f'),('%.0g')) "
              "SELECT total(format('%!g',x)) FROM fmt_values,c", "6.0");
    query(db, "WITH c(fmt) AS (VALUES('%.0f'),('%20.2f')) "
              "SELECT sum(printf(fmt,x)) FROM fmt_values,c", "6.0");
    query(db, "WITH RECURSIVE c(i,fmt) AS (VALUES(1,'%.0f') UNION ALL "
              "SELECT i+1,fmt FROM c WHERE i<130) "
              "SELECT sum(printf(fmt,id)) FROM fmt_values,c", "780");

    /* Rebind the format and replace both builtins after preparing the
     * statements. Integer-only formats must preserve SUM's result type. */
    sqlite3_stmt *st = prepare(db, "WITH c(fmt) AS (VALUES(?1)) "
                                  "SELECT sum(printf(fmt,x)) FROM fmt_values,c");
    CHECK(sqlite3_bind_text(st, 1, "%g", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "3.0");
    CHECK(sqlite3_bind_text(st, 1, "%.0f", -1, SQLITE_STATIC) == SQLITE_OK);
    expect_text(st, "3");
    exec(db, "INSERT INTO fmt_values VALUES(4,'3.25x',1),(5,X'32',2),(6,NULL,1),(7,3,NULL)");
    query(db, "WITH c(fmt) AS (VALUES('%.0f'),('%g')) "
              "SELECT sum(printf(fmt,x)) FROM fmt_values,c", "22.25");
    sqlite3_stmt *rounds = prepare(db, "SELECT sum(round(x,p)) FROM fmt_values");
    expect_text(rounds, "8.35");
    exec(db, "DELETE FROM fmt_values; INSERT INTO fmt_values VALUES(8,1.25e19,0)");
    /* The first conversion succeeds. The second produces an integer too
     * long to represent, so resume the ordinary evaluator at that term. */
    query(db, "WITH c(fmt) AS (VALUES('%g'),('%.0f'),('%!e')) "
              "SELECT sum(printf(fmt,x)) FROM fmt_values,c", "3.75e+19");
    exec(db, "INSERT INTO fmt_values VALUES(9,1e999,0)");
    query(db, "WITH c(fmt) AS (VALUES('%g'),('%.0f'),('%!e')) "
              "SELECT avg(printf(fmt,x)) FROM fmt_values,c", "6.25e+18");
    CHECK(sqlite3_create_function(db, "printf", 2, SQLITE_UTF8, NULL,
                                  override_scalar, NULL, NULL) == SQLITE_OK);
    expect_text(st, "198");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    CHECK(sqlite3_create_function(db, "round", 2, SQLITE_UTF8, NULL,
                                  override_scalar, NULL, NULL) == SQLITE_OK);
    expect_text(rounds, "198");
    CHECK(sqlite3_finalize(rounds) == SQLITE_OK);
}

static void numeric_aggregates(sqlite3 *db) {
    exec(db, "CREATE TABLE samples(a INTEGER, b REAL, label);"
             "INSERT INTO samples VALUES(1,1.5,'aé'),(2,2.5,x'0077'),"
             "(3.5,3.5,123),(4,4.5,NULL),(NULL,0,'z'),('word',5,'other');");
    sqlite3_stmt *st = prepare(db,
        "SELECT sum(b),count(*),sum(length(label)) FROM samples WHERE a BETWEEN ?1 AND ?2");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_bind_int(st, 2, 4) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_double(st, 0) == 12.0);
    CHECK(sqlite3_column_int(st, 1) == 4 && sqlite3_column_int(st, 2) == 7);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_text(st, 1, "02", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(st, 2, "3.5", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_double(st, 0) == 6.0);
    CHECK(sqlite3_column_int(st, 1) == 2 && sqlite3_column_int(st, 2) == 5);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_bind_null(st, 1) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_type(st, 0) == SQLITE_NULL && sqlite3_column_int(st, 1) == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT count(*) FROM samples WHERE b BETWEEN '1.5' AND '3.5'", "3");
    query(db, "SELECT sum(length(label)) FROM samples WHERE b BETWEEN '1.5' AND '3.5'", "7");
    exec(db, "CREATE INDEX by_sample ON samples(a DESC,b DESC)");
    st = prepare(db,
        "SELECT sum(b),avg(b),count(b),total(b) FROM samples INDEXED BY by_sample "
        "WHERE a BETWEEN 1 AND 4");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_double(st, 0) == 12.0 && sqlite3_column_double(st, 1) == 3.0);
    CHECK(sqlite3_column_int(st, 2) == 4 && sqlite3_column_double(st, 3) == 12.0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "CREATE TABLE sums(v INTEGER);"
             "INSERT INTO sums VALUES(-18014398509481984),(1),(18014398509481984);"
             "CREATE INDEX amounts ON sums(v)");
    st = prepare(db, "SELECT sum(v),total(v),avg(v) FROM sums INDEXED BY amounts "
                     "WHERE v BETWEEN -18014398509481984 AND 18014398509481984");
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    CHECK(sqlite3_column_int64(st, 0) == 1);
    CHECK(sqlite3_column_double(st, 1) == 1.0 && sqlite3_column_double(st, 2) == 1.0/3.0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    exec(db, "INSERT INTO sums VALUES(9223372036854775807)");
    st = prepare(db, "SELECT sum(v) FROM sums INDEXED BY amounts WHERE v >= 1");
    CHECK(sqlite3_step(st) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "overflow") != NULL);
    (void)sqlite3_finalize(st);

    st = prepare(db, "SELECT sum(length(v)) FROM runs INDEXED BY by_key WHERE k BETWEEN 5 AND 7");
    expect_text(st, "3");
    CHECK(sqlite3_create_function(db, "length", 1, SQLITE_UTF8, NULL,
                                  override_scalar, NULL, NULL) == SQLITE_OK);
    expect_text(st, "297");
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    query(db, "SELECT sum(length(label)) FROM samples WHERE a BETWEEN 1 AND 2", "198");
}

int main(void) {
    char dir[] = "/tmp/mvcc_read_paths_XXXXXX";
    CHECK(mkdtemp(dir));
    char path[128];
    snprintf(path, sizeof(path), "%s/db", dir);
    sqlite3 *db = NULL, *writer = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    CHECK(sqlite3_open(path, &writer) == SQLITE_OK);
    scalar_lookups(db, writer);
    nullable_membership(db);
    probe_reads(db, writer);
    disjunctive_reads(db, writer);
    typed_index_reads(db, writer);
    index_intervals(db);
    order_positions(db);
    ordered_filters(db);
    base_scan_filters(db, writer);
    limited_subqueries(db);
    rebind_joins(db, writer);
    point_reads(db, writer);
    late_join_key(db);
    join_source_names(db);
    outer_join_steps(db);
    select_shapes(db);
    binary_join_keys(db);
    index_row_aggregates(db, writer);
    range_aggregates(db, writer);
    covering_aggregates(db, writer);
    covering_aggregate_values(db);
    aggregate_expressions(db);
    table_aggregate_values(db, writer);
    comparison_affinities(db);
    literal_rows(db);
    decimal_rounding(db);
    formatted_aggregates(db);
    numeric_aggregates(db);
    CHECK(sqlite3_close(writer) == SQLITE_OK);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    (void)unlink(path);
    const char *suffix[] = {".shm", "-shm", "-wal", "-journal"};
    for (size_t i = 0; i < sizeof(suffix)/sizeof(*suffix); i++) {
        char side[160];
        snprintf(side, sizeof(side), "%s%s", path, suffix[i]);
        (void)unlink(side);
    }
    CHECK(rmdir(dir) == 0);
    puts("Read path checks passed");
    return 0;
}
