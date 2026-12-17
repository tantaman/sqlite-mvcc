/* quickstart.c — the stock sqlite3_* API, unchanged.
 *
 *   cc -O2 -I../../include quickstart.c ../../build/libsqlite_mvcc.a -lpthread -lm -o quickstart
 *   ./quickstart
 */
#include <stdio.h>
#include <stdlib.h>
#include "mvcc_sqlite.h"

#define CHECK(rc, db) do { if ((rc) != SQLITE_OK && (rc) != SQLITE_ROW && (rc) != SQLITE_DONE) { \
    fprintf(stderr, "error %d: %s\n", (rc), sqlite3_errmsg(db)); exit(1); } } while (0)

int main(void) {
    sqlite3 *db;
    CHECK(sqlite3_open("quickstart.db", &db), db);

    /* One-shot SQL */
    char *err = NULL;
    sqlite3_exec(db, "DROP TABLE IF EXISTS kv;"
                     "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER);", NULL, NULL, &err);

    /* Prepared statement + binding, inside one transaction */
    sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    sqlite3_stmt *ins;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO kv VALUES (?1, ?2)", -1, &ins, NULL), db);
    const char *keys[] = {"apples", "pears", "plums"};
    for (int i = 0; i < 3; i++) {
        sqlite3_bind_text(ins, 1, keys[i], -1, SQLITE_STATIC);
        sqlite3_bind_int64(ins, 2, (i + 1) * 10);
        CHECK(sqlite3_step(ins), db);          /* SQLITE_DONE */
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL), db);

    /* Query: step until SQLITE_DONE, read columns */
    sqlite3_stmt *sel;
    CHECK(sqlite3_prepare_v2(db, "SELECT k, v FROM kv WHERE v >= ?1 ORDER BY v", -1, &sel, NULL), db);
    sqlite3_bind_int(sel, 1, 20);
    while (sqlite3_step(sel) == SQLITE_ROW)
        printf("%s = %lld\n", sqlite3_column_text(sel, 0), (long long)sqlite3_column_int64(sel, 1));
    sqlite3_finalize(sel);

    sqlite3_close(db);
    return 0;
}
