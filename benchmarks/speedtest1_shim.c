/*
 * speedtest1_shim.c — link shim for running SQLite's *unmodified* speedtest1.c
 * against libsqlite_mvcc.
 *
 * speedtest1.c calls a handful of sqlite3_* entry points that are not part of
 * the MVCC engine's API surface. They are all used for timing, cleanup or
 * optional --stats output, so tiny stand-ins are enough:
 *
 *   sqlite3_vfs_find     -> a fake VFS that provides xCurrentTimeInt64 (wall
 *                           clock; speedtest1 uses it for its timers) and an
 *                           xDelete that unlinks the file.
 *   sqlite3_strglob      -> real GLOB matcher (speedtest1 uses it to spot DDL).
 *   sqlite3_status,
 *   sqlite3_db_status,
 *   sqlite3_test_control -> no-ops (only used by --stats / PRNG seeding).
 *
 * Compile against the *system* <sqlite3.h> so the sqlite3_vfs layout matches
 * what speedtest1.c expects. Not linked into the engine itself.
 */
#include <sqlite3.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int shim_current_time_int64(sqlite3_vfs *v, sqlite3_int64 *out) {
    (void)v;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    /* Julian-day milliseconds, matching sqlite3's built-in unix VFS. */
    *out = 210866760000000LL + (sqlite3_int64)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    return SQLITE_OK;
}

static int shim_delete(sqlite3_vfs *v, const char *z, int syncDir) {
    (void)v; (void)syncDir;
    if (z) unlink(z);
    return SQLITE_OK;
}

static sqlite3_vfs g_vfs = { .iVersion = 2, .zName = "shim",
                             .xDelete = shim_delete,
                             .xCurrentTimeInt64 = shim_current_time_int64 };

sqlite3_vfs *sqlite3_vfs_find(const char *zName) { (void)zName; return &g_vfs; }

static int glob_match(const char *p, const char *s) {
    for (; *p; p++) {
        if (*p == '*') {
            while (p[1] == '*') p++;
            if (!p[1]) return 1;
            for (; *s; s++) if (glob_match(p + 1, s)) return 1;
            return glob_match(p + 1, s);
        }
        if (!*s) return 0;
        if (*p != '?' && *p != *s) return 0;
        s++;
    }
    return *s == 0;
}
int sqlite3_strglob(const char *zGlob, const char *zStr) { return glob_match(zGlob, zStr) ? 0 : 1; }

int sqlite3_status(int op, int *pCur, int *pHi, int reset) { (void)op; (void)reset; *pCur = 0; *pHi = 0; return SQLITE_OK; }
int sqlite3_db_status(sqlite3 *db, int op, int *pCur, int *pHi, int reset) { (void)db; (void)op; (void)reset; *pCur = 0; *pHi = 0; return SQLITE_OK; }
int sqlite3_test_control(int op, ...) { (void)op; return 0; }
