/*
 * Where the databases of a run live.
 *
 *   file     files under --dir, so that directory's disk
 *   memory   the engine's in-memory databases
 *   object   s3:// databases, on a server started here or the one --object names
 *
 * The rings use names such as "shared" and "d0". This file turns a name into
 * what the engine opens on the storage in use.
 */

#include "pf.h"

#include "../s3_server.h"

#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

static const char *const NAME[NSTORAGE] = { "file", "memory", "object" };

static struct {
    Storage now;
    char space[60];        /* directory or key prefix, new for every pf_storage_begin */
    int spaces;
    struct { char name[24]; sqlite3 *keep; } db[80];
    int ndb;
    char object[700], query[700];   /* before and after the '?' of the object URI */
    int to, from;          /* our own S3 server */
} g;

bool pf_storage_parse(const char *list) {
    g_opt.nstorage = 0;
    if (!strcmp(list, "all")) list = "file,memory,object";
    for (const char *p = list; ; p++) {
        size_t n = strcspn(p, ",");
        int s = 0;
        while (s < NSTORAGE && (strlen(NAME[s]) != n || strncmp(NAME[s], p, n))) s++;
        for (int i = 0; i < g_opt.nstorage; i++) if (g_opt.storage[i] == (Storage)s) s = NSTORAGE;
        if (s == NSTORAGE) return false;
        g_opt.storage[g_opt.nstorage++] = (Storage)s;
        p += n;
        if (!*p) return true;
    }
}

Storage pf_storage(void) { return g.now; }
const char *pf_storage_name(void) { return NAME[g.now]; }

/* ---- Object storage ----------------------------------------------------- */

/* Runs in its own process: the rings fork, and measure the CPU time of theirs. */
static void s3_server_main(int from, int to) {
    static HttpS3Server srv;
    signal(SIGPIPE, SIG_IGN);
    if (s3_server_start(&srv) != 0) _exit(1);
    srv.latency_us = g_opt.latency_ms > 0 ? (unsigned)(g_opt.latency_ms * 1000) : 0;
    ssize_t n = write(to, &srv.port, sizeof srv.port);
    for (char cmd; n > 0 && read(from, &cmd, 1) == 1; n = write(to, &cmd, 1)) s3_server_clear(&srv);
    s3_server_stop(&srv);
    _exit(0);
}

static void use_own_server(void) {
    int down[2], up[2], port = 0;
    if (pipe(down) == 0 && pipe(up) == 0) {
        fflush(NULL);
        pid_t pid = fork();
        if (pid == 0) {
            close(down[1]); close(up[0]);
            s3_server_main(down[0], up[1]);
        }
        close(down[0]); close(up[1]);
        g.to = down[1];
        g.from = up[0];
        if (pid > 0 && read(g.from, &port, sizeof port) != (ssize_t)sizeof port) port = 0;
    }
    if (!port) { fprintf(stderr, "the S3 server did not start\n"); exit(2); }
    snprintf(g.object, sizeof g.object, "s3://perf-fuzz");
    snprintf(g.query, sizeof g.query, "endpoint=http://127.0.0.1:%d&access_key=AKIAEXAMPLE&secret_key=perf-fuzz", port);
}

/* ---- Databases ---------------------------------------------------------- */

void pf_storage_after_fork(void) {
    if (g.to > 0) { close(g.to); g.to = 0; }
    if (g.from > 0) { close(g.from); g.from = 0; }
}

void pf_storage_begin(Storage s) {
    g.now = s;
    snprintf(g.space, sizeof g.space, "pf_%llx_%d_%d", (unsigned long long)time(NULL), (int)getpid(), g.spaces++);
    if (s != ST_FILE) return;
    char dir[400];
    pf_storage_base(dir, sizeof dir);
    if (mkdir(dir, 0700) != 0) { perror(dir); exit(2); }
}

void pf_storage_end(void) {
    char path[PF_URI];
    for (int i = 0; i < g.ndb; i++) {
        sqlite3_close(g.db[i].keep);
        pf_db_uri(g.db[i].name, path, sizeof path);
        if (g.now == ST_FILE) pf_unlink_db(path);
    }
    g.ndb = 0;
    pf_storage_base(path, sizeof path);
    if (g.now == ST_FILE) rmdir(path);
    char cmd = 'c';
    if (g.now == ST_OBJECT && g.to && (write(g.to, &cmd, 1) != 1 || read(g.from, &cmd, 1) != 1)) {
        fprintf(stderr, "the S3 server stopped\n");
        exit(2);
    }
}

void pf_storage_base(char *out, size_t cap) {
    if (g.now == ST_OBJECT) snprintf(out, cap, "%s/%s?%s", g.object, g.space, g.query);
    else snprintf(out, cap, "%s/%s", g_opt.dir, g.space);
}

void pf_db_uri(const char *name, char *out, size_t cap) {
    if (g.now == ST_OBJECT) snprintf(out, cap, "%s/%s/%s?%s", g.object, g.space, name, g.query);
    else if (g.now == ST_MEMORY) snprintf(out, cap, "file:%s/%s?mode=memory&cache=shared", g.space, name);
    else snprintf(out, cap, "%s/%s/%s.db", g_opt.dir, g.space, name);
}

enum { OPEN_FLAGS = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI };

int pf_db_open(const char *name, sqlite3 **db) {
    char uri[PF_URI];
    pf_db_uri(name, uri, sizeof uri);
    return sqlite3_open_v2(uri, db, OPEN_FLAGS, NULL);
}

static sqlite3 *create(const char *name) {
    if (g.ndb >= (int)(sizeof g.db / sizeof *g.db)) {
        fprintf(stderr, "too many open databases\n");
        exit(2);
    }
    sqlite3 *db = NULL;
    if (pf_db_open(name, &db) != SQLITE_OK) {
        fprintf(stderr, "cannot create database %s on %s storage: %s\n", name, pf_storage_name(), sqlite3_errmsg(db));
        exit(2);
    }
    snprintf(g.db[g.ndb].name, sizeof g.db[g.ndb].name, "%s", name);
    /* A memory database goes away with its last connection. */
    g.db[g.ndb].keep = NULL;
    if (g.now == ST_MEMORY) pf_db_open(name, &g.db[g.ndb].keep);
    g.ndb++;
    return db;
}

void pf_db_create(const char *name, const Schema *sc, int64_t scale) {
    sqlite3 *db = create(name);
    pf_load(&g_mvcc, db, sc, scale);
    sqlite3_close(db);
}

db_engine *pf_db_engine(const char *name, bool cold) {
    char uri[PF_URI];
    db_engine *e = NULL;
    pf_db_uri(name, uri, sizeof uri);
    /* Two engines may have one s3:// database open, but not one file. */
    bool own = cold && g.now == ST_OBJECT;
    if (db_engine_open(uri, OPEN_FLAGS | (own ? SQLITE_OPEN_PRIVATECACHE : 0), &e) != SQLITE_OK) return NULL;
    if (!cold || own) return e;
    db_engine_evict_cache(e);
#ifdef POSIX_FADV_DONTNEED
    /* Only clean pages leave the system's cache. */
    int fd = open(uri, O_RDONLY);
    if (fd >= 0) { fdatasync(fd); posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED); close(fd); }
#endif
    return e;
}

StorageUse pf_storage_use(db_engine *e) {
    StorageUse u = { 0 };
    if (g.now == ST_OBJECT) {
        db_obj_stats s = { 0 };
        if (e && db_engine_obj_stats(e, &s) == SQLITE_OK)
            u = (StorageUse){ (int64_t)s.gets, (int64_t)s.bytes_read, (int64_t)(s.puts + s.cas_puts) };
        return u;
    }
    /* Reading the counters is itself a read, which the next call would count. */
    static __thread int64_t own_reads, own_bytes;
    char b[600];
    long long bytes = 0, calls = 0, wcalls = 0;
    int fd = open("/proc/thread-self/io", O_RDONLY);
    if (fd < 0) return (StorageUse){ -1, -1, -1 };
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = '\0';
    sscanf(b, "rchar: %lld wchar: %*lld syscr: %lld syscw: %lld", &bytes, &calls, &wcalls);
    u = (StorageUse){ calls - own_reads, bytes - own_bytes, wcalls };
    own_reads++;
    if (n > 0) own_bytes += n;
    return u;
}

/* ---- Description for the report ----------------------------------------- */

/* "ext4 on /dev/nvme0n1p1", so that a run on a RAM disk does not pass for a
 * run on a drive. */
static void describe_dir(char *out, size_t cap) {
    char real[PATH_MAX], line[1024], dev[300], mount[300], type[60];
    size_t best = 0;
    out[0] = '\0';
    FILE *f = fopen("/proc/self/mounts", "r");
    if (!f || !realpath(g_opt.dir, real)) snprintf(real, sizeof real, "/");
    while (f && fgets(line, sizeof line, f)) {
        if (sscanf(line, "%299s %299s %59s", dev, mount, type) != 3) continue;
        size_t n = strlen(mount);
        if (n < best || strncmp(real, mount, n) || (n > 1 && real[n] && real[n] != '/')) continue;
        best = n;
        snprintf(out, cap, "%s on %s", type, dev);
    }
    if (f) fclose(f);
}

static int by_value(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

/* Median time of one small commit that waits for the storage. */
static double commit_us(void) {
    enum { N = 15 };
    double us[N];
    sqlite3 *db = create("probe");
    pf_must(&g_mvcc, db, "PRAGMA synchronous=FULL; CREATE TABLE t(id INTEGER PRIMARY KEY, v INT); INSERT INTO t VALUES(1, 0)");
    for (int i = 0; i < N; i++) {
        us[i] = pf_wall_us();
        pf_must(&g_mvcc, db, "UPDATE t SET v = v + 1 WHERE id = 1");
        us[i] = pf_wall_us() - us[i];
    }
    sqlite3_close(db);
    qsort(us, N, sizeof *us, by_value);
    return us[N / 2];
}

void pf_storage_init(Json *meta) {
    StrBuf sb;
    sb_init(&sb);
    for (int i = 0; i < g_opt.nstorage; i++) {
        char where[500], disk[400];
        if (g_opt.storage[i] == ST_FILE) {
            describe_dir(disk, sizeof disk);
            snprintf(where, sizeof where, "%.90s%s%s", g_opt.dir, disk[0] ? ", " : "", disk);
        } else if (g_opt.storage[i] == ST_MEMORY) {
            snprintf(where, sizeof where, "in memory");
        } else if (g_opt.object) {
            /* The part after the '?' may hold a key, so it is never printed. */
            size_t n = strcspn(g_opt.object, "?");
            snprintf(g.query, sizeof g.query, "%s", g_opt.object[n] ? g_opt.object + n + 1 : "");
            while (n && g_opt.object[n - 1] == '/') n--;
            snprintf(g.object, sizeof g.object, "%.*s", (int)n, g_opt.object);
            snprintf(where, sizeof where, "%.400s", g.object);
        } else {
            use_own_server();
            snprintf(where, sizeof where, "S3 server on this machine, %g ms per request", g_opt.latency_ms);
        }
        pf_storage_begin(g_opt.storage[i]);
        double us = commit_us();
        pf_storage_end();
        printf("%s: %s. One durable commit takes %.2f ms.\n", pf_storage_name(), where, us / 1000);
        sb_printf(&sb, "%s", i ? "," : "{");
        json_quote(&sb, pf_storage_name());
        sb_append(&sb, ":{\"where\":");
        json_quote(&sb, where);
        sb_printf(&sb, ",\"commit_us\":%.1f}", us);
    }
    sb_append(&sb, "}");
    json_raw(meta, "storage", sb.data);
    sb_free(&sb);
}
