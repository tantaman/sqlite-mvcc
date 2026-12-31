/*
 * tests/test_daemon_server.c — End-to-End Integration, Branching, Guardrail &
 *                              Concurrency Stress Suite for `sqlite-mvccd`.
 *
 * Tests real HTTP/1.1 TCP + Unix domain sockets against `DaemonCore` +
 * `DaemonHttpServer` + Zero-Unsafe Bedrock Protocol Layer across:
 *   1. Health/ready/CORS/metrics, HTTP smuggling, path traversal, auth scopes & ATTACH denial
 *   2. Tagged JSON values (exact INT64_MAX/MIN, >2^53, binary NUL blobs, UTF-8), named args, chunked, keep-alive;
 *      every double and text exactly as SQL has it, both ways
 *   3. Interactive HTTP transactions with piggybacked ops, rotating batons, cross-worker routing & stale rejection
 *   4. Concurrent interactive SSI conflict (409 CONFLICT) & retry
 *   5. MVCC guardrails: idle-tx expiry, max_rows limit, statement timeout (504)
 *   6. Multi-DB --data-dir, Unix socket, RO 404 non-creation & restart durability
 *   7. Multi-DB --s3 mem:// (with async fiber latency!) + persistent branches, snapshots, diff, promote, reset & sweep
 *   8. 8-thread concurrent interactive HTTP transfer stress & strict MVCC ledger conservation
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

#include "../daemon/core.h"
#include "../daemon/http_server.h"
#include "http_client.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

/* Extract first `"type":"integer","value":"<num>"` from response body */
static bool extract_first_tagged_i64(const char *json, int64_t *out) {
    if (!json) return false;
    const char *p = strstr(json, "\"type\":\"integer\",\"value\":\"");
    if (!p) return false;
    p += strlen("\"type\":\"integer\",\"value\":\"");
    char *end = NULL;
    *out = strtoll(p, &end, 10);
    return end && *end == '"';
}

/* =========================================================================
 * Test 1: Health, Auth Scopes, Security (ATTACH / Traversal / Smuggling)
 * ========================================================================= */

static void test_auth_and_security(void) {
    printf("--- [1/11] Auth scopes, health probes, CORS, smuggling & ATTACH denial ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    snprintf(cfg.ro_token, sizeof(cfg.ro_token), "tok-ro-111");
    snprintf(cfg.auth_token, sizeof(cfg.auth_token), "tok-rw-222");
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "tok-admin-333");
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    CHECK(core != NULL, "core created");
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "http server created");
    CHECK(daemon_http_server_start(srv) == 0, "http server started");
    uint16_t port = daemon_http_server_bound_port(srv);
    CHECK(port > 0, "ephemeral port bound");

    HttpResp r;
    /* Unauthenticated health & CORS */
    CHECK(http_req(port, "GET", "/healthz", NULL, NULL, &r) == 0 && r.status == 200, "GET /healthz 200");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/readyz", NULL, NULL, &r) == 0 && r.status == 200, "GET /readyz 200");
    http_resp_free(&r);
    CHECK(http_req(port, "OPTIONS", "/v1/dbs/default/execute", NULL, NULL, &r) == 0 && r.status == 204,
          "OPTIONS CORS 204");
    http_resp_free(&r);

    /* Missing / wrong token -> 401 */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, "{\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 401 && strstr(r.headers, "WWW-Authenticate: Bearer") != NULL,
          "missing token returns 401 with WWW-Authenticate");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "wrong-tok", "{\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 401, "wrong token returns 401");
    http_resp_free(&r);

    /* RW token creates table and inserts */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-rw-222",
                   "{\"sql\":\"CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1,'ok')\"}", &r) == 0
          && r.status == 200, "RW token creates table and inserts");
    http_resp_free(&r);

    /* RW token blocked from ATTACH DATABASE */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-rw-222",
                   "{\"sql\":\"ATTACH DATABASE '/tmp/escape.db' AS x\"}", &r) == 0
          && r.status == 403, "ATTACH DATABASE denied for remote SQL clients (403)");
    http_resp_free(&r);

    /* RO token can SELECT, stats, metrics, list dbs, but CANNOT write/VACUUM/checkpoint */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-ro-111",
                   "{\"sql\":\"SELECT v FROM t WHERE id=1\"}", &r) == 0
          && r.status == 200 && strstr(r.body, "\"ok\"") != NULL, "RO token SELECT succeeds");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-ro-111",
                   "{\"sql\":\"INSERT INTO t VALUES(2,'bad')\"}", &r) == 0
          && r.status == 403 && strstr(r.body, "READONLY") != NULL, "RO token INSERT denied (403 READONLY)");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-ro-111",
                   "{\"sql\":\"VACUUM\"}", &r) == 0
          && r.status == 403, "RO token VACUUM denied (403)");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", "tok-ro-111",
                   "{\"begin\":\"read_write\",\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 403, "RO token begin read_write denied (403)");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/v1/dbs/default/stats", "tok-ro-111", NULL, &r) == 0
          && r.status == 200 && strstr(r.body, "\"commits\"") != NULL, "RO token /stats 200");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/metrics", "tok-ro-111", NULL, &r) == 0
          && r.status == 200 && strstr(r.body, "sqlite_mvccd_requests_total") != NULL, "GET /metrics 200");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/checkpoint", "tok-rw-222", NULL, &r) == 0
          && r.status == 403, "RW token denied admin /checkpoint when admin_token set");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/checkpoint", "tok-admin-333", NULL, &r) == 0
          && r.status == 200, "Admin token /checkpoint 200");
    http_resp_free(&r);

    /* Branches as SQL: the same roles as the HTTP routes, and nobody moves an engine that others share */
    static const struct { const char *tok; const char *sql; int status; } branch_sql[] = {
        {"tok-rw-222",    "CREATE BRANCH b1", 200},
        {"tok-rw-222",    "create branch b2", 200},
        {"tok-rw-222",    "CREATE SNAPSHOT s1", 200},
        {"tok-rw-222",    "USE BRANCH b1", 403},
        {"tok-admin-333", "use branch b1", 403},
        {"tok-rw-222",    "DROP BRANCH b1", 403},
        {"tok-rw-222",    "drop snapshot s1", 403},
        {"tok-rw-222",    "RESET BRANCH main TO b1", 403},
        {"tok-rw-222",    "PROMOTE BRANCH b1 TO main FORCE", 403},
        {"tok-rw-222",    "PRAGMA branch_sweep(0)", 403},
        {"tok-ro-111",    "CREATE BRANCH b3", 403},
        {"tok-ro-111",    "DROP BRANCH b1", 403},
        {"tok-rw-222",    "SELECT count(*) FROM t AS OF BRANCH b1", 200},
        {"tok-rw-222",    "MERGE BRANCH b1", 403},
        {"tok-admin-333", "MERGE BRANCH b1", 200},
        {"tok-admin-333", "RESET BRANCH main TO b1", 200},
        {"tok-admin-333", "PROMOTE BRANCH b1 TO main FORCE", 200},
        {"tok-admin-333", "DROP BRANCH b1", 200},
        {"tok-admin-333", "DROP SNAPSHOT s1", 200},
        /* Authorizer hardening: ANALYZE, REINDEX, database_list, RW pragma allowlist, compound SQL DSQL_AUTH */
        {"tok-ro-111",    "ANALYZE", 403},
        {"tok-rw-222",    "ANALYZE", 200},
        {"tok-ro-111",    "REINDEX", 403},
        {"tok-rw-222",    "REINDEX", 200},
        {"tok-ro-111",    "SELECT 1; REINDEX", 403},
        {"tok-ro-111",    "PRAGMA database_list", 403},
        {"tok-rw-222",    "PRAGMA database_list", 403},
        {"tok-admin-333", "PRAGMA database_list", 200},
        {"tok-rw-222",    "PRAGMA foreign_keys = ON", 200},
        {"tok-rw-222",    "PRAGMA busy_timeout = 100", 200},
        {"tok-rw-222",    "PRAGMA user_version = 7", 200},
        {"tok-rw-222",    "PRAGMA journal_mode", 200},
        {"tok-rw-222",    "PRAGMA wal_checkpoint", 403},
        {"tok-rw-222",    "PRAGMA synchronous = OFF", 403},
        {"tok-rw-222",    "PRAGMA cache_size = 10", 403},
        {"tok-rw-222",    "PRAGMA shrink_memory", 403},
        {"tok-rw-222",    "PRAGMA sync_ms = 100", 403},
        {"tok-rw-222",    "PRAGMA max_stale_ms = 100", 403},
        {"tok-rw-222",    "PRAGMA journal_mode = WAL", 403},
        {"tok-rw-222",    "PRAGMA page_size = 4096", 403},
        {"tok-admin-333", "PRAGMA wal_checkpoint", 200},
        {"tok-admin-333", "PRAGMA shrink_memory", 200},
        {"tok-rw-222",    "SELECT 1; ATTACH DATABASE '/tmp/escape2.db' AS x", 403},
        {"tok-rw-222",    "SELECT 1; PRAGMA synchronous = OFF", 403},
        {"tok-ro-111",    "SELECT 1; ANALYZE", 403},
        {"tok-ro-111",    "SELECT 1; VACUUM", 403},
    };
    for (size_t i = 0; i < sizeof(branch_sql) / sizeof(branch_sql[0]); i++) {
        char body[256], what[256];
        snprintf(body, sizeof(body), "{\"sql\":\"%s\"}", branch_sql[i].sql);
        int ok = http_req(port, "POST", "/v1/dbs/default/execute", branch_sql[i].tok, body, &r) == 0;
        snprintf(what, sizeof(what), "%s: %s gives %d (it was %d %.80s)", branch_sql[i].tok, branch_sql[i].sql,
                 branch_sql[i].status, r.status, r.body ? r.body : "");
        CHECK(ok && r.status == branch_sql[i].status, what);
        http_resp_free(&r);
    }

    /* Path traversal & unknown DB */
    CHECK(http_req(port, "POST", "/v1/dbs/..%2fetc/execute", "tok-admin-333",
                   "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 400,
          "path traversal rejected with 400");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/otherdb/execute", "tok-admin-333",
                   "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 404,
          "unknown DB in single-DB mode returns 404");
    http_resp_free(&r);

    /* HTTP request smuggling (CL + TE) rejected with 400 */
    int sfd = connect_tcp(port);
    CHECK(sfd >= 0, "connect raw socket for smuggling test");
    const char *smuggle =
        "POST /v1/dbs/default/execute HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    CHECK(write_all(sfd, smuggle, strlen(smuggle)), "send smuggle req");
    CHECK(read_http_response(sfd, &r) == 0 && r.status == 400, "CL+TE smuggling returns 400");
    http_resp_free(&r);
    close(sfd);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 2: Tagged Values, Named/Positional Args, Chunked Body & Keep-Alive
 * ========================================================================= */

static void test_tagged_values_chunked_keepalive(void) {
    printf("--- [2/11] Tagged values (i64/blob/text/float/null), named args, chunked & keep-alive ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    /* Keep-alive connection across multiple requests */
    int fd = connect_tcp(port);
    CHECK(fd >= 0, "connect keep-alive TCP socket");
    HttpResp r;

    CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL,
                      "{\"sql\":\"CREATE TABLE vals(id INTEGER PRIMARY KEY, bi INTEGER, fl REAL, tx TEXT, bl BLOB, nu TEXT)\"}",
                      true, &r) == 0 && r.status == 200, "create vals table");
    http_resp_free(&r);

    /* Positional args: INT64_MAX, INT64_MIN, >2^53, float, escaped UTF-8 text, binary NUL blob, null */
    const char *ins1 =
        "{\"sql\":\"INSERT INTO vals VALUES (?1, ?2, ?3, ?4, ?5, ?6)\","
        "\"args\":["
        "{\"type\":\"integer\",\"value\":\"9007199254740993\"},"
        "{\"type\":\"integer\",\"value\":\"-9223372036854775808\"},"
        "{\"type\":\"float\",\"value\":3.25},"
        "{\"type\":\"text\",\"value\":\"line1\\n\\\"quoted\\\"\"},"
        "{\"type\":\"blob\",\"base64\":\"AAEC/wA=\"},"
        "{\"type\":\"null\"}"
        "]}";
    CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, ins1, true, &r) == 0
          && r.status == 200, "insert tagged positional values over keep-alive");
    http_resp_free(&r);

    /* Named args query */
    const char *sel =
        "{\"sql\":\"SELECT id, bi, fl, tx, bl, nu FROM vals WHERE id = :id\","
        "\"named_args\":[{\"name\":\":id\",\"value\":{\"type\":\"integer\",\"value\":\"9007199254740993\"}}]}";
    CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, sel, true, &r) == 0
          && r.status == 200 && r.body != NULL, "select with named arg over keep-alive");
    if (r.body) {
        CHECK(strstr(r.body, "\"9007199254740993\"") != NULL, "exact 2^53+1 integer preserved");
        CHECK(strstr(r.body, "\"-9223372036854775808\"") != NULL, "exact INT64_MIN preserved");
        CHECK(strstr(r.body, "3.25") != NULL, "float preserved");
        CHECK(strstr(r.body, "\"line1\\n\\\"quoted\\\"\"") != NULL, "escaped text preserved");
        CHECK(strstr(r.body, "\"base64\":\"AAEC/wA=\"") != NULL, "binary NUL blob preserved");
        CHECK(strstr(r.body, "{\"type\":\"null\"}") != NULL, "null preserved");
    }
    http_resp_free(&r);

    /* Chunked Transfer-Encoding request on the SAME keep-alive socket! */
    const char *chunked_body = "{\"sql\":\"SELECT 42 AS answer\"}";
    char chunked_req[512];
    snprintf(chunked_req, sizeof(chunked_req),
             "POST /v1/dbs/default/execute HTTP/1.1\r\n"
             "Host: 127.0.0.1\r\n"
             "Transfer-Encoding: chunked\r\n"
             "Connection: close\r\n\r\n"
             "%zx\r\n%s\r\n0\r\n\r\n",
             strlen(chunked_body), chunked_body);
    CHECK(write_all(fd, chunked_req, strlen(chunked_req)), "send chunked HTTP request");
    CHECK(read_http_response(fd, &r) == 0 && r.status == 200
          && strstr(r.body, "\"42\"") != NULL, "chunked request decoded and executed");
    http_resp_free(&r);
    close(fd);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* The cells of the only row of an answer, as the daemon wrote them. */
static bool only_row(const HttpResp *r, char *out, size_t cap) {
    const char *p = r->body ? strstr(r->body, "\"rows\":[[") : NULL;
    const char *end = p ? strstr(p, "]],\"affected_row_count\"") : NULL;
    if (!end) return false;
    p += strlen("\"rows\":[[");
    if ((size_t)(end - p) >= cap) return false;
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = '\0';
    return true;
}

/* xorshift64: any bit pattern, so also subnormals, infinities and NaNs. */
static uint64_t next_random(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

/* Every REAL and TEXT arrives as exactly the value SQL has, and so does an argument. */
static void test_exact_values_over_http(void) {
    printf("--- [2/11] Exact REAL and TEXT values: 17 digits, -0.0, infinities, text that is not UTF-8 ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 1;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    int fd = connect_tcp(daemon_http_server_bound_port(srv));
    CHECK(fd >= 0, "connect for exact values");
    HttpResp r;
    char body[1024], row[1024], want[1024], msg[256];

    /* An expression, its cell, and SQL that is 1 only for that exact value as ?1. */
    static const struct { const char *sql, *cell, *same; } EXACT[] = {
        { "0.1+0.2", "{\"type\":\"float\",\"value\":0.30000000000000004}", "?1 = 0.1+0.2 AND ?1 <> 0.3" },
        { "1.0/3", "{\"type\":\"float\",\"value\":0.3333333333333333}", "?1 = 1.0/3" },
        { "1.7976931348623157e308", "{\"type\":\"float\",\"value\":1.7976931348623157e+308}",
          "?1 = 1.7976931348623157e308 AND ?1 < 9e999" },
        { "5e-324", "{\"type\":\"float\",\"value\":4.94065645841247e-324}", "?1 = 5e-324 AND ?1 > 0" },
        { "-0.0", "{\"type\":\"float\",\"value\":-0.0}", "?1 = 0.0" },
        { "0.0", "{\"type\":\"float\",\"value\":0.0}", "?1 = 0.0" },
        { "3.25", "{\"type\":\"float\",\"value\":3.25}", "?1 = 3.25" },
        { "1e20", "{\"type\":\"float\",\"value\":1.0e+20}", "?1 = 1e20" },
        { "9e999", "{\"type\":\"float\",\"value\":\"Infinity\"}", "?1 = 9e999" },
        { "-9e999", "{\"type\":\"float\",\"value\":\"-Infinity\"}", "?1 = -9e999" },
        { "CAST(x'ff' AS TEXT)", "{\"type\":\"text\",\"base64\":\"/w==\"}", "?1 = CAST(x'ff' AS TEXT) AND hex(?1) = 'FF'" },
        { "char(0xD800)", "{\"type\":\"text\",\"base64\":\"7aCA\"}", "?1 = char(0xD800) AND hex(?1) = 'EDA080'" },
        { "CAST(x'61c3' AS TEXT)", "{\"type\":\"text\",\"base64\":\"YcM=\"}", "hex(?1) = '61C3'" },
        { "CAST(x'c3a900' AS TEXT)", "{\"type\":\"text\",\"value\":\"\xc3\xa9\\u0000\"}", "hex(?1) = 'C3A900'" },
    };
    for (size_t i = 0; i < sizeof(EXACT) / sizeof(EXACT[0]); i++) {
        const char *type = strstr(EXACT[i].cell, "float") ? "real" : "text";
        snprintf(body, sizeof(body), "{\"sql\":\"SELECT %s\"}", EXACT[i].sql);
        snprintf(msg, sizeof(msg), "%s arrives exactly", EXACT[i].sql);
        CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, body, true, &r) == 0 && r.status == 200
              && only_row(&r, row, sizeof(row)) && !strcmp(row, EXACT[i].cell), msg);
        http_resp_free(&r);

        snprintf(body, sizeof(body), "{\"sql\":\"SELECT ?1, typeof(?1), %s\",\"args\":[%s]}", EXACT[i].same, EXACT[i].cell);
        snprintf(want, sizeof(want), "%s,{\"type\":\"text\",\"value\":\"%s\"},{\"type\":\"integer\",\"value\":\"1\"}",
                 EXACT[i].cell, type);
        snprintf(msg, sizeof(msg), "%s is the same value as an argument", EXACT[i].sql);
        CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, body, true, &r) == 0 && r.status == 200
              && only_row(&r, row, sizeof(row)) && !strcmp(row, want), msg);
        http_resp_free(&r);
    }

    /* A name, a message and a JSON value hold U+FFFD instead of a bad byte. */
    static const struct { const char *sql, *has; } REPLACED[] = {
        { "SELECT 1 AS \\\"a\xff\\\"", "{\"name\":\"a\xef\xbf\xbd\"" },
        { "SELECT nope\xff", "no such column: nope\xef\xbf\xbd\"" },
        { "SELECT json(CAST(x'5b22ff225d' AS TEXT))", "{\"type\":\"json\",\"value\":[\"\xef\xbf\xbd\"]}" },
        { "SELECT ARRAY[CAST(x'ff' AS TEXT)]", "{\"type\":\"array\",\"value\":[\"\xef\xbf\xbd\"]}" },
    };
    for (size_t i = 0; i < sizeof(REPLACED) / sizeof(REPLACED[0]); i++) {
        snprintf(body, sizeof(body), "{\"sql\":\"%s\"}", REPLACED[i].sql);
        snprintf(msg, sizeof(msg), "no invalid UTF-8 in the answer to %s", REPLACED[i].sql);
        CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, body, true, &r) == 0
              && r.body && strstr(r.body, REPLACED[i].has) && !strchr(r.body, '\xff'), msg);
        http_resp_free(&r);
    }

    static const char *const REFUSED[] = {
        "{\"type\":\"float\",\"value\":\"NaN\"}", "{\"type\":\"float\",\"value\":\"0.5\"}",
        "{\"type\":\"text\"}", "{\"type\":\"text\",\"base64\":\"*\"}",
    };
    for (size_t i = 0; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        snprintf(body, sizeof(body), "{\"sql\":\"SELECT ?1\",\"args\":[%s]}", REFUSED[i]);
        snprintf(msg, sizeof(msg), "%s is refused", REFUSED[i]);
        CHECK(http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, body, true, &r) == 0 && r.status == 400, msg);
        http_resp_free(&r);
    }

    /* 20,000 random doubles, as arguments and back. Bit for bit, in the digits libc reads. */
    enum { TURNS = 100, PER_TURN = 200 };
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    int changed = 0, unread = 0;
    for (int t = 0; t < TURNS; t++) {
        double sent[PER_TURN];
        char *req = malloc(PER_TURN * 80 + 64), *p = req;
        p += sprintf(p, "{\"sql\":\"SELECT ?1");
        for (int i = 2; i <= PER_TURN; i++) p += sprintf(p, ",?%d", i);
        p += sprintf(p, "\",\"args\":[");
        for (int i = 0; i < PER_TURN; i++) {
            uint64_t bits;
            do {
                bits = next_random(&rng);
                /* Half of them near 1, where people's numbers are. */
                if (i % 2) bits = (bits & 0x800fffffffffffffULL) | ((1003 + (bits >> 52) % 41) << 52);
                memcpy(&sent[i], &bits, 8);
            } while (sent[i] - sent[i] != 0.0);
            p += sprintf(p, "%s{\"type\":\"float\",\"value\":%.17g}", i ? "," : "", sent[i]);
        }
        sprintf(p, "]}");
        bool ok = http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL, req, true, &r) == 0 && r.status == 200;
        const char *q = ok ? strstr(r.body, "\"rows\":[[") : NULL;
        for (int i = 0; i < PER_TURN; i++) {
            static const char FLOAT[] = "{\"type\":\"float\",\"value\":";
            q = q ? strstr(q, FLOAT) : NULL;
            if (!q) { unread++; continue; }
            q += sizeof(FLOAT) - 1;
            char *end = NULL;
            double got = strtod(q, &end);
            if (memcmp(&got, &sent[i], 8) || *end != '}') {
                if (!changed++) fprintf(stderr, "  sent %.17g, got %.*s\n", sent[i], (int)strcspn(q, "}"), q);
            }
        }
        http_resp_free(&r);
        free(req);
    }
    CHECK(unread == 0, "every random double is in the answer");
    CHECK(changed == 0, "random doubles keep all their bits");

    close(fd);
    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 3: Interactive HTTP Transactions, Piggybacking & Cross-Worker Batons
 * ========================================================================= */

static void test_interactive_http_batons(void) {
    printf("--- [3/11] Interactive HTTP txns, piggybacking, rotating batons & cross-worker routing ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    snprintf(cfg.base_url, sizeof(cfg.base_url), "http://node-1.internal");
    cfg.num_workers = 4; /* Exercise cross-worker baton routing! */
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"CREATE TABLE items(id INTEGER PRIMARY KEY, v TEXT)\"}", &r) == 0
          && r.status == 200, "create items table");
    http_resp_free(&r);

    /* Turn 1: Piggyback BEGIN + INSERT in one HTTP call -> gets baton1 */
    const char *turn1 =
        "{\"requests\":["
        "{\"type\":\"begin\",\"mode\":\"read_write\"},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO items VALUES (1, 'a')\"}}"
        "]}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/pipeline", NULL, turn1, &r) == 0
          && r.status == 200, "turn 1 begin+insert ok");
    char b1[128] = {0};
    CHECK(extract_json_str_field(r.body, "baton", b1, sizeof(b1)) && strlen(b1) == 59,
          "turn 1 returned 59-char signed baton");
    CHECK(strstr(r.body, "\"tx_state\":\"write\"") != NULL, "tx_state is write");
    CHECK(strstr(r.body, "\"base_url\":\"http://node-1.internal\"") != NULL, "base_url hint present");
    http_resp_free(&r);

    /* Verify uncommitted write is NOT visible to outside readers */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT count(*) FROM items\"}", &r) == 0
          && r.status == 200, "outside count select ok");
    int64_t cnt = -1;
    CHECK(extract_first_tagged_i64(r.body, &cnt) && cnt == 0, "uncommitted row isolated from other readers");
    http_resp_free(&r);

    /* Turns 2..5: Open NEW TCP sockets each time to hit different workers -> routes to owner! */
    char cur_baton[128];
    snprintf(cur_baton, sizeof(cur_baton), "%s", b1);
    for (int step = 2; step <= 5; step++) {
        char req_body[512];
        snprintf(req_body, sizeof(req_body),
                 "{\"baton\":\"%s\",\"requests\":["
                 "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO items VALUES (%d, 'x')\"}},"
                 "{\"type\":\"execute\",\"stmt\":{\"sql\":\"SELECT count(*) FROM items\"}}"
                 "]}",
                 cur_baton, step);
        CHECK(http_req(port, "POST", "/v1/dbs/default/pipeline", NULL, req_body, &r) == 0
              && r.status == 200, "cross-worker interactive turn ok");
        CHECK(extract_first_tagged_i64(r.body, &cnt) && cnt == step,
              "interactive txn sees own uncommitted writes");
        char next_baton[128] = {0};
        CHECK(extract_json_str_field(r.body, "baton", next_baton, sizeof(next_baton))
              && strcmp(next_baton, cur_baton) != 0, "baton rotated on each turn");
        snprintf(cur_baton, sizeof(cur_baton), "%s", next_baton);
        http_resp_free(&r);
    }

    /* Replaying stale baton b1 must fail with 409 STALE_BATON */
    char stale_req[256];
    snprintf(stale_req, sizeof(stale_req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\"}", b1);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, stale_req, &r) == 0
          && r.status == 409 && strstr(r.body, "STALE_BATON") != NULL,
          "replaying stale baton returns 409 STALE_BATON");
    http_resp_free(&r);

    /* Tampered baton must fail with 400 INVALID_BATON */
    char bad_baton[128];
    snprintf(bad_baton, sizeof(bad_baton), "%s", cur_baton);
    bad_baton[5] = (bad_baton[5] == 'A') ? 'B' : 'A';
    snprintf(stale_req, sizeof(stale_req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\"}", bad_baton);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, stale_req, &r) == 0
          && r.status == 400 && strstr(r.body, "INVALID_BATON") != NULL,
          "tampered baton returns 400 INVALID_BATON");
    http_resp_free(&r);

    /* Final turn: piggyback INSERT + COMMIT via /execute shorthand -> baton becomes null */
    char fin_req[512];
    snprintf(fin_req, sizeof(fin_req),
             "{\"baton\":\"%s\",\"sql\":\"INSERT INTO items VALUES (6, 'last')\",\"commit\":true}",
             cur_baton);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, fin_req, &r) == 0
          && r.status == 200 && strstr(r.body, "\"baton\":null") != NULL,
          "piggybacked execute+commit closes session cleanly");
    http_resp_free(&r);

    /* Reusing committed baton returns 410 SESSION_EXPIRED */
    snprintf(stale_req, sizeof(stale_req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\"}", cur_baton);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, stale_req, &r) == 0
          && r.status == 410 && strstr(r.body, "SESSION_EXPIRED") != NULL,
          "using baton after commit returns 410 SESSION_EXPIRED");
    http_resp_free(&r);

    /* Outside reader now sees all 6 committed rows */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT count(*) FROM items\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &cnt) && cnt == 6,
          "all 6 interactive rows visible after commit");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* A baton from before a restart must not open the transaction of another client, even if the secret is the same. */
static void test_baton_after_restart(void) {
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    memset(cfg.baton_secret, 7, sizeof(cfg.baton_secret));
    cfg.baton_secret_len = sizeof(cfg.baton_secret);
    cfg.num_workers = 1;
    cfg.quiet = true;

    char old[128] = {0}, now[128] = {0}, req[256];
    for (int start = 0; start < 2; start++) {
        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);
        HttpResp r;
        CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, "{\"sql\":\"SELECT 1\",\"begin\":true}", &r) == 0
              && r.status == 200 && extract_json_str_field(r.body, "baton", start ? now : old, sizeof(now)),
              "begin before and after a restart");
        http_resp_free(&r);
        if (start) {
            CHECK(strcmp(old, now) != 0, "a restarted daemon gives out other batons");
            snprintf(req, sizeof(req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\",\"commit\":true}", old);
            CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, req, &r) == 0
                  && r.status == 410 && strstr(r.body, "SESSION_EXPIRED") != NULL,
                  "a baton from before the restart returns 410 SESSION_EXPIRED");
            http_resp_free(&r);
        }
        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }
}

/* Two connections, one for each worker, that have sent equally many requests. The first then uses
 * the session of the second, so both requests run on one worker at the same time. */
static void test_two_requests_on_one_worker(void) {
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    cfg.max_rows_per_stmt = 100000;
    cfg.quiet = true;
    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    struct timeval patience = { .tv_sec = 10 };
    int fd[2];
    char baton[128] = {0}, body[2][512];
    HttpResp r;
    for (int i = 0; i < 2; i++) {
        fd[i] = connect_tcp(port);
        setsockopt(fd[i], SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
        CHECK(http_req_fd(fd[i], "POST", "/v1/dbs/default/execute", NULL, "{\"sql\":\"SELECT 1\",\"begin\":true}", true, &r) == 0
              && extract_json_str_field(r.body, "baton", baton, sizeof(baton)), "a session on each worker");
        http_resp_free(&r);
    }
#define ROWS "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 20000) SELECT x FROM c"
    snprintf(body[0], sizeof(body[0]), "{\"baton\":\"%s\",\"sql\":\"" ROWS "\"}", baton);
    snprintf(body[1], sizeof(body[1]), "{\"sql\":\"" ROWS "\"}");
#undef ROWS
    for (int i = 0; i < 2; i++) {
        char hdr[256];
        int n = snprintf(hdr, sizeof(hdr), "POST /v1/dbs/default/execute HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n\r\n",
                         strlen(body[i]));
        CHECK(write_all(fd[i], hdr, (size_t)n) && write_all(fd[i], body[i], strlen(body[i])), "send");
        usleep(2000);
    }
    for (int i = 0; i < 2; i++) {
        CHECK(read_http_response(fd[i], &r) == 0 && r.status == 200 && strstr(r.body, "\"20000\"") != NULL,
              i ? "the worker's own request is answered" : "a request that came through another worker is answered");
        http_resp_free(&r);
        close(fd[i]);
    }
    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 4: Concurrent Interactive SSI Conflict (409 CONFLICT) & Retry
 * ========================================================================= */

static void test_interactive_ssi_conflict(void) {
    printf("--- [4/11] Concurrent interactive SSI conflict (409 CONFLICT) & clean retry ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 4;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INTEGER); INSERT INTO acct VALUES(1, 100)\"}",
                   &r) == 0 && r.status == 200, "seed acct");
    http_resp_free(&r);

    /* Open two concurrent interactive transactions reading id=1 */
    char ba[128] = {0}, bb[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"SELECT bal FROM acct WHERE id=1\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", ba, sizeof(ba)),
          "tx A begin + read");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"SELECT bal FROM acct WHERE id=1\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", bb, sizeof(bb)),
          "tx B begin + read");
    http_resp_free(&r);

    /* Tx A updates + commits -> 200 */
    char req[512];
    snprintf(req, sizeof(req),
             "{\"baton\":\"%s\",\"sql\":\"UPDATE acct SET bal = bal + 10 WHERE id=1\",\"commit\":true}", ba);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, req, &r) == 0
          && r.status == 200, "tx A commits +10");
    http_resp_free(&r);

    /* Tx B updates same row + commits -> 409 CONFLICT (517) */
    snprintf(req, sizeof(req),
             "{\"baton\":\"%s\",\"sql\":\"UPDATE acct SET bal = bal + 20 WHERE id=1\",\"commit\":true}", bb);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, req, &r) == 0
          && r.status == 409
          && strstr(r.body, "\"CONFLICT\"") != NULL
          && strstr(r.body, "517") != NULL
          && strstr(r.body, "\"baton\":null") != NULL,
          "tx B aborts with 409 CONFLICT (SQLITE_BUSY_SNAPSHOT=517) and closes session");
    http_resp_free(&r);

    /* Tx B retries cleanly on fresh snapshot -> 200, final bal = 130 */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"UPDATE acct SET bal = bal + 20 WHERE id=1\",\"commit\":true}",
                   &r) == 0 && r.status == 200, "tx B retry commits +20");
    http_resp_free(&r);

    int64_t bal = 0;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT bal FROM acct WHERE id=1\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &bal) && bal == 130,
          "final balance is strictly 130");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 5: MVCC Guardrails (Idle-Txn Expiry, Max Rows & Statement Timeout)
 * ========================================================================= */

static void test_mvcc_guardrails(void) {
    printf("--- [5/11] MVCC guardrails: idle-tx expiry, max_rows limit & stmt timeout ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    cfg.idle_tx_ms = 250;
    cfg.max_rows_per_stmt = 10;
    cfg.stmt_timeout_ms = 80;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    /* 1. Idle transaction reaping */
    char b[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"begin\":\"read_only\",\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", b, sizeof(b)),
          "opened RO interactive session");
    http_resp_free(&r);

    usleep(600 * 1000); /* wait > idle_tx_ms + housekeep interval */
    char req[256];
    snprintf(req, sizeof(req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\"}", b);
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, req, &r) == 0
          && r.status == 410 && strstr(r.body, "SESSION_EXPIRED") != NULL,
          "idle session auto-reaped -> 410 SESSION_EXPIRED");
    http_resp_free(&r);

    CHECK(daemon_core_metric_get(core, DAEMON_METRIC_SESSIONS_EXPIRED) >= 1, "sessions_expired metric incremented");
    CHECK(daemon_core_metric_get(core, DAEMON_METRIC_SESSIONS_ACTIVE) == 0, "sessions_active back to 0");

    /* 2. Row limit guardrail */
    const char *many_rows =
        "{\"sql\":\"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 50) SELECT x FROM c\"}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, many_rows, &r) == 0
          && r.status == 422 && strstr(r.body, "LIMIT_EXCEEDED") != NULL,
          "exceeding max_rows_per_stmt returns 422 LIMIT_EXCEEDED");
    http_resp_free(&r);

    /* 3. Strict statement timeout guardrail (hard watchdog interrupt -> 504 TIMEOUT) */
    const char *slow_sql =
        "{\"sql\":\"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 50000000) SELECT sum(x) FROM c\"}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, slow_sql, &r) == 0
          && r.status == 504 && r.body != NULL && strstr(r.body, "TIMEOUT") != NULL,
          "runaway recursive CTE strictly interrupted with 504 TIMEOUT");
    CHECK(daemon_core_metric_get(core, DAEMON_METRIC_TIMEOUTS_TOTAL) >= 1, "timeouts_total metric incremented");
    http_resp_free(&r);

    /* Server stays completely responsive afterwards */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT 7\"}", &r) == 0 && r.status == 200,
          "server healthy after timeout & limit rejections");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 6: Multi-DB --data-dir, Unix Socket & Restart Durability
 * ========================================================================= */

static void test_multidb_datadir_unix_restart(void) {
    printf("--- [6/11] Multi-DB --data-dir, Unix socket & graceful restart durability ---\n");
    char dir[128], sock[128];
    snprintf(dir, sizeof(dir), "/tmp/mvccd_test_dir_%d", (int)getpid());
    snprintf(sock, sizeof(sock), "/tmp/mvccd_test_sock_%d.sock", (int)getpid());
    mkdir(dir, 0755);

    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
    snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", dir);
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    snprintf(cfg.unix_path, sizeof(cfg.unix_path), "%s", sock);
    snprintf(cfg.ro_token, sizeof(cfg.ro_token), "ro");
    snprintf(cfg.auth_token, sizeof(cfg.auth_token), "rw");
    cfg.num_workers = 2;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "multi-DB + unix server created");
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    /* RO token on nonexistent DB returns 404 without creating file */
    CHECK(http_req(port, "POST", "/v1/dbs/ghost/execute", "ro", "{\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 404, "RO access to nonexistent DB returns 404");
    http_resp_free(&r);

    /* Create alpha over TCP, beta over Unix socket */
    CHECK(http_req(port, "POST", "/v1/dbs/alpha/execute", "rw",
                   "{\"sql\":\"CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER); INSERT INTO kv VALUES('a', 111)\"}",
                   &r) == 0 && r.status == 200, "write alpha over TCP");
    http_resp_free(&r);
    CHECK(http_req_unix(sock, "POST", "/v1/dbs/beta/execute", "rw",
                        "{\"sql\":\"CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER); INSERT INTO kv VALUES('b', 222)\"}",
                        &r) == 0 && r.status == 200, "write beta over Unix socket");
    http_resp_free(&r);

    /* List DBs sees both alpha & beta, not ghost */
    CHECK(http_req(port, "GET", "/v1/dbs", "ro", NULL, &r) == 0 && r.status == 200
          && strstr(r.body, "\"alpha\"") != NULL
          && strstr(r.body, "\"beta\"") != NULL
          && strstr(r.body, "\"ghost\"") == NULL,
          "GET /v1/dbs lists alpha and beta");
    http_resp_free(&r);

    /* Local-file DB cleanly rejects branch queries */
    CHECK(http_req(port, "POST", "/v1/dbs/alpha/execute?branch=feat", "rw",
                   "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 400,
          "branching on local-disk DB returns 400");
    http_resp_free(&r);

    /* Graceful shutdown & restart against same data-dir */
    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);

    core = daemon_core_create(&cfg);
    srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    port = daemon_http_server_bound_port(srv);

    int64_t va = 0, vb = 0;
    CHECK(http_req(port, "POST", "/v1/dbs/alpha/execute", "ro",
                   "{\"sql\":\"SELECT v FROM kv WHERE k='a'\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &va) && va == 111,
          "alpha persisted across restart");
    http_resp_free(&r);
    CHECK(http_req_unix(sock, "POST", "/v1/dbs/beta/execute", "ro",
                        "{\"sql\":\"SELECT v FROM kv WHERE k='b'\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &vb) && vb == 222,
          "beta persisted across restart");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);

    /* Clean up temp files */
    char fpath[256];
    const char *names[] = { "alpha.db", "alpha.db-shm", "beta.db", "beta.db-shm" };
    for (size_t i = 0; i < 4; i++) {
        snprintf(fpath, sizeof(fpath), "%s/%s", dir, names[i]);
        unlink(fpath);
    }
    unlink(sock);
    rmdir(dir);
}

/* =========================================================================
 * Test 7: Multi-DB Object Storage (--s3 mem://) + Branching, Snapshots, Diff & Sweep
 * ========================================================================= */

static void test_s3_branching_snapshots_diff_sweep(void) {
    printf("--- [7/11] Multi-DB --s3 mem:// (async fiber latency) + branching, snapshots, diff & sweep ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
    snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri),
             "mem://daemon_branch_bkt_%d/prod?latency_us=1000", (int)getpid());
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 4;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "S3 multi-DB daemon created");
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    /* Seed two independent S3 databases: shop and analytics */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute", NULL,
                   "{\"sql\":\"CREATE TABLE orders(id INTEGER PRIMARY KEY, amt INTEGER); "
                   "INSERT INTO orders VALUES (1, 100), (2, 200)\"}", &r) == 0
          && r.status == 200, "seed S3 shop/main");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/analytics/execute", NULL,
                   "{\"sql\":\"CREATE TABLE hits(id INTEGER PRIMARY KEY, n INTEGER); "
                   "INSERT INTO hits VALUES (1, 99)\"}", &r) == 0
          && r.status == 200, "seed S3 analytics/main");
    http_resp_free(&r);

    /* Create immutable snapshot v1 on shop */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/snapshots", NULL,
                   "{\"name\":\"v1\",\"from\":\"main\"}", &r) == 0 && r.status == 201,
          "create snapshot v1");
    http_resp_free(&r);

    /* Create branch feat from main */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/branches", NULL,
                   "{\"name\":\"feat\",\"from\":\"main\"}", &r) == 0 && r.status == 201,
          "create branch feat");
    http_resp_free(&r);

    /* Run an interactive baton transaction against branch feat! */
    char bf[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute?branch=feat", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"INSERT INTO orders VALUES (3, 300)\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", bf, sizeof(bf)),
          "interactive begin+insert on branch feat");
    http_resp_free(&r);

    /* Trying to reuse feat's baton against main must fail with 400 BATON_MISMATCH! */
    char req[512];
    snprintf(req, sizeof(req), "{\"baton\":\"%s\",\"sql\":\"SELECT 1\"}", bf);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute", NULL, req, &r) == 0
          && r.status == 400 && strstr(r.body, "BATON_MISMATCH") != NULL,
          "branch baton rejected against main (400 BATON_MISMATCH)");
    http_resp_free(&r);

    /* Commit on feat */
    snprintf(req, sizeof(req),
             "{\"baton\":\"%s\",\"sql\":\"UPDATE orders SET amt = 250 WHERE id = 2\",\"commit\":true}", bf);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute?branch=feat", NULL, req, &r) == 0
          && r.status == 200, "commit interactive txn on feat");
    http_resp_free(&r);

    /* Verify main still sums to 300, feat sums to 650, snapshot v1 sums to 300 */
    int64_t s_main = 0, s_feat = 0, s_snap = 0;
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute", NULL,
                   "{\"sql\":\"SELECT sum(amt) FROM orders\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &s_main) && s_main == 300,
          "shop/main unaffected (sum=300)");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute?branch=feat", NULL,
                   "{\"sql\":\"SELECT sum(amt) FROM orders\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &s_feat) && s_feat == 650,
          "shop/feat has updated sum=650");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute?snapshot=v1", NULL,
                   "{\"sql\":\"SELECT sum(amt) FROM orders\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &s_snap) && s_snap == 300,
          "shop@snapshot:v1 reads sum=300");
    http_resp_free(&r);

    /* Writing to immutable snapshot must fail with 403 READONLY */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute?snapshot=v1", NULL,
                   "{\"sql\":\"INSERT INTO orders VALUES (9, 999)\"}", &r) == 0
          && r.status == 403, "writes to immutable snapshot denied (403)");
    http_resp_free(&r);

    /* List branches & snapshots */
    CHECK(http_req(port, "GET", "/v1/dbs/shop/branches", NULL, NULL, &r) == 0
          && r.status == 200 && strstr(r.body, "\"main\"") != NULL && strstr(r.body, "\"feat\"") != NULL,
          "GET /branches lists main and feat");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/v1/dbs/shop/snapshots", NULL, NULL, &r) == 0
          && r.status == 200 && strstr(r.body, "\"v1\"") != NULL,
          "GET /snapshots lists v1");
    http_resp_free(&r);

    /* Structural diff from main -> feat */
    CHECK(http_req(port, "GET", "/v1/dbs/shop/diff?from=main&to=feat", NULL, NULL, &r) == 0
          && r.status == 200
          && strstr(r.body, "\"row_insert\"") != NULL
          && strstr(r.body, "\"row_update\"") != NULL
          && strstr(r.body, "\"subtrees_pruned\"") != NULL,
          "GET /diff main->feat shows insert, update & stats");
    http_resp_free(&r);

    /* Fast-forward promote feat -> main */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/branches/feat/promote", NULL,
                   "{\"target\":\"main\"}", &r) == 0 && r.status == 200,
          "fast-forward promote feat -> main");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute", NULL,
                   "{\"sql\":\"SELECT sum(amt) FROM orders\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &s_main) && s_main == 650,
          "shop/main now sees promoted sum=650");
    http_resp_free(&r);

    /* Reset main back to immutable snapshot v1 */
    CHECK(http_req(port, "POST", "/v1/dbs/shop/branches/main/reset", NULL,
                   "{\"from_snapshot\":\"v1\"}", &r) == 0 && r.status == 200,
          "reset main -> snapshot v1");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/execute", NULL,
                   "{\"sql\":\"SELECT sum(amt) FROM orders\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &s_main) && s_main == 300,
          "shop/main restored to v1 (sum=300)");
    http_resp_free(&r);

    /* Delete branch feat and run two-phase GC sweep */
    CHECK(http_req(port, "DELETE", "/v1/dbs/shop/branches/feat", NULL, NULL, &r) == 0
          && r.status == 200, "delete branch feat");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/shop/sweep", NULL, "{\"grace_ms\":0}", &r) == 0
          && r.status == 200 && strstr(r.body, "\"branches_scanned\"") != NULL,
          "POST /sweep returns sweep stats");
    http_resp_free(&r);

    /* Verify independent second DB analytics untouched */
    int64_t hits = 0;
    CHECK(http_req(port, "POST", "/v1/dbs/analytics/execute", NULL,
                   "{\"sql\":\"SELECT n FROM hits WHERE id=1\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &hits) && hits == 99,
          "independent S3 DB analytics untouched");
    http_resp_free(&r);

    /* Verify /stats includes object_stats */
    CHECK(http_req(port, "GET", "/v1/dbs/shop/stats", NULL, NULL, &r) == 0
          && r.status == 200 && strstr(r.body, "\"object_stats\"") != NULL,
          "S3 DB /stats reports object_stats");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 8: 8-Thread Concurrent Interactive HTTP Ledger Conservation Stress
 * ========================================================================= */

typedef struct StressCtx {
    uint16_t       port;
    int            tid;
    _Atomic int   *stop;
    _Atomic int   *commits;
    _Atomic int   *conflicts;
    _Atomic int   *audits;
    _Atomic int   *invariant_fails;
} StressCtx;

static void *stress_writer(void *arg) {
    StressCtx *ctx = (StressCtx *)arg;
    uint32_t rng = 0x9e3779b9u ^ (uint32_t)(ctx->tid * 7919);

    for (int iter = 0; iter < 40; iter++) {
        rng = rng * 1664525u + 1013904223u;
        int a = (int)(rng % 4) + 1;
        int b = ((a) % 4) + 1;

        for (int attempt = 0; attempt < 16; attempt++) {
            HttpResp r;
            /* Turn 1: begin + read both accounts */
            char req1[512];
            snprintf(req1, sizeof(req1),
                     "{\"requests\":["
                     "{\"type\":\"begin\",\"mode\":\"read_write\"},"
                     "{\"type\":\"execute\",\"stmt\":{\"sql\":\"SELECT bal FROM ledger WHERE id IN (%d, %d)\"}}"
                     "]}", a, b);
            if (http_req(ctx->port, "POST", "/v1/dbs/default/pipeline", NULL, req1, &r) != 0) {
                http_resp_free(&r);
                break;
            }
            char baton[128] = {0};
            bool ok1 = (r.status == 200 && extract_json_str_field(r.body, "baton", baton, sizeof(baton)));
            http_resp_free(&r);
            if (!ok1) break;

            /* Turn 2 (on a brand new TCP socket -> cross-worker baton!): transfer 1 + commit */
            char req2[512];
            snprintf(req2, sizeof(req2),
                     "{\"baton\":\"%s\",\"requests\":["
                     "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE ledger SET bal = bal - 1 WHERE id = %d\"}},"
                     "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE ledger SET bal = bal + 1 WHERE id = %d\"}},"
                     "{\"type\":\"commit\"}"
                     "]}", baton, a, b);
            if (http_req(ctx->port, "POST", "/v1/dbs/default/pipeline", NULL, req2, &r) != 0) {
                http_resp_free(&r);
                break;
            }
            int st = r.status;
            http_resp_free(&r);
            if (st == 200) {
                atomic_fetch_add(ctx->commits, 1);
                break;
            } else if (st == 409) {
                atomic_fetch_add(ctx->conflicts, 1);
                continue; /* Expected SSI conflict -> retry cleanly! */
            } else {
                atomic_fetch_add(ctx->invariant_fails, 1);
                break;
            }
        }
    }
    return NULL;
}

static void *stress_reader(void *arg) {
    StressCtx *ctx = (StressCtx *)arg;
    int fd = connect_tcp(ctx->port);
    if (fd < 0) return NULL;
    while (atomic_load(ctx->stop) == 0) {
        HttpResp r;
        if (http_req_fd(fd, "POST", "/v1/dbs/default/execute", NULL,
                        "{\"sql\":\"SELECT sum(bal) FROM ledger\"}", true, &r) != 0) {
            http_resp_free(&r);
            close(fd);
            fd = connect_tcp(ctx->port);
            if (fd < 0) break;
            continue;
        }
        int64_t sum = -1;
        if (r.status != 200 || !extract_first_tagged_i64(r.body, &sum) || sum != 4000) {
            atomic_fetch_add(ctx->invariant_fails, 1);
        }
        atomic_fetch_add(ctx->audits, 1);
        http_resp_free(&r);
    }
    if (fd >= 0) close(fd);
    return NULL;
}

static void test_concurrent_http_stress(void) {
    printf("--- [8/11] 8-thread concurrent interactive HTTP stress & strict MVCC conservation ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 4;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"CREATE TABLE ledger(id INTEGER PRIMARY KEY, bal INTEGER); "
                   "INSERT INTO ledger VALUES (1,1000),(2,1000),(3,1000),(4,1000)\"}", &r) == 0
          && r.status == 200, "seed ledger sum=4000");
    http_resp_free(&r);

    _Atomic int stop = 0, commits = 0, conflicts = 0, audits = 0, inv_fails = 0;
    pthread_t wthreads[6], rthreads[2];
    StressCtx wctx[6], rctx[2];

    for (int i = 0; i < 2; i++) {
        rctx[i] = (StressCtx){ port, i, &stop, &commits, &conflicts, &audits, &inv_fails };
        pthread_create(&rthreads[i], NULL, stress_reader, &rctx[i]);
    }
    for (int i = 0; i < 6; i++) {
        wctx[i] = (StressCtx){ port, i, &stop, &commits, &conflicts, &audits, &inv_fails };
        pthread_create(&wthreads[i], NULL, stress_writer, &wctx[i]);
    }
    for (int i = 0; i < 6; i++) pthread_join(wthreads[i], NULL);
    atomic_store(&stop, 1);
    for (int i = 0; i < 2; i++) pthread_join(rthreads[i], NULL);

    int64_t final_sum = -1;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT sum(bal) FROM ledger\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &final_sum) && final_sum == 4000,
          "final ledger sum strictly 4000");
    http_resp_free(&r);

    printf("    stress stats: commits=%d conflicts=%d audits=%d invariant_fails=%d\n",
           atomic_load(&commits), atomic_load(&conflicts),
           atomic_load(&audits), atomic_load(&inv_fails));
    CHECK(atomic_load(&commits) >= 100, "at least 100 concurrent interactive commits succeeded");
    CHECK(atomic_load(&audits) >= 50, "concurrent snapshot readers ran continuously");
    CHECK(atomic_load(&inv_fails) == 0, "zero ledger conservation or protocol violations");

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 9: Abrupt Disconnects, Backpressure (EAGAIN Partial Writes) & Resource Limits
 * ========================================================================= */

static void test_disconnects_backpressure_and_limits(void) {
    printf("--- [9/11] Abrupt mid-flight disconnects, EAGAIN backpressure & resource limits ---\n");
    char dir[128];
    snprintf(dir, sizeof(dir), "/tmp/mvccd_lim_dir_%d", (int)getpid());
    mkdir(dir, 0755);

    /* 9a. Abrupt TCP RST mid-query (both local and cross-worker baton) + EAGAIN large response */
    {
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
        snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        cfg.num_workers = 4;
        cfg.stmt_timeout_ms = 2000;
        cfg.max_rows_per_stmt = 100000;
        cfg.max_response_bytes = 8 * 1024 * 1024;
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        /* Fire 4 abrupt mid-flight RST disconnects (mixing stateless and baton tasks) */
        const char *heavy =
            "{\"sql\":\"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 20000000) SELECT sum(x) FROM c\"}";
        for (int k = 0; k < 4; k++) {
            int fd = connect_tcp(port);
            CHECK(fd >= 0, "connect socket for abrupt disconnect");
            if (fd >= 0) {
                char hdr[512];
                int hlen = snprintf(hdr, sizeof(hdr),
                    "POST /v1/dbs/default/execute HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                    strlen(heavy));
                write_all(fd, hdr, (size_t)hlen);
                write_all(fd, heavy, strlen(heavy));
                usleep(20 * 1000);
                /* Hard TCP RST via SO_LINGER {1, 0} */
                struct linger lg = { 1, 0 };
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                close(fd);
            }
        }
        /* Wait for workers to finish unwinding interrupted queries */
        for (int wait = 0; wait < 60; wait++) {
            if (daemon_core_metric_get(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT) == 0) break;
            usleep(50 * 1000);
        }
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT) == 0,
              "requests_in_flight returned to 0 after abrupt mid-flight RST disconnects");
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_INTERRUPTS_TOTAL) >= 1,
              "watchdog detected mid-query TCP RST and interrupted running query");

        /* Slow-reader EAGAIN partial-write backpressure on a ~1.2 MiB response */
        int rfd = connect_tcp(port);
        CHECK(rfd >= 0, "connect slow-reader TCP socket");
        int small_rcv = 4096;
        setsockopt(rfd, SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv));
        const char *big_q =
            "{\"sql\":\"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 1200) "
            "SELECT x, printf('%01000d', x) FROM c\"}";
        char hdr[512];
        int hlen = snprintf(hdr, sizeof(hdr),
            "POST /v1/dbs/default/execute HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
            strlen(big_q));
        CHECK(write_all(rfd, hdr, (size_t)hlen) && write_all(rfd, big_q, strlen(big_q)),
              "sent 1.2 MiB response query");
        /* Pause briefly so server fills kernel socket buffer and hits EAGAIN */
        usleep(40 * 1000);
        size_t total_read = 0;
        size_t expected_cl = 0;
        bool saw_200 = false;
        char chunk[1024];
        char first_hdr[512];
        size_t fh_len = 0;
        for (;;) {
            ssize_t n = read(rfd, chunk, sizeof(chunk));
            if (n > 0) {
                if (fh_len < sizeof(first_hdr) - 1) {
                    size_t copy = (size_t)n;
                    if (fh_len + copy >= sizeof(first_hdr)) copy = sizeof(first_hdr) - 1 - fh_len;
                    memcpy(first_hdr + fh_len, chunk, copy);
                    fh_len += copy;
                    first_hdr[fh_len] = '\0';
                }
                total_read += (size_t)n;
                if ((total_read % 65536) < 1024) usleep(1000); /* deliberate backpressure */
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        close(rfd);
        const char *hend = strstr(first_hdr, "\r\n\r\n");
        if (hend) {
            saw_200 = (strstr(first_hdr, "200 OK") != NULL);
            const char *cl = strstr(first_hdr, "Content-Length:");
            if (cl) expected_cl = (size_t)strtoull(cl + 15, NULL, 10);
            size_t header_bytes = (size_t)(hend - first_hdr) + 4;
            CHECK(saw_200 && expected_cl > 1000000 && total_read == header_bytes + expected_cl,
                  "slow-reader backpressure delivered exact >1 MiB Content-Length byte-for-byte");
        } else {
            CHECK(false, "slow-reader received valid HTTP header");
        }

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* 9b. max_response_bytes, max_sessions, max_conns & max_open_engines LRU eviction */
    {
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
        snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", dir);
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        cfg.num_workers = 1;           /* deterministic slot cap = 16 */
        cfg.max_sessions = 16;
        cfg.max_conns = 3;
        cfg.max_open_engines = 2;
        cfg.max_response_bytes = 2048; /* small cap to trigger 422 LIMIT_EXCEEDED */
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        HttpResp r;
        /* max_response_bytes overflow -> 422 LIMIT_EXCEEDED */
        CHECK(http_req(port, "POST", "/v1/dbs/d0/execute", NULL,
                       "{\"sql\":\"SELECT printf('%04000d', 1)\"}", &r) == 0
              && r.status == 422 && r.body && strstr(r.body, "LIMIT_EXCEEDED") != NULL,
              "max_response_bytes overflow returns 422 LIMIT_EXCEEDED");
        http_resp_free(&r);

        /* max_open_engines = 2 LRU eviction across 5 distinct databases */
        for (int i = 0; i < 5; i++) {
            char path[64], body[128];
            snprintf(path, sizeof(path), "/v1/dbs/lru%d/execute", i);
            snprintf(body, sizeof(body),
                     "{\"sql\":\"CREATE TABLE t(v INTEGER); INSERT INTO t VALUES(%d)\"}", i + 10);
            CHECK(http_req(port, "POST", path, NULL, body, &r) == 0 && r.status == 200,
                  "write LRU db");
            http_resp_free(&r);
        }
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_OPEN) <= 2,
              "max_open_engines strictly capped at 2");
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_EVICTED) >= 3,
              "LRU evicted at least 3 idle engines");
        /* Re-reading evicted db lru0 still returns durable row 10 */
        int64_t v0 = 0;
        CHECK(http_req(port, "POST", "/v1/dbs/lru0/execute", NULL,
                       "{\"sql\":\"SELECT v FROM t\"}", &r) == 0
              && r.status == 200 && extract_first_tagged_i64(r.body, &v0) && v0 == 10,
              "evicted DB lru0 re-opens cleanly with persisted data");
        http_resp_free(&r);

        /* max_sessions = 16 saturation -> 17th open interactive session gets 503 MAX_SESSIONS */
        char batons[16][128];
        for (int i = 0; i < 16; i++) {
            batons[i][0] = '\0';
            CHECK(http_req(port, "POST", "/v1/dbs/lru0/execute", NULL,
                           "{\"begin\":\"read_only\",\"sql\":\"SELECT 1\"}", &r) == 0
                  && r.status == 200 && extract_json_str_field(r.body, "baton", batons[i], 128),
                  "open session slot within max_sessions");
            http_resp_free(&r);
        }
        CHECK(http_req(port, "POST", "/v1/dbs/lru0/execute", NULL,
                       "{\"begin\":\"read_only\",\"sql\":\"SELECT 1\"}", &r) == 0
              && r.status == 503 && r.body && strstr(r.body, "MAX_SESSIONS") != NULL,
              "17th interactive session rejected with 503 MAX_SESSIONS");
        http_resp_free(&r);
        /* Close all 16 sessions cleanly */
        for (int i = 0; i < 16; i++) {
            char rb[256];
            snprintf(rb, sizeof(rb), "{\"baton\":\"%s\",\"close\":true}", batons[i]);
            http_req(port, "POST", "/v1/dbs/lru0/execute", NULL, rb, &r);
            http_resp_free(&r);
        }
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_SESSIONS_ACTIVE) == 0, "all 16 sessions released");

        /* max_conns = 3 saturation -> 4th simultaneous connection gets 503 */
        int held[3];
        for (int i = 0; i < 3; i++) {
            /* The server may still count the connection of an earlier request.
             * Then it answers one of these with 503 at once, so open it again. */
            for (int tries = 0; tries < 100; tries++) {
                held[i] = connect_tcp(port);
                struct pollfd pfd = { .fd = held[i], .events = POLLIN };
                if (held[i] < 0 || poll(&pfd, 1, 30) == 0) break;
                close(held[i]);
                held[i] = -1;
            }
            CHECK(held[i] >= 0, "hold a connection within max_conns");
        }
        int extra = connect_tcp(port);
        if (extra >= 0) {
            CHECK(read_http_response(extra, &r) == 0 && r.status == 503,
                  "4th connection beyond max_conns=3 rejected with 503");
            http_resp_free(&r);
            close(extra);
        } else {
            CHECK(false, "connect 4th socket for max_conns test");
        }
        for (int i = 0; i < 3; i++) if (held[i] >= 0) close(held[i]);

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* Cleanup temp dir */
    char fpath[256];
    const char *dbs[] = { "d0", "lru0", "lru1", "lru2", "lru3", "lru4" };
    for (size_t i = 0; i < 6; i++) {
        snprintf(fpath, sizeof(fpath), "%s/%s.db", dir, dbs[i]); unlink(fpath);
        snprintf(fpath, sizeof(fpath), "%s/%s.db-shm", dir, dbs[i]); unlink(fpath);
    }
    rmdir(dir);
}

/* =========================================================================
 * Test 10: Interactive & Branching Edge Cases
 *   (SESSION_BUSY, max_snapshot_lag, raw SQL BEGIN, rollback/close ops,
 *    diverged promote 409 vs force, active-session branch delete 409,
 *    snapshot delete & POST /sync)
 * ========================================================================= */

typedef struct BusyRaceCtx {
    uint16_t    port;
    const char *baton;
    int         status;
    bool        is_busy_or_stale;
} BusyRaceCtx;

static void *busy_race_worker(void *arg) {
    BusyRaceCtx *ctx = (BusyRaceCtx *)arg;
    char req[512];
    snprintf(req, sizeof(req),
             "{\"baton\":\"%s\",\"sql\":\"WITH RECURSIVE c(x) AS "
             "(SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 300000) SELECT sum(x) FROM c\"}",
             ctx->baton);
    HttpResp r;
    if (http_req(ctx->port, "POST", "/v1/dbs/main_db/execute", NULL, req, &r) == 0) {
        ctx->status = r.status;
        ctx->is_busy_or_stale = (r.status == 409 && r.body &&
                                 (strstr(r.body, "SESSION_BUSY") != NULL ||
                                  strstr(r.body, "STALE_BATON") != NULL));
    }
    http_resp_free(&r);
    return NULL;
}

static void test_edge_cases_interactive_and_branching(void) {
    printf("--- [10/11] Edge cases: SESSION_BUSY, max_snapshot_lag, raw SQL BEGIN, diverged promote & snapshot delete ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
    snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri),
             "mem://daemon_edge_bkt_%d/env", (int)getpid());
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 4;
    cfg.max_snapshot_lag = 2;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"sql\":\"CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT); INSERT INTO kv VALUES(1,'init')\"}",
                   &r) == 0 && r.status == 200, "seed main_db");
    http_resp_free(&r);

    /* 1. Raw SQL `BEGIN` (without explicit pipeline begin op) auto-promotes to baton + explicit rollback */
    char raw_b[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"sql\":\"BEGIN\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", raw_b, sizeof(raw_b)),
          "raw SQL BEGIN auto-promotes to signed baton");
    http_resp_free(&r);

    char req[512];
    snprintf(req, sizeof(req),
             "{\"baton\":\"%s\",\"requests\":["
             "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO kv VALUES(99, 'rolledback')\"}},"
             "{\"type\":\"rollback\"}"
             "]}", raw_b);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/pipeline", NULL, req, &r) == 0
          && r.status == 200 && strstr(r.body, "\"baton\":null") != NULL,
          "pipeline rollback op closes baton cleanly");
    http_resp_free(&r);

    int64_t cnt = -1;
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"sql\":\"SELECT count(*) FROM kv WHERE k=99\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &cnt) && cnt == 0,
          "rolled-back row not present");
    http_resp_free(&r);

    /* 2. Concurrent same-baton race: one wins (200), the other gets 409 SESSION_BUSY or STALE_BATON */
    char race_b[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"begin\":\"read_only\",\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", race_b, sizeof(race_b)),
          "open baton for concurrent race test");
    http_resp_free(&r);

    BusyRaceCtx rc1 = { port, race_b, 0, false };
    BusyRaceCtx rc2 = { port, race_b, 0, false };
    pthread_t t1, t2;
    pthread_create(&t1, NULL, busy_race_worker, &rc1);
    pthread_create(&t2, NULL, busy_race_worker, &rc2);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    CHECK((rc1.status == 200 && rc2.is_busy_or_stale) ||
          (rc2.status == 200 && rc1.is_busy_or_stale),
          "simultaneous same-baton requests: exactly one succeeds, other gets 409 BUSY/STALE");

    /* 3. max_snapshot_lag = 2 aborts lagging interactive write transaction with 409 CONFLICT */
    char lag_b[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"INSERT INTO kv VALUES(50, 'lag')\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", lag_b, sizeof(lag_b)),
          "open lagging write txn");
    http_resp_free(&r);
    /* Advance main_db by 4 disjoint commits (> max_snapshot_lag=2) */
    for (int k = 10; k < 14; k++) {
        snprintf(req, sizeof(req), "{\"sql\":\"INSERT INTO kv VALUES(%d, 'adv')\"}", k);
        CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL, req, &r) == 0
              && r.status == 200, "advance commit_seq");
        http_resp_free(&r);
    }
    snprintf(req, sizeof(req), "{\"baton\":\"%s\",\"commit\":true}", lag_b);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL, req, &r) == 0
          && r.status == 409 && r.body && strstr(r.body, "CONFLICT") != NULL,
          "lagging interactive txn aborted by max_snapshot_lag with 409 CONFLICT");
    http_resp_free(&r);

    /* 4. Diverged branch promote (409 fast-forward vs force=true), active-session delete (409),
     *    POST /sync, and DELETE /snapshots/{name} */
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/snapshots", NULL,
                   "{\"name\":\"snap_del\",\"from\":\"main\"}", &r) == 0 && r.status == 201,
          "create snapshot snap_del");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/branches", NULL,
                   "{\"name\":\"div\",\"from\":\"main\"}", &r) == 0 && r.status == 201,
          "create branch div");
    http_resp_free(&r);
    /* Write to BOTH main and div so they diverge */
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"sql\":\"INSERT INTO kv VALUES(200, 'on_main')\"}", &r) == 0 && r.status == 200,
          "write on main (diverges from div)");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute?branch=div", NULL,
                   "{\"sql\":\"INSERT INTO kv VALUES(300, 'on_div')\"}", &r) == 0 && r.status == 200,
          "write on div (diverges from main)");
    http_resp_free(&r);

    /* Fast-forward promote must fail with 409 CONFLICT */
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/branches/div/promote", NULL,
                   "{\"target\":\"main\"}", &r) == 0 && r.status == 409,
          "fast-forward promote of diverged branch fails with 409 CONFLICT");
    http_resp_free(&r);

    /* Active session pinned to div blocks DELETE /branches/div with 409 CONFLICT */
    char div_b[128] = {0};
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute?branch=div", NULL,
                   "{\"begin\":\"read_only\",\"sql\":\"SELECT count(*) FROM kv\"}", &r) == 0
          && r.status == 200 && extract_json_str_field(r.body, "baton", div_b, sizeof(div_b)),
          "pin interactive session on branch div");
    http_resp_free(&r);
    CHECK(http_req(port, "DELETE", "/v1/dbs/main_db/branches/div", NULL, NULL, &r) == 0
          && r.status == 409,
          "DELETE branch with active session rejected with 409 CONFLICT");
    http_resp_free(&r);
    /* Close pinned session via explicit `close` op */
    snprintf(req, sizeof(req), "{\"baton\":\"%s\",\"requests\":[{\"type\":\"close\"}]}", div_b);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/pipeline?branch=div", NULL, req, &r) == 0
          && r.status == 200 && strstr(r.body, "\"baton\":null") != NULL,
          "explicit pipeline close op unpins branch session");
    http_resp_free(&r);

    /* Force promote div -> main succeeds */
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/branches/div/promote", NULL,
                   "{\"target\":\"main\",\"force\":true}", &r) == 0 && r.status == 200,
          "force promote of diverged branch succeeds (200)");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute", NULL,
                   "{\"sql\":\"SELECT v FROM kv WHERE k=300\"}", &r) == 0
          && r.status == 200 && r.body && strstr(r.body, "\"on_div\"") != NULL,
          "main now has div's row after force promote");
    http_resp_free(&r);

    /* POST /sync succeeds on S3 DB */
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/sync", NULL, NULL, &r) == 0
          && r.status == 200 && r.body && strstr(r.body, "\"ok\":true") != NULL,
          "POST /sync returns 200");
    http_resp_free(&r);

    /* DELETE /snapshots/snap_del removes snapshot */
    CHECK(http_req(port, "DELETE", "/v1/dbs/main_db/snapshots/snap_del", NULL, NULL, &r) == 0
          && r.status == 200, "DELETE /snapshots/snap_del succeeds");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/v1/dbs/main_db/snapshots", NULL, NULL, &r) == 0
          && r.status == 200 && r.body && strstr(r.body, "\"snap_del\"") == NULL,
          "deleted snapshot absent from GET /snapshots");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/main_db/execute?snapshot=snap_del", NULL,
                   "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 404,
          "querying deleted snapshot returns 404");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 11: Real Loopback HTTP/1.1 S3 Server (`s3://`) + Tier-2 Cache + Linger
 * ========================================================================= */

typedef struct MockS3Obj {
    char     *key;
    uint8_t  *data;
    size_t    len;
    uint64_t  ver;
    struct MockS3Obj *next;
} MockS3Obj;

typedef struct MockS3Server {
    int             lfd;
    uint16_t        port;
    pthread_t       thread;
    _Atomic int     stop;
    _Atomic uint64_t reqs;
    pthread_mutex_t mu;
    MockS3Obj      *head;
    uint64_t        next_ver;
} MockS3Server;

static MockS3Obj *mock_s3_find(MockS3Server *s, const char *key) {
    for (MockS3Obj *o = s->head; o; o = o->next) {
        if (strcmp(o->key, key) == 0) return o;
    }
    return NULL;
}

static void mock_s3_strip_quotes(const char *in, char *out, size_t cap) {
    while (*in == ' ' || *in == '\t') in++;
    if (*in == '"') in++;
    size_t n = 0;
    while (*in && *in != '"' && *in != '\r' && *in != '\n' && n + 1 < cap) {
        out[n++] = *in++;
    }
    out[n] = '\0';
}

static void mock_s3_handle_conn(MockS3Server *s, int cfd) {
    size_t cap = 16384, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(cfd); return; }
    buf[0] = '\0';
    char *hend = NULL;
    size_t cl = 0;

    for (;;) {
        if (!hend) {
            hend = strstr(buf, "\r\n\r\n");
            if (hend) {
                const char *p = buf;
                while (p < hend) {
                    const char *nl = strstr(p, "\r\n");
                    if (!nl || nl > hend) break;
                    if (strncasecmp(p, "Content-Length:", 15) == 0) {
                        cl = (size_t)strtoull(p + 15, NULL, 10);
                    }
                    p = nl + 2;
                }
                size_t bstart = (size_t)(hend - buf) + 4;
                if (len >= bstart + cl) break;
            }
        } else {
            size_t bstart = (size_t)(hend - buf) + 4;
            if (len >= bstart + cl) break;
        }
        if (len + 4096 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); close(cfd); return; }
            if (hend) hend = nb + (hend - buf);
            buf = nb;
        }
        ssize_t r = read(cfd, buf + len, cap - len - 1);
        if (r > 0) { len += (size_t)r; buf[len] = '\0'; continue; }
        if (r < 0 && errno == EINTR) continue;
        free(buf);
        close(cfd);
        return;
    }

    atomic_fetch_add(&s->reqs, 1);
    char method[16] = {0}, path[512] = {0};
    sscanf(buf, "%15s %511s", method, path);
    char *q = strchr(path, '?');
    if (q) *q = '\0';
    const char *key = (path[0] == '/') ? path + 1 : path;

    char if_match[128] = {0}, if_none_match[128] = {0}, range_hdr[128] = {0};
    const char *p = strstr(buf, "\r\n");
    if (p) p += 2;
    while (p && p < hend) {
        const char *nl = strstr(p, "\r\n");
        if (!nl || nl > hend) break;
        if (strncasecmp(p, "If-Match:", 9) == 0)
            mock_s3_strip_quotes(p + 9, if_match, sizeof(if_match));
        else if (strncasecmp(p, "If-None-Match:", 14) == 0)
            mock_s3_strip_quotes(p + 14, if_none_match, sizeof(if_none_match));
        else if (strncasecmp(p, "Range:", 6) == 0)
            mock_s3_strip_quotes(p + 6, range_hdr, sizeof(range_hdr));
        p = nl + 2;
    }

    const uint8_t *body = (const uint8_t *)(hend + 4);
    char resp[512];
    pthread_mutex_lock(&s->mu);
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        MockS3Obj *o = mock_s3_find(s, key);
        if (!o) {
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            write_all(cfd, resp, strlen(resp));
        } else {
            char etag[64];
            snprintf(etag, sizeof(etag), "v%" PRIu64, o->ver);
            if (if_none_match[0] && strcmp(if_none_match, etag) == 0) {
                snprintf(resp, sizeof(resp),
                         "HTTP/1.1 304 Not Modified\r\nETag: \"%s\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                         etag);
                write_all(cfd, resp, strlen(resp));
            } else if (strncmp(range_hdr, "bytes=", 6) == 0) {
                size_t lo = 0, hi = o->len > 0 ? o->len - 1 : 0;
                sscanf(range_hdr + 6, "%zu-%zu", &lo, &hi);
                if (lo >= o->len) {
                    snprintf(resp, sizeof(resp),
                             "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    write_all(cfd, resp, strlen(resp));
                } else {
                    if (hi >= o->len) hi = o->len - 1;
                    size_t rlen = hi - lo + 1;
                    snprintf(resp, sizeof(resp),
                             "HTTP/1.1 206 Partial Content\r\nETag: \"%s\"\r\n"
                             "Content-Range: bytes %zu-%zu/%zu\r\n"
                             "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                             etag, lo, hi, o->len, rlen);
                    write_all(cfd, resp, strlen(resp));
                    if (strcmp(method, "GET") == 0) write_all(cfd, o->data + lo, rlen);
                }
            } else {
                snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\nETag: \"%s\"\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                         etag, o->len);
                write_all(cfd, resp, strlen(resp));
                if (strcmp(method, "GET") == 0 && o->len > 0) write_all(cfd, o->data, o->len);
            }
        }
    } else if (strcmp(method, "PUT") == 0) {
        MockS3Obj *o = mock_s3_find(s, key);
        bool conflict = false;
        if (strcmp(if_none_match, "*") == 0 && o != NULL) conflict = true;
        if (if_match[0]) {
            if (!o) conflict = true;
            else {
                char etag[64];
                snprintf(etag, sizeof(etag), "v%" PRIu64, o->ver);
                if (strcmp(if_match, etag) != 0) conflict = true;
            }
        }
        if (conflict) {
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            write_all(cfd, resp, strlen(resp));
        } else {
            if (!o) {
                o = (MockS3Obj *)calloc(1, sizeof(MockS3Obj));
                o->key = strdup(key);
                o->next = s->head;
                s->head = o;
            }
            free(o->data);
            o->data = (uint8_t *)malloc(cl > 0 ? cl : 1);
            if (cl > 0) memcpy(o->data, body, cl);
            o->len = cl;
            o->ver = ++s->next_ver;
            snprintf(resp, sizeof(resp),
                     "HTTP/1.1 200 OK\r\nETag: \"v%" PRIu64 "\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                     o->ver);
            write_all(cfd, resp, strlen(resp));
        }
    } else if (strcmp(method, "DELETE") == 0) {
        MockS3Obj **pp = &s->head;
        while (*pp) {
            if (strcmp((*pp)->key, key) == 0) {
                MockS3Obj *dead = *pp;
                *pp = dead->next;
                free(dead->key);
                free(dead->data);
                free(dead);
                break;
            }
            pp = &(*pp)->next;
        }
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        write_all(cfd, resp, strlen(resp));
    } else {
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        write_all(cfd, resp, strlen(resp));
    }
    pthread_mutex_unlock(&s->mu);
    free(buf);
    close(cfd);
}

static void *mock_s3_main(void *arg) {
    MockS3Server *s = (MockS3Server *)arg;
    while (atomic_load(&s->stop) == 0) {
        struct timeval tv = { 0, 50000 };
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->lfd, &rfds);
        int rc = select(s->lfd + 1, &rfds, NULL, NULL, &tv);
        if (rc > 0 && FD_ISSET(s->lfd, &rfds)) {
            int cfd = accept(s->lfd, NULL, NULL);
            if (cfd >= 0) mock_s3_handle_conn(s, cfd);
        }
    }
    return NULL;
}

static int mock_s3_start(MockS3Server *s) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mu, NULL);
    s->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->lfd < 0) return -1;
    int one = 1;
    setsockopt(s->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(s->lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s->lfd, 64) != 0) {
        close(s->lfd);
        return -1;
    }
    socklen_t sl = sizeof(sa);
    getsockname(s->lfd, (struct sockaddr *)&sa, &sl);
    s->port = ntohs(sa.sin_port);
    return pthread_create(&s->thread, NULL, mock_s3_main, s);
}

static void mock_s3_stop(MockS3Server *s) {
    atomic_store(&s->stop, 1);
    pthread_join(s->thread, NULL);
    close(s->lfd);
    while (s->head) {
        MockS3Obj *o = s->head;
        s->head = o->next;
        free(o->key);
        free(o->data);
        free(o);
    }
    pthread_mutex_destroy(&s->mu);
}

static void test_real_http_s3_and_cache(void) {
    printf("--- [11/11] Real loopback HTTP/1.1 AWS SigV4 S3 backend + Tier-2 cache + linger + restart ---\n");
    MockS3Server s3;
    CHECK(mock_s3_start(&s3) == 0 && s3.port > 0, "started real loopback HTTP/1.1 S3 server");

    char cache_dir[128];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/mvccd_s3cache_%d", (int)getpid());
    mkdir(cache_dir, 0755);

    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
    snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri),
             "s3://testbkt/prod?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);
    snprintf(cfg.cache_dir, sizeof(cfg.cache_dir), "%s", cache_dir);
    cfg.cache_mb = 16;
    cfg.linger_ms = 2;
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "real-HTTP S3 daemon created");
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/billing/execute", NULL,
                   "{\"sql\":\"CREATE TABLE inv(id INTEGER PRIMARY KEY, cents INTEGER); "
                   "INSERT INTO inv VALUES (1, 500), (2, 750)\"}", &r) == 0 && r.status == 200,
          "real HTTP S3 create + insert");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/billing/branches", NULL,
                   "{\"name\":\"staging\",\"from\":\"main\"}", &r) == 0 && r.status == 201,
          "real HTTP S3 branch create");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/billing/execute?branch=staging", NULL,
                   "{\"begin\":\"read_write\",\"sql\":\"INSERT INTO inv VALUES (3, 1250)\",\"commit\":true}",
                   &r) == 0 && r.status == 200,
          "real HTTP S3 interactive write on staging branch");
    http_resp_free(&r);
    CHECK(http_req(port, "GET", "/v1/dbs/billing/diff?from=main&to=staging", NULL, NULL, &r) == 0
          && r.status == 200 && r.body && strstr(r.body, "\"row_insert\"") != NULL,
          "real HTTP S3 structural diff main->staging");
    http_resp_free(&r);
    /* PRAGMA database_list must redact S3 query secrets (access_key/secret_key) */
    CHECK(http_req(port, "POST", "/v1/dbs/billing/execute", NULL,
                   "{\"sql\":\"PRAGMA database_list\"}", &r) == 0
          && r.status == 200 && r.body
          && strstr(r.body, "s3://testbkt/prod/billing") != NULL
          && strstr(r.body, "secret_key") == NULL
          && strstr(r.body, "access_key") == NULL,
          "PRAGMA database_list redacts S3 query secrets");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);

    /* Restart brand new daemon against the SAME loopback S3 server + cache_dir! */
    core = daemon_core_create(&cfg);
    srv = daemon_http_server_create(core, err, sizeof(err));
    daemon_http_server_start(srv);
    port = daemon_http_server_bound_port(srv);

    int64_t sum_m = 0, sum_s = 0;
    CHECK(http_req(port, "POST", "/v1/dbs/billing/execute", NULL,
                   "{\"sql\":\"SELECT sum(cents) FROM inv\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &sum_m) && sum_m == 1250,
          "real HTTP S3 main persisted across daemon restart");
    http_resp_free(&r);
    CHECK(http_req(port, "POST", "/v1/dbs/billing/execute?branch=staging", NULL,
                   "{\"sql\":\"SELECT sum(cents) FROM inv\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &sum_s) && sum_s == 2500,
          "real HTTP S3 staging branch persisted across daemon restart");
    http_resp_free(&r);
    CHECK(atomic_load(&s3.reqs) >= 6, "real HTTP/1.1 S3 requests served over TCP sockets");

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
    mock_s3_stop(&s3);

    /* Clean up temp cache_dir without spawning child shells */
    DIR *d = opendir(cache_dir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char sub[384];
            snprintf(sub, sizeof(sub), "%s/%s", cache_dir, de->d_name);
            DIR *sd = opendir(sub);
            if (sd) {
                struct dirent *sde;
                while ((sde = readdir(sd)) != NULL) {
                    if (strcmp(sde->d_name, ".") == 0 || strcmp(sde->d_name, "..") == 0) continue;
                    char fp[512];
                    snprintf(fp, sizeof(fp), "%s/%s", sub, sde->d_name);
                    unlink(fp);
                }
                closedir(sd);
                rmdir(sub);
            } else {
                unlink(sub);
            }
        }
        closedir(d);
    }
    rmdir(cache_dir);
}

static void test_rich_types_over_http(void) {
    printf("--- [12/12] Rich types (BOOLEAN, UUID, JSON/JSONB, ENUM, ARRAY) & ALTER TABLE over live HTTP ---\n");
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    snprintf(cfg.single_db_alias, sizeof(cfg.single_db_alias), "default");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 2;
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "rich-http daemon created");
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    const char *ddl =
        "{\"requests\":["
        "{\"type\":\"begin\",\"mode\":\"read_write\"},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE TYPE status_t AS ENUM ('new', 'active', 'closed')\"}},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE TABLE rich (id UUID PRIMARY KEY, ok BOOLEAN NOT NULL, st status_t NOT NULL, j JSON, jb JSONB, tags TEXT[], nums INT[]) STRICT\"}},"
        "{\"type\":\"commit\"}"
        "]}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/pipeline", NULL, ddl, &r) == 0 && r.status == 200,
          "pipeline create enum + strict rich table");
    http_resp_free(&r);

    const char *ins =
        "{\"sql\":\"INSERT INTO rich VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)\","
        "\"args\":["
        "{\"type\":\"uuid\",\"value\":\"550e8400-e29b-41d4-a716-446655440000\"},"
        "{\"type\":\"boolean\",\"value\":true},"
        "{\"type\":\"text\",\"value\":\"active\"},"
        "{\"type\":\"json\",\"value\":{\"a\":1,\"ok\":true}},"
        "{\"type\":\"json\",\"value\":{\"nested\":[1,2]}},"
        "{\"type\":\"array\",\"value\":[\"alpha\",\"beta\"]},"
        "{\"type\":\"array\",\"value\":[10,20,30]}"
        "]}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, ins, &r) == 0 && r.status == 200,
          "execute insert with tagged uuid/boolean/json/array args");
    http_resp_free(&r);

    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT id, ok, st, j, jb, tags, nums FROM rich\"}", &r) == 0
          && r.status == 200 && r.body != NULL,
          "select rich row over HTTP");
    if (r.body) {
        CHECK(strstr(r.body, "{\"type\":\"uuid\",\"value\":\"550e8400-e29b-41d4-a716-446655440000\"}") != NULL,
              "HTTP response encodes UUID natively");
        CHECK(strstr(r.body, "{\"type\":\"boolean\",\"value\":true}") != NULL,
              "HTTP response encodes BOOLEAN natively");
        CHECK(strstr(r.body, "{\"type\":\"text\",\"value\":\"active\"}") != NULL,
              "HTTP response encodes ENUM label");
        CHECK(strstr(r.body, "{\"type\":\"json\",\"value\":{\"a\":1,\"ok\":true}}") != NULL,
              "HTTP response encodes JSON without double-escaping");
        CHECK(strstr(r.body, "{\"type\":\"json\",\"value\":{\"nested\":[1,2]}}") != NULL,
              "HTTP response encodes binary JSONB as raw JSON");
        CHECK(strstr(r.body, "{\"type\":\"array\",\"value\":[\"alpha\",\"beta\"]}") != NULL,
              "HTTP response encodes TEXT[] as raw JSON array");
        CHECK(strstr(r.body, "{\"type\":\"array\",\"value\":[10,20,30]}") != NULL,
              "HTTP response encodes INT[] as raw JSON array");
    }
    http_resp_free(&r);

    /* Direct bound array arg in SQL expression (not just column insert) */
    const char *arr_expr =
        "{\"sql\":\"SELECT array_length(?1), ?1 @> ARRAY[20], ?1[2]\","
        "\"args\":[{\"type\":\"array\",\"value\":[10,20,30]}]}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL, arr_expr, &r) == 0
          && r.status == 200 && r.body != NULL
          && strstr(r.body, "{\"type\":\"integer\",\"value\":\"3\"}") != NULL
          && strstr(r.body, "{\"type\":\"boolean\",\"value\":true}") != NULL
          && strstr(r.body, "{\"type\":\"integer\",\"value\":\"20\"}") != NULL,
          "bound array arg works directly in array_length/@>/subscript");
    http_resp_free(&r);

    /* ALTER TABLE + ALTER TYPE over /pipeline */
    const char *alter_pipe =
        "{\"requests\":["
        "{\"type\":\"begin\",\"mode\":\"read_write\"},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"ALTER TYPE status_t ADD VALUE 'archived'\"}},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"ALTER TABLE rich ALTER COLUMN ok SET DEFAULT false\"}},"
        "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO rich (id, st, nums) VALUES (uuidv7(), 'archived', ARRAY[99])\"}},"
        "{\"type\":\"commit\"}"
        "]}";
    CHECK(http_req(port, "POST", "/v1/dbs/default/pipeline", NULL, alter_pipe, &r) == 0 && r.status == 200,
          "pipeline ALTER TYPE + ALTER TABLE + insert");
    http_resp_free(&r);

    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT COUNT(*), MAX(st) FROM rich\"}", &r) == 0
          && r.status == 200 && r.body != NULL
          && strstr(r.body, "{\"type\":\"integer\",\"value\":\"2\"}") != NULL
          && strstr(r.body, "{\"type\":\"text\",\"value\":\"archived\"}") != NULL,
          "pipeline ALTER TYPE + ALTER TABLE visible in subsequent query");
    http_resp_free(&r);

    /* Reject malformed tagged array arg (non-array JSON value) with 400 */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT ?1\",\"args\":[{\"type\":\"array\",\"value\":{\"not\":\"arr\"}}]}",
                   &r) == 0 && r.status == 400,
          "reject non-array value for tagged array arg with 400");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
}

/* =========================================================================
 * Test 13: Multi-Tenant Operational Hazards (Hard Cap, Idle Eviction, S3 RO/No-Create, Mid-Stream Limit, SHA-256)
 * ========================================================================= */

static void test_multitenant_hazards(void) {
    printf("--- [13/13] Multi-tenant hazards: max_open_engines 503 cap, idle eviction w/ ckpt, S3 RO/no-auto-create, mid-stream limit, SHA-256 ---\n");
    char dir[128];
    snprintf(dir, sizeof(dir), "/tmp/mvccd_mt_haz_%d", (int)getpid());
    mkdir(dir, 0755);

    /* 13a. SHA-256 key derivation helper (`daemon_br_sha256`) matches standard SHA-256("abc") */
    {
        static const uint8_t expect_abc[32] = {
            0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
            0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
        };
        uint8_t digest[32] = {0};
        daemon_br_sha256((const uint8_t *)"abc", 3, digest, 32);
        CHECK(memcmp(digest, expect_abc, 32) == 0, "daemon_br_sha256 matches SHA-256('abc')");
    }

    /* 13b. max_open_engines hard cap returns 503 MAX_OPEN_ENGINES when all engines are pinned */
    {
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
        snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", dir);
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        cfg.num_workers = 1;
        cfg.max_open_engines = 2;
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        HttpResp r;
        char b1[128] = {0}, b2[128] = {0};
        CHECK(http_req(port, "POST", "/v1/dbs/cap1/execute", NULL,
                       "{\"begin\":\"read_write\",\"sql\":\"CREATE TABLE t(x INT)\"}", &r) == 0
              && r.status == 200 && extract_json_str_field(r.body, "baton", b1, sizeof(b1)),
              "pin open engine cap1");
        http_resp_free(&r);
        CHECK(http_req(port, "POST", "/v1/dbs/cap2/execute", NULL,
                       "{\"begin\":\"read_write\",\"sql\":\"CREATE TABLE t(x INT)\"}", &r) == 0
              && r.status == 200 && extract_json_str_field(r.body, "baton", b2, sizeof(b2)),
              "pin open engine cap2");
        http_resp_free(&r);

        /* Both open engines have active sessions -> 3rd DB must be rejected with 503 MAX_OPEN_ENGINES */
        CHECK(http_req(port, "POST", "/v1/dbs/cap3/execute", NULL,
                       "{\"sql\":\"SELECT 1\"}", &r) == 0
              && r.status == 503 && r.body && strstr(r.body, "MAX_OPEN_ENGINES") != NULL,
              "max_open_engines hard cap returns 503 MAX_OPEN_ENGINES when all engines busy");
        http_resp_free(&r);
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_OPEN) == 2,
              "engines_open stayed strictly at max_open_engines=2");

        /* Release cap1 session -> cap3 can now evict cap1 and succeed (200) */
        char close_req[256];
        snprintf(close_req, sizeof(close_req), "{\"baton\":\"%s\",\"commit\":true}", b1);
        CHECK(http_req(port, "POST", "/v1/dbs/cap1/execute", NULL, close_req, &r) == 0 && r.status == 200,
              "commit cap1 session");
        http_resp_free(&r);
        CHECK(http_req(port, "POST", "/v1/dbs/cap3/execute", NULL,
                       "{\"sql\":\"SELECT 42\"}", &r) == 0 && r.status == 200,
              "cap3 succeeds after cap1 became idle and evictable");
        http_resp_free(&r);
        snprintf(close_req, sizeof(close_req), "{\"baton\":\"%s\",\"commit\":true}", b2);
        CHECK(http_req(port, "POST", "/v1/dbs/cap2/execute", NULL, close_req, &r) == 0 && r.status == 200,
              "commit cap2 session");
        http_resp_free(&r);

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* 13c. --engine-idle-ms eviction STILL works when --checkpoint-interval-ms is active */
    {
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
        snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", dir);
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        cfg.num_workers = 1;
        cfg.engine_idle_ms = 160;
        cfg.checkpoint_interval_ms = 70;
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        HttpResp r;
        CHECK(http_req(port, "POST", "/v1/dbs/idle_evict/execute", NULL,
                       "{\"sql\":\"CREATE TABLE t(x INT); INSERT INTO t VALUES (1)\"}", &r) == 0
              && r.status == 200, "seed idle_evict db");
        http_resp_free(&r);
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_OPEN) == 1, "idle_evict open");

        /* Wait for multiple checkpoint ticks (> engine_idle_ms): maintenance must NOT touch last_used_ms */
        for (int wait = 0; wait < 20; wait++) {
            if (daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_OPEN) == 0) break;
            usleep(50 * 1000);
        }
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_OPEN) == 0,
              "idle engine evicted despite active checkpoint_interval_ms");
        CHECK(daemon_core_metric_get(core, DAEMON_METRIC_ENGINES_EVICTED) >= 1,
              "engines_evicted incremented for idle engine");

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* 13d. --s3 mode honors readonly-req? and --no-auto-create */
    {
        char bkt[128];
        snprintf(bkt, sizeof(bkt), "mem://daemon_s3_nocreate_%d/ns", (int)getpid());
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
        snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri), "%s", bkt);
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        snprintf(cfg.ro_token, sizeof(cfg.ro_token), "ro");
        snprintf(cfg.auth_token, sizeof(cfg.auth_token), "rw");
        cfg.auto_create_dbs = true;
        cfg.num_workers = 2;
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        HttpResp r;
        /* RO token on nonexistent S3 DB must return 404 and NOT auto-create it */
        CHECK(http_req(port, "POST", "/v1/dbs/ghost_s3/execute", "ro",
                       "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 404,
              "S3 RO request to nonexistent DB returns 404");
        http_resp_free(&r);
        CHECK(http_req(port, "POST", "/v1/dbs/ghost_s3/execute", "ro",
                       "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 404,
              "S3 RO request did not auto-create ghost_s3");
        http_resp_free(&r);

        /* RW creates real_s3 -> RO can then read it */
        CHECK(http_req(port, "POST", "/v1/dbs/real_s3/execute", "rw",
                       "{\"sql\":\"CREATE TABLE t(x INT); INSERT INTO t VALUES (77)\"}", &r) == 0
              && r.status == 200, "S3 RW creates real_s3");
        http_resp_free(&r);
        int64_t v = 0;
        CHECK(http_req(port, "POST", "/v1/dbs/real_s3/execute", "ro",
                       "{\"sql\":\"SELECT x FROM t\"}", &r) == 0
              && r.status == 200 && extract_first_tagged_i64(r.body, &v) && v == 77,
              "S3 RO reads existing real_s3");
        http_resp_free(&r);

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);

        /* Restart with auto_create_dbs = false: RW on unknown DB returns 404, existing real_s3 returns 200 */
        cfg.auto_create_dbs = false;
        core = daemon_core_create(&cfg);
        srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        port = daemon_http_server_bound_port(srv);

        CHECK(http_req(port, "POST", "/v1/dbs/never_created/execute", "rw",
                       "{\"sql\":\"SELECT 1\"}", &r) == 0 && r.status == 404,
              "S3 --no-auto-create rejects RW on unknown DB with 404");
        http_resp_free(&r);
        v = 0;
        CHECK(http_req(port, "POST", "/v1/dbs/real_s3/execute", "rw",
                       "{\"sql\":\"SELECT x FROM t\"}", &r) == 0
              && r.status == 200 && extract_first_tagged_i64(r.body, &v) && v == 77,
              "S3 --no-auto-create still opens existing real_s3");
        http_resp_free(&r);

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* 13e. Mid-stream error buffer reset preserves max_response_bytes limit */
    {
        DaemonConfig cfg;
        daemon_config_init_defaults(&cfg);
        cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
        snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
        snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
        cfg.num_workers = 1;
        cfg.max_response_bytes = 128;
        cfg.quiet = true;

        DaemonCore *core = daemon_core_create(&cfg);
        char err[256] = {0};
        DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
        daemon_http_server_start(srv);
        uint16_t port = daemon_http_server_bound_port(srv);

        HttpResp r;
        /* Branch 1 streams row 1 (`stmt-rows-open?` becomes true, <128 bytes); lazy branch 2 fails
         * mid-stream -> error reset preserves max_response_bytes (128) -> 422 LIMIT_EXCEEDED! */
        CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                       "{\"sql\":\"SELECT 1 AS a UNION ALL SELECT json_extract('not_json', '$.a')\"}", &r) == 0
              && r.status == 422 && r.body && strstr(r.body, "LIMIT_EXCEEDED") != NULL,
              "mid-stream error reset preserves max_response_bytes and returns 422 LIMIT_EXCEEDED");
        http_resp_free(&r);

        daemon_http_server_stop(srv);
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
    }

    /* Clean up temp dir */
    const char *cleanup[] = {
        "cap1.db", "cap1.db-shm", "cap2.db", "cap2.db-shm",
        "cap3.db", "cap3.db-shm", "idle_evict.db", "idle_evict.db-shm"
    };
    char fp[256];
    for (size_t i = 0; i < sizeof(cleanup) / sizeof(cleanup[0]); i++) {
        snprintf(fp, sizeof(fp), "%s/%s", dir, cleanup[i]);
        unlink(fp);
    }
    rmdir(dir);
}

typedef struct FullSyncWorkerCtx {
    uint16_t    port;
    int         id;
    int         iters;
    _Atomic int *ok_commits;
    _Atomic int *errs;
} FullSyncWorkerCtx;

static void *full_sync_worker_fn(void *arg) {
    FullSyncWorkerCtx *ctx = (FullSyncWorkerCtx *)arg;
    int fd = connect_tcp(ctx->port);
    if (fd < 0) {
        atomic_fetch_add(ctx->errs, 1);
        return NULL;
    }
    for (int i = 0; i < ctx->iters; i++) {
        char req1[256], hdr[256], baton[128];
        int key = ctx->id + 1;
        snprintf(req1, sizeof(req1),
                 "{\"requests\":[{\"type\":\"begin\",\"mode\":\"read_write\"},"
                 "{\"type\":\"execute\",\"stmt\":{\"sql\":\"SELECT v FROM fs WHERE id = %d\"}}]}",
                 key);
        int hlen = snprintf(hdr, sizeof(hdr),
                            "POST /v1/dbs/default/pipeline HTTP/1.1\r\nHost: localhost\r\n"
                            "Connection: keep-alive\r\nContent-Type: application/json\r\n"
                            "Content-Length: %zu\r\n\r\n", strlen(req1));
        HttpResp r;
        if (!write_all(fd, hdr, (size_t)hlen) || !write_all(fd, req1, strlen(req1)) ||
            read_http_response(fd, &r) != 0 || r.status != 200 ||
            !extract_json_str_field(r.body, "baton", baton, sizeof(baton))) {
            http_resp_free(&r);
            atomic_fetch_add(ctx->errs, 1);
            break;
        }
        http_resp_free(&r);

        char req2[384];
        snprintf(req2, sizeof(req2),
                 "{\"baton\":\"%s\",\"requests\":[{\"type\":\"execute\",\"stmt\":"
                 "{\"sql\":\"UPDATE fs SET v = v + 1 WHERE id = %d\"}},{\"type\":\"commit\"}]}",
                 baton, key);
        hlen = snprintf(hdr, sizeof(hdr),
                        "POST /v1/dbs/default/pipeline HTTP/1.1\r\nHost: localhost\r\n"
                        "Connection: keep-alive\r\nContent-Type: application/json\r\n"
                        "Content-Length: %zu\r\n\r\n", strlen(req2));
        if (!write_all(fd, hdr, (size_t)hlen) || !write_all(fd, req2, strlen(req2)) ||
            read_http_response(fd, &r) != 0 || r.status != 200) {
            http_resp_free(&r);
            atomic_fetch_add(ctx->errs, 1);
            break;
        }
        http_resp_free(&r);
        atomic_fetch_add(ctx->ok_commits, 1);
    }
    close(fd);
    return NULL;
}

static void test_high_concurrency_fixes(void) {
    printf("--- [14/14] Single-conn global max_sessions (>254 local disk txns) & async synchronous=FULL commits ---\n");
    char dbpath[256], shmpath[280];
    snprintf(dbpath, sizeof(dbpath), "/tmp/mvccd_t14_%d.db", (int)getpid());
    snprintf(shmpath, sizeof(shmpath), "%s-shm", dbpath);
    unlink(dbpath);
    unlink(shmpath);

    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), "%s", dbpath);
    snprintf(cfg.single_db_alias, sizeof(cfg.single_db_alias), "default");
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:0");
    cfg.num_workers = 4;
    cfg.max_sessions = 300; /* > 254 .shm slots AND > 300/4=75 per worker! */
    cfg.quiet = true;

    DaemonCore *core = daemon_core_create(&cfg);
    char err[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err, sizeof(err));
    CHECK(srv != NULL, "t14 daemon created");
    daemon_http_server_start(srv);
    uint16_t port = daemon_http_server_bound_port(srv);

    HttpResp r;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"CREATE TABLE fs(id INTEGER PRIMARY KEY, v INTEGER); "
                   "INSERT INTO fs VALUES (1,0),(2,0),(3,0),(4,0),(5,0),(6,0),(7,0),(8,0),"
                   "(9,0),(10,0),(11,0),(12,0),(13,0),(14,0),(15,0),(16,0)\"}", &r) == 0
          && r.status == 200, "t14 seed table");
    http_resp_free(&r);

    /* 14a: Open 300 simultaneous interactive transactions over ONE Keep-Alive socket on 4 workers */
    char (*batons)[128] = calloc(300, 128);
    CHECK(batons != NULL, "alloc batons");
    int kafd = connect_tcp(port);
    CHECK(kafd >= 0, "connect single keep-alive socket for 300 sessions");
    int opened = 0;
    for (int i = 0; i < 300 && kafd >= 0; i++) {
        const char *body = "{\"begin\":\"read_write\",\"sql\":\"SELECT v FROM fs WHERE id = 1\"}";
        char hdr[256];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "POST /v1/dbs/default/execute HTTP/1.1\r\nHost: localhost\r\n"
                            "Connection: keep-alive\r\nContent-Type: application/json\r\n"
                            "Content-Length: %zu\r\n\r\n", strlen(body));
        if (!write_all(kafd, hdr, (size_t)hlen) || !write_all(kafd, body, strlen(body)) ||
            read_http_response(kafd, &r) != 0) {
            http_resp_free(&r);
            break;
        }
        if (r.status == 200 && extract_json_str_field(r.body, "baton", batons[i], 128)) {
            opened++;
        }
        http_resp_free(&r);
    }
    CHECK(opened == 300, "all 300 (>254 SHM & >75/worker) open interactive local-disk sessions succeeded on 1 KA socket");

    /* 301st session MUST hit global 503 MAX_SESSIONS */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"begin\":\"read_only\",\"sql\":\"SELECT 1\"}", &r) == 0
          && r.status == 503 && r.body && strstr(r.body, "MAX_SESSIONS") != NULL,
          "301st session rejected with global 503 MAX_SESSIONS");
    http_resp_free(&r);

    /* Close all 300 sessions cleanly */
    int closed = 0;
    for (int i = 0; i < opened && kafd >= 0; i++) {
        char body[256], hdr[256];
        snprintf(body, sizeof(body), "{\"baton\":\"%s\",\"close\":true}", batons[i]);
        int hlen = snprintf(hdr, sizeof(hdr),
                            "POST /v1/dbs/default/execute HTTP/1.1\r\nHost: localhost\r\n"
                            "Connection: keep-alive\r\nContent-Type: application/json\r\n"
                            "Content-Length: %zu\r\n\r\n", strlen(body));
        if (write_all(kafd, hdr, (size_t)hlen) && write_all(kafd, body, strlen(body)) &&
            read_http_response(kafd, &r) == 0 && r.status == 200) {
            closed++;
        }
        http_resp_free(&r);
    }
    if (kafd >= 0) close(kafd);
    free(batons);
    CHECK(closed == 300, "all 300 sessions closed cleanly");
    CHECK(daemon_core_metric_get(core, DAEMON_METRIC_SESSIONS_ACTIVE) == 0, "sessions_active returned to 0");

    /* 14b: Switch local disk DB to synchronous=FULL and hammer with 16 concurrent interactive threads */
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"PRAGMA synchronous=FULL\"}", &r) == 0 && r.status == 200,
          "enable PRAGMA synchronous=FULL");
    http_resp_free(&r);

    _Atomic int ok_commits = 0, errs = 0;
    pthread_t th[16];
    FullSyncWorkerCtx wctx[16];
    for (int i = 0; i < 16; i++) {
        wctx[i] = (FullSyncWorkerCtx){ port, i, 8, &ok_commits, &errs };
        pthread_create(&th[i], NULL, full_sync_worker_fn, &wctx[i]);
    }
    for (int i = 0; i < 16; i++) pthread_join(th[i], NULL);
    CHECK(atomic_load(&errs) == 0 && atomic_load(&ok_commits) == 128,
          "16 concurrent threads x 8 async synchronous=FULL interactive commits succeeded with 0 errors");

    int64_t fsum = -1;
    CHECK(http_req(port, "POST", "/v1/dbs/default/execute", NULL,
                   "{\"sql\":\"SELECT sum(v) FROM fs\"}", &r) == 0
          && r.status == 200 && extract_first_tagged_i64(r.body, &fsum) && fsum == 128,
          "async synchronous=FULL sum strictly equals 128");
    http_resp_free(&r);

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
    unlink(dbpath);
    unlink(shmpath);
}

int main(void) {
    test_auth_and_security();
    test_tagged_values_chunked_keepalive();
    test_exact_values_over_http();
    test_interactive_http_batons();
    test_baton_after_restart();
    test_two_requests_on_one_worker();
    test_interactive_ssi_conflict();
    test_mvcc_guardrails();
    test_multidb_datadir_unix_restart();
    test_s3_branching_snapshots_diff_sweep();
    test_concurrent_http_stress();
    test_disconnects_backpressure_and_limits();
    test_edge_cases_interactive_and_branching();
    test_real_http_s3_and_cache();
    test_rich_types_over_http();
    test_multitenant_hazards();
    test_high_concurrency_fixes();

    printf("\nDaemon server E2E suite: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
