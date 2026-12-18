/*
 * raft/jepsen_node.c — Standalone Multi-Process Jepsen Node Binary for the
 * Bedrock-Verified Raft Write-Back `db_object_store_ops` Tier + `libsqlite_mvcc`.
 *
 * Usage:
 *   build/raft-jepsen-node <data-dir> <s3-uri> <prefix> <node-id> \
 *       <base-raft-port> <base-http-port> <n-nodes> [flush-ms]
 *
 * HTTP/1.1 endpoints on 127.0.0.1:(base-http-port + node-id):
 *   POST /status         -> "Leader|Follower|Candidate term=<T> commit=<C> compact=<K> s3=<F>"
 *   POST /op             -> Executes linearizable SQL against `libsqlite_mvcc`:
 *                             id=<str>&f=read
 *                             id=<str>&f=write&v=<i64>
 *                             id=<str>&f=cas&v=<i64>&w=<i64>
 *                             id=<str>&f=txn&k=<i64>&v=<i64>&k2=<i64>
 *   POST /fault?cut=1|0  -> Toggle network partition (drop all peer RPC traffic)
 *   POST /flush          -> Trigger synchronous 4-phase S3 flush + WAL compaction
 *   POST /stats          -> Return full RaftNodeStats line
 *
 * Every mutating operation executes as a real ACID SQL transaction in `libsqlite_mvcc`
 * with an in-DB `_dedup(id TEXT PRIMARY KEY, reply TEXT)` table inside the same
 * transaction so client retries across leader crashes are exact-once without Raft SQL hacks.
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
#include "raft_store.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct NodeApp {
    RaftNodeHandle  *raft;
    char             prefix[512];
    pthread_mutex_t  eng_mu;
    db_engine       *eng;
    int              schema_ready;
    pthread_mutex_t  sql_mu; /* serializes local write-txns cleanly alongside sync_linearizable */
} NodeApp;

static NodeApp g_app;

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        off += (size_t)w;
    }
}

static void send_http(int fd, int code, const char *reason, const char *body) {
    size_t blen = body ? strlen(body) : 0;
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: text/plain\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        code, reason, blen);
    if (hlen > 0) send_all(fd, hdr, (size_t)hlen);
    if (body && blen > 0) send_all(fd, body, blen);
}

static int ensure_leader_engine(void) {
    if (!raft_node_is_leader(g_app.raft)) return -1;

    pthread_mutex_lock(&g_app.eng_mu);
    if (!g_app.eng) {
        /* Confirm quorum leadership before opening/initializing the object engine */
        if (raft_node_read_barrier(g_app.raft, 1200) != 0) {
            pthread_mutex_unlock(&g_app.eng_mu);
            return -1;
        }
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(g_app.raft, &rops, &rctx);
        if (db_engine_open_object(g_app.prefix, rops, rctx, 0, NULL, 0, 16, 0, &g_app.eng) != DB_OK) {
            g_app.eng = NULL;
            pthread_mutex_unlock(&g_app.eng_mu);
            return -1;
        }
    }

    if (!g_app.schema_ready) {
        int upd = 0;
        (void)db_engine_sync_remote(g_app.eng, &upd);
        db_conn *c = NULL;
        if (db_conn_open(g_app.eng, NULL, &c) == DB_OK) {
            /* Fast check if all 3 schema tables already exist (step to verify resolution!) */
            db_stmt *chk1 = NULL, *chk2 = NULL, *chk3 = NULL;
            int has_all = 0;
            if (db_prepare(c, "SELECT id FROM _dedup LIMIT 0", -1, &chk1, NULL) == DB_OK &&
                db_step_blocking(chk1) == DB_DONE &&
                db_prepare(c, "SELECT v FROM reg LIMIT 0", -1, &chk2, NULL) == DB_OK &&
                db_step_blocking(chk2) == DB_DONE &&
                db_prepare(c, "SELECT v FROM items LIMIT 0", -1, &chk3, NULL) == DB_OK &&
                db_step_blocking(chk3) == DB_DONE) {
                has_all = 1;
            }
            if (chk1) db_finalize(chk1);
            if (chk2) db_finalize(chk2);
            if (chk3) db_finalize(chk3);
            if (has_all) {
                g_app.schema_ready = 1;
            } else {
                static const char *ddls[4] = {
                    "CREATE TABLE IF NOT EXISTS _dedup(id TEXT PRIMARY KEY, reply TEXT)",
                    "CREATE TABLE IF NOT EXISTS reg(k INTEGER PRIMARY KEY, v INTEGER)",
                    "CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, k INTEGER, v INTEGER)",
                    "CREATE INDEX IF NOT EXISTS idx_items_k ON items(k)"
                };
                int ok = 1;
                for (int i = 0; i < 4; i++) {
                    char *err = NULL;
                    int rc = db_exec(c, ddls[i], &err);
                    if (rc != DB_OK) {
                        fprintf(stderr, "ddl[%d] failed rc=%d err=%s\n", i, rc, err ? err : "");
                        if (err) sqlite3_free(err);
                        ok = 0;
                        break;
                    }
                }
                if (ok) g_app.schema_ready = 1;
            }
            db_conn_close(c);
        }
    }

    int ready = (g_app.eng != NULL && g_app.schema_ready);
    pthread_mutex_unlock(&g_app.eng_mu);
    return ready ? 0 : -1;
}

/* Parse simple `key=val&key2=val2` query/body parameters */
static int get_param(const char *s, const char *name, char *out, size_t cap) {
    size_t nlen = strlen(name);
    const char *p = s;
    while (p && *p) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > nlen && memcmp(p, name, nlen) == 0 && p[nlen] == '=') {
            size_t vlen = seg - nlen - 1;
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, p + nlen + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
        p = amp ? amp + 1 : NULL;
    }
    return 0;
}

static int sanitize_id(const char *id) {
    if (!id || !id[0] || strlen(id) > 64) return 0;
    for (const char *p = id; *p; p++) {
        if (!(isalnum((unsigned char)*p) || *p == '-' || *p == '_' || *p == '.')) return 0;
    }
    return 1;
}

static int lookup_dedup(db_conn *c, const char *id, char *out, size_t cap) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT reply FROM _dedup WHERE id='%s'", id);
    db_stmt *st = NULL;
    if (db_prepare(c, sql, -1, &st, NULL) != DB_OK) return 0;
    int found = 0;
    if (db_step_blocking(st) == DB_ROW) {
        const char *txt = db_column_text(st, 0);
        if (txt) {
            snprintf(out, cap, "%s", txt);
            found = 1;
        }
    }
    db_finalize(st);
    return found;
}

static int read_reg_val(db_conn *c, int64_t *out_v) {
    *out_v = 0;
    db_stmt *st = NULL;
    int rc = db_prepare(c, "SELECT v FROM reg WHERE k=0", -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        *out_v = db_column_int64(st, 0);
        db_finalize(st);
        return DB_OK;
    }
    db_finalize(st);
    return (rc == DB_DONE) ? DB_OK : rc;
}

static int read_items_list(db_conn *c, int64_t k, char *out, size_t cap) {
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT v FROM items WHERE k=%" PRId64 " ORDER BY id", k);
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;

    size_t pos = 0;
    if (pos + 2 < cap) out[pos++] = '[';
    int first = 1;
    for (;;) {
        rc = db_step_blocking(st);
        if (rc == DB_ROW) {
            int64_t v = db_column_int64(st, 0);
            int n = snprintf(out + pos, cap - pos, "%s%" PRId64, first ? "" : " ", v);
            if (n < 0 || pos + (size_t)n + 2 >= cap) {
                db_finalize(st);
                return DB_ERROR;
            }
            pos += (size_t)n;
            first = 0;
        } else if (rc == DB_DONE) {
            break;
        } else {
            db_finalize(st);
            return rc;
        }
    }
    db_finalize(st);
    out[pos++] = ']';
    out[pos] = '\0';
    return DB_OK;
}

static void handle_op(int cfd, const char *body) {
    char id[80] = "";
    char fn[32] = "";
    char vs[64] = "", ws[64] = "", ks[64] = "", k2s[64] = "";

    if (!get_param(body, "f", fn, sizeof(fn))) {
        send_http(cfd, 400, "Bad Request", "missing f");
        return;
    }

    if (ensure_leader_engine() != 0) {
        send_http(cfd, 503, "Service Unavailable", "not-leader");
        return;
    }

    /* Linearizable read-only register GET */
    if (strcmp(fn, "read") == 0) {
        if (raft_node_sync_linearizable(g_app.raft, g_app.eng, 1200) != 0) {
            send_http(cfd, 503, "Service Unavailable", "barrier-failed");
            return;
        }
        db_conn *c = NULL;
        if (db_conn_open(g_app.eng, NULL, &c) != DB_OK) {
            send_http(cfd, 503, "Service Unavailable", "conn-failed");
            return;
        }
        int64_t val = 0;
        int rc = read_reg_val(c, &val);
        if (rc != DB_OK) {
            fprintf(stderr, "read_reg_val failed rc=%d err=%s\n", rc, db_errmsg(c));
            fflush(stderr);
            db_conn_close(c);
            send_http(cfd, 503, "Service Unavailable", "read-failed");
            return;
        }
        db_conn_close(c);
        char resp[64];
        snprintf(resp, sizeof(resp), "%" PRId64, val);
        send_http(cfd, 200, "OK", resp);
        return;
    }

    if (!get_param(body, "id", id, sizeof(id)) || !sanitize_id(id)) {
        send_http(cfd, 400, "Bad Request", "bad id");
        return;
    }

    int64_t v = get_param(body, "v", vs, sizeof(vs)) ? strtoll(vs, NULL, 10) : 0;
    int64_t w = get_param(body, "w", ws, sizeof(ws)) ? strtoll(ws, NULL, 10) : 0;
    int64_t k = get_param(body, "k", ks, sizeof(ks)) ? strtoll(ks, NULL, 10) : 0;
    int64_t k2 = get_param(body, "k2", k2s, sizeof(k2s)) ? strtoll(k2s, NULL, 10) : 0;

    /* Execute as an ACID SQLite transaction on the leader with in-DB `_dedup` table */
    pthread_mutex_lock(&g_app.sql_mu);

    if (raft_node_sync_linearizable(g_app.raft, g_app.eng, 1200) != 0) {
        pthread_mutex_unlock(&g_app.sql_mu);
        send_http(cfd, 503, "Service Unavailable", "not-leader");
        return;
    }

    db_conn *c = NULL;
    if (db_conn_open(g_app.eng, NULL, &c) != DB_OK) {
        pthread_mutex_unlock(&g_app.sql_mu);
        send_http(cfd, 503, "Service Unavailable", "conn-failed");
        return;
    }

    char *reply = (char *)malloc(65536);
    if (!reply) {
        db_conn_close(c);
        pthread_mutex_unlock(&g_app.sql_mu);
        send_http(cfd, 500, "Internal Server Error", "oom");
        return;
    }
    reply[0] = '\0';

    int ok = 0;
    for (int attempt = 0; attempt < 16; attempt++) {
        if (!raft_node_is_leader(g_app.raft)) break;

        if (db_begin(c, DB_READ_WRITE) != DB_OK) {
            break;
        }

        /* 1. Exact-once idempotent dedup check inside transaction */
        if (lookup_dedup(c, id, reply, 65536)) {
            db_rollback(c);
            ok = 1;
            break;
        }

        int tx_ok = 1;
        int need_commit = 1;

        if (strcmp(fn, "write") == 0) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO reg(k, v) VALUES(0, %" PRId64 ")", v);
            if (db_exec(c, sql, NULL) != DB_OK) tx_ok = 0;
            else snprintf(reply, 65536, "ok");
        } else if (strcmp(fn, "cas") == 0) {
            int64_t cur = 0;
            if (read_reg_val(c, &cur) != DB_OK) {
                tx_ok = 0;
            } else if (cur != v) {
                /* Failed CAS is linearized by the preceding `raft_node_sync_linearizable`! */
                snprintf(reply, 65536, "fail");
                need_commit = 0;
            } else {
                char sql[128];
                snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO reg(k, v) VALUES(0, %" PRId64 ")", w);
                if (db_exec(c, sql, NULL) != DB_OK) tx_ok = 0;
                else snprintf(reply, 65536, "ok");
            }
        } else if (strcmp(fn, "txn") == 0) {
            char sql[160];
            snprintf(sql, sizeof(sql), "INSERT INTO items(k, v) VALUES(%" PRId64 ", %" PRId64 ")", k, v);
            if (db_exec(c, sql, NULL) != DB_OK) {
                tx_ok = 0;
            } else if (read_items_list(c, k2, reply, 65536) != DB_OK) {
                tx_ok = 0;
            }
        } else {
            db_rollback(c);
            free(reply);
            db_conn_close(c);
            pthread_mutex_unlock(&g_app.sql_mu);
            send_http(cfd, 400, "Bad Request", "unknown f");
            return;
        }

        if (!tx_ok) {
            fprintf(stderr, "tx_op(%s) failed attempt=%d err=%s\n", fn, attempt, db_errmsg(c));
            fflush(stderr);
            db_rollback(c);
            int upd = 0;
            (void)db_engine_sync_remote(g_app.eng, &upd);
            sleep_ms(3);
            continue;
        }

        if (!need_commit) {
            db_rollback(c);
            ok = 1;
            break;
        }

        /* Record dedup reply atomically inside the SAME SQLite transaction! */
        size_t rlen = strlen(reply);
        char *ins = (char *)malloc(rlen + 160);
        if (!ins) {
            db_rollback(c);
            break;
        }
        snprintf(ins, rlen + 160, "INSERT INTO _dedup(id, reply) VALUES('%s', '%s')", id, reply);
        char *derr = NULL;
        int drc = db_exec(c, ins, &derr);
        free(ins);
        if (drc != DB_OK) {
            fprintf(stderr, "dedup insert failed rc=%d err=%s\n", drc, derr ? derr : db_errmsg(c));
            fflush(stderr);
            if (derr) sqlite3_free(derr);
            db_rollback(c);
            break;
        }

        int crc = db_commit(c);
        if (crc == DB_OK) {
            ok = 1;
            break;
        }
        fprintf(stderr, "db_commit failed rc=%d attempt=%d err=%s\n", crc, attempt, db_errmsg(c));
        fflush(stderr);
        db_rollback(c);
        if (crc == DB_CONFLICT) {
            int upd = 0;
            (void)db_engine_sync_remote(g_app.eng, &upd);
            sleep_ms(3);
            continue;
        }
        /* Commit failed (lost leadership / partition / timeout) -> return 503 for client retry with same id */
        break;
    }

    db_conn_close(c);
    pthread_mutex_unlock(&g_app.sql_mu);

    if (ok) {
        send_http(cfd, 200, "OK", reply);
    } else {
        send_http(cfd, 503, "Service Unavailable", "commit-failed");
    }
    free(reply);
}

static void *http_conn_worker(void *arg) {
    int cfd = *(int *)arg;
    free(arg);

    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    size_t cap = 8192, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(cfd); return NULL; }

    size_t hdr_end = 0;
    for (;;) {
        if (len + 1024 > cap) {
            cap *= 2;
            if (cap > 1024 * 1024) { free(buf); close(cfd); return NULL; }
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); close(cfd); return NULL; }
            buf = nb;
        }
        ssize_t r = recv(cfd, buf + len, cap - len, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); close(cfd); return NULL; }
        len += (size_t)r;
        for (size_t i = 0; i + 3 < len; i++) {
            if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
                hdr_end = i + 4;
                break;
            }
        }
        if (hdr_end > 0) break;
    }

    char method[16] = "", raw_target[512] = "", path[512] = "", query[256] = "";
    size_t content_len = 0;

    char *line_end = (char *)memchr(buf, '\r', hdr_end);
    if (!line_end) { free(buf); close(cfd); return NULL; }
    char req_line[600];
    size_t rllen = (size_t)(line_end - (char *)buf);
    if (rllen >= sizeof(req_line)) rllen = sizeof(req_line) - 1;
    memcpy(req_line, buf, rllen);
    req_line[rllen] = '\0';
    sscanf(req_line, "%15s %511s", method, raw_target);

    char *q = strchr(raw_target, '?');
    if (q) {
        size_t plen = (size_t)(q - raw_target);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, raw_target, plen);
        path[plen] = '\0';
        snprintf(query, sizeof(query), "%s", q + 1);
    } else {
        snprintf(path, sizeof(path), "%s", raw_target);
    }

    const char *p = line_end + 2;
    const char *end = (const char *)buf + hdr_end;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\r', (size_t)(end - p));
        if (!nl || nl == p) break;
        const char *colon = (const char *)memchr(p, ':', (size_t)(nl - p));
        if (colon) {
            size_t klen = (size_t)(colon - p);
            const char *val = colon + 1;
            while (val < nl && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(nl - val);
            if (klen == 14 && ci_eq_n(p, "content-length", 14)) {
                char tmp[32];
                size_t tl = vlen < 31 ? vlen : 31;
                memcpy(tmp, val, tl); tmp[tl] = '\0';
                content_len = (size_t)strtoull(tmp, NULL, 10);
            }
        }
        p = nl + 2;
    }

    size_t total_need = hdr_end + content_len;
    if (total_need + 1 > cap) {
        uint8_t *nb = (uint8_t *)realloc(buf, total_need + 1);
        if (!nb) { free(buf); close(cfd); return NULL; }
        buf = nb;
        cap = total_need + 1;
    }
    while (len < total_need) {
        ssize_t r = recv(cfd, buf + len, total_need - len, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); close(cfd); return NULL; }
        len += (size_t)r;
    }
    buf[total_need] = '\0';
    const char *body = (const char *)(buf + hdr_end);

    if (strcmp(path, "/status") == 0) {
        RaftNodeStats st;
        raft_node_get_stats(g_app.raft, &st);
        const char *rstr = st.role == 2 ? "Leader" : (st.role == 1 ? "Candidate" : "Follower");
        char out[256];
        snprintf(out, sizeof(out), "%s term=%llu commit=%llu compact=%llu s3=%llu flush_ok=%llu fenced=%llu",
                 rstr,
                 (unsigned long long)st.term,
                 (unsigned long long)st.commit_index,
                 (unsigned long long)st.compact_index,
                 (unsigned long long)st.s3_flushed_index,
                 (unsigned long long)st.s3_flush_ok,
                 (unsigned long long)st.s3_fenced_412);
        send_http(cfd, 200, "OK", out);
    } else if (strcmp(path, "/fault") == 0) {
        char cv[16] = "";
        if (get_param(query, "cut", cv, sizeof(cv))) {
            raft_node_set_partitioned(g_app.raft, atoi(cv) != 0 ? 1 : 0);
        }
        send_http(cfd, 200, "OK", "ok");
    } else if (strcmp(path, "/flush") == 0) {
        if (raft_node_flush_s3(g_app.raft) == 0) {
            send_http(cfd, 200, "OK", "flushed");
        } else {
            send_http(cfd, 503, "Service Unavailable", "flush-failed");
        }
    } else if (strcmp(path, "/op") == 0) {
        handle_op(cfd, body);
    } else {
        send_http(cfd, 404, "Not Found", "not found");
    }

    free(buf);
    close(cfd);
    return NULL;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 8) {
        fprintf(stderr, "usage: %s <data-dir> <s3-uri> <prefix> <node-id> <base-raft-port> <base-http-port> <n-nodes> [flush-ms]\n", argv[0]);
        return 1;
    }

    const char *data_dir = argv[1];
    const char *s3_uri   = argv[2];
    const char *prefix   = argv[3];
    uint64_t    node_id  = strtoull(argv[4], NULL, 10);
    int         base_r   = atoi(argv[5]);
    int         base_h   = atoi(argv[6]);
    size_t      n_nodes  = (size_t)atoi(argv[7]);
    uint32_t    flush_ms = argc > 8 ? (uint32_t)atoi(argv[8]) : 250;

    if (n_nodes == 0 || n_nodes > 9 || node_id < 1 || node_id > n_nodes) {
        fprintf(stderr, "invalid node-id or n-nodes\n");
        return 1;
    }

    memset(&g_app, 0, sizeof(g_app));
    snprintf(g_app.prefix, sizeof(g_app.prefix), "%s", prefix);
    pthread_mutex_init(&g_app.eng_mu, NULL);
    pthread_mutex_init(&g_app.sql_mu, NULL);

    RaftPeerAddr peers[9];
    for (size_t i = 0; i < n_nodes; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host    = "127.0.0.1";
        peers[i].port    = (uint16_t)(base_r + (int)(i + 1));
    }

    RaftNodeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.self_id            = node_id;
    cfg.peers              = peers;
    cfg.n_peers            = n_nodes;
    cfg.data_dir           = data_dir;
    cfg.prefix             = prefix;
    cfg.backing_s3_uri     = s3_uri;
    cfg.flush_interval_ms  = flush_ms;
    cfg.heartbeat_ms       = 35;
    cfg.election_min_ms    = 140;
    cfg.election_max_ms    = 280;
    cfg.propose_timeout_ms = 2000;

    if (raft_node_start(&cfg, &g_app.raft) != 0) {
        fprintf(stderr, "raft_node_start failed for node %llu\n", (unsigned long long)node_id);
        return 1;
    }

    int http_port = base_h + (int)node_id;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)http_port);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 128) != 0) {
        perror("bind/listen http");
        raft_node_stop(g_app.raft);
        close(lfd);
        return 1;
    }

    printf("READY node=%llu raft=%d http=%d\n",
           (unsigned long long)node_id, base_r + (int)node_id, http_port);
    fflush(stdout);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int *pfd = (int *)malloc(sizeof(int));
        if (!pfd) { close(cfd); continue; }
        *pfd = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, http_conn_worker, pfd) != 0) {
            close(cfd);
            free(pfd);
        }
        pthread_attr_destroy(&attr);
    }

    close(lfd);
    if (g_app.eng) db_engine_close(g_app.eng);
    raft_node_stop(g_app.raft);
    return 0;
}
