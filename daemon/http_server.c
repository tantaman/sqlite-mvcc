/*
 * daemon/http_server.c — Multi-Core Non-Blocking HTTP/1.1 Server Frontend
 *                        built on `DaemonCore` + Zero-Unsafe Bedrock Protocol Layer.
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "http_server.h"
#include "poller.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define IDLE_CONN_TIMEOUT_MS 60000ULL
#define MAX_READS_PER_TURN   8
#define BG_POOL_THREADS      4
#define BG_FWD_TIMEOUT_MS    3000ULL
#define BG_RYW_TIMEOUT_MS    1500ULL
#define BG_STRONG_TIMEOUT_MS 1500ULL
#define BG_READY_TIMEOUT_MS  500ULL

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static const char *http_reason_phrase(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 410: return "Gone";
        case 411: return "Length Required";
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 422: return "Unprocessable Entity";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        case 505: return "HTTP Version Not Supported";
        default:  return "Error";
    }
}

/* =========================================================================
 * Internal Types (Worker Inbox Messages, Connections & Routing Contexts)
 * ========================================================================= */

typedef enum {
    WMSG_ACCEPT_FD     = 1,
    WMSG_RUN_TASK      = 2,
    WMSG_TASK_DONE     = 3,
    WMSG_CANCEL_REQ    = 4,
    WMSG_BG_RESP       = 5,
    WMSG_BG_START_TASK = 6
} WorkerMsgKind;

typedef struct SavedForwardReq {
    int      method;
    char    *target;
    size_t   target_len;
    char    *bearer;
    size_t   bearer_len;
    uint8_t *body;
    size_t   body_len;
    int      consistency;
    uint64_t min_raft_index;
    int      routing;
    uint64_t hop;
    bool     keep_alive;
    bool     is_head;
} SavedForwardReq;

typedef struct BgResp {
    int      status;
    char     content_type[128];
    char    *body;
    size_t   body_len;
    bool     forwarded;
    bool     retry_after;
    bool     is_head;
    bool     has_raft_index;
    uint64_t raft_index;
    char     leader_url[256];
} BgResp;

typedef struct TaskRouteCtx {
    DaemonHttpServer *srv;
    uint16_t          origin_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
    SavedForwardReq  *fwd_req;
} TaskRouteCtx;

typedef struct WorkerMsg {
    WorkerMsgKind     kind;
    int               fd;
    uint64_t          conn_id;
    uint64_t          req_id;
    PipelineTask     *task;
    TaskRouteCtx     *rctx;
    BgResp           *bg_resp;
    struct WorkerMsg *next;
} WorkerMsg;

typedef enum {
    BGJOB_FORWARD      = 1,
    BGJOB_RYW_WAIT     = 2,
    BGJOB_STRONG_TASK  = 3,
    BGJOB_READY_LEADER = 4
} BgJobKind;

typedef struct BgJob {
    BgJobKind         kind;
    uint16_t          origin_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
    char              peer_url[256];
    uint64_t          min_raft_index;
    uint32_t          timeout_ms;
    bool              allow_forward;
    bool              keep_alive;
    bool              is_head;
    SavedForwardReq  *fwd;
    PipelineTask     *task;
    struct BgJob     *next;
} BgJob;

typedef struct HttpConn {
    uint64_t          conn_id;
    int               fd;
    uint32_t          poll_mask;
    HttpReqParser    *parser;

    uint8_t          *rx_buf;
    size_t            rx_len;
    size_t            rx_cap;

    char             *tx_buf;
    size_t            tx_len;
    size_t            tx_sent;
    size_t            tx_cap;

    bool              waiting_task;
    uint16_t          pending_worker_id;
    uint64_t          pending_req_id;
    bool              in_flight_counted;
    bool              in_rx_loop;
    bool              keep_alive;
    bool              close_after_write;
    bool              closing;
    uint64_t          last_activity_ms;

    struct HttpConn  *prev;
    struct HttpConn  *next;
} HttpConn;

typedef struct ConnMapSlot {
    uint64_t          conn_id; /* 0 = empty */
    HttpConn         *conn;
} ConnMapSlot;

typedef struct HttpWorker {
    DaemonHttpServer *srv;
    DaemonWorker     *dw;
    uint16_t          worker_id;
    pthread_t         thread;
    bool              started;

    DaemonPoller      poller;
    int               wake_pipe[2];
    _Atomic int       wake_pending;

    pthread_mutex_t   inbox_mu;
    WorkerMsg        *inbox_head;
    WorkerMsg        *inbox_tail;

    HttpConn         *conns_head;
    HttpConn         *conns_tail;
    ConnMapSlot      *conn_map;
    size_t            conn_map_cap;
    size_t            conn_count;
    HttpConn         *dead_conns;
    uint64_t          next_conn_id;
    uint64_t          next_req_id;
    uint64_t          last_housekeep_ms;
    uint64_t          last_maint_ms;
} HttpWorker;

struct DaemonHttpServer {
    DaemonCore       *core;
    int               tcp_fd;
    int               unix_fd;
    uint16_t          bound_port;
    bool              unlink_unix;
    char              unix_path[512];

    DaemonPoller      accept_poller;
    int               stop_pipe[2];
    pthread_t         accept_thread;
    bool              accept_started;
    _Atomic int       stopping;
    _Atomic uint32_t  active_conns;
    _Atomic uint64_t  rr_counter;

    HttpWorker       *workers;
    uint32_t          num_workers;

    /* Background non-blocking pool for Raft forwarding, RYW wait & ReadIndex */
    bool              bg_enabled;
    pthread_mutex_t   bg_mu;
    pthread_cond_t    bg_cv;
    bool              bg_stopping;
    BgJob            *bg_head;
    BgJob            *bg_tail;
    pthread_t         bg_threads[BG_POOL_THREADS];
    size_t            bg_started;
};

/* Sentinel udata tags for wake pipes and listeners in poller */
static char g_wake_tag;
static char g_tcp_tag;
static char g_unix_tag;
static char g_stop_tag;

/* =========================================================================
 * Worker Wake & MPSC Inbox
 * ========================================================================= */

static void http_worker_wake(HttpWorker *hw) {
    if (atomic_exchange_explicit(&hw->wake_pending, 1, memory_order_acq_rel) == 0) {
        uint8_t b = 1;
        ssize_t r = write(hw->wake_pipe[1], &b, 1);
        (void)r;
    }
}

static void http_worker_wake_cb(void *ctx) {
    http_worker_wake((HttpWorker *)ctx);
}

static void http_worker_push_msg(HttpWorker *hw, WorkerMsg *m) {
    m->next = NULL;
    pthread_mutex_lock(&hw->inbox_mu);
    if (hw->inbox_tail) hw->inbox_tail->next = m;
    else hw->inbox_head = m;
    hw->inbox_tail = m;
    pthread_mutex_unlock(&hw->inbox_mu);
    http_worker_wake(hw);
}

/* =========================================================================
 * Connection Helpers (Exclusively Accessed by Owning HttpWorker Thread)
 * ========================================================================= */

static inline size_t conn_map_hash(uint64_t conn_id, size_t mask) {
    uint64_t x = conn_id;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return (size_t)(x & (uint64_t)mask);
}

static bool worker_map_grow(HttpWorker *hw) {
    size_t ncap = hw->conn_map_cap ? (hw->conn_map_cap * 2) : 128;
    ConnMapSlot *nmap = (ConnMapSlot *)calloc(ncap, sizeof(ConnMapSlot));
    if (!nmap) return false;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < hw->conn_map_cap; i++) {
        uint64_t k = hw->conn_map[i].conn_id;
        if (k != 0) {
            size_t idx = conn_map_hash(k, mask);
            while (nmap[idx].conn_id != 0) idx = (idx + 1) & mask;
            nmap[idx] = hw->conn_map[i];
        }
    }
    free(hw->conn_map);
    hw->conn_map = nmap;
    hw->conn_map_cap = ncap;
    return true;
}

static bool worker_map_insert(HttpWorker *hw, HttpConn *c) {
    if (hw->conn_map_cap == 0 || (hw->conn_count + 1) * 10 >= hw->conn_map_cap * 7) {
        if (!worker_map_grow(hw)) return false;
    }
    size_t mask = hw->conn_map_cap - 1;
    size_t idx = conn_map_hash(c->conn_id, mask);
    while (hw->conn_map[idx].conn_id != 0) {
        idx = (idx + 1) & mask;
    }
    hw->conn_map[idx].conn_id = c->conn_id;
    hw->conn_map[idx].conn = c;
    hw->conn_count++;
    return true;
}

static void worker_map_remove(HttpWorker *hw, uint64_t conn_id) {
    if (conn_id == 0 || !hw->conn_map || hw->conn_map_cap == 0) return;
    size_t mask = hw->conn_map_cap - 1;
    size_t hole = conn_map_hash(conn_id, mask);
    for (;;) {
        uint64_t k = hw->conn_map[hole].conn_id;
        if (k == 0) return;
        if (k == conn_id) break;
        hole = (hole + 1) & mask;
    }
    hw->conn_count--;
    size_t cur = hole;
    for (;;) {
        cur = (cur + 1) & mask;
        uint64_t k = hw->conn_map[cur].conn_id;
        if (k == 0) break;
        size_t home = conn_map_hash(k, mask);
        if (((hole - home) & mask) < ((cur - home) & mask)) {
            hw->conn_map[hole] = hw->conn_map[cur];
            hole = cur;
        }
    }
    hw->conn_map[hole].conn_id = 0;
    hw->conn_map[hole].conn = NULL;
}

static void worker_sweep_dead_conns(HttpWorker *hw) {
    HttpConn *c = hw->dead_conns;
    hw->dead_conns = NULL;
    while (c) {
        HttpConn *next = c->next;
        free(c);
        c = next;
    }
}

static void conn_update_poll(HttpWorker *hw, HttpConn *c) {
    if (c->closing || c->fd < 0) return;
    uint32_t mask = 0;
    if (c->tx_sent < c->tx_len) {
        mask |= DAEMON_EV_WRITE;
    }
    if (!c->close_after_write) {
        /* Keep reading even while waiting_task so we detect EOF/disconnect immediately */
        mask |= DAEMON_EV_READ;
    }
    if (mask != c->poll_mask) {
        daemon_poller_update(&hw->poller, c->fd, c->poll_mask, mask, c);
        c->poll_mask = mask;
    }
}

static HttpConn *worker_find_conn(HttpWorker *hw, uint64_t conn_id) {
    if (conn_id == 0 || !hw->conn_map || hw->conn_map_cap == 0) return NULL;
    size_t mask = hw->conn_map_cap - 1;
    size_t idx = conn_map_hash(conn_id, mask);
    for (;;) {
        uint64_t k = hw->conn_map[idx].conn_id;
        if (k == conn_id) return hw->conn_map[idx].conn;
        if (k == 0) return NULL;
        idx = (idx + 1) & mask;
    }
}

static void worker_cancel_local_req(HttpWorker *hw, uint64_t req_id) {
    for (PipelineTask *t = hw->dw->active_head; t; t = t->next_active) {
        TaskRouteCtx *rctx = (TaskRouteCtx *)t->done_ctx;
        if (rctx && rctx->req_id == req_id) {
            daemon_worker_cancel_task(hw->dw, t);
            return;
        }
    }
}

static void conn_close(HttpWorker *hw, HttpConn *c) {
    if (!c || c->closing) return;
    c->closing = true;

    if (c->waiting_task) {
        uint64_t rid = c->pending_req_id;
        uint16_t wid = c->pending_worker_id;
        c->waiting_task = false;
        if (wid == hw->worker_id) {
            worker_cancel_local_req(hw, rid);
        } else if (wid < hw->srv->num_workers) {
            WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
            if (m) {
                m->kind = WMSG_CANCEL_REQ;
                m->req_id = rid;
                http_worker_push_msg(&hw->srv->workers[wid], m);
            }
        }
    }
    if (c->in_flight_counted) {
        c->in_flight_counted = false;
        atomic_fetch_sub_explicit(&hw->srv->core->metrics.requests_in_flight,
                                  1, memory_order_relaxed);
    }

    if (c->fd >= 0) {
        if (c->poll_mask != 0) {
            daemon_poller_update(&hw->poller, c->fd, c->poll_mask, 0, NULL);
            c->poll_mask = 0;
        }
        close(c->fd);
        c->fd = -1;
        atomic_fetch_sub_explicit(&hw->srv->active_conns, 1, memory_order_relaxed);
    }

    worker_map_remove(hw, c->conn_id);

    /* Unlink from worker's connection list */
    if (c->prev) c->prev->next = c->next;
    else hw->conns_head = c->next;
    if (c->next) c->next->prev = c->prev;
    else hw->conns_tail = c->prev;
    c->prev = NULL;

    if (c->parser) { daemon_http_req_free(c->parser); c->parser = NULL; }
    free(c->rx_buf); c->rx_buf = NULL;
    free(c->tx_buf); c->tx_buf = NULL;

    /* Defer freeing the HttpConn shell until after the current event batch completes,
     * keeping kqueue dual-filter events and inline c->closing checks UAF-free. */
    c->next = hw->dead_conns;
    hw->dead_conns = c;
}

static void format_raft_headers(const DaemonCore *core,
                                bool forwarded, bool retry_after,
                                bool has_raft_idx, uint64_t raft_idx,
                                const char *override_leader_url,
                                char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!core || !core->raft) return;

    const char *role = daemon_raft_role_str(core);
    char lurl[256] = {0};
    if (override_leader_url && override_leader_url[0] != '\0') {
        snprintf(lurl, sizeof(lurl), "%s", override_leader_url);
    } else {
        daemon_raft_leader_url(core, lurl, sizeof(lurl));
    }
    uint64_t idx = has_raft_idx ? raft_idx : raft_node_last_applied(core->raft);

    size_t pos = 0;
    int n = snprintf(out + pos, cap - pos,
                     "X-MVCC-Role: %s\r\nX-MVCC-Raft-Index: %" PRIu64 "\r\n",
                     role, idx);
    if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    if (lurl[0] != '\0' && pos < cap) {
        n = snprintf(out + pos, cap - pos, "X-MVCC-Leader-URL: %s\r\n", lurl);
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    }
    if (forwarded && pos < cap) {
        n = snprintf(out + pos, cap - pos, "X-MVCC-Forwarded: 1\r\n");
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    }
    if (retry_after && pos < cap) {
        n = snprintf(out + pos, cap - pos, "Retry-After: 1\r\n");
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    }
}

static bool conn_queue_response_ex(HttpWorker *hw, HttpConn *c, int status,
                                   const char *content_type,
                                   const char *body, size_t body_len,
                                   bool keep_alive, bool add_www_auth,
                                   bool is_head, const char *extra_hdrs) {
    char auto_raft[512];
    const char *eh = extra_hdrs;
    if (!eh && hw && hw->srv && hw->srv->core && hw->srv->core->raft) {
        format_raft_headers(hw->srv->core, false, false, false, 0, NULL,
                            auto_raft, sizeof(auto_raft));
        eh = auto_raft;
    }
    char hdr[1280];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "%s"
        "%s"
        "\r\n",
        status, http_reason_phrase(status),
        content_type ? content_type : "application/json",
        body_len,
        keep_alive ? "keep-alive" : "close",
        add_www_auth ? "WWW-Authenticate: Bearer\r\n" : "",
        eh ? eh : "");
    if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) return false;
    size_t send_body = is_head ? 0 : body_len;
    size_t total = (size_t)hlen + send_body;

    if (c->tx_len + total > c->tx_cap) {
        size_t ncap = c->tx_cap ? c->tx_cap * 2 : 1024;
        while (ncap < c->tx_len + total) ncap *= 2;
        char *p = (char *)realloc(c->tx_buf, ncap);
        if (!p) return false;
        c->tx_buf = p;
        c->tx_cap = ncap;
    }
    memcpy(c->tx_buf + c->tx_len, hdr, (size_t)hlen);
    c->tx_len += (size_t)hlen;
    if (send_body > 0 && body) {
        memcpy(c->tx_buf + c->tx_len, body, send_body);
        c->tx_len += send_body;
    }
    if (!keep_alive) {
        c->close_after_write = true;
    }
    /* Caller immediately calls conn_flush_write(), which only arms DAEMON_EV_WRITE
     * if write() actually returns EAGAIN — avoiding redundant kevent/epoll_ctl calls. */
    return true;
}

static bool conn_queue_response(HttpWorker *hw, HttpConn *c, int status,
                                const char *content_type,
                                const char *body, size_t body_len,
                                bool keep_alive, bool add_www_auth,
                                bool is_head) {
    return conn_queue_response_ex(hw, c, status, content_type, body, body_len,
                                  keep_alive, add_www_auth, is_head, NULL);
}

static void conn_queue_not_leader(HttpWorker *hw, HttpConn *c,
                                  const char *msg, bool keep_alive) {
    DaemonCore *core = hw->srv->core;
    DaemonBuf errb;
    daemon_buf_init(&errb, 256, 0);
    daemon_format_not_leader_json(core, &errb, msg);
    char eh[512];
    format_raft_headers(core, false, true, false, 0, NULL, eh, sizeof(eh));
    conn_queue_response_ex(hw, c, 503, "application/json",
                           errb.data ? errb.data : "{}", errb.len,
                           keep_alive, false, false, eh);
    daemon_buf_free(&errb);
    atomic_fetch_add_explicit(&core->metrics.raft_not_leader_total, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&core->metrics.errors_total, 1, memory_order_relaxed);
}

static void conn_queue_error(HttpWorker *hw, HttpConn *c, int status,
                             const char *code, const char *msg, bool keep_alive) {
    DaemonBuf errb;
    daemon_buf_init(&errb, 256, 0);
    daemon_format_error_json(&errb, code, 0, msg);
    conn_queue_response(hw, c, status, "application/json",
                        errb.data ? errb.data : "{}", errb.len,
                        keep_alive, status == 401, false);
    daemon_buf_free(&errb);
    atomic_fetch_add_explicit(&hw->srv->core->metrics.errors_total, 1, memory_order_relaxed);
}

static void conn_flush_write(HttpWorker *hw, HttpConn *c) {
    if (c->closing || c->fd < 0) return;
    while (c->tx_sent < c->tx_len) {
        ssize_t n = write(c->fd, c->tx_buf + c->tx_sent, c->tx_len - c->tx_sent);
        if (n > 0) {
            c->tx_sent += (size_t)n;
            c->last_activity_ms = daemon_now_ms();
            atomic_fetch_add_explicit(&hw->srv->core->metrics.bytes_out,
                                      (uint64_t)n, memory_order_relaxed);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        /* Broken pipe / reset */
        conn_close(hw, c);
        return;
    }
    if (c->tx_sent == c->tx_len) {
        c->tx_len = 0;
        c->tx_sent = 0;
        if (c->close_after_write) {
            conn_close(hw, c);
            return;
        }
    }
    conn_update_poll(hw, c);
}

/* =========================================================================
 * Raft Non-Blocking Background Pool (Forwarding, RYW Wait & ReadIndex)
 * ========================================================================= */

static void saved_fwd_free(SavedForwardReq *r) {
    if (!r) return;
    free(r->target);
    free(r->bearer);
    free(r->body);
    free(r);
}

static SavedForwardReq *saved_fwd_new(int method,
                                      const char *target, size_t tlen,
                                      const char *bearer, size_t blen,
                                      const uint8_t *body, size_t body_len,
                                      int consistency, uint64_t min_raft_index,
                                      int routing, uint64_t hop,
                                      bool keep_alive) {
    SavedForwardReq *r = (SavedForwardReq *)calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->method = method;
    r->consistency = consistency;
    r->min_raft_index = min_raft_index;
    r->routing = routing;
    r->hop = hop;
    r->keep_alive = keep_alive;
    r->is_head = (method == DAEMON_HTTP_HEAD);
    r->target = (char *)malloc(tlen + 1);
    if (!r->target) { saved_fwd_free(r); return NULL; }
    if (tlen > 0) memcpy(r->target, target, tlen);
    r->target[tlen] = '\0';
    r->target_len = tlen;
    if (blen > 0 && bearer) {
        r->bearer = (char *)malloc(blen + 1);
        if (!r->bearer) { saved_fwd_free(r); return NULL; }
        memcpy(r->bearer, bearer, blen);
        r->bearer[blen] = '\0';
        r->bearer_len = blen;
    }
    if (body_len > 0 && body) {
        r->body = (uint8_t *)malloc(body_len);
        if (!r->body) { saved_fwd_free(r); return NULL; }
        memcpy(r->body, body, body_len);
        r->body_len = body_len;
    }
    return r;
}

static void bg_resp_free(BgResp *r) {
    if (!r) return;
    free(r->body);
    free(r);
}

static void task_route_ctx_free(TaskRouteCtx *rctx) {
    if (!rctx) return;
    saved_fwd_free(rctx->fwd_req);
    free(rctx);
}

static void bg_job_free(BgJob *j) {
    if (!j) return;
    saved_fwd_free(j->fwd);
    if (j->task) {
        if (j->task->done_ctx) {
            task_route_ctx_free((TaskRouteCtx *)j->task->done_ctx);
            j->task->done_ctx = NULL;
        }
        daemon_task_free(j->task);
    }
    free(j);
}

static bool bg_enqueue(DaemonHttpServer *srv, BgJob *job) {
    if (!srv || !srv->bg_enabled || !job) return false;
    job->next = NULL;
    pthread_mutex_lock(&srv->bg_mu);
    if (srv->bg_stopping || atomic_load_explicit(&srv->stopping, memory_order_acquire) != 0) {
        pthread_mutex_unlock(&srv->bg_mu);
        return false;
    }
    if (srv->bg_tail) srv->bg_tail->next = job;
    else srv->bg_head = job;
    srv->bg_tail = job;
    pthread_cond_signal(&srv->bg_cv);
    pthread_mutex_unlock(&srv->bg_mu);
    return true;
}

static void bg_post_resp(DaemonHttpServer *srv, uint16_t origin_worker,
                         uint64_t conn_id, uint64_t req_id, BgResp *resp) {
    if (!srv || origin_worker >= srv->num_workers || !resp) {
        bg_resp_free(resp);
        return;
    }
    WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
    if (!m) {
        bg_resp_free(resp);
        return;
    }
    m->kind = WMSG_BG_RESP;
    m->conn_id = conn_id;
    m->req_id = req_id;
    m->bg_resp = resp;
    http_worker_push_msg(&srv->workers[origin_worker], m);
}

static BgResp *bg_make_not_leader_resp(const DaemonCore *core, const char *msg, bool is_head) {
    BgResp *r = (BgResp *)calloc(1, sizeof(*r));
    if (!r) return NULL;
    DaemonBuf b;
    daemon_buf_init(&b, 256, 0);
    daemon_format_not_leader_json(core, &b, msg);
    r->status = 503;
    snprintf(r->content_type, sizeof(r->content_type), "application/json");
    r->body = b.data;
    r->body_len = b.len;
    r->retry_after = true;
    r->is_head = is_head;
    return r;
}

static BgResp *bg_make_json_resp(int status, const char *json, bool retry_after, bool is_head) {
    BgResp *r = (BgResp *)calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->status = status;
    snprintf(r->content_type, sizeof(r->content_type), "application/json");
    size_t len = json ? strlen(json) : 0;
    r->body = (char *)malloc(len + 1);
    if (r->body) {
        if (len > 0) memcpy(r->body, json, len);
        r->body[len] = '\0';
        r->body_len = len;
    }
    r->retry_after = retry_after;
    r->is_head = is_head;
    return r;
}

static const char *http_method_str(int method) {
    switch (method) {
        case DAEMON_HTTP_GET:     return "GET";
        case DAEMON_HTTP_POST:    return "POST";
        case DAEMON_HTTP_PUT:     return "PUT";
        case DAEMON_HTTP_DELETE:  return "DELETE";
        case DAEMON_HTTP_HEAD:    return "HEAD";
        case DAEMON_HTTP_OPTIONS: return "OPTIONS";
        default:                  return "POST";
    }
}

static const char *consistency_str(int c) {
    switch (c) {
        case DAEMON_CONSISTENCY_EVENTUAL: return "eventual";
        case DAEMON_CONSISTENCY_SESSION:  return "session";
        case DAEMON_CONSISTENCY_STRONG:   return "strong";
        default:                          return NULL;
    }
}

static bool parse_http_peer_url(const char *url, char *host, size_t hcap,
                                char *port, size_t pcap,
                                char *base_path, size_t bcap) {
    if (!url) return false;
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    else return false; /* Plain HTTP peer forwarding */

    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    if (slash) {
        size_t blen = strlen(slash);
        while (blen > 0 && slash[blen - 1] == '/') blen--;
        if (blen >= bcap) blen = bcap - 1;
        if (blen > 0) memcpy(base_path, slash, blen);
        base_path[blen] = '\0';
    } else {
        base_path[0] = '\0';
    }

    snprintf(port, pcap, "80");
    if (*p == '[') {
        const char *rb = memchr(p, ']', (size_t)(host_end - p));
        if (!rb) return false;
        size_t hl = (size_t)(rb - (p + 1));
        if (hl == 0 || hl >= hcap) return false;
        memcpy(host, p + 1, hl);
        host[hl] = '\0';
        if (rb + 1 < host_end && rb[1] == ':') {
            size_t pl = (size_t)(host_end - (rb + 2));
            if (pl == 0 || pl >= pcap) return false;
            memcpy(port, rb + 2, pl);
            port[pl] = '\0';
        }
        return true;
    }

    const char *colon = NULL;
    for (const char *q = p; q < host_end; q++) {
        if (*q == ':') colon = q;
    }
    if (colon) {
        size_t hl = (size_t)(colon - p);
        size_t pl = (size_t)(host_end - (colon + 1));
        if (hl == 0 || hl >= hcap || pl == 0 || pl >= pcap) return false;
        memcpy(host, p, hl);
        host[hl] = '\0';
        memcpy(port, colon + 1, pl);
        port[pl] = '\0';
    } else {
        size_t hl = (size_t)(host_end - p);
        if (hl == 0 || hl >= hcap) return false;
        memcpy(host, p, hl);
        host[hl] = '\0';
    }
    return true;
}

static bool poll_fd_wait(DaemonHttpServer *srv, int fd, short events, uint64_t deadline_ms) {
    for (;;) {
        if (atomic_load_explicit(&srv->stopping, memory_order_acquire) != 0) return false;
        uint64_t now = daemon_now_ms();
        if (now >= deadline_ms) return false;
        uint64_t rem = deadline_ms - now;
        int wait_ms = (rem > 100) ? 100 : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r = poll(&pfd, 1, wait_ms);
        if (r > 0) return true;
        if (r < 0 && errno != EINTR) return false;
    }
}

static int connect_peer_nonblock(DaemonHttpServer *srv, const char *host,
                                 const char *port, uint64_t deadline_ms) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        set_nonblock(fd);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            if (poll_fd_wait(srv, fd, POLLOUT, deadline_ms)) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                    break;
                }
            }
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static bool send_all_nb(DaemonHttpServer *srv, int fd, const uint8_t *buf,
                        size_t len, uint64_t deadline_ms) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!poll_fd_wait(srv, fd, POLLOUT, deadline_ms)) return false;
            continue;
        }
        return false;
    }
    return true;
}

static BgResp *forward_http_to_peer(DaemonHttpServer *srv, const char *peer_url,
                                    const SavedForwardReq *req) {
    DaemonCore *core = srv->core;
    char host[256] = {0}, port[32] = {0}, base_path[256] = {0};
    if (!parse_http_peer_url(peer_url, host, sizeof(host), port, sizeof(port),
                             base_path, sizeof(base_path))) {
        return bg_make_not_leader_resp(core, "invalid Raft leader HTTP URL", req->is_head);
    }

    uint64_t deadline = daemon_now_ms() + BG_FWD_TIMEOUT_MS;
    int fd = connect_peer_nonblock(srv, host, port, deadline);
    if (fd < 0) {
        return bg_make_not_leader_resp(core, "failed to connect to Raft leader", req->is_head);
    }

    DaemonBuf hbuf;
    daemon_buf_init(&hbuf, 512, 65536);
    daemon_buf_append_str(&hbuf, http_method_str(req->method));
    daemon_buf_append_char(&hbuf, ' ');
    if (base_path[0]) daemon_buf_append_str(&hbuf, base_path);
    daemon_buf_append(&hbuf, req->target, req->target_len);
    daemon_buf_append_str(&hbuf, " HTTP/1.1\r\nHost: ");
    if (strchr(host, ':') != NULL) {
        daemon_buf_append_char(&hbuf, '[');
        daemon_buf_append_str(&hbuf, host);
        daemon_buf_append_char(&hbuf, ']');
    } else {
        daemon_buf_append_str(&hbuf, host);
    }
    daemon_buf_append_char(&hbuf, ':');
    daemon_buf_append_str(&hbuf, port);
    daemon_buf_append_str(&hbuf, "\r\nContent-Type: application/json\r\nContent-Length: ");
    daemon_buf_append_u64(&hbuf, (uint64_t)req->body_len);
    daemon_buf_append_str(&hbuf, "\r\nConnection: close\r\nX-MVCC-Hop: ");
    daemon_buf_append_u64(&hbuf, req->hop + 1);
    daemon_buf_append_str(&hbuf, "\r\n");
    if (req->bearer && req->bearer_len > 0) {
        daemon_buf_append_str(&hbuf, "Authorization: Bearer ");
        daemon_buf_append(&hbuf, req->bearer, req->bearer_len);
        daemon_buf_append_str(&hbuf, "\r\n");
    }
    const char *cstr = consistency_str(req->consistency);
    if (cstr) {
        daemon_buf_append_str(&hbuf, "X-MVCC-Consistency: ");
        daemon_buf_append_str(&hbuf, cstr);
        daemon_buf_append_str(&hbuf, "\r\n");
    }
    if (req->min_raft_index > 0) {
        daemon_buf_append_str(&hbuf, "X-MVCC-Min-Raft-Index: ");
        daemon_buf_append_u64(&hbuf, req->min_raft_index);
        daemon_buf_append_str(&hbuf, "\r\n");
    }
    daemon_buf_append_str(&hbuf, "\r\n");

    bool ok = !hbuf.overflow &&
              send_all_nb(srv, fd, (const uint8_t *)hbuf.data, hbuf.len, deadline) &&
              (req->body_len == 0 || send_all_nb(srv, fd, req->body, req->body_len, deadline));
    daemon_buf_free(&hbuf);
    if (!ok) {
        close(fd);
        return bg_make_not_leader_resp(core, "failed to send request to Raft leader", req->is_head);
    }

    size_t max_resp = (size_t)core->cfg.max_response_bytes + 65536;
    if (max_resp < 262144) max_resp = 262144;
    size_t cap = 4096, len = 0;
    char *raw = (char *)malloc(cap);
    if (!raw) {
        close(fd);
        return bg_make_json_resp(500, "{\"error\":{\"code\":\"NOMEM\",\"message\":\"out of memory\"}}",
                                 false, req->is_head);
    }

    bool hdr_done = false;
    size_t hdr_end = 0;
    bool has_cl = false;
    size_t content_len = 0;
    int status = 0;
    char ctype[128] = "application/json";
    bool has_ridx = false;
    uint64_t ridx = 0;
    char lurl[256] = {0};

    for (;;) {
        if (hdr_done && has_cl && len >= hdr_end + content_len) break;
        if (len + 4096 > cap) {
            if (cap >= max_resp) break;
            size_t ncap = cap * 2;
            if (ncap > max_resp) ncap = max_resp;
            char *p = (char *)realloc(raw, ncap);
            if (!p) { ok = false; break; }
            raw = p;
            cap = ncap;
        }
        ssize_t r = recv(fd, raw + len, cap - len - 1, 0);
        if (r > 0) {
            len += (size_t)r;
            raw[len] = '\0';
            if (!hdr_done) {
                char *sep = strstr(raw, "\r\n\r\n");
                if (sep) {
                    hdr_done = true;
                    hdr_end = (size_t)(sep - raw) + 4;
                    /* Parse status line */
                    char *sp = strchr(raw, ' ');
                    if (!sp || sp >= sep) { ok = false; break; }
                    status = atoi(sp + 1);
                    if (status < 100 || status > 599) { ok = false; break; }
                    /* Parse response headers */
                    char *line = strstr(raw, "\r\n");
                    while (line && line + 2 < sep) {
                        line += 2;
                        char *eol = strstr(line, "\r\n");
                        if (!eol || eol > sep) break;
                        char *col = memchr(line, ':', (size_t)(eol - line));
                        if (col) {
                            size_t nlen = (size_t)(col - line);
                            char *v = col + 1;
                            while (v < eol && (*v == ' ' || *v == '\t')) v++;
                            size_t vlen = (size_t)(eol - v);
                            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
                            if (nlen == 14 && strncasecmp(line, "Content-Length", 14) == 0) {
                                char tmp[32];
                                size_t cl = vlen < sizeof(tmp) - 1 ? vlen : sizeof(tmp) - 1;
                                memcpy(tmp, v, cl); tmp[cl] = '\0';
                                content_len = (size_t)strtoull(tmp, NULL, 10);
                                has_cl = true;
                            } else if (nlen == 12 && strncasecmp(line, "Content-Type", 12) == 0) {
                                size_t cl = vlen < sizeof(ctype) - 1 ? vlen : sizeof(ctype) - 1;
                                memcpy(ctype, v, cl); ctype[cl] = '\0';
                            } else if (nlen == 17 && strncasecmp(line, "X-MVCC-Raft-Index", 17) == 0) {
                                char tmp[32];
                                size_t cl = vlen < sizeof(tmp) - 1 ? vlen : sizeof(tmp) - 1;
                                memcpy(tmp, v, cl); tmp[cl] = '\0';
                                ridx = strtoull(tmp, NULL, 10);
                                has_ridx = true;
                            } else if (nlen == 17 && strncasecmp(line, "X-MVCC-Leader-URL", 17) == 0) {
                                size_t cl = vlen < sizeof(lurl) - 1 ? vlen : sizeof(lurl) - 1;
                                memcpy(lurl, v, cl); lurl[cl] = '\0';
                            }
                        }
                        line = eol;
                    }
                    if (req->is_head) break;
                }
            }
            continue;
        }
        if (r == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!poll_fd_wait(srv, fd, POLLIN, deadline)) { ok = false; break; }
            continue;
        }
        ok = false;
        break;
    }
    close(fd);

    if (!ok || !hdr_done || status == 0) {
        free(raw);
        return bg_make_not_leader_resp(core, "Raft leader closed connection while forwarding",
                                       req->is_head);
    }

    size_t blen = (len > hdr_end) ? (len - hdr_end) : 0;
    if (has_cl && blen > content_len) blen = content_len;
    BgResp *resp = (BgResp *)calloc(1, sizeof(*resp));
    if (!resp) {
        free(raw);
        return NULL;
    }
    resp->status = status;
    snprintf(resp->content_type, sizeof(resp->content_type), "%s", ctype);
    resp->body = (char *)malloc(blen + 1);
    if (resp->body) {
        if (blen > 0) memcpy(resp->body, raw + hdr_end, blen);
        resp->body[blen] = '\0';
        resp->body_len = blen;
    }
    free(raw);
    resp->forwarded = true;
    resp->retry_after = (status == 503);
    resp->is_head = req->is_head;
    resp->has_raft_index = has_ridx;
    resp->raft_index = ridx;
    snprintf(resp->leader_url, sizeof(resp->leader_url), "%s", lurl);

    atomic_fetch_add_explicit(&core->metrics.raft_forwarded_total, 1, memory_order_relaxed);
    return resp;
}

static void *bg_pool_main(void *arg) {
    DaemonHttpServer *srv = (DaemonHttpServer *)arg;
    DaemonCore *core = srv->core;

    for (;;) {
        pthread_mutex_lock(&srv->bg_mu);
        while (!srv->bg_head && !srv->bg_stopping) {
            pthread_cond_wait(&srv->bg_cv, &srv->bg_mu);
        }
        if (srv->bg_stopping) {
            pthread_mutex_unlock(&srv->bg_mu);
            break;
        }
        BgJob *job = srv->bg_head;
        srv->bg_head = job->next;
        if (!srv->bg_head) srv->bg_tail = NULL;
        pthread_mutex_unlock(&srv->bg_mu);
        job->next = NULL;

        if (job->kind == BGJOB_FORWARD) {
            BgResp *resp = forward_http_to_peer(srv, job->peer_url, job->fwd);
            bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            bg_job_free(job);
            continue;
        }

        if (job->kind == BGJOB_READY_LEADER) {
            int ok = 0;
            if (core->raft && raft_node_is_leader(core->raft) &&
                raft_node_read_barrier(core->raft, job->timeout_ms) == 0) {
                ok = 1;
            }
            BgResp *resp = bg_make_json_resp(
                ok ? 200 : 503,
                ok ? "{\"status\":\"ready\",\"role\":\"leader\"}" : "{\"status\":\"not_leader\"}",
                !ok, job->is_head);
            bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            bg_job_free(job);
            continue;
        }

        if (job->kind == BGJOB_RYW_WAIT) {
            atomic_fetch_add_explicit(&core->metrics.raft_ryw_waits_total, 1, memory_order_relaxed);
            uint64_t deadline = daemon_now_ms() + job->timeout_ms;
            int caught_up = -1;
            while (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0) {
                uint64_t now = daemon_now_ms();
                if (now >= deadline) break;
                uint32_t step = (deadline - now > 100) ? 100 : (uint32_t)(deadline - now);
                if (raft_node_wait_applied(core->raft, job->min_raft_index, step) == 0) {
                    caught_up = 0;
                    break;
                }
            }
            if (caught_up == 0 && atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0) {
                WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
                if (m) {
                    m->kind = WMSG_BG_START_TASK;
                    m->conn_id = job->conn_id;
                    m->req_id = job->req_id;
                    m->task = job->task;
                    job->task = NULL; /* transferred */
                    http_worker_push_msg(&srv->workers[job->origin_worker], m);
                }
                bg_job_free(job);
                continue;
            }
            /* Timed out or shutting down: fall back to leader forward if permitted */
            SavedForwardReq *fwd = NULL;
            if (job->task && job->task->done_ctx) {
                TaskRouteCtx *rc = (TaskRouteCtx *)job->task->done_ctx;
                fwd = rc->fwd_req;
                rc->fwd_req = NULL;
            }
            char lurl[256] = {0};
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                job->allow_forward && fwd && fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                BgResp *resp = forward_http_to_peer(srv, lurl, fwd);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            } else {
                BgResp *resp = bg_make_json_resp(
                    503,
                    "{\"error\":{\"code\":\"NOT_CAUGHT_UP\","
                    "\"message\":\"follower did not reach min_raft_index within timeout\"}}",
                    true, false);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            }
            saved_fwd_free(fwd);
            bg_job_free(job);
            continue;
        }

        if (job->kind == BGJOB_STRONG_TASK) {
            int ok = 0;
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                core->raft && raft_node_is_leader(core->raft) &&
                raft_node_read_barrier(core->raft, job->timeout_ms) == 0) {
                ok = 1;
            }
            if (ok && job->task) {
                job->task->strong_barrier_verified = true;
                WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
                if (m) {
                    m->kind = WMSG_BG_START_TASK;
                    m->conn_id = job->conn_id;
                    m->req_id = job->req_id;
                    m->task = job->task;
                    job->task = NULL; /* transferred */
                    http_worker_push_msg(&srv->workers[job->origin_worker], m);
                }
                bg_job_free(job);
                continue;
            }
            /* Leadership lost before/during ReadIndex: forward to new leader if known */
            SavedForwardReq *fwd = NULL;
            if (job->task && job->task->done_ctx) {
                TaskRouteCtx *rc = (TaskRouteCtx *)job->task->done_ctx;
                fwd = rc->fwd_req;
                rc->fwd_req = NULL;
            }
            char lurl[256] = {0};
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                job->allow_forward && fwd && fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                BgResp *resp = forward_http_to_peer(srv, lurl, fwd);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            } else {
                atomic_fetch_add_explicit(&core->metrics.raft_not_leader_total, 1, memory_order_relaxed);
                BgResp *resp = bg_make_not_leader_resp(core,
                    "quorum leadership check (ReadIndex) failed", false);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            }
            saved_fwd_free(fwd);
            bg_job_free(job);
            continue;
        }

        bg_job_free(job);
    }
    return NULL;
}

/* =========================================================================
 * Pipeline Task Completion Callback & Request Processing
 * ========================================================================= */

static int worker_process_rx(HttpWorker *hw, HttpConn *c);

static bool worker_submit_forward(HttpWorker *hw, HttpConn *c,
                                  const char *peer_url, SavedForwardReq *fwd,
                                  bool count_in_flight) {
    uint64_t req_id = ++hw->next_req_id;
    BgJob *job = (BgJob *)calloc(1, sizeof(*job));
    if (!job) {
        saved_fwd_free(fwd);
        return false;
    }
    job->kind = BGJOB_FORWARD;
    job->origin_worker = hw->worker_id;
    job->conn_id = c->conn_id;
    job->req_id = req_id;
    snprintf(job->peer_url, sizeof(job->peer_url), "%s", peer_url);
    job->keep_alive = fwd->keep_alive;
    job->is_head = fwd->is_head;
    job->fwd = fwd;

    c->waiting_task = true;
    c->pending_worker_id = hw->worker_id;
    c->pending_req_id = req_id;
    if (count_in_flight && !c->in_flight_counted) {
        c->in_flight_counted = true;
        atomic_fetch_add_explicit(&hw->srv->core->metrics.requests_in_flight,
                                  1, memory_order_relaxed);
    }
    if (!bg_enqueue(hw->srv, job)) {
        c->waiting_task = false;
        if (count_in_flight && c->in_flight_counted) {
            c->in_flight_counted = false;
            atomic_fetch_sub_explicit(&hw->srv->core->metrics.requests_in_flight,
                                      1, memory_order_relaxed);
        }
        bg_job_free(job);
        return false;
    }
    return true;
}

static void worker_deliver_bg_resp(HttpWorker *hw, uint64_t conn_id,
                                   uint64_t req_id, BgResp *resp) {
    HttpConn *c = worker_find_conn(hw, conn_id);
    if (c && !c->closing && c->waiting_task && c->pending_req_id == req_id) {
        c->waiting_task = false;
        if (c->in_flight_counted) {
            c->in_flight_counted = false;
            atomic_fetch_sub_explicit(&hw->srv->core->metrics.requests_in_flight,
                                      1, memory_order_relaxed);
        }
        bool ka = c->keep_alive &&
                  atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
        char eh[512];
        format_raft_headers(hw->srv->core, resp->forwarded, resp->retry_after,
                            resp->has_raft_index, resp->raft_index,
                            resp->leader_url[0] ? resp->leader_url : NULL,
                            eh, sizeof(eh));
        conn_queue_response_ex(hw, c, resp->status,
                               resp->content_type[0] ? resp->content_type : "application/json",
                               resp->body ? resp->body : "", resp->body_len,
                               ka, resp->status == 401, resp->is_head, eh);
        conn_flush_write(hw, c);
        if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
            worker_process_rx(hw, c);
        }
    }
    bg_resp_free(resp);
}

static void worker_deliver_bg_start_task(HttpWorker *hw, uint64_t conn_id,
                                         uint64_t req_id, PipelineTask *task) {
    HttpConn *c = worker_find_conn(hw, conn_id);
    if (!c || c->closing || !c->waiting_task || c->pending_req_id != req_id) {
        if (task->done_ctx) {
            task_route_ctx_free((TaskRouteCtx *)task->done_ctx);
            task->done_ctx = NULL;
        }
        daemon_task_free(task);
        return;
    }
    uint16_t target_wid = task->target_worker_id;
    c->pending_worker_id = target_wid;
    if (target_wid == hw->worker_id) {
        task->client_fd = c->fd;
        daemon_worker_start_task(hw->dw, task);
    } else {
        WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
        if (!m) {
            c->waiting_task = false;
            if (c->in_flight_counted) {
                c->in_flight_counted = false;
                atomic_fetch_sub_explicit(&hw->srv->core->metrics.requests_in_flight,
                                          1, memory_order_relaxed);
            }
            if (task->done_ctx) {
                task_route_ctx_free((TaskRouteCtx *)task->done_ctx);
                task->done_ctx = NULL;
            }
            daemon_task_free(task);
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", c->keep_alive);
            conn_flush_write(hw, c);
            return;
        }
        m->kind = WMSG_RUN_TASK;
        m->task = task;
        http_worker_push_msg(&hw->srv->workers[target_wid], m);
    }
}

static void worker_deliver_task_done(HttpWorker *hw, uint64_t conn_id,
                                     uint64_t req_id, PipelineTask *task,
                                     TaskRouteCtx *rctx) {
    HttpConn *c = worker_find_conn(hw, conn_id);
    DaemonCore *core = hw->srv->core;

    if (c && !c->closing && c->waiting_task && c->pending_req_id == req_id) {
        /* Transparent speculative-RO fallback: follower discovered this request needs the leader! */
        if (task->needs_leader_forward && core->raft != NULL) {
            SavedForwardReq *fwd = rctx ? rctx->fwd_req : NULL;
            if (rctx) rctx->fwd_req = NULL;
            bool allow_fwd = fwd && (fwd->routing == DAEMON_ROUTING_FORWARD ||
                                     (fwd->routing == DAEMON_ROUTING_DEFAULT &&
                                      !core->cfg.raft_no_forward));
            char lurl[256] = {0};
            if (allow_fwd && fwd && fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                if (worker_submit_forward(hw, c, lurl, fwd, false)) {
                    task_route_ctx_free(rctx);
                    daemon_task_free(task);
                    return;
                }
                fwd = NULL; /* already freed by worker_submit_forward on failure */
            }
            saved_fwd_free(fwd);
            c->waiting_task = false;
            if (c->in_flight_counted) {
                c->in_flight_counted = false;
                atomic_fetch_sub_explicit(&core->metrics.requests_in_flight,
                                          1, memory_order_relaxed);
            }
            bool ka = c->keep_alive &&
                      atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
            conn_queue_not_leader(hw, c, "writes must be executed on the Raft leader", ka);
            conn_flush_write(hw, c);
            task_route_ctx_free(rctx);
            daemon_task_free(task);
            if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
                worker_process_rx(hw, c);
            }
            return;
        }

        c->waiting_task = false;
        if (c->in_flight_counted) {
            c->in_flight_counted = false;
            atomic_fetch_sub_explicit(&core->metrics.requests_in_flight,
                                      1, memory_order_relaxed);
        }
        bool ka = c->keep_alive &&
                  atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
        char eh[512];
        format_raft_headers(core, false, task->lost_leadership,
                            core->raft != NULL, task->out_raft_index, NULL,
                            eh, sizeof(eh));
        conn_queue_response_ex(hw, c, task->http_status, "application/json",
                               task->resp_json.data ? task->resp_json.data : "{}",
                               task->resp_json.len, ka, false, false,
                               core->raft ? eh : NULL);
        conn_flush_write(hw, c);
        if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
            worker_process_rx(hw, c);
        }
    }
    task_route_ctx_free(rctx);
    daemon_task_free(task);
}

static void on_pipeline_task_done(PipelineTask *task, void *cb_ctx) {
    TaskRouteCtx *rctx = (TaskRouteCtx *)cb_ctx;
    if (!rctx) {
        daemon_task_free(task);
        return;
    }
    DaemonHttpServer *srv = rctx->srv;
    uint16_t origin = rctx->origin_worker;
    uint64_t cid = rctx->conn_id;
    uint64_t rid = rctx->req_id;
    task->done_ctx = NULL;

    if (origin == task->target_worker_id) {
        worker_deliver_task_done(&srv->workers[origin], cid, rid, task, rctx);
    } else {
        WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
        if (m) {
            m->kind = WMSG_TASK_DONE;
            m->conn_id = cid;
            m->req_id = rid;
            m->task = task;
            m->rctx = rctx;
            http_worker_push_msg(&srv->workers[origin], m);
        } else {
            task_route_ctx_free(rctx);
            daemon_task_free(task);
        }
    }
}

static uint32_t peek_v2_baton_node_id(const char *tok, size_t tlen) {
    if (!tok || tlen == 0 || tlen > 120) return 0;
    uint8_t raw[64];
    int64_t dlen = daemon_b64url_decode((const uint8_t *)tok, (uint64_t)tlen,
                                        raw, sizeof(raw));
    if (dlen != 48 || raw[0] != 2) return 0;
    return ((uint32_t)raw[28] << 24) |
           ((uint32_t)raw[29] << 16) |
           ((uint32_t)raw[30] << 8) |
           (uint32_t)raw[31];
}

static void dispatch_http_request(HttpWorker *hw, HttpConn *c,
                                  int method, const char *target, size_t tlen,
                                  const char *bearer, size_t blen,
                                  const uint8_t *body, size_t body_len,
                                  bool keep_alive,
                                  int req_consistency, int req_routing,
                                  uint64_t req_hop, uint64_t req_min_raft) {
    DaemonCore *core = hw->srv->core;
    atomic_fetch_add_explicit(&core->metrics.requests_total, 1, memory_order_relaxed);
    c->keep_alive = keep_alive;

    DaemonRoute *route = daemon_route_parse(method, (const uint8_t *)target, (uint64_t)tlen);
    int rid = route ? daemon_route_id(route) : DAEMON_ROUTE_BAD_REQUEST;

    /* 1. CORS Preflight & Unauthenticated Health Probes */
    if (rid == DAEMON_ROUTE_OPTIONS) {
        char opt_hdr[] =
            "HTTP/1.1 204 No Content\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Authorization, Content-Type, X-MVCC-Consistency, X-MVCC-Min-Raft-Index, X-MVCC-Bookmark, X-MVCC-Routing\r\n"
            "Access-Control-Max-Age: 86400\r\n"
            "Content-Length: 0\r\n"
            "Connection: keep-alive\r\n\r\n";
        if (c->tx_len + sizeof(opt_hdr) - 1 > c->tx_cap) {
            size_t ncap = c->tx_len + sizeof(opt_hdr) + 64;
            char *p = (char *)realloc(c->tx_buf, ncap);
            if (p) { c->tx_buf = p; c->tx_cap = ncap; }
        }
        if (c->tx_buf && c->tx_len + sizeof(opt_hdr) - 1 <= c->tx_cap) {
            memcpy(c->tx_buf + c->tx_len, opt_hdr, sizeof(opt_hdr) - 1);
            c->tx_len += sizeof(opt_hdr) - 1;
        }
        if (route) daemon_route_free(route);
        return;
    }
    if (rid == DAEMON_ROUTE_HEALTHZ) {
        const char *ok = "{\"status\":\"ok\"}";
        conn_queue_response(hw, c, 200, "application/json", ok, strlen(ok),
                            keep_alive, false, method == DAEMON_HTTP_HEAD);
        if (route) daemon_route_free(route);
        return;
    }
    if (rid == DAEMON_ROUTE_READYZ) {
        int ready_leader = route ? daemon_route_ready_leader(route) : 0;
        if (route) daemon_route_free(route);
        bool down = atomic_load_explicit(&core->shutting_down, memory_order_acquire) != 0;
        if (down) {
            const char *msg = "{\"status\":\"shutting_down\"}";
            conn_queue_response(hw, c, 503, "application/json", msg, strlen(msg),
                                false, false, method == DAEMON_HTTP_HEAD);
            return;
        }
        if (core->raft != NULL) {
            if (!raft_node_is_healthy(core->raft)) {
                const char *msg = "{\"status\":\"unhealthy\"}";
                conn_queue_response(hw, c, 503, "application/json", msg, strlen(msg),
                                    keep_alive, false, method == DAEMON_HTTP_HEAD);
                return;
            }
            if (ready_leader) {
                if (!raft_node_is_leader(core->raft)) {
                    const char *msg = "{\"status\":\"not_leader\"}";
                    conn_queue_response(hw, c, 503, "application/json", msg, strlen(msg),
                                        keep_alive, false, method == DAEMON_HTTP_HEAD);
                    return;
                }
                /* Confirm live quorum leadership off the reactor thread via Raft §8 ReadIndex */
                uint64_t req_id = ++hw->next_req_id;
                BgJob *job = (BgJob *)calloc(1, sizeof(*job));
                if (job) {
                    job->kind = BGJOB_READY_LEADER;
                    job->origin_worker = hw->worker_id;
                    job->conn_id = c->conn_id;
                    job->req_id = req_id;
                    job->timeout_ms = BG_READY_TIMEOUT_MS;
                    job->keep_alive = keep_alive;
                    job->is_head = (method == DAEMON_HTTP_HEAD);
                    c->waiting_task = true;
                    c->pending_worker_id = hw->worker_id;
                    c->pending_req_id = req_id;
                    c->in_flight_counted = true;
                    atomic_fetch_add_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);
                    if (bg_enqueue(hw->srv, job)) return;
                    c->waiting_task = false;
                    c->in_flight_counted = false;
                    atomic_fetch_sub_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);
                    bg_job_free(job);
                }
                const char *msg = "{\"status\":\"shutting_down\"}";
                conn_queue_response(hw, c, 503, "application/json", msg, strlen(msg),
                                    false, false, method == DAEMON_HTTP_HEAD);
                return;
            }
            if (raft_node_leader_id(core->raft) == 0) {
                const char *msg = "{\"status\":\"no_leader\"}";
                conn_queue_response(hw, c, 503, "application/json", msg, strlen(msg),
                                    keep_alive, false, method == DAEMON_HTTP_HEAD);
                return;
            }
        }
        const char *msg = "{\"status\":\"ready\"}";
        conn_queue_response(hw, c, 200, "application/json", msg, strlen(msg),
                            keep_alive, false, method == DAEMON_HTTP_HEAD);
        return;
    }

    if (rid == DAEMON_ROUTE_BAD_REQUEST) {
        conn_queue_error(hw, c, 400, "BAD_REQUEST", "invalid route, db name, or ref parameter",
                         keep_alive);
        if (route) daemon_route_free(route);
        return;
    }
    if (rid == DAEMON_ROUTE_NOT_FOUND) {
        conn_queue_error(hw, c, 404, "NOT_FOUND", "route not found", keep_alive);
        if (route) daemon_route_free(route);
        return;
    }
    if (rid == DAEMON_ROUTE_METHOD_NOT_ALLOWED) {
        conn_queue_error(hw, c, 405, "METHOD_NOT_ALLOWED", "HTTP method not allowed", keep_alive);
        if (route) daemon_route_free(route);
        return;
    }

    /* 2. Constant-Time Bearer Auth Check */
    DaemonRole role = daemon_authenticate(core, bearer, blen);
    if (role == DAEMON_ROLE_NONE) {
        conn_queue_error(hw, c, 401, "UNAUTHORIZED", "missing or invalid bearer token", keep_alive);
        daemon_route_free(route);
        return;
    }

    /* Role scope checks for admin/mutation routes */
    bool need_rw = (rid == DAEMON_ROUTE_BRANCH_CREATE ||
                    rid == DAEMON_ROUTE_SNAP_CREATE ||
                    rid == DAEMON_ROUTE_DB_SYNC);
    bool need_admin = (rid == DAEMON_ROUTE_BRANCH_DELETE ||
                       rid == DAEMON_ROUTE_BRANCH_PROMOTE ||
                       rid == DAEMON_ROUTE_BRANCH_RESET ||
                       rid == DAEMON_ROUTE_SNAP_DELETE ||
                       rid == DAEMON_ROUTE_DB_CHECKPOINT ||
                       rid == DAEMON_ROUTE_DB_SWEEP ||
                       rid == DAEMON_ROUTE_CLUSTER_MEMBERS ||
                       rid == DAEMON_ROUTE_CLUSTER_MEMBER_DELETE);
    if ((need_admin && role < DAEMON_ROLE_ADMIN) ||
        (need_rw && role < DAEMON_ROLE_READWRITE)) {
        conn_queue_error(hw, c, 403, "FORBIDDEN", "insufficient token permissions", keep_alive);
        daemon_route_free(route);
        return;
    }

    /* Extract route metadata */
    char db_name[65]   = {0};
    char ref_name[129] = {0};
    char from_name[129] = {0};
    char to_name[129]  = {0};
    daemon_route_db_copy(route, (uint8_t *)db_name, sizeof(db_name));
    daemon_route_ref_copy(route, (uint8_t *)ref_name, sizeof(ref_name));
    daemon_route_from_copy(route, (uint8_t *)from_name, sizeof(from_name));
    daemon_route_to_copy(route, (uint8_t *)to_name, sizeof(to_name));
    int ref_kind = daemon_route_ref_kind(route);
    int from_kind = daemon_route_from_kind(route);
    int to_kind = daemon_route_to_kind(route);
    int inc_add_drop = daemon_route_include_add_drop(route);
    int route_has_grace = daemon_route_has_grace_ms(route);
    int64_t route_grace = daemon_route_grace_ms(route);
    uint64_t route_member_id = daemon_route_member_id(route);
    daemon_route_free(route);

    bool raft_on = (core->raft != NULL);
    bool is_leader = (!raft_on) || (raft_node_is_leader(core->raft) != 0);
    bool allow_forward = (req_routing == DAEMON_ROUTING_REJECT) ? false
                       : (req_routing == DAEMON_ROUTING_FORWARD ? true : !core->cfg.raft_no_forward);

    /* 3. SQL Data Plane (Async Pipeline / Execute with Piggybacked Interactive Batons) */
    if (rid == DAEMON_ROUTE_DB_PIPELINE || rid == DAEMON_ROUTE_DB_EXECUTE) {
        bool is_exec = (rid == DAEMON_ROUTE_DB_EXECUTE);
        ParsedPipeline *pp = daemon_pipeline_parse(body ? body : (const uint8_t *)"",
                                                   (uint64_t)body_len, is_exec ? 1 : 0);
        if (!pp || !daemon_pipeline_ok(pp)) {
            char emsg[256] = "invalid JSON request";
            if (pp) {
                daemon_pipeline_err_copy(pp, (uint8_t *)emsg, sizeof(emsg));
                daemon_pipeline_free(pp);
            }
            conn_queue_error(hw, c, 400, "BAD_REQUEST", emsg, keep_alive);
            return;
        }

        /* Merge query ref and body ref (reject mismatch) */
        if (daemon_pipeline_has_ref(pp)) {
            char bref[129] = {0};
            daemon_pipeline_ref_copy(pp, (uint8_t *)bref, sizeof(bref));
            int brk = daemon_pipeline_ref_kind(pp);
            if (ref_name[0] != '\0' && (brk != ref_kind || strcmp(ref_name, bref) != 0)) {
                daemon_pipeline_free(pp);
                conn_queue_error(hw, c, 400, "BAD_REQUEST",
                                 "conflicting branch/snapshot between URL query and JSON body",
                                 keep_alive);
                return;
            }
            ref_kind = brk;
            snprintf(ref_name, sizeof(ref_name), "%s", bref);
        }

        /* Effective consistency & RYW bookmark (JSON body overrides HTTP headers) */
        int eff_consistency = daemon_pipeline_consistency(pp);
        if (eff_consistency == DAEMON_CONSISTENCY_DEFAULT) eff_consistency = req_consistency;
        uint64_t eff_min_raft = daemon_pipeline_min_raft_index(pp);
        if (eff_min_raft == 0) eff_min_raft = req_min_raft;
        if (eff_min_raft > 0 && eff_consistency == DAEMON_CONSISTENCY_DEFAULT) {
            eff_consistency = DAEMON_CONSISTENCY_SESSION;
        }

        bool has_baton = false;
        BatonInfo binfo;
        memset(&binfo, 0, sizeof(binfo));
        uint16_t target_wid = hw->worker_id;

        if (daemon_pipeline_has_baton(pp)) {
            char btok[128] = {0};
            int64_t btlen = daemon_pipeline_baton_copy(pp, (uint8_t *)btok, sizeof(btok));
            bool verified = (btlen > 0 && (size_t)btlen < sizeof(btok) &&
                             daemon_baton_verify(core->cfg.baton_secret,
                                                 (uint64_t)core->cfg.baton_secret_len,
                                                 (const uint8_t *)btok, (uint64_t)btlen, &binfo));
            if (verified && raft_on && binfo.node_id != 0 &&
                binfo.node_id != (uint32_t)core->cfg.raft_id) {
                /* Baton belongs to a different Raft peer (e.g., client hit LB follower) */
                daemon_pipeline_free(pp);
                char purl[256] = {0};
                if (allow_forward && req_hop == 0 &&
                    daemon_raft_peer_url(core, binfo.node_id, purl, sizeof(purl))) {
                    SavedForwardReq *fwd = saved_fwd_new(method, target, tlen, bearer, blen,
                                                         body, body_len, eff_consistency,
                                                         eff_min_raft, req_routing, req_hop, keep_alive);
                    if (fwd && worker_submit_forward(hw, c, purl, fwd, true)) return;
                }
                conn_queue_not_leader(hw, c, "session baton belongs to another cluster node", keep_alive);
                return;
            }
            if (!verified) {
                /* If per-node baton secrets differ, peek unverified v2 node_id on hop 0 and let
                 * the owning peer run full constant-time HMAC verification (max 1 hop). */
                if (raft_on && allow_forward && req_hop == 0 && btlen > 0 && (size_t)btlen < sizeof(btok)) {
                    uint32_t peek_nid = peek_v2_baton_node_id(btok, (size_t)btlen);
                    char purl[256] = {0};
                    if (peek_nid != 0 && peek_nid != (uint32_t)core->cfg.raft_id &&
                        daemon_raft_peer_url(core, peek_nid, purl, sizeof(purl))) {
                        daemon_pipeline_free(pp);
                        SavedForwardReq *fwd = saved_fwd_new(method, target, tlen, bearer, blen,
                                                             body, body_len, eff_consistency,
                                                             eff_min_raft, req_routing, req_hop, keep_alive);
                        if (fwd && worker_submit_forward(hw, c, purl, fwd, true)) return;
                        conn_queue_not_leader(hw, c, "failed to forward session baton to owning node", keep_alive);
                        return;
                    }
                }
                daemon_pipeline_free(pp);
                conn_queue_error(hw, c, 400, "INVALID_BATON",
                                 "invalid or tampered session baton", keep_alive);
                return;
            }
            if (binfo.worker_id >= hw->srv->num_workers) {
                daemon_pipeline_free(pp);
                conn_queue_error(hw, c, 410, "SESSION_EXPIRED",
                                 "session baton worker no longer exists", keep_alive);
                return;
            }
            has_baton = true;
            target_wid = binfo.worker_id;
        }

        /* Inspect explicit BEGIN ops in pipeline for up-front Raft routing */
        bool has_rw_begin = false;
        bool has_ro_begin = false;
        uint64_t op_cnt = daemon_pipeline_op_count(pp);
        for (uint64_t i = 0; i < op_cnt; i++) {
            if (daemon_pipeline_op_kind(pp, i) == DAEMON_OP_BEGIN) {
                if (daemon_pipeline_op_tx_mode(pp, i) != DB_READ_ONLY) has_rw_begin = true;
                else has_ro_begin = true;
            }
        }

        /* Follower up-front routing for STRONG reads or explicit read_write BEGIN */
        if (raft_on && !is_leader && !has_baton &&
            (eff_consistency == DAEMON_CONSISTENCY_STRONG ||
             (has_rw_begin && role >= DAEMON_ROLE_READWRITE))) {
            daemon_pipeline_free(pp);
            char lurl[256] = {0};
            if (allow_forward && req_hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                SavedForwardReq *fwd = saved_fwd_new(method, target, tlen, bearer, blen,
                                                     body, body_len, eff_consistency,
                                                     eff_min_raft, req_routing, req_hop, keep_alive);
                if (fwd && worker_submit_forward(hw, c, lurl, fwd, true)) return;
            }
            conn_queue_not_leader(hw, c,
                eff_consistency == DAEMON_CONSISTENCY_STRONG
                    ? "strong consistency reads require the Raft leader"
                    : "read_write transactions require the Raft leader",
                keep_alive);
            return;
        }

        bool follower_local = (raft_on && !is_leader);
        bool spec_ro = (follower_local && !has_baton &&
                        role >= DAEMON_ROLE_READWRITE &&
                        ref_kind != DB_REF_SNAPSHOT);
        bool need_ryw_wait = (raft_on && eff_min_raft > 0 &&
                              raft_node_last_applied(core->raft) < eff_min_raft);
        bool need_strong_barrier = (raft_on && is_leader &&
                                    eff_consistency == DAEMON_CONSISTENCY_STRONG);

        uint64_t req_id = ++hw->next_req_id;
        TaskRouteCtx *rctx = (TaskRouteCtx *)calloc(1, sizeof(TaskRouteCtx));
        if (!rctx) {
            daemon_pipeline_free(pp);
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
            return;
        }
        rctx->srv = hw->srv;
        rctx->origin_worker = hw->worker_id;
        rctx->conn_id = c->conn_id;
        rctx->req_id = req_id;
        if (spec_ro || need_ryw_wait || need_strong_barrier) {
            rctx->fwd_req = saved_fwd_new(method, target, tlen, bearer, blen,
                                          body, body_len, eff_consistency,
                                          eff_min_raft, req_routing, req_hop, keep_alive);
            if (!rctx->fwd_req) {
                task_route_ctx_free(rctx);
                daemon_pipeline_free(pp);
                conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
                return;
            }
        }

        PipelineTask *task = daemon_task_new(
            core, pp, db_name, ref_kind, ref_name,
            is_exec, (role == DAEMON_ROLE_READONLY) || follower_local,
            has_baton, has_baton ? &binfo : NULL,
            target_wid, hw->worker_id,
            on_pipeline_task_done, rctx);
        if (!task) {
            task_route_ctx_free(rctx);
            daemon_pipeline_free(pp);
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
            return;
        }
        task->consistency = eff_consistency;
        task->min_raft_index = eff_min_raft;
        task->follower_speculative_ro = spec_ro;
        task->explicit_ro_begin = has_ro_begin;

        c->waiting_task = true;
        c->pending_worker_id = target_wid;
        c->pending_req_id = req_id;
        c->in_flight_counted = true;
        atomic_fetch_add_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);

        if (need_ryw_wait || need_strong_barrier) {
            BgJob *job = (BgJob *)calloc(1, sizeof(*job));
            if (job) {
                job->kind = need_strong_barrier ? BGJOB_STRONG_TASK : BGJOB_RYW_WAIT;
                job->origin_worker = hw->worker_id;
                job->conn_id = c->conn_id;
                job->req_id = req_id;
                job->min_raft_index = eff_min_raft;
                job->timeout_ms = need_strong_barrier ? BG_STRONG_TIMEOUT_MS : BG_RYW_TIMEOUT_MS;
                job->allow_forward = allow_forward;
                job->keep_alive = keep_alive;
                job->task = task;
                c->pending_worker_id = hw->worker_id;
                if (bg_enqueue(hw->srv, job)) return;
                bg_job_free(job); /* also frees task + rctx */
            } else {
                task_route_ctx_free(rctx);
                daemon_task_free(task);
            }
            c->waiting_task = false;
            c->in_flight_counted = false;
            atomic_fetch_sub_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);
            conn_queue_error(hw, c, 503, "SHUTTING_DOWN", "server unavailable", false);
            return;
        }

        if (target_wid == hw->worker_id) {
            /* Zero-hop fast path on owning worker! Safe to watch c->fd because
             * only this worker thread can close c->fd (and only after db_step returns). */
            task->client_fd = c->fd;
            daemon_worker_start_task(hw->dw, task);
        } else {
            /* Cross-worker baton affinity routing (keeps db_conn single-threaded!) */
            WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
            if (!m) {
                c->waiting_task = false;
                c->in_flight_counted = false;
                atomic_fetch_sub_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);
                task_route_ctx_free(rctx);
                daemon_task_free(task);
                conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
                return;
            }
            m->kind = WMSG_RUN_TASK;
            m->task = task;
            http_worker_push_msg(&hw->srv->workers[target_wid], m);
        }
        return;
    }

    /* 4. Control Plane / Admin / Branching / Cluster / Metrics Routes */
    if (raft_on && !is_leader) {
        bool is_mut_admin = (rid == DAEMON_ROUTE_BRANCH_CREATE ||
                             rid == DAEMON_ROUTE_BRANCH_DELETE ||
                             rid == DAEMON_ROUTE_BRANCH_PROMOTE ||
                             rid == DAEMON_ROUTE_BRANCH_RESET ||
                             rid == DAEMON_ROUTE_SNAP_CREATE ||
                             rid == DAEMON_ROUTE_SNAP_DELETE ||
                             rid == DAEMON_ROUTE_DB_CHECKPOINT ||
                             rid == DAEMON_ROUTE_DB_SWEEP ||
                             rid == DAEMON_ROUTE_CLUSTER_MEMBERS ||
                             rid == DAEMON_ROUTE_CLUSTER_MEMBER_DELETE);
        bool is_strong_ro = (req_consistency == DAEMON_CONSISTENCY_STRONG &&
                             (rid == DAEMON_ROUTE_DB_STATS ||
                              rid == DAEMON_ROUTE_BRANCH_LIST ||
                              rid == DAEMON_ROUTE_SNAP_LIST ||
                              rid == DAEMON_ROUTE_DB_DIFF));
        if (is_mut_admin || is_strong_ro) {
            char lurl[256] = {0};
            if (allow_forward && req_hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                SavedForwardReq *fwd = saved_fwd_new(method, target, tlen, bearer, blen,
                                                     body, body_len, req_consistency,
                                                     req_min_raft, req_routing, req_hop, keep_alive);
                if (fwd && worker_submit_forward(hw, c, lurl, fwd, true)) return;
            }
            conn_queue_not_leader(hw, c, "administrative mutation requires the Raft leader", keep_alive);
            return;
        }
    } else if (raft_on && is_leader && req_consistency == DAEMON_CONSISTENCY_STRONG &&
               (rid == DAEMON_ROUTE_DB_STATS || rid == DAEMON_ROUTE_BRANCH_LIST ||
                rid == DAEMON_ROUTE_SNAP_LIST || rid == DAEMON_ROUTE_DB_DIFF)) {
        if (raft_node_read_barrier(core->raft, BG_STRONG_TIMEOUT_MS) != 0) {
            conn_queue_not_leader(hw, c, "quorum leadership check (ReadIndex) failed", keep_alive);
            return;
        }
    }

    DaemonBuf out;
    daemon_buf_init(&out, 512, (size_t)core->cfg.max_response_bytes);
    int st = 200;
    const char *ctype = "application/json";

    if (rid == DAEMON_ROUTE_METRICS) {
        st = daemon_handle_metrics_prometheus(core, &out);
        ctype = "text/plain; version=0.0.4; charset=utf-8";
    } else if (rid == DAEMON_ROUTE_CLUSTER) {
        st = daemon_handle_cluster_info(core, &out);
    } else if (rid == DAEMON_ROUTE_CLUSTER_MEMBERS) {
        ParsedMemberReq *mr = daemon_member_parse(body ? body : (const uint8_t *)"",
                                                  (uint64_t)body_len);
        if (!mr || !daemon_member_ok(mr)) {
            char emsg[256] = "invalid cluster member JSON body";
            if (mr) {
                daemon_member_err_copy(mr, (uint8_t *)emsg, sizeof(emsg));
                daemon_member_free(mr);
            }
            daemon_format_error_json(&out, "BAD_REQUEST", 0, emsg);
            st = 400;
        } else {
            st = daemon_handle_cluster_member_upsert(core, mr, &out);
            daemon_member_free(mr);
        }
    } else if (rid == DAEMON_ROUTE_CLUSTER_MEMBER_DELETE) {
        st = daemon_handle_cluster_member_delete(core, route_member_id, &out);
    } else if (rid == DAEMON_ROUTE_DBS_LIST) {
        st = daemon_handle_list_dbs(core, &out);
    } else if (rid == DAEMON_ROUTE_DB_STATS) {
        st = daemon_handle_db_stats(core, db_name, ref_kind, ref_name, &out);
    } else if (rid == DAEMON_ROUTE_DB_CHECKPOINT) {
        st = daemon_handle_checkpoint(core, db_name, ref_kind, ref_name, &out);
    } else if (rid == DAEMON_ROUTE_DB_SYNC) {
        st = daemon_handle_sync(core, db_name, ref_kind, ref_name, &out);
    } else if (rid == DAEMON_ROUTE_BRANCH_LIST) {
        st = daemon_handle_branch_list(core, db_name, &out);
    } else if (rid == DAEMON_ROUTE_BRANCH_DELETE) {
        st = daemon_handle_branch_delete(core, db_name, ref_name, &out);
    } else if (rid == DAEMON_ROUTE_SNAP_LIST) {
        st = daemon_handle_snapshot_list(core, db_name, &out);
    } else if (rid == DAEMON_ROUTE_SNAP_DELETE) {
        st = daemon_handle_snapshot_delete(core, db_name, ref_name, &out);
    } else if (rid == DAEMON_ROUTE_DB_DIFF) {
        st = daemon_handle_diff(core, db_name, from_kind, from_name,
                                to_kind, to_name, inc_add_drop, &out);
    } else {
        /* Admin POST routes accepting optional/required JSON body */
        ParsedAdminReq *ar = daemon_admin_parse(body ? body : (const uint8_t *)"",
                                                (uint64_t)body_len);
        if (!ar || !daemon_admin_ok(ar)) {
            char emsg[256] = "invalid admin JSON body";
            if (ar) {
                daemon_admin_err_copy(ar, (uint8_t *)emsg, sizeof(emsg));
                daemon_admin_free(ar);
            }
            daemon_format_error_json(&out, "BAD_REQUEST", 0, emsg);
            st = 400;
        } else {
            if (rid == DAEMON_ROUTE_DB_SWEEP) {
                int hg = daemon_admin_has_grace_ms(ar) ? 1 : route_has_grace;
                int64_t gm = daemon_admin_has_grace_ms(ar) ? daemon_admin_grace_ms(ar) : route_grace;
                st = daemon_handle_sweep(core, db_name, hg, gm, &out);
            } else if (rid == DAEMON_ROUTE_BRANCH_CREATE) {
                st = daemon_handle_branch_create(core, db_name, ar, &out);
            } else if (rid == DAEMON_ROUTE_BRANCH_PROMOTE) {
                st = daemon_handle_branch_promote(core, db_name, ref_name, ar, &out);
            } else if (rid == DAEMON_ROUTE_BRANCH_RESET) {
                st = daemon_handle_branch_reset(core, db_name, ref_name, ar, &out);
            } else if (rid == DAEMON_ROUTE_SNAP_CREATE) {
                st = daemon_handle_snapshot_create(core, db_name, ar, &out);
            } else {
                daemon_format_error_json(&out, "NOT_FOUND", 0, "route not found");
                st = 404;
            }
            daemon_admin_free(ar);
        }
    }

    if (out.overflow) {
        daemon_buf_free(&out);
        daemon_buf_init(&out, 256, 0);
        daemon_format_error_json(&out, "LIMIT_EXCEEDED", 0, "response exceeded limit");
        st = 422;
    }
    if (st >= 400) {
        atomic_fetch_add_explicit(&core->metrics.errors_total, 1, memory_order_relaxed);
    }
    conn_queue_response(hw, c, st, ctype, out.data ? out.data : "", out.len,
                        keep_alive, false, false);
    daemon_buf_free(&out);
}

static int worker_process_rx(HttpWorker *hw, HttpConn *c) {
    int dispatched = 0;
    c->in_rx_loop = true;
    while (!c->closing && !c->waiting_task && !c->close_after_write && c->rx_len > 0) {
        int rc = daemon_http_req_feed(c->parser, c->rx_buf, (uint64_t)c->rx_len);
        uint64_t consumed = daemon_http_req_consumed(c->parser);
        if (consumed > 0) {
            if (consumed >= c->rx_len) {
                c->rx_len = 0;
            } else {
                memmove(c->rx_buf, c->rx_buf + consumed, c->rx_len - (size_t)consumed);
                c->rx_len -= (size_t)consumed;
            }
        }
        if (rc < 0) {
            int err_st = daemon_http_req_err_status(c->parser);
            if (err_st < 400) err_st = 400;
            conn_queue_error(hw, c, err_st, "HTTP_PARSE_ERROR",
                             http_reason_phrase(err_st), false);
            conn_flush_write(hw, c);
            c->in_rx_loop = false;
            return dispatched;
        }
        if (rc == 0) {
            c->in_rx_loop = false;
            return dispatched; /* Need more network bytes */
        }

        /* Complete HTTP request parsed! Extract fields & reset parser for next Keep-Alive turn. */
        int method = daemon_http_req_method(c->parser);
        bool keep_alive = (daemon_http_req_keep_alive(c->parser) != 0) &&
                          (atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0);
        int req_consistency = daemon_http_req_consistency(c->parser);
        int req_routing     = daemon_http_req_routing(c->parser);
        uint64_t req_hop    = daemon_http_req_hop(c->parser);
        uint64_t req_min_r  = daemon_http_req_min_raft_index(c->parser);

        char target_buf[8200];
        int64_t tlen = daemon_http_req_target_copy(c->parser, (uint8_t *)target_buf, sizeof(target_buf));
        if (tlen < 0) tlen = 0;
        if ((size_t)tlen >= sizeof(target_buf)) tlen = (int64_t)(sizeof(target_buf) - 1);

        char bearer_buf[2056];
        int64_t blen = daemon_http_req_bearer_copy(c->parser, (uint8_t *)bearer_buf, sizeof(bearer_buf));
        if (blen < 0) blen = 0;
        if ((size_t)blen >= sizeof(bearer_buf)) blen = (int64_t)(sizeof(bearer_buf) - 1);

        uint64_t body_len = daemon_http_req_body_len(c->parser);
        uint8_t *body_heap = NULL;
        uint8_t body_stack[1024];
        const uint8_t *body_ptr = body_stack;
        if (body_len > 0) {
            if (body_len <= sizeof(body_stack)) {
                daemon_http_req_body_copy(c->parser, body_stack, body_len);
            } else {
                body_heap = (uint8_t *)malloc((size_t)body_len);
                if (!body_heap) {
                    daemon_http_req_reset(c->parser);
                    conn_queue_error(hw, c, 500, "NOMEM", "out of memory", false);
                    conn_flush_write(hw, c);
                    c->in_rx_loop = false;
                    return dispatched;
                }
                daemon_http_req_body_copy(c->parser, body_heap, body_len);
                body_ptr = body_heap;
            }
        }
        daemon_http_req_reset(c->parser);

        dispatched++;
        dispatch_http_request(hw, c, method, target_buf, (size_t)tlen,
                              bearer_buf, (size_t)blen,
                              body_ptr, (size_t)body_len, keep_alive,
                              req_consistency, req_routing, req_hop, req_min_r);
        free(body_heap);

        /* Flush immediately if sync response was queued */
        if (c->closing) {
            c->in_rx_loop = false;
            return dispatched;
        }
        if (c->tx_sent < c->tx_len) {
            conn_flush_write(hw, c);
            if (c->closing) {
                c->in_rx_loop = false;
                return dispatched;
            }
        }
    }
    c->in_rx_loop = false;
    return dispatched;
}

static void conn_handle_read(HttpWorker *hw, HttpConn *c) {
    uint8_t tmp[8192];
    for (int iter = 0; iter < MAX_READS_PER_TURN; iter++) {
        if (c->closing || c->close_after_write) return;
        ssize_t n = read(c->fd, tmp, sizeof(tmp));
        if (n > 0) {
            c->last_activity_ms = daemon_now_ms();
            atomic_fetch_add_explicit(&hw->srv->core->metrics.bytes_in,
                                      (uint64_t)n, memory_order_relaxed);
            size_t max_rx = (size_t)hw->srv->core->cfg.max_header_bytes +
                            (size_t)hw->srv->core->cfg.max_body_bytes + 65536;
            if (c->rx_len + (size_t)n > max_rx) {
                conn_queue_error(hw, c, 413, "PAYLOAD_TOO_LARGE",
                                 "request buffer exceeded limit", false);
                conn_flush_write(hw, c);
                return;
            }
            if (c->rx_len + (size_t)n > c->rx_cap) {
                size_t ncap = c->rx_cap ? c->rx_cap * 2 : 4096;
                while (ncap < c->rx_len + (size_t)n) ncap *= 2;
                uint8_t *p = (uint8_t *)realloc(c->rx_buf, ncap);
                if (!p) {
                    conn_close(hw, c);
                    return;
                }
                c->rx_buf = p;
                c->rx_cap = ncap;
            }
            memcpy(c->rx_buf + c->rx_len, tmp, (size_t)n);
            c->rx_len += (size_t)n;
            int dispatched = worker_process_rx(hw, c);
            if (c->closing || c->waiting_task || c->close_after_write) return;
            /* Yield after completing a request (prevents fast local Keep-Alive peers
             * from starving sibling connections AND eliminates redundant EAGAIN read()
             * syscalls), or after a short read (< buffer size). */
            if (dispatched > 0 || (size_t)n < sizeof(tmp)) return;
            continue;
        }
        if (n == 0) {
            /* Peer closed write side (FIN) */
            conn_close(hw, c);
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        conn_close(hw, c);
        return;
    }
}

/* =========================================================================
 * Worker Thread Main Event Loop
 * ========================================================================= */

static void worker_drain_inbox(HttpWorker *hw) {
    pthread_mutex_lock(&hw->inbox_mu);
    WorkerMsg *list = hw->inbox_head;
    hw->inbox_head = NULL;
    hw->inbox_tail = NULL;
    pthread_mutex_unlock(&hw->inbox_mu);

    while (list) {
        WorkerMsg *m = list;
        list = m->next;
        switch (m->kind) {
            case WMSG_ACCEPT_FD: {
                if (atomic_load_explicit(&hw->srv->stopping, memory_order_acquire) != 0) {
                    close(m->fd);
                    atomic_fetch_sub_explicit(&hw->srv->active_conns, 1, memory_order_relaxed);
                    break;
                }
                HttpConn *c = (HttpConn *)calloc(1, sizeof(HttpConn));
                if (!c) {
                    close(m->fd);
                    atomic_fetch_sub_explicit(&hw->srv->active_conns, 1, memory_order_relaxed);
                    break;
                }
                c->conn_id = ++hw->next_conn_id;
                c->fd = m->fd;
                c->parser = daemon_http_req_new(hw->srv->core->cfg.max_header_bytes,
                                                hw->srv->core->cfg.max_body_bytes);
                if (!c->parser || !worker_map_insert(hw, c)) {
                    if (c->parser) daemon_http_req_free(c->parser);
                    free(c);
                    close(m->fd);
                    atomic_fetch_sub_explicit(&hw->srv->active_conns, 1, memory_order_relaxed);
                    break;
                }
                c->keep_alive = true;
                c->last_activity_ms = daemon_now_ms();
                c->prev = hw->conns_tail;
                if (hw->conns_tail) hw->conns_tail->next = c;
                else hw->conns_head = c;
                hw->conns_tail = c;
                conn_update_poll(hw, c);
                break;
            }
            case WMSG_RUN_TASK:
                if (m->task) daemon_worker_start_task(hw->dw, m->task);
                break;
            case WMSG_TASK_DONE:
                if (m->task) worker_deliver_task_done(hw, m->conn_id, m->req_id, m->task, m->rctx);
                else task_route_ctx_free(m->rctx);
                break;
            case WMSG_CANCEL_REQ:
                worker_cancel_local_req(hw, m->req_id);
                break;
            case WMSG_BG_RESP:
                if (m->bg_resp) worker_deliver_bg_resp(hw, m->conn_id, m->req_id, m->bg_resp);
                break;
            case WMSG_BG_START_TASK:
                if (m->task) worker_deliver_bg_start_task(hw, m->conn_id, m->req_id, m->task);
                break;
        }
        free(m);
    }
}

static void worker_reap_idle_conns(HttpWorker *hw) {
    uint64_t now = daemon_now_ms();
    HttpConn *c = hw->conns_head;
    while (c) {
        HttpConn *next = c->next;
        if (!c->waiting_task && c->tx_len == 0 &&
            now >= c->last_activity_ms &&
            (now - c->last_activity_ms) >= IDLE_CONN_TIMEOUT_MS) {
            conn_close(hw, c);
        }
        c = next;
    }
}

static void *http_worker_main(void *arg) {
    HttpWorker *hw = (HttpWorker *)arg;
    DaemonPollEvent evs[256];

    hw->last_housekeep_ms = daemon_now_ms();
    hw->last_maint_ms = hw->last_housekeep_ms;

    while (atomic_load_explicit(&hw->srv->stopping, memory_order_acquire) == 0) {
        int timeout_ms = (db_worker_ready_count(hw->dw->dbw) > 0) ? 0 : 100;
        int n = daemon_poller_wait(&hw->poller, evs, 256, timeout_ms);

        for (int i = 0; i < n; i++) {
            if (evs[i].udata == &g_wake_tag) {
                uint8_t drain[128];
                while (read(hw->wake_pipe[0], drain, sizeof(drain)) > 0) {}
                atomic_store_explicit(&hw->wake_pending, 0, memory_order_release);
                continue;
            }
            HttpConn *c = (HttpConn *)evs[i].udata;
            if (!c || c->closing) continue;
            if (evs[i].events & (DAEMON_EV_ERR)) {
                conn_close(hw, c);
                continue;
            }
            if (evs[i].events & DAEMON_EV_READ) {
                conn_handle_read(hw, c);
                if (c->closing) continue;
            }
            if (evs[i].events & DAEMON_EV_WRITE) {
                conn_flush_write(hw, c);
                if (c->closing) continue;
            }
            if ((evs[i].events & DAEMON_EV_EOF) && !(evs[i].events & DAEMON_EV_READ) && !c->closing) {
                conn_close(hw, c);
            }
        }
        worker_sweep_dead_conns(hw);

        worker_drain_inbox(hw);
        daemon_worker_pump_ready(hw->dw);

        uint64_t now = daemon_now_ms();
        if (now - hw->last_housekeep_ms >= 200) {
            hw->last_housekeep_ms = now;
            daemon_worker_housekeeping(hw->dw);
            worker_reap_idle_conns(hw);
        }
        if (hw->worker_id == 0 && now - hw->last_maint_ms >= 5000) {
            hw->last_maint_ms = now;
            daemon_registry_maintenance_tick(hw->srv->core);
        }
        worker_sweep_dead_conns(hw);
    }

    /* Graceful drain on stop: close connections & cancel/rollback open sessions */
    worker_drain_inbox(hw);
    while (hw->conns_head) {
        conn_close(hw, hw->conns_head);
    }
    worker_sweep_dead_conns(hw);
    daemon_worker_drain_all(hw->dw);
    worker_drain_inbox(hw);
    worker_sweep_dead_conns(hw);
    return NULL;
}

/* =========================================================================
 * Socket Binding & Acceptor Thread
 * ========================================================================= */

static int bind_tcp_listener(const char *addr_spec, uint16_t *out_port,
                             char *err_buf, size_t err_cap) {
    char host[256] = "127.0.0.1";
    char port[32]  = "8080";

    if (addr_spec[0] == '[') {
        const char *rb = strchr(addr_spec, ']');
        if (!rb) {
            snprintf(err_buf, err_cap, "malformed IPv6 listen address '%s'", addr_spec);
            return -1;
        }
        size_t hlen = (size_t)(rb - (addr_spec + 1));
        if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
        memcpy(host, addr_spec + 1, hlen);
        host[hlen] = '\0';
        if (rb[1] == ':') snprintf(port, sizeof(port), "%s", rb + 2);
    } else {
        const char *colon = strrchr(addr_spec, ':');
        if (colon) {
            size_t hlen = (size_t)(colon - addr_spec);
            if (hlen == 0) {
                snprintf(host, sizeof(host), "0.0.0.0");
            } else {
                if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
                memcpy(host, addr_spec, hlen);
                host[hlen] = '\0';
            }
            snprintf(port, sizeof(port), "%s", colon + 1);
        } else {
            snprintf(host, sizeof(host), "%s", addr_spec);
        }
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0 || !res) {
        snprintf(err_buf, err_cap, "getaddrinfo('%s:%s') failed: %s",
                 host, port, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 512) == 0) {
            struct sockaddr_storage ss;
            socklen_t slen = sizeof(ss);
            if (getsockname(fd, (struct sockaddr *)&ss, &slen) == 0) {
                if (ss.ss_family == AF_INET) {
                    *out_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
                } else if (ss.ss_family == AF_INET6) {
                    *out_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
                }
            }
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        snprintf(err_buf, err_cap, "failed to bind/listen on '%s': %s",
                 addr_spec, strerror(errno));
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

static int bind_unix_listener(const char *path, char *err_buf, size_t err_cap) {
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    if (strlen(path) >= sizeof(sun.sun_path)) {
        snprintf(err_buf, err_cap, "unix socket path too long");
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err_buf, err_cap, "socket(AF_UNIX) failed: %s", strerror(errno));
        return -1;
    }
    unlink(path);
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, 512) != 0) {
        snprintf(err_buf, err_cap, "bind/listen unix '%s' failed: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

static void accept_from_listener(DaemonHttpServer *srv, int lfd, bool is_tcp) {
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            return;
        }
        uint32_t cur = atomic_fetch_add_explicit(&srv->active_conns, 1, memory_order_relaxed);
        if (srv->core->cfg.max_conns > 0 && cur >= srv->core->cfg.max_conns) {
            atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
            const char *busy = "HTTP/1.1 503 Service Unavailable\r\n"
                               "Content-Length: 0\r\nConnection: close\r\n\r\n";
            ssize_t r = write(cfd, busy, strlen(busy));
            (void)r;
            close(cfd);
            continue;
        }
        set_nonblock(cfd);
        if (is_tcp) {
            int one = 1;
            setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
        uint64_t idx = atomic_fetch_add_explicit(&srv->rr_counter, 1, memory_order_relaxed)
                       % srv->num_workers;
        WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
        if (!m) {
            atomic_fetch_sub_explicit(&srv->active_conns, 1, memory_order_relaxed);
            close(cfd);
            continue;
        }
        m->kind = WMSG_ACCEPT_FD;
        m->fd = cfd;
        http_worker_push_msg(&srv->workers[idx], m);
    }
}

static void *accept_thread_main(void *arg) {
    DaemonHttpServer *srv = (DaemonHttpServer *)arg;
    DaemonPollEvent evs[16];
    int poll_ms = (srv->core->cfg.stmt_timeout_ms > 0 && srv->core->cfg.stmt_timeout_ms < 250)
                  ? 25 : 50;
    while (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0) {
        int n = daemon_poller_wait(&srv->accept_poller, evs, 16, poll_ms);
        for (int i = 0; i < n; i++) {
            if (evs[i].udata == &g_stop_tag) {
                uint8_t drain[32];
                while (read(srv->stop_pipe[0], drain, sizeof(drain)) > 0) {}
                return NULL;
            }
            if (evs[i].udata == &g_tcp_tag) {
                accept_from_listener(srv, srv->tcp_fd, true);
            } else if (evs[i].udata == &g_unix_tag) {
                accept_from_listener(srv, srv->unix_fd, false);
            }
        }
        daemon_core_watchdog_tick(srv->core);
    }
    return NULL;
}

/* =========================================================================
 * Public Server Lifecycle API
 * ========================================================================= */

DaemonHttpServer *daemon_http_server_create(DaemonCore *core, char *err_buf, size_t err_cap) {
    if (!core) return NULL;
    signal(SIGPIPE, SIG_IGN);

    DaemonHttpServer *srv = (DaemonHttpServer *)calloc(1, sizeof(DaemonHttpServer));
    if (!srv) {
        if (err_buf) snprintf(err_buf, err_cap, "out of memory");
        return NULL;
    }
    srv->core = core;
    srv->tcp_fd = -1;
    srv->unix_fd = -1;
    srv->stop_pipe[0] = srv->stop_pipe[1] = -1;
    daemon_poller_clear(&srv->accept_poller);
    srv->num_workers = core->num_workers;

    if (core->cfg.listen_addr[0] != '\0') {
        srv->tcp_fd = bind_tcp_listener(core->cfg.listen_addr, &srv->bound_port,
                                        err_buf, err_cap);
        if (srv->tcp_fd < 0) {
            daemon_http_server_destroy(srv);
            return NULL;
        }
    }
    if (core->cfg.unix_path[0] != '\0') {
        srv->unix_fd = bind_unix_listener(core->cfg.unix_path, err_buf, err_cap);
        if (srv->unix_fd < 0) {
            daemon_http_server_destroy(srv);
            return NULL;
        }
        srv->unlink_unix = true;
        snprintf(srv->unix_path, sizeof(srv->unix_path), "%s", core->cfg.unix_path);
    }
    if (srv->tcp_fd < 0 && srv->unix_fd < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "neither --listen nor --unix specified");
        daemon_http_server_destroy(srv);
        return NULL;
    }

    if (pipe(srv->stop_pipe) != 0 ||
        daemon_poller_init(&srv->accept_poller) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to create acceptor poller");
        daemon_http_server_destroy(srv);
        return NULL;
    }
    set_nonblock(srv->stop_pipe[0]);
    set_nonblock(srv->stop_pipe[1]);
    daemon_poller_update(&srv->accept_poller, srv->stop_pipe[0], 0, DAEMON_EV_READ, &g_stop_tag);
    if (srv->tcp_fd >= 0) {
        daemon_poller_update(&srv->accept_poller, srv->tcp_fd, 0, DAEMON_EV_READ, &g_tcp_tag);
    }
    if (srv->unix_fd >= 0) {
        daemon_poller_update(&srv->accept_poller, srv->unix_fd, 0, DAEMON_EV_READ, &g_unix_tag);
    }

    srv->workers = (HttpWorker *)calloc(srv->num_workers, sizeof(HttpWorker));
    if (!srv->workers) {
        if (err_buf) snprintf(err_buf, err_cap, "out of memory");
        daemon_http_server_destroy(srv);
        return NULL;
    }

    for (uint32_t i = 0; i < srv->num_workers; i++) {
        HttpWorker *hw = &srv->workers[i];
        hw->srv = srv;
        hw->dw = &core->workers[i];
        hw->worker_id = (uint16_t)i;
        hw->wake_pipe[0] = hw->wake_pipe[1] = -1;
        daemon_poller_clear(&hw->poller);
        pthread_mutex_init(&hw->inbox_mu, NULL);
    }
    for (uint32_t i = 0; i < srv->num_workers; i++) {
        HttpWorker *hw = &srv->workers[i];
        if (pipe(hw->wake_pipe) != 0 || daemon_poller_init(&hw->poller) != 0) {
            if (err_buf) snprintf(err_buf, err_cap, "failed to init worker poller");
            daemon_http_server_destroy(srv);
            return NULL;
        }
        set_nonblock(hw->wake_pipe[0]);
        set_nonblock(hw->wake_pipe[1]);
        daemon_poller_update(&hw->poller, hw->wake_pipe[0], 0, DAEMON_EV_READ, &g_wake_tag);
        daemon_worker_set_wake_fn(hw->dw, http_worker_wake_cb, hw);
    }

    if (core->raft != NULL) {
        pthread_mutex_init(&srv->bg_mu, NULL);
        pthread_cond_init(&srv->bg_cv, NULL);
        srv->bg_enabled = true;
    }
    return srv;
}

int daemon_http_server_start(DaemonHttpServer *srv) {
    if (!srv) return -1;
    if (srv->bg_enabled) {
        for (size_t i = 0; i < BG_POOL_THREADS; i++) {
            if (pthread_create(&srv->bg_threads[i], NULL, bg_pool_main, srv) != 0) {
                daemon_http_server_stop(srv);
                return -1;
            }
            srv->bg_started++;
        }
    }
    for (uint32_t i = 0; i < srv->num_workers; i++) {
        if (pthread_create(&srv->workers[i].thread, NULL, http_worker_main, &srv->workers[i]) != 0) {
            daemon_http_server_stop(srv);
            return -1;
        }
        srv->workers[i].started = true;
    }
    if (pthread_create(&srv->accept_thread, NULL, accept_thread_main, srv) != 0) {
        daemon_http_server_stop(srv);
        return -1;
    }
    srv->accept_started = true;
    return 0;
}

uint16_t daemon_http_server_bound_port(const DaemonHttpServer *srv) {
    return srv ? srv->bound_port : 0;
}

void daemon_http_server_stop(DaemonHttpServer *srv) {
    if (!srv) return;
    if (atomic_exchange_explicit(&srv->stopping, 1, memory_order_acq_rel) != 0) {
        return;
    }
    daemon_core_begin_shutdown(srv->core);

    if (srv->stop_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t r = write(srv->stop_pipe[1], &b, 1);
        (void)r;
    }
    if (srv->accept_started) {
        pthread_join(srv->accept_thread, NULL);
        srv->accept_started = false;
    }
    if (srv->bg_enabled) {
        pthread_mutex_lock(&srv->bg_mu);
        srv->bg_stopping = true;
        pthread_cond_broadcast(&srv->bg_cv);
        pthread_mutex_unlock(&srv->bg_mu);
        for (size_t i = 0; i < srv->bg_started; i++) {
            pthread_join(srv->bg_threads[i], NULL);
        }
        srv->bg_started = 0;
    }
    if (srv->workers) {
        for (uint32_t i = 0; i < srv->num_workers; i++) {
            http_worker_wake(&srv->workers[i]);
        }
        for (uint32_t i = 0; i < srv->num_workers; i++) {
            if (srv->workers[i].started) {
                pthread_join(srv->workers[i].thread, NULL);
                srv->workers[i].started = false;
            }
        }
    }
}

void daemon_http_server_destroy(DaemonHttpServer *srv) {
    if (!srv) return;
    daemon_http_server_stop(srv);

    if (srv->bg_enabled) {
        while (srv->bg_head) {
            BgJob *j = srv->bg_head;
            srv->bg_head = j->next;
            bg_job_free(j);
        }
        srv->bg_tail = NULL;
        pthread_cond_destroy(&srv->bg_cv);
        pthread_mutex_destroy(&srv->bg_mu);
        srv->bg_enabled = false;
    }

    if (srv->workers) {
        for (uint32_t i = 0; i < srv->num_workers; i++) {
            HttpWorker *hw = &srv->workers[i];
            if (hw->dw) daemon_worker_set_wake_fn(hw->dw, NULL, NULL);
            while (hw->inbox_head) {
                WorkerMsg *m = hw->inbox_head;
                hw->inbox_head = m->next;
                if (m->kind == WMSG_ACCEPT_FD && m->fd >= 0) close(m->fd);
                if (m->rctx) {
                    task_route_ctx_free(m->rctx);
                    m->rctx = NULL;
                }
                if (m->bg_resp) {
                    bg_resp_free(m->bg_resp);
                    m->bg_resp = NULL;
                }
                if (m->task) {
                    if (m->task->done_ctx) {
                        task_route_ctx_free((TaskRouteCtx *)m->task->done_ctx);
                        m->task->done_ctx = NULL;
                    }
                    daemon_task_free(m->task);
                }
                free(m);
            }
            hw->inbox_tail = NULL;
            worker_sweep_dead_conns(hw);
            free(hw->conn_map);
            hw->conn_map = NULL;
            hw->conn_map_cap = 0;
            hw->conn_count = 0;
            daemon_poller_close(&hw->poller);
            if (hw->wake_pipe[0] >= 0) close(hw->wake_pipe[0]);
            if (hw->wake_pipe[1] >= 0) close(hw->wake_pipe[1]);
            pthread_mutex_destroy(&hw->inbox_mu);
        }
        free(srv->workers);
        srv->workers = NULL;
    }
    daemon_poller_close(&srv->accept_poller);
    if (srv->stop_pipe[0] >= 0) close(srv->stop_pipe[0]);
    if (srv->stop_pipe[1] >= 0) close(srv->stop_pipe[1]);
    if (srv->tcp_fd >= 0) close(srv->tcp_fd);
    if (srv->unix_fd >= 0) close(srv->unix_fd);
    if (srv->unlink_unix && srv->unix_path[0]) unlink(srv->unix_path);
    free(srv);
}
