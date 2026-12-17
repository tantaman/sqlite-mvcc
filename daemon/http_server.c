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
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define IDLE_CONN_TIMEOUT_MS 60000ULL
#define MAX_READS_PER_TURN   8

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
    WMSG_ACCEPT_FD  = 1,
    WMSG_RUN_TASK   = 2,
    WMSG_TASK_DONE  = 3,
    WMSG_CANCEL_REQ = 4
} WorkerMsgKind;

typedef struct WorkerMsg {
    WorkerMsgKind     kind;
    int               fd;
    uint64_t          conn_id;
    uint64_t          req_id;
    PipelineTask     *task;
    struct WorkerMsg *next;
} WorkerMsg;

typedef struct TaskRouteCtx {
    DaemonHttpServer *srv;
    uint16_t          origin_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
} TaskRouteCtx;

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

static bool conn_queue_response(HttpWorker *hw, HttpConn *c, int status,
                                const char *content_type,
                                const char *body, size_t body_len,
                                bool keep_alive, bool add_www_auth,
                                bool is_head) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "%s"
        "\r\n",
        status, http_reason_phrase(status),
        content_type ? content_type : "application/json",
        body_len,
        keep_alive ? "keep-alive" : "close",
        add_www_auth ? "WWW-Authenticate: Bearer\r\n" : "");
    if (hlen < 0) return false;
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
 * Pipeline Task Completion Callback & Request Processing
 * ========================================================================= */

static int worker_process_rx(HttpWorker *hw, HttpConn *c);

static void worker_deliver_task_done(HttpWorker *hw, uint64_t conn_id,
                                     uint64_t req_id, PipelineTask *task) {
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
        conn_queue_response(hw, c, task->http_status, "application/json",
                            task->resp_json.data ? task->resp_json.data : "{}",
                            task->resp_json.len, ka, false, false);
        conn_flush_write(hw, c);
        if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
            worker_process_rx(hw, c);
        }
    }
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
    free(rctx);

    if (origin == task->target_worker_id) {
        worker_deliver_task_done(&srv->workers[origin], cid, rid, task);
    } else {
        WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
        if (m) {
            m->kind = WMSG_TASK_DONE;
            m->conn_id = cid;
            m->req_id = rid;
            m->task = task;
            http_worker_push_msg(&srv->workers[origin], m);
        } else {
            daemon_task_free(task);
        }
    }
}

static void dispatch_http_request(HttpWorker *hw, HttpConn *c,
                                  int method, const char *target, size_t tlen,
                                  const char *bearer, size_t blen,
                                  const uint8_t *body, size_t body_len,
                                  bool keep_alive) {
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
            "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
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
        bool down = atomic_load_explicit(&core->shutting_down, memory_order_acquire) != 0;
        const char *msg = down ? "{\"status\":\"shutting_down\"}" : "{\"status\":\"ready\"}";
        conn_queue_response(hw, c, down ? 503 : 200, "application/json", msg, strlen(msg),
                            keep_alive && !down, false, method == DAEMON_HTTP_HEAD);
        if (route) daemon_route_free(route);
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
                       rid == DAEMON_ROUTE_DB_SWEEP);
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
    daemon_route_free(route);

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

        bool has_baton = false;
        BatonInfo binfo;
        memset(&binfo, 0, sizeof(binfo));
        uint16_t target_wid = hw->worker_id;

        if (daemon_pipeline_has_baton(pp)) {
            char btok[128] = {0};
            int64_t btlen = daemon_pipeline_baton_copy(pp, (uint8_t *)btok, sizeof(btok));
            if (btlen <= 0 || (size_t)btlen >= sizeof(btok) ||
                !daemon_baton_verify(core->cfg.baton_secret,
                                     (uint64_t)core->cfg.baton_secret_len,
                                     (const uint8_t *)btok, (uint64_t)btlen, &binfo)) {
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

        PipelineTask *task = daemon_task_new(
            core, pp, db_name, ref_kind, ref_name,
            is_exec, role == DAEMON_ROLE_READONLY,
            has_baton, has_baton ? &binfo : NULL,
            target_wid, hw->worker_id,
            on_pipeline_task_done, rctx);
        if (!task) {
            free(rctx);
            daemon_pipeline_free(pp);
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
            return;
        }

        c->waiting_task = true;
        c->pending_worker_id = target_wid;
        c->pending_req_id = req_id;
        c->in_flight_counted = true;
        atomic_fetch_add_explicit(&core->metrics.requests_in_flight, 1, memory_order_relaxed);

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
                free(rctx);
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

    /* 4. Control Plane / Admin / Branching / Metrics Routes */
    DaemonBuf out;
    daemon_buf_init(&out, 512, (size_t)core->cfg.max_response_bytes);
    int st = 200;
    const char *ctype = "application/json";

    if (rid == DAEMON_ROUTE_METRICS) {
        st = daemon_handle_metrics_prometheus(core, &out);
        ctype = "text/plain; version=0.0.4; charset=utf-8";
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
                              body_ptr, (size_t)body_len, keep_alive);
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
                if (m->task) worker_deliver_task_done(hw, m->conn_id, m->req_id, m->task);
                break;
            case WMSG_CANCEL_REQ:
                worker_cancel_local_req(hw, m->req_id);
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
    return srv;
}

int daemon_http_server_start(DaemonHttpServer *srv) {
    if (!srv) return -1;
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

    if (srv->workers) {
        for (uint32_t i = 0; i < srv->num_workers; i++) {
            HttpWorker *hw = &srv->workers[i];
            if (hw->dw) daemon_worker_set_wake_fn(hw->dw, NULL, NULL);
            while (hw->inbox_head) {
                WorkerMsg *m = hw->inbox_head;
                hw->inbox_head = m->next;
                if (m->kind == WMSG_ACCEPT_FD && m->fd >= 0) close(m->fd);
                if (m->task) {
                    if (m->task->done_ctx) {
                        free(m->task->done_ctx);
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
