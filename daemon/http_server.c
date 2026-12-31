/*
 * daemon/http_server.c — Thin Multi-Core Non-Blocking Socket/Poller/MPSC Reactor
 *                        over the Zero-Unsafe Bedrock Daemon Core & HTTP Dispatcher,
 *                        plus Optional Raft Non-Blocking Background Pool (Forwarding,
 *                        RYW Wait & ReadIndex).
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "exec_lane.h"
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

#ifndef DAEMON_DISPATCH_EXEC_LANE
#define DAEMON_DISPATCH_EXEC_LANE 6
#endif
#ifndef DAEMON_DISPATCH_IVM_EVENTS_WAIT
#define DAEMON_DISPATCH_IVM_EVENTS_WAIT 7
#endif
#ifndef DAEMON_DISPATCH_IVM_SUB_POLL_WAIT
#define DAEMON_DISPATCH_IVM_SUB_POLL_WAIT 8
#endif

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static const char *http_reason_phrase_c(int status) {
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
        case 413: return "Payload Too Large";
        case 414: return "URI Too Long";
        case 422: return "Unprocessable Entity";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        case 505: return "HTTP Version Not Supported";
        default:  return "Error";
    }
}

/* =========================================================================
 * Internal Types (Worker Inbox Messages, Raft BG Pool & Per-Connection Buffers)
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
    bool     retry_safe;
    bool     is_head;
    bool     has_raft_index;
    uint64_t raft_index;
    char     leader_url[256];
} BgResp;

typedef struct WorkerMsg {
    WorkerMsgKind     kind;
    int               fd;
    uint16_t          target_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
    DaemonTask       *task;
    CompletedTask    *completed;
    BgResp           *bg_resp;
    SavedForwardReq  *fwd;
    struct WorkerMsg *next;
} WorkerMsg;

typedef enum {
    BGJOB_FORWARD      = 1,
    BGJOB_RYW_WAIT     = 2,
    BGJOB_STRONG_TASK  = 3,
    BGJOB_READY_LEADER = 4,
    BGJOB_EXEC_LANE    = 5
} BgJobKind;

typedef struct BgJob {
    BgJobKind         kind;
    uint16_t          origin_worker;
    uint16_t          target_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
    char              peer_url[256];
    uint64_t          min_raft_index;
    uint32_t          timeout_ms;
    bool              allow_forward;
    bool              keep_alive;
    bool              is_head;
    SavedForwardReq  *fwd;
    DaemonTask       *task;
    uint8_t          *exec_db;
    size_t            exec_db_len;
    int32_t           exec_ref_kind;
    uint8_t          *exec_ref;
    size_t            exec_ref_len;
    uint8_t          *exec_body;
    size_t            exec_body_len;
    bool              exec_readonly;
    int               exec_consistency;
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
    SavedForwardReq  *pending_fwd;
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
    DaemonHttpServer  *srv;
    DaemonWorkerState *dw;
    uint16_t           worker_id;
    pthread_t          thread;
    bool               started;
    bool               draining_completed;

    DaemonPoller       poller;
    int                wake_pipe[2];
    _Atomic int        wake_pending;

    pthread_mutex_t    inbox_mu;
    WorkerMsg         *inbox_head;
    WorkerMsg         *inbox_tail;

    HttpConn          *conns_head;
    HttpConn          *conns_tail;
    ConnMapSlot       *conn_map;
    size_t             conn_map_cap;
    size_t             conn_count;
    HttpConn          *dead_conns;
    uint64_t           next_conn_id;
    uint64_t           next_req_id;
    uint64_t           last_housekeep_ms;
    uint64_t           last_maint_ms;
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

    /* Dedicated non-blocking long-poll waiter list for `GET /v1/ivm/events`. */
    pthread_mutex_t   ivm_wait_mu;
    struct IvmWaiter *ivm_wait_head;
    struct IvmWaiter *ivm_wait_tail;
    pthread_t         ivm_wait_thread;
    bool              ivm_wait_started;
    bool              ivm_wait_stopping;
};

typedef struct IvmWaiter {
    uint16_t          origin_worker;
    uint64_t          conn_id;
    uint64_t          req_id;
    uint64_t          after_seq;
    uint64_t          deadline_ms;
    bool              is_head;
    bool              is_sub_poll;
    char              sub_id[128];
    struct IvmWaiter *next;
} IvmWaiter;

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
 * SavedForwardReq / BgResp Helpers
 * ========================================================================= */

static void saved_fwd_free(SavedForwardReq *r) {
    if (!r) return;
    free(r->target);
    free(r->bearer);
    free(r->body);
    free(r);
}

static SavedForwardReq *saved_fwd_from_dispatch(const DispatchResult *dr, bool keep_alive) {
    if (!dr || !daemon_br_dispatch_has_fwd(dr)) return NULL;
    SavedForwardReq *r = (SavedForwardReq *)calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->method         = daemon_br_dispatch_fwd_method(dr);
    r->consistency    = daemon_br_dispatch_fwd_consistency(dr);
    r->min_raft_index = daemon_br_dispatch_fwd_min_raft(dr);
    r->routing        = daemon_br_dispatch_fwd_routing(dr);
    r->hop            = daemon_br_dispatch_fwd_hop(dr);
    r->keep_alive     = keep_alive;
    r->is_head        = (r->method == DAEMON_HTTP_HEAD);

    uint64_t tlen = daemon_br_dispatch_fwd_target_len(dr);
    r->target = (char *)malloc((size_t)tlen + 1);
    if (!r->target) { saved_fwd_free(r); return NULL; }
    if (tlen > 0) daemon_br_dispatch_fwd_target_copy(dr, (uint8_t *)r->target, tlen);
    r->target[tlen] = '\0';
    r->target_len = (size_t)tlen;

    uint64_t blen = daemon_br_dispatch_fwd_bearer_len(dr);
    if (blen > 0) {
        r->bearer = (char *)malloc((size_t)blen + 1);
        if (!r->bearer) { saved_fwd_free(r); return NULL; }
        daemon_br_dispatch_fwd_bearer_copy(dr, (uint8_t *)r->bearer, blen);
        r->bearer[blen] = '\0';
        r->bearer_len = (size_t)blen;
    }

    uint64_t body_len = daemon_br_dispatch_fwd_body_len(dr);
    if (body_len > 0) {
        r->body = (uint8_t *)malloc((size_t)body_len);
        if (!r->body) { saved_fwd_free(r); return NULL; }
        daemon_br_dispatch_fwd_body_copy(dr, r->body, body_len);
        r->body_len = (size_t)body_len;
    }
    return r;
}

static void bg_resp_free(BgResp *r) {
    if (!r) return;
    free(r->body);
    free(r);
}

static void bg_job_free(BgJob *j) {
    if (!j) return;
    saved_fwd_free(j->fwd);
    if (j->task) daemon_br_task_free(j->task);
    free(j->exec_db);
    free(j->exec_ref);
    free(j->exec_body);
    free(j);
}

/* =========================================================================
 * Connection Hash Map & Lifecycle (Owning HttpWorker Thread Only)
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

static void worker_drain_completed(HttpWorker *hw);

static void conn_close(HttpWorker *hw, HttpConn *c) {
    if (!c || c->closing) return;
    c->closing = true;

    if (c->pending_fwd) {
        saved_fwd_free(c->pending_fwd);
        c->pending_fwd = NULL;
    }

    if (c->waiting_task) {
        uint64_t rid = c->pending_req_id;
        uint16_t wid = c->pending_worker_id;
        c->waiting_task = false;
        if (wid == hw->worker_id) {
            daemon_br_worker_cancel_req(hw->dw, rid);
            worker_drain_completed(hw);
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
        daemon_core_metric_sub(hw->srv->core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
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

    if (c->prev) c->prev->next = c->next;
    else hw->conns_head = c->next;
    if (c->next) c->next->prev = c->prev;
    else hw->conns_tail = c->prev;
    c->prev = NULL;

    if (c->parser) { daemon_br_http_req_free(c->parser); c->parser = NULL; }
    free(c->rx_buf); c->rx_buf = NULL;
    free(c->tx_buf); c->tx_buf = NULL;

    c->next = hw->dead_conns;
    hw->dead_conns = c;
}

static bool conn_reserve_tx(HttpConn *c, size_t extra) {
    if (extra == 0) return true;
    if (c->tx_len + extra <= c->tx_cap) return true;
    size_t ncap = c->tx_cap ? c->tx_cap * 2 : 1024;
    while (ncap < c->tx_len + extra) ncap *= 2;
    char *p = (char *)realloc(c->tx_buf, ncap);
    if (!p) return false;
    c->tx_buf = p;
    c->tx_cap = ncap;
    return true;
}

static bool conn_queue_wire_buf(HttpConn *c, WireBuf *wb, bool close_after) {
    if (!wb) return false;
    uint64_t n = daemon_br_wire_len(wb);
    if (n > 0) {
        if (!conn_reserve_tx(c, (size_t)n)) {
            daemon_br_wire_free(wb);
            return false;
        }
        uint64_t copied = daemon_br_wire_copy(wb, (uint8_t *)(c->tx_buf + c->tx_len), n);
        c->tx_len += (size_t)copied;
    }
    daemon_br_wire_free(wb);
    if (close_after) c->close_after_write = true;
    return true;
}

static bool conn_queue_dispatch_wire(HttpConn *c, const DispatchResult *dr, bool close_after) {
    uint64_t n = daemon_br_dispatch_wire_len(dr);
    if (n > 0) {
        if (!conn_reserve_tx(c, (size_t)n)) return false;
        uint64_t copied = daemon_br_dispatch_wire_copy(dr, (uint8_t *)(c->tx_buf + c->tx_len), n);
        c->tx_len += (size_t)copied;
    }
    if (close_after) c->close_after_write = true;
    return true;
}

static void format_raft_headers(const DaemonCore *core,
                                bool forwarded, bool retry_after, bool retry_safe,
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
    if (retry_safe && pos < cap) {
        n = snprintf(out + pos, cap - pos, "X-MVCC-Retry-Safe: 1\r\n");
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    } else if (retry_after && pos < cap) {
        n = snprintf(out + pos, cap - pos, "X-MVCC-Retry-Safe: 0\r\n");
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
        format_raft_headers(hw->srv->core, false, false, false, false, 0, NULL,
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
        status, http_reason_phrase_c(status),
        content_type ? content_type : "application/json",
        body_len,
        keep_alive ? "keep-alive" : "close",
        add_www_auth ? "WWW-Authenticate: Bearer\r\n" : "",
        eh ? eh : "");
    if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) return false;
    size_t send_body = is_head ? 0 : body_len;
    size_t total = (size_t)hlen + send_body;
    if (!conn_reserve_tx(c, total)) return false;
    memcpy(c->tx_buf + c->tx_len, hdr, (size_t)hlen);
    c->tx_len += (size_t)hlen;
    if (send_body > 0 && body) {
        memcpy(c->tx_buf + c->tx_len, body, send_body);
        c->tx_len += send_body;
    }
    if (!keep_alive) c->close_after_write = true;
    return true;
}

static void conn_queue_not_leader(HttpWorker *hw, HttpConn *c,
                                  const char *msg, bool keep_alive, bool retry_safe) {
    DaemonCore *core = hw->srv->core;
    const char *m = msg ? msg : "node is not the Raft leader";
    WireBuf *jb = daemon_br_format_not_leader_json(
        core->br, (const uint8_t *)m, (uint64_t)strlen(m));
    char body_stack[1024];
    char *body_ptr = body_stack;
    char *body_heap = NULL;
    size_t blen = 0;
    if (jb) {
        uint64_t n = daemon_br_wire_len(jb);
        if (n < sizeof(body_stack)) {
            daemon_br_wire_copy(jb, (uint8_t *)body_stack, n);
            body_stack[n] = '\0';
            blen = (size_t)n;
        } else {
            body_heap = (char *)malloc((size_t)n + 1);
            if (body_heap) {
                daemon_br_wire_copy(jb, (uint8_t *)body_heap, n);
                body_heap[n] = '\0';
                body_ptr = body_heap;
                blen = (size_t)n;
            }
        }
        daemon_br_wire_free(jb);
    }
    char eh[512];
    format_raft_headers(core, false, true, retry_safe, false, 0, NULL, eh, sizeof(eh));
    conn_queue_response_ex(hw, c, 503, "application/json",
                           blen > 0 ? body_ptr : "{}", blen > 0 ? blen : 2,
                           keep_alive, false, false, eh);
    free(body_heap);
    daemon_core_metric_add(core, DAEMON_METRIC_RAFT_NOT_LEADER_TOTAL, 1);
    daemon_core_metric_add(core, DAEMON_METRIC_ERRORS_TOTAL, 1);
}

static void conn_queue_error(HttpWorker *hw, HttpConn *c, int status,
                             const char *code, const char *msg, bool keep_alive) {
    WireBuf *wb = daemon_br_format_http_error(
        hw->srv->core->br, (int32_t)status,
        (const uint8_t *)code, (uint64_t)strlen(code),
        (const uint8_t *)msg, (uint64_t)strlen(msg),
        keep_alive ? 1 : 0);
    conn_queue_wire_buf(c, wb, !keep_alive);
}

static void conn_flush_write(HttpWorker *hw, HttpConn *c) {
    if (c->closing || c->fd < 0) return;
    while (c->tx_sent < c->tx_len) {
        ssize_t n = write(c->fd, c->tx_buf + c->tx_sent, c->tx_len - c->tx_sent);
        if (n > 0) {
            c->tx_sent += (size_t)n;
            c->last_activity_ms = daemon_now_ms();
            daemon_core_metric_add(hw->srv->core, DAEMON_METRIC_BYTES_OUT, (uint64_t)n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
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

static BgResp *bg_make_not_leader_resp(const DaemonCore *core, const char *msg,
                                       bool is_head, bool retry_safe) {
    BgResp *r = (BgResp *)calloc(1, sizeof(*r));
    if (!r) return NULL;
    const char *m = msg ? msg : "node is not the Raft leader";
    WireBuf *jb = daemon_br_format_not_leader_json(
        core->br, (const uint8_t *)m, (uint64_t)strlen(m));
    r->status = 503;
    snprintf(r->content_type, sizeof(r->content_type), "application/json");
    if (jb) {
        uint64_t n = daemon_br_wire_len(jb);
        r->body = (char *)malloc((size_t)n + 1);
        if (r->body) {
            if (n > 0) daemon_br_wire_copy(jb, (uint8_t *)r->body, n);
            r->body[n] = '\0';
            r->body_len = (size_t)n;
        }
        daemon_br_wire_free(jb);
    }
    r->retry_after = true;
    r->retry_safe = retry_safe;
    r->is_head = is_head;
    return r;
}

static BgResp *bg_make_json_resp(int status, const char *json,
                                 bool retry_after, bool retry_safe, bool is_head) {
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
    r->retry_safe = retry_safe;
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
        case DAEMON_HTTP_PATCH:   return "PATCH";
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

typedef struct FwdBuf {
    char  *data;
    size_t len;
    size_t cap;
    bool   overflow;
} FwdBuf;

static void fwdbuf_append(FwdBuf *b, const void *src, size_t n) {
    if (b->overflow || n == 0) return;
    if (b->len + n > 65536) { b->overflow = true; return; }
    if (b->len + n + 1 > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 512;
        while (ncap < b->len + n + 1) ncap *= 2;
        char *p = (char *)realloc(b->data, ncap);
        if (!p) { b->overflow = true; return; }
        b->data = p;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void fwdbuf_str(FwdBuf *b, const char *s) {
    if (s) fwdbuf_append(b, s, strlen(s));
}

static void fwdbuf_u64(FwdBuf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
    if (n > 0) fwdbuf_append(b, tmp, (size_t)n);
}

static BgResp *forward_http_to_peer(DaemonHttpServer *srv, const char *peer_url,
                                    const SavedForwardReq *req) {
    DaemonCore *core = srv->core;
    char host[256] = {0}, port[32] = {0}, base_path[256] = {0};
    if (!parse_http_peer_url(peer_url, host, sizeof(host), port, sizeof(port),
                             base_path, sizeof(base_path))) {
        return bg_make_not_leader_resp(core, "invalid Raft leader HTTP URL", req->is_head, true);
    }

    uint64_t deadline = daemon_now_ms() + BG_FWD_TIMEOUT_MS;
    int fd = connect_peer_nonblock(srv, host, port, deadline);
    if (fd < 0) {
        return bg_make_not_leader_resp(core, "failed to connect to Raft leader", req->is_head, true);
    }

    FwdBuf hbuf = {0};
    fwdbuf_str(&hbuf, http_method_str(req->method));
    fwdbuf_str(&hbuf, " ");
    if (base_path[0]) fwdbuf_str(&hbuf, base_path);
    fwdbuf_append(&hbuf, req->target, req->target_len);
    fwdbuf_str(&hbuf, " HTTP/1.1\r\nHost: ");
    if (strchr(host, ':') != NULL) {
        fwdbuf_str(&hbuf, "[");
        fwdbuf_str(&hbuf, host);
        fwdbuf_str(&hbuf, "]");
    } else {
        fwdbuf_str(&hbuf, host);
    }
    fwdbuf_str(&hbuf, ":");
    fwdbuf_str(&hbuf, port);
    fwdbuf_str(&hbuf, "\r\nContent-Type: application/json\r\nContent-Length: ");
    fwdbuf_u64(&hbuf, (uint64_t)req->body_len);
    fwdbuf_str(&hbuf, "\r\nConnection: close\r\nX-MVCC-Hop: ");
    fwdbuf_u64(&hbuf, req->hop + 1);
    fwdbuf_str(&hbuf, "\r\n");
    if (req->bearer && req->bearer_len > 0) {
        fwdbuf_str(&hbuf, "Authorization: Bearer ");
        fwdbuf_append(&hbuf, req->bearer, req->bearer_len);
        fwdbuf_str(&hbuf, "\r\n");
    }
    const char *cstr = consistency_str(req->consistency);
    if (cstr) {
        fwdbuf_str(&hbuf, "X-MVCC-Consistency: ");
        fwdbuf_str(&hbuf, cstr);
        fwdbuf_str(&hbuf, "\r\n");
    }
    if (req->min_raft_index > 0) {
        fwdbuf_str(&hbuf, "X-MVCC-Min-Raft-Index: ");
        fwdbuf_u64(&hbuf, req->min_raft_index);
        fwdbuf_str(&hbuf, "\r\n");
    }
    fwdbuf_str(&hbuf, "\r\n");

    bool ok = !hbuf.overflow && hbuf.data &&
              send_all_nb(srv, fd, (const uint8_t *)hbuf.data, hbuf.len, deadline) &&
              (req->body_len == 0 || send_all_nb(srv, fd, req->body, req->body_len, deadline));
    free(hbuf.data);
    if (!ok) {
        close(fd);
        return bg_make_not_leader_resp(core, "failed to send request to Raft leader", req->is_head, false);
    }

    size_t max_resp = (size_t)core->cfg.max_response_bytes + 65536;
    if (max_resp < 262144) max_resp = 262144;
    size_t cap = 4096, len = 0;
    char *raw = (char *)malloc(cap);
    if (!raw) {
        close(fd);
        return bg_make_json_resp(500, "{\"error\":{\"code\":\"NOMEM\",\"message\":\"out of memory\"}}",
                                 false, false, req->is_head);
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
    bool peer_retry_safe = false;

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
                    char *sp = strchr(raw, ' ');
                    if (!sp || sp >= sep) { ok = false; break; }
                    status = atoi(sp + 1);
                    if (status < 100 || status > 599) { ok = false; break; }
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
                            } else if (nlen == 17 && strncasecmp(line, "X-MVCC-Retry-Safe", 17) == 0) {
                                if (vlen == 1 && v[0] == '1') peer_retry_safe = true;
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

    /* A leader that dies while it answers leaves a part of the body. */
    if (ok && hdr_done && has_cl && !req->is_head && len - hdr_end < content_len) ok = false;
    if (!ok || !hdr_done || status == 0) {
        free(raw);
        return bg_make_not_leader_resp(core, "Raft leader closed connection while forwarding",
                                       req->is_head, false);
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
    resp->retry_safe = peer_retry_safe;
    resp->is_head = req->is_head;
    resp->has_raft_index = has_ridx;
    resp->raft_index = ridx;
    snprintf(resp->leader_url, sizeof(resp->leader_url), "%s", lurl);

    daemon_core_metric_add(core, DAEMON_METRIC_RAFT_FORWARDED_TOTAL, 1);
    return resp;
}

static void *ivm_waiter_main(void *arg) {
    DaemonHttpServer *srv = (DaemonHttpServer *)arg;
    char *json_buf = (char *)malloc(65536);
    if (!json_buf) return NULL;

    for (;;) {
        uint64_t cur_seq = 0;
        uint64_t cur_poke = 0;
        daemon_exec_lane_ivm_events_state_c(&cur_seq, &cur_poke);
        uint64_t now = daemon_now_ms();

        IvmWaiter *ready = NULL;
        IvmWaiter *ready_tail = NULL;
        uint64_t min_wait_ms = 500;
        bool stopping = false;

        pthread_mutex_lock(&srv->ivm_wait_mu);
        stopping = srv->ivm_wait_stopping;
        IvmWaiter **pp = &srv->ivm_wait_head;
        IvmWaiter *prev = NULL;
        while (*pp) {
            IvmWaiter *w = *pp;
            bool is_ready = stopping || now >= w->deadline_ms;
            if (!is_ready) {
                if (w->is_sub_poll) {
                    int32_t rdy = daemon_exec_lane_ivm_sub_ready_c(
                        (const uint8_t *)w->sub_id, (uint64_t)strlen(w->sub_id));
                    if (rdy != 0) is_ready = true;
                } else if (cur_seq > w->after_seq) {
                    is_ready = true;
                }
            }
            if (is_ready) {
                *pp = w->next;
                if (srv->ivm_wait_tail == w) srv->ivm_wait_tail = prev;
                w->next = NULL;
                if (ready_tail) ready_tail->next = w;
                else ready = w;
                ready_tail = w;
            } else {
                uint64_t rem = w->deadline_ms - now;
                if (rem < min_wait_ms) min_wait_ms = rem;
                prev = w;
                pp = &w->next;
            }
        }
        pthread_mutex_unlock(&srv->ivm_wait_mu);

        while (ready) {
            IvmWaiter *w = ready;
            ready = w->next;
            BgResp *resp = NULL;
            if (w->is_sub_poll) {
                uint8_t *rp = NULL;
                uint64_t rl = 0;
                int32_t st = daemon_exec_lane_ivm_sub_poll_c(
                    (const uint8_t *)w->sub_id, (uint64_t)strlen(w->sub_id), &rp, &rl);
                if (rp && rl > 0) {
                    if (rl < 65535) {
                        memcpy(json_buf, rp, (size_t)rl);
                        json_buf[rl] = '\0';
                        daemon_exec_lane_free_c(rp, rl);
                        resp = bg_make_json_resp(st, json_buf, false, false, w->is_head);
                    } else {
                        char *big = (char *)malloc((size_t)rl + 1);
                        if (big) {
                            memcpy(big, rp, (size_t)rl);
                            big[rl] = '\0';
                            daemon_exec_lane_free_c(rp, rl);
                            resp = bg_make_json_resp(st, big, false, false, w->is_head);
                            free(big);
                        } else {
                            daemon_exec_lane_free_c(rp, rl);
                            resp = bg_make_json_resp(500, "{\"error\":\"out of memory\"}", false, false, w->is_head);
                        }
                    }
                } else {
                    if (rp) daemon_exec_lane_free_c(rp, rl);
                    resp = bg_make_json_resp(st, "{\"frames\":[],\"revoked\":false}", false, false, w->is_head);
                }
            } else {
                size_t jlen = daemon_exec_lane_ivm_events_json_c(w->after_seq, json_buf, 65536);
                resp = bg_make_json_resp(200, jlen > 0 ? json_buf : "{\"seq\":0,\"events\":[]}",
                                         false, false, w->is_head);
            }
            bg_post_resp(srv, w->origin_worker, w->conn_id, w->req_id, resp);
            free(w);
        }

        if (stopping) break;
        if (min_wait_ms < 1) min_wait_ms = 1;
        daemon_exec_lane_ivm_events_wait_c(cur_seq, cur_poke, min_wait_ms);
    }

    free(json_buf);
    return NULL;
}

static bool ivm_waiter_enqueue(DaemonHttpServer *srv, IvmWaiter *w) {
    pthread_mutex_lock(&srv->ivm_wait_mu);
    if (srv->ivm_wait_stopping) {
        pthread_mutex_unlock(&srv->ivm_wait_mu);
        return false;
    }
    w->next = NULL;
    if (srv->ivm_wait_tail) srv->ivm_wait_tail->next = w;
    else srv->ivm_wait_head = w;
    srv->ivm_wait_tail = w;
    pthread_mutex_unlock(&srv->ivm_wait_mu);
    daemon_exec_lane_ivm_events_poke_c();
    return true;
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
                !ok, !ok, job->is_head);
            bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            bg_job_free(job);
            continue;
        }

        if (job->kind == BGJOB_RYW_WAIT) {
            daemon_core_metric_add(core, DAEMON_METRIC_RAFT_RYW_WAITS_TOTAL, 1);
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
                    m->target_worker = job->target_worker;
                    m->conn_id = job->conn_id;
                    m->req_id = job->req_id;
                    m->task = job->task;
                    m->fwd = job->fwd;
                    job->task = NULL;
                    job->fwd = NULL;
                    http_worker_push_msg(&srv->workers[job->origin_worker], m);
                }
                bg_job_free(job);
                continue;
            }
            /* Timed out or shutting down: fall back to leader forward if permitted */
            char lurl[256] = {0};
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                job->allow_forward && job->fwd && job->fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                BgResp *resp = forward_http_to_peer(srv, lurl, job->fwd);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            } else {
                BgResp *resp = bg_make_json_resp(
                    503,
                    "{\"error\":{\"code\":\"NOT_CAUGHT_UP\","
                    "\"message\":\"follower did not reach min_raft_index within timeout\"}}",
                    true, true, false);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            }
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
                daemon_br_task_set_strong_verified(job->task);
                WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
                if (m) {
                    m->kind = WMSG_BG_START_TASK;
                    m->target_worker = job->target_worker;
                    m->conn_id = job->conn_id;
                    m->req_id = job->req_id;
                    m->task = job->task;
                    m->fwd = job->fwd;
                    job->task = NULL;
                    job->fwd = NULL;
                    http_worker_push_msg(&srv->workers[job->origin_worker], m);
                }
                bg_job_free(job);
                continue;
            }
            /* Leadership lost before/during ReadIndex: forward to new leader if known */
            char lurl[256] = {0};
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                job->allow_forward && job->fwd && job->fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                BgResp *resp = forward_http_to_peer(srv, lurl, job->fwd);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            } else {
                daemon_core_metric_add(core, DAEMON_METRIC_RAFT_NOT_LEADER_TOTAL, 1);
                BgResp *resp = bg_make_not_leader_resp(core,
                    "quorum leadership check (ReadIndex) failed", false, true);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            }
            bg_job_free(job);
            continue;
        }

        if (job->kind == BGJOB_EXEC_LANE) {
            if (atomic_load_explicit(&srv->stopping, memory_order_acquire) != 0) {
                BgResp *resp = bg_make_json_resp(
                    503,
                    "{\"error\":{\"code\":\"SHUTTING_DOWN\",\"message\":\"server shutting down\"}}",
                    true, true, job->is_head);
                bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
                bg_job_free(job);
                continue;
            }
            /* (a) Read-your-writes barrier when `min_raft_index > 0` */
            if (core->raft != NULL && job->min_raft_index > 0 &&
                raft_node_last_applied(core->raft) < job->min_raft_index) {
                daemon_core_metric_add(core, DAEMON_METRIC_RAFT_RYW_WAITS_TOTAL, 1);
                uint64_t deadline = daemon_now_ms() + BG_RYW_TIMEOUT_MS;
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
                if (caught_up != 0) {
                    char lurl[256] = {0};
                    if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                        job->allow_forward && job->fwd && job->fwd->hop == 0 &&
                        daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                        raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                        BgResp *resp = forward_http_to_peer(srv, lurl, job->fwd);
                        bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
                    } else {
                        daemon_core_metric_add(core, DAEMON_METRIC_ERRORS_TOTAL, 1);
                        BgResp *resp = bg_make_json_resp(
                            503,
                            "{\"error\":{\"code\":\"NOT_CAUGHT_UP\","
                            "\"message\":\"follower did not reach min_raft_index within timeout\"}}",
                            true, true, job->is_head);
                        bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
                    }
                    bg_job_free(job);
                    continue;
                }
            }
            /* (b) Strong consistency linearizable ReadIndex barrier */
            if (core->raft != NULL && job->exec_consistency == DAEMON_CONSISTENCY_STRONG) {
                int ok = 0;
                if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                    raft_node_is_leader(core->raft) &&
                    raft_node_read_barrier(core->raft, BG_STRONG_TIMEOUT_MS) == 0) {
                    ok = 1;
                }
                if (!ok) {
                    char lurl[256] = {0};
                    if (atomic_load_explicit(&srv->stopping, memory_order_acquire) == 0 &&
                        job->allow_forward && job->fwd && job->fwd->hop == 0 &&
                        daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                        raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                        BgResp *resp = forward_http_to_peer(srv, lurl, job->fwd);
                        bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
                    } else {
                        daemon_core_metric_add(core, DAEMON_METRIC_RAFT_NOT_LEADER_TOTAL, 1);
                        daemon_core_metric_add(core, DAEMON_METRIC_ERRORS_TOTAL, 1);
                        BgResp *resp = bg_make_not_leader_resp(core,
                            "quorum leadership check (ReadIndex) failed", job->is_head, true);
                        bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
                    }
                    bg_job_free(job);
                    continue;
                }
            }
            /* (c) Execute colocated VM/SQLite transaction on this bg thread (never http_worker_main!) */
            static const uint8_t kEmpty[1] = {0};
            int32_t meta[2] = {500, 0};
            int32_t force_sync = (core->raft != NULL &&
                                  (job->min_raft_index > 0 ||
                                   job->exec_consistency == DAEMON_CONSISTENCY_STRONG)) ? 1 : 0;
            WireBuf *wb = daemon_br_exec_lane(
                core->br,
                job->exec_db ? job->exec_db : kEmpty, (uint64_t)job->exec_db_len,
                job->exec_ref_kind,
                job->exec_ref ? job->exec_ref : kEmpty, (uint64_t)job->exec_ref_len,
                job->exec_body ? job->exec_body : kEmpty, (uint64_t)job->exec_body_len,
                job->exec_readonly ? 1 : 0,
                force_sync,
                meta, 2);
            int http_st = meta[0];
            bool lost_leadership = (meta[1] != 0);
            BgResp *resp = (BgResp *)calloc(1, sizeof(*resp));
            if (resp) {
                resp->status = http_st;
                snprintf(resp->content_type, sizeof(resp->content_type), "application/json");
                if (wb) {
                    uint64_t n = daemon_br_wire_len(wb);
                    resp->body = (char *)malloc((size_t)n + 1);
                    if (resp->body) {
                        if (n > 0) daemon_br_wire_copy(wb, (uint8_t *)resp->body, n);
                        resp->body[n] = '\0';
                        resp->body_len = (size_t)n;
                    }
                }
                resp->retry_after = (core->raft != NULL && (http_st == 503 || lost_leadership));
                resp->retry_safe = false; /* Execution already ran: never mark retry-safe on post-exec failure */
                resp->is_head = job->is_head;
                if (core->raft != NULL) {
                    resp->has_raft_index = true;
                    resp->raft_index = raft_node_last_applied(core->raft);
                }
            }
            if (wb) daemon_br_wire_free(wb);
            bg_post_resp(srv, job->origin_worker, job->conn_id, job->req_id, resp);
            bg_job_free(job);
            continue;
        }

        bg_job_free(job);
    }
    return NULL;
}

/* =========================================================================
 * Task Completion Delivery & HTTP RX Processing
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
        daemon_core_metric_add(hw->srv->core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
    }
    if (!bg_enqueue(hw->srv, job)) {
        c->waiting_task = false;
        if (count_in_flight && c->in_flight_counted) {
            c->in_flight_counted = false;
            daemon_core_metric_sub(hw->srv->core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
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
        if (c->pending_fwd) {
            saved_fwd_free(c->pending_fwd);
            c->pending_fwd = NULL;
        }
        c->waiting_task = false;
        if (c->in_flight_counted) {
            c->in_flight_counted = false;
            daemon_core_metric_sub(hw->srv->core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
        }
        bool ka = c->keep_alive &&
                  atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
        char eh[512];
        format_raft_headers(hw->srv->core, resp->forwarded, resp->retry_after, resp->retry_safe,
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

static void worker_deliver_bg_start_task(HttpWorker *hw, uint16_t target_wid,
                                         uint64_t conn_id, uint64_t req_id,
                                         DaemonTask *task, SavedForwardReq *fwd) {
    HttpConn *c = worker_find_conn(hw, conn_id);
    if (!c || c->closing || !c->waiting_task || c->pending_req_id != req_id) {
        saved_fwd_free(fwd);
        daemon_br_task_free(task);
        return;
    }
    if (c->pending_fwd) saved_fwd_free(c->pending_fwd);
    c->pending_fwd = fwd;
    c->pending_worker_id = target_wid;
    if (target_wid == hw->worker_id) {
        int wake = daemon_br_worker_start_task(hw->dw, task, c->fd);
        if (wake) http_worker_wake(hw);
        worker_drain_completed(hw);
    } else {
        WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(*m));
        if (!m) {
            if (c->pending_fwd) { saved_fwd_free(c->pending_fwd); c->pending_fwd = NULL; }
            c->waiting_task = false;
            if (c->in_flight_counted) {
                c->in_flight_counted = false;
                daemon_core_metric_sub(hw->srv->core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
            }
            daemon_br_task_free(task);
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", c->keep_alive);
            conn_flush_write(hw, c);
            return;
        }
        m->kind = WMSG_RUN_TASK;
        m->task = task;
        http_worker_push_msg(&hw->srv->workers[target_wid], m);
    }
}

static void worker_deliver_completed(HttpWorker *hw, CompletedTask *ct) {
    if (!ct) return;
    DaemonCore *core = hw->srv->core;
    uint64_t conn_id = daemon_br_completed_conn_id(ct);
    uint64_t req_id  = daemon_br_completed_req_id(ct);
    HttpConn *c = worker_find_conn(hw, conn_id);
    if (c && !c->closing && c->waiting_task && c->pending_req_id == req_id) {
        /* Transparent speculative-RO fallback: follower discovered request needs the leader! */
        if (daemon_br_completed_needs_leader_forward(ct) && core->raft != NULL) {
            SavedForwardReq *fwd = c->pending_fwd;
            c->pending_fwd = NULL;
            bool allow_fwd = fwd && (fwd->routing == DAEMON_ROUTING_FORWARD ||
                                     (fwd->routing == DAEMON_ROUTING_DEFAULT &&
                                      !core->cfg.raft_no_forward));
            char lurl[256] = {0};
            if (allow_fwd && fwd && fwd->hop == 0 &&
                daemon_raft_leader_url(core, lurl, sizeof(lurl)) &&
                raft_node_leader_id(core->raft) != core->cfg.raft_id) {
                if (worker_submit_forward(hw, c, lurl, fwd, false)) {
                    daemon_br_completed_free(ct);
                    return;
                }
                fwd = NULL; /* freed by worker_submit_forward on failure */
            }
            saved_fwd_free(fwd);
            c->waiting_task = false;
            if (c->in_flight_counted) {
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
            }
            bool ka = c->keep_alive &&
                      atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
            conn_queue_not_leader(hw, c, "writes must be executed on the Raft leader", ka, true);
            conn_flush_write(hw, c);
            daemon_br_completed_free(ct);
            if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
                worker_process_rx(hw, c);
            }
            return;
        }

        if (c->pending_fwd) {
            saved_fwd_free(c->pending_fwd);
            c->pending_fwd = NULL;
        }
        c->waiting_task = false;
        if (c->in_flight_counted) {
            c->in_flight_counted = false;
            daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
        }
        bool ka = c->keep_alive &&
                  atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0;
        WireBuf *wb = daemon_br_completed_format_http(core->br, ct, ka ? 1 : 0);
        conn_queue_wire_buf(c, wb, !ka);
        conn_flush_write(hw, c);
        if (!c->closing && !c->waiting_task && !c->in_rx_loop && c->rx_len > 0) {
            worker_process_rx(hw, c);
        }
    }
    daemon_br_completed_free(ct);
}

static void worker_drain_completed(HttpWorker *hw) {
    if (hw->draining_completed) return;
    hw->draining_completed = true;
    while (daemon_br_worker_completed_count(hw->dw) > 0) {
        CompletedTask *ct = daemon_br_worker_pop_completed(hw->dw);
        if (!ct) break;
        uint16_t origin = daemon_br_completed_origin_worker(ct);
        if (origin == hw->worker_id) {
            worker_deliver_completed(hw, ct);
        } else if (origin < hw->srv->num_workers) {
            WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
            if (m) {
                m->kind = WMSG_TASK_DONE;
                m->completed = ct;
                http_worker_push_msg(&hw->srv->workers[origin], m);
            } else {
                daemon_br_completed_free(ct);
            }
        } else {
            daemon_br_completed_free(ct);
        }
    }
    hw->draining_completed = false;
}

static int worker_process_rx(HttpWorker *hw, HttpConn *c) {
    int dispatched = 0;
    DaemonCore *core = hw->srv->core;
    c->in_rx_loop = true;
    while (!c->closing && !c->waiting_task && !c->close_after_write && c->rx_len > 0) {
        int rc = daemon_br_http_req_feed(c->parser, c->rx_buf, (uint64_t)c->rx_len);
        uint64_t consumed = daemon_br_http_req_consumed(c->parser);
        if (consumed > 0) {
            if (consumed >= c->rx_len) {
                c->rx_len = 0;
            } else {
                memmove(c->rx_buf, c->rx_buf + consumed, c->rx_len - (size_t)consumed);
                c->rx_len -= (size_t)consumed;
            }
        }
        if (rc < 0) {
            int err_st = daemon_br_http_req_err_status(c->parser);
            WireBuf *wb = daemon_br_format_parse_error(core->br, (int32_t)err_st);
            conn_queue_wire_buf(c, wb, true);
            conn_flush_write(hw, c);
            c->in_rx_loop = false;
            return dispatched;
        }
        if (rc == 0) {
            c->in_rx_loop = false;
            return dispatched; /* Need more network bytes */
        }

        /* Complete HTTP request parsed — dispatch in Bedrock */
        bool keep_alive = (daemon_br_http_req_keep_alive(c->parser) != 0) &&
                          (atomic_load_explicit(&hw->srv->stopping, memory_order_relaxed) == 0);
        uint64_t req_id = ++hw->next_req_id;
        dispatched++;

        DispatchResult *dr = daemon_br_dispatch_http(
            core->br, c->parser, hw->worker_id, c->conn_id, req_id, keep_alive ? 1 : 0);
        if (!dr) {
            conn_queue_error(hw, c, 500, "NOMEM", "out of memory", false);
            conn_flush_write(hw, c);
            c->in_rx_loop = false;
            return dispatched;
        }
        c->keep_alive = (daemon_br_dispatch_keep_alive(dr) != 0);
        int dkind = daemon_br_dispatch_kind(dr);

        if (dkind == DAEMON_DISPATCH_SYNC_RESP) {
            bool close_after = (daemon_br_dispatch_close_after(dr) != 0);
            conn_queue_dispatch_wire(c, dr, close_after);
            daemon_br_dispatch_free(dr);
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
        } else if (dkind == DAEMON_DISPATCH_FORWARD) {
            char purl[256] = {0};
            uint64_t plen = daemon_br_dispatch_peer_url_len(dr);
            if (plen > 0) {
                uint64_t take = plen < sizeof(purl) - 1 ? plen : sizeof(purl) - 1;
                daemon_br_dispatch_peer_url_copy(dr, (uint8_t *)purl, take);
                purl[take] = '\0';
            }
            SavedForwardReq *fwd = saved_fwd_from_dispatch(dr, c->keep_alive);
            daemon_br_dispatch_free(dr);
            if (!fwd || !purl[0] || !worker_submit_forward(hw, c, purl, fwd, true)) {
                conn_queue_not_leader(hw, c, "failed to forward request to Raft peer", c->keep_alive, true);
                conn_flush_write(hw, c);
            }
        } else if (dkind == DAEMON_DISPATCH_EXEC_LANE) {
            bool is_head       = (daemon_br_dispatch_is_head(dr) != 0);
            bool allow_fwd     = (daemon_br_dispatch_allow_forward(dr) != 0);
            uint64_t min_raft  = daemon_br_dispatch_min_raft_index(dr);
            int32_t ref_kind   = daemon_br_dispatch_exec_ref_kind(dr);
            int consistency    = daemon_br_dispatch_exec_consistency(dr);
            bool exec_ro       = (daemon_br_dispatch_exec_readonly(dr) != 0);
            uint64_t dlen      = daemon_br_dispatch_exec_db_len(dr);
            uint64_t rlen      = daemon_br_dispatch_exec_ref_len(dr);
            uint64_t blen      = daemon_br_dispatch_exec_body_len(dr);
            SavedForwardReq *fwd = saved_fwd_from_dispatch(dr, c->keep_alive);

            BgJob *job = (BgJob *)calloc(1, sizeof(*job));
            bool ok_alloc = (job != NULL);
            if (ok_alloc) {
                job->kind = BGJOB_EXEC_LANE;
                job->origin_worker = hw->worker_id;
                job->conn_id = c->conn_id;
                job->req_id = req_id;
                job->min_raft_index = min_raft;
                job->allow_forward = allow_fwd;
                job->keep_alive = c->keep_alive;
                job->is_head = is_head;
                job->fwd = fwd;
                job->exec_ref_kind = ref_kind;
                job->exec_consistency = consistency;
                job->exec_readonly = exec_ro;
                if (dlen > 0) {
                    job->exec_db = (uint8_t *)malloc((size_t)dlen);
                    if (!job->exec_db) ok_alloc = false;
                    else {
                        daemon_br_dispatch_exec_db_copy(dr, job->exec_db, dlen);
                        job->exec_db_len = (size_t)dlen;
                    }
                }
                if (ok_alloc && rlen > 0) {
                    job->exec_ref = (uint8_t *)malloc((size_t)rlen);
                    if (!job->exec_ref) ok_alloc = false;
                    else {
                        daemon_br_dispatch_exec_ref_copy(dr, job->exec_ref, rlen);
                        job->exec_ref_len = (size_t)rlen;
                    }
                }
                if (ok_alloc && blen > 0) {
                    job->exec_body = (uint8_t *)malloc((size_t)blen);
                    if (!job->exec_body) ok_alloc = false;
                    else {
                        daemon_br_dispatch_exec_body_copy(dr, job->exec_body, blen);
                        job->exec_body_len = (size_t)blen;
                    }
                }
            }
            daemon_br_dispatch_free(dr);

            if (ok_alloc) {
                c->waiting_task = true;
                c->pending_worker_id = hw->worker_id;
                c->pending_req_id = req_id;
                c->in_flight_counted = true;
                daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                if (bg_enqueue(hw->srv, job)) continue;
                c->waiting_task = false;
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                bg_job_free(job);
            } else {
                if (job) bg_job_free(job);
                else saved_fwd_free(fwd);
            }
            conn_queue_error(hw, c, 503, "SHUTTING_DOWN", "server unavailable", false);
            conn_flush_write(hw, c);
        } else if (dkind == DAEMON_DISPATCH_IVM_EVENTS_WAIT) {
            uint64_t after_seq = daemon_br_dispatch_ivm_after(dr);
            uint64_t wait_ms   = daemon_br_dispatch_ivm_wait_ms(dr);
            bool is_head       = (daemon_br_dispatch_is_head(dr) != 0);
            daemon_br_dispatch_free(dr);

            IvmWaiter *w = (IvmWaiter *)calloc(1, sizeof(*w));
            if (w) {
                w->origin_worker = hw->worker_id;
                w->conn_id = c->conn_id;
                w->req_id = req_id;
                w->after_seq = after_seq;
                w->deadline_ms = daemon_now_ms() + wait_ms;
                w->is_head = is_head;
                c->waiting_task = true;
                c->pending_worker_id = hw->worker_id;
                c->pending_req_id = req_id;
                c->in_flight_counted = true;
                daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                if (ivm_waiter_enqueue(hw->srv, w)) continue;
                c->waiting_task = false;
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                free(w);
            }
            const char *empty = "{\"seq\":0,\"events\":[]}";
            conn_queue_response_ex(hw, c, 200, "application/json", empty, strlen(empty),
                                   false, false, is_head, NULL);
            conn_flush_write(hw, c);
        } else if (dkind == DAEMON_DISPATCH_IVM_SUB_POLL_WAIT) {
            uint64_t wait_ms = daemon_br_dispatch_ivm_wait_ms(dr);
            bool is_head     = (daemon_br_dispatch_is_head(dr) != 0);
            uint64_t slen    = daemon_br_dispatch_exec_ref_len(dr);
            char sid[128]    = {0};
            if (slen > 0) {
                uint64_t take = slen < sizeof(sid) - 1 ? slen : sizeof(sid) - 1;
                daemon_br_dispatch_exec_ref_copy(dr, (uint8_t *)sid, take);
                sid[take] = '\0';
            }
            daemon_br_dispatch_free(dr);

            IvmWaiter *w = (IvmWaiter *)calloc(1, sizeof(*w));
            if (w) {
                w->origin_worker = hw->worker_id;
                w->conn_id = c->conn_id;
                w->req_id = req_id;
                w->deadline_ms = daemon_now_ms() + wait_ms;
                w->is_head = is_head;
                w->is_sub_poll = true;
                snprintf(w->sub_id, sizeof(w->sub_id), "%s", sid);
                c->waiting_task = true;
                c->pending_worker_id = hw->worker_id;
                c->pending_req_id = req_id;
                c->in_flight_counted = true;
                daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                if (ivm_waiter_enqueue(hw->srv, w)) continue;
                c->waiting_task = false;
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                free(w);
            }
            const char *empty = "{\"frames\":[],\"revoked\":false}";
            conn_queue_response_ex(hw, c, 200, "application/json", empty, strlen(empty),
                                   false, false, is_head, NULL);
            conn_flush_write(hw, c);
        } else if (dkind == DAEMON_DISPATCH_READY_LEADER) {
            bool is_head = (daemon_br_dispatch_is_head(dr) != 0);
            daemon_br_dispatch_free(dr);
            BgJob *job = (BgJob *)calloc(1, sizeof(*job));
            if (job) {
                job->kind = BGJOB_READY_LEADER;
                job->origin_worker = hw->worker_id;
                job->conn_id = c->conn_id;
                job->req_id = req_id;
                job->timeout_ms = BG_READY_TIMEOUT_MS;
                job->keep_alive = c->keep_alive;
                job->is_head = is_head;
                c->waiting_task = true;
                c->pending_worker_id = hw->worker_id;
                c->pending_req_id = req_id;
                c->in_flight_counted = true;
                daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                if (bg_enqueue(hw->srv, job)) continue;
                c->waiting_task = false;
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                bg_job_free(job);
            }
            const char *msg = "{\"status\":\"shutting_down\"}";
            conn_queue_response_ex(hw, c, 503, "application/json", msg, strlen(msg),
                                   false, false, is_head, NULL);
            conn_flush_write(hw, c);
        } else if (dkind == DAEMON_DISPATCH_RYW_WAIT || dkind == DAEMON_DISPATCH_STRONG_TASK) {
            bool is_strong = (dkind == DAEMON_DISPATCH_STRONG_TASK);
            uint16_t target_wid = daemon_br_dispatch_target_worker(dr);
            uint64_t min_raft   = daemon_br_dispatch_min_raft_index(dr);
            bool allow_fwd      = (daemon_br_dispatch_allow_forward(dr) != 0);
            SavedForwardReq *fwd = saved_fwd_from_dispatch(dr, c->keep_alive);
            DaemonTask *task    = daemon_br_dispatch_take_task(dr);
            daemon_br_dispatch_free(dr);

            BgJob *job = (BgJob *)calloc(1, sizeof(*job));
            if (job) {
                job->kind = is_strong ? BGJOB_STRONG_TASK : BGJOB_RYW_WAIT;
                job->origin_worker = hw->worker_id;
                job->target_worker = target_wid;
                job->conn_id = c->conn_id;
                job->req_id = req_id;
                job->min_raft_index = min_raft;
                job->timeout_ms = is_strong ? BG_STRONG_TIMEOUT_MS : BG_RYW_TIMEOUT_MS;
                job->allow_forward = allow_fwd;
                job->keep_alive = c->keep_alive;
                job->fwd = fwd;
                job->task = task;

                c->waiting_task = true;
                c->pending_worker_id = hw->worker_id;
                c->pending_req_id = req_id;
                c->in_flight_counted = true;
                daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                if (bg_enqueue(hw->srv, job)) continue;
                c->waiting_task = false;
                c->in_flight_counted = false;
                daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                bg_job_free(job);
            } else {
                saved_fwd_free(fwd);
                daemon_br_task_free(task);
            }
            conn_queue_error(hw, c, 503, "SHUTTING_DOWN", "server unavailable", false);
            conn_flush_write(hw, c);
        } else {
            /* DAEMON_DISPATCH_ASYNC_TASK */
            uint16_t target_wid = daemon_br_dispatch_target_worker(dr);
            SavedForwardReq *fwd = saved_fwd_from_dispatch(dr, c->keep_alive);
            DaemonTask *task = daemon_br_dispatch_take_task(dr);
            daemon_br_dispatch_free(dr);

            if (c->pending_fwd) saved_fwd_free(c->pending_fwd);
            c->pending_fwd = fwd;
            c->waiting_task = true;
            c->pending_worker_id = target_wid;
            c->pending_req_id = req_id;
            c->in_flight_counted = true;
            daemon_core_metric_add(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);

            if (target_wid == hw->worker_id) {
                int wake = daemon_br_worker_start_task(hw->dw, task, c->fd);
                if (wake) http_worker_wake(hw);
                worker_drain_completed(hw);
            } else {
                WorkerMsg *m = (WorkerMsg *)calloc(1, sizeof(WorkerMsg));
                if (!m) {
                    if (c->pending_fwd) { saved_fwd_free(c->pending_fwd); c->pending_fwd = NULL; }
                    c->waiting_task = false;
                    c->in_flight_counted = false;
                    daemon_core_metric_sub(core, DAEMON_METRIC_REQUESTS_IN_FLIGHT, 1);
                    daemon_br_task_free(task);
                    conn_queue_error(hw, c, 500, "NOMEM", "out of memory", keep_alive);
                    conn_flush_write(hw, c);
                    c->in_rx_loop = false;
                    return dispatched;
                }
                m->kind = WMSG_RUN_TASK;
                m->task = task;
                http_worker_push_msg(&hw->srv->workers[target_wid], m);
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
            daemon_core_metric_add(hw->srv->core, DAEMON_METRIC_BYTES_IN, (uint64_t)n);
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
            if (dispatched > 0 || (size_t)n < sizeof(tmp)) return;
            continue;
        }
        if (n == 0) {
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
                c->parser = daemon_br_http_req_new(hw->srv->core->cfg.max_header_bytes,
                                                   hw->srv->core->cfg.max_body_bytes);
                if (!c->parser || !worker_map_insert(hw, c)) {
                    if (c->parser) daemon_br_http_req_free(c->parser);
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
                if (m->task) {
                    int wake = daemon_br_worker_start_task(hw->dw, m->task, -1);
                    if (wake) http_worker_wake(hw);
                    worker_drain_completed(hw);
                }
                break;
            case WMSG_TASK_DONE:
                if (m->completed) worker_deliver_completed(hw, m->completed);
                break;
            case WMSG_CANCEL_REQ:
                daemon_br_worker_cancel_req(hw->dw, m->req_id);
                worker_drain_completed(hw);
                break;
            case WMSG_BG_RESP:
                if (m->bg_resp) worker_deliver_bg_resp(hw, m->conn_id, m->req_id, m->bg_resp);
                break;
            case WMSG_BG_START_TASK:
                if (m->task) {
                    worker_deliver_bg_start_task(hw, m->target_worker, m->conn_id,
                                                 m->req_id, m->task, m->fwd);
                } else {
                    saved_fwd_free(m->fwd);
                }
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
        int timeout_ms = (daemon_br_worker_ready_count(hw->dw) > 0) ? 0 : 100;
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
            if (evs[i].events & DAEMON_EV_ERR) {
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
        if (daemon_br_worker_pump_ready(hw->dw)) {
            http_worker_wake(hw);
        }
        worker_drain_completed(hw);

        uint64_t now = daemon_now_ms();
        if (now - hw->last_housekeep_ms >= 200) {
            hw->last_housekeep_ms = now;
            daemon_br_worker_housekeeping(hw->dw);
            worker_drain_completed(hw);
            worker_reap_idle_conns(hw);
        }
        if (hw->worker_id == 0) {
            const DaemonConfig *mcfg = &hw->srv->core->cfg;
            uint64_t maint_period = 5000;
            if (mcfg->engine_idle_ms > 0 && mcfg->engine_idle_ms < maint_period)
                maint_period = mcfg->engine_idle_ms;
            if (mcfg->checkpoint_interval_ms > 0 && mcfg->checkpoint_interval_ms < maint_period)
                maint_period = mcfg->checkpoint_interval_ms;
            if (mcfg->sweep_interval_ms > 0 && mcfg->sweep_interval_ms < maint_period)
                maint_period = mcfg->sweep_interval_ms;
            if (maint_period < 50) maint_period = 50;
            if (now - hw->last_maint_ms >= maint_period) {
                hw->last_maint_ms = now;
                daemon_registry_maintenance_tick(hw->srv->core);
            }
        }
        worker_sweep_dead_conns(hw);
    }

    /* Graceful drain on stop: close connections & cancel/rollback open sessions */
    worker_drain_inbox(hw);
    while (hw->conns_head) {
        conn_close(hw, hw->conns_head);
    }
    worker_sweep_dead_conns(hw);
    daemon_br_worker_drain_all(hw->dw);
    worker_drain_completed(hw);
    worker_drain_inbox(hw);
    worker_sweep_dead_conns(hw);
    return NULL;
}

/* =========================================================================
 * Socket Binding & Acceptor Thread
 * ========================================================================= */

static int bind_tcp_listener(const char *addr_spec, int backlog, uint16_t *out_port,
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
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, backlog) == 0) {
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

static int bind_unix_listener(const char *path, int backlog, char *err_buf, size_t err_cap) {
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
    if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, backlog) != 0) {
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

    int listen_backlog = (int)core->cfg.max_conns;
    if (listen_backlog < 512) listen_backlog = 512;
    if (listen_backlog > 4096) listen_backlog = 4096;

    if (core->cfg.listen_addr[0] != '\0') {
        srv->tcp_fd = bind_tcp_listener(core->cfg.listen_addr, listen_backlog, &srv->bound_port,
                                        err_buf, err_cap);
        if (srv->tcp_fd < 0) {
            daemon_http_server_destroy(srv);
            return NULL;
        }
    }
    if (core->cfg.unix_path[0] != '\0') {
        srv->unix_fd = bind_unix_listener(core->cfg.unix_path, listen_backlog, err_buf, err_cap);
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
        hw->dw = core->workers[i];
        hw->worker_id = (uint16_t)i;
        /* A request that carries a baton runs on the worker that owns the session, whose table
         * of running requests has the ID alone as its key. So no two workers may use one ID. */
        hw->next_req_id = (uint64_t)i << 48;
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
        daemon_br_worker_set_wake(hw->dw, (uint64_t)(uintptr_t)http_worker_wake_cb,
                                  (uint64_t)(uintptr_t)hw);
    }

    /* Always enable background pool so `BGJOB_EXEC_LANE` (and Raft jobs) never run on `http_worker_main`. */
    pthread_mutex_init(&srv->bg_mu, NULL);
    pthread_cond_init(&srv->bg_cv, NULL);
    srv->bg_enabled = true;
    pthread_mutex_init(&srv->ivm_wait_mu, NULL);
    daemon_exec_lane_ivm_events_reset_c();
    return srv;
}

int daemon_http_server_start(DaemonHttpServer *srv) {
    if (!srv) return -1;
    if (pthread_create(&srv->ivm_wait_thread, NULL, ivm_waiter_main, srv) != 0) {
        daemon_http_server_stop(srv);
        return -1;
    }
    srv->ivm_wait_started = true;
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
    if (srv->ivm_wait_started) {
        pthread_mutex_lock(&srv->ivm_wait_mu);
        srv->ivm_wait_stopping = true;
        pthread_mutex_unlock(&srv->ivm_wait_mu);
        daemon_exec_lane_ivm_events_shutdown_c();
        pthread_join(srv->ivm_wait_thread, NULL);
        srv->ivm_wait_started = false;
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
    while (srv->ivm_wait_head) {
        IvmWaiter *w = srv->ivm_wait_head;
        srv->ivm_wait_head = w->next;
        free(w);
    }
    srv->ivm_wait_tail = NULL;
    pthread_mutex_destroy(&srv->ivm_wait_mu);

    if (srv->workers) {
        for (uint32_t i = 0; i < srv->num_workers; i++) {
            HttpWorker *hw = &srv->workers[i];
            if (hw->dw) daemon_br_worker_set_wake(hw->dw, 0, 0);
            while (hw->inbox_head) {
                WorkerMsg *m = hw->inbox_head;
                hw->inbox_head = m->next;
                if (m->kind == WMSG_ACCEPT_FD && m->fd >= 0) close(m->fd);
                if (m->task) daemon_br_task_free(m->task);
                if (m->completed) daemon_br_completed_free(m->completed);
                if (m->bg_resp) bg_resp_free(m->bg_resp);
                if (m->fwd) saved_fwd_free(m->fwd);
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
