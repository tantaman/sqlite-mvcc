/*
 * raft/runtime.c — Thread-safe POSIX Raft Write-Back Runtime & `db_object_store_ops` Vtable.
 *
 * Bridges the zero-unsafe, Z3-verified `#lang bedrock` kernel (`build/raft_core.h`)
 * with:
 *   1. Durable local POSIX storage (`raft.lock` exclusive flock, atomic `vote.meta`,
 *      fsynced `raft.wal` with torn-tail truncation & snapshot-before-purge compaction).
 *   2. Non-blocking TCP peer transport using `daemon/poller.h` (kqueue/epoll) + Bedrock
 *      `RpcFramer`.
 *   3. `db_object_store_ops` vtable delegating hot writes through Raft quorum, hot reads
 *      from `TierState` with transparent backing-store fallback, and lock-free async
 *      completion callbacks.
 *   4. Background 4-phase S3 cadence flusher with strict HTTP 412 fencing + automatic
 *      `OP_S3_CHECKPOINT` & WAL compaction.
 *   5. Lock-free follower `db_engine_apply_remote_head` notification thread.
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

#include "raft_store.h"
#include "raft_core.h"
#include "tls.h"
#include "../daemon/poller.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Constants matching `raft/types.rkt` and `raft/tier.rkt` */
#define R_ROLE_FOLLOWER  0u
#define R_ROLE_CANDIDATE 1u
#define R_ROLE_LEADER    2u

#define R_OP_NOOP          0u
#define R_OP_PUT_OBJ       1u
#define R_OP_CAS_OBJ       2u
#define R_OP_DEL_OBJ       3u
#define R_OP_S3_CHECKPOINT 4u
#define R_OP_CONFIG        5u
#define R_OP_UPLOAD_BEGIN  6u
#define R_OP_UPLOAD_CHUNK  7u

#define R_OP_FLAG_UPLOADED 8u

/* Objects above one chunk are split across log entries (see `raft/types.rkt`) */
#define UPLOAD_CHUNK_BYTES    (1024u * 1024u)
#define MAX_UPLOAD_BYTES      (5ULL * 1024u * 1024u * 1024u)
#define UPLOAD_MAX_UNAPPLIED  8u /* chunks proposed ahead of the last applied entry */

/* Most WAL re-encoded under `mu` at a time. Above one chunk, so that a rewrite catches up with
 * an upload that is appending meanwhile. */
#define WAL_REWRITE_STEP_BYTES (2u * 1024u * 1024u)

#define R_CFG_ADD_LEARNER    1u
#define R_CFG_PROMOTE_VOTER  2u
#define R_CFG_DEMOTE_LEARNER 3u
#define R_CFG_REMOVE_NODE    4u
#define R_MAX_MEMBERS        64u

#define R_ACT_SEND_RPC           1u
#define R_ACT_PERSIST_VOTE       2u
#define R_ACT_PERSIST_APPEND     3u
#define R_ACT_PERSIST_TRUNCATE   4u
#define R_ACT_PERSIST_COMPACT    5u
#define R_ACT_COMMIT_ADVANCED    6u
#define R_ACT_S3_SNAP_INSTALLED  7u
#define R_ACT_PERSIST_CHECKPOINT 8u
#define R_ACT_READ_INDEX_READY   9u
#define R_ACT_CONFIG_CHANGED     10u

#define R_LOOKUP_MISS      0u
#define R_LOOKUP_HIT       1u
#define R_LOOKUP_DELETED   2u
#define R_LOOKUP_META_ONLY 3u

#define R_OBJ_KIND_SEGMENT     0u
#define R_OBJ_KIND_SNAP        1u
#define R_OBJ_KIND_BRANCH_HEAD 2u
#define R_OBJ_KIND_MAIN_HEAD   3u
#define R_OBJ_KIND_REGISTRY    4u
#define R_OBJ_KIND_OTHER       5u

#define R_FLUSH_ACT_PUT_CREATE 1u
#define R_FLUSH_ACT_PUT_CAS    2u
#define R_FLUSH_ACT_DELETE     3u

#define MAX_PEER_OUTBUF_BYTES (64u * 1024u * 1024u)
#define MAX_INBOUND_CONNS     128

static const uint8_t g_empty_byte[1] = { 0 };
static inline const uint8_t *safe_ptr(const uint8_t *p, uint64_t len) {
    return (p && len > 0) ? p : g_empty_byte;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* =========================================================================
 * Durable POSIX Disk Helpers (fsync + atomic rename + dir fsync)
 * ========================================================================= */

static int mkdir_p(const char *path) {
    char tmp[1024];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int sync_parent_dir(const char *dir) {
    int dfd = open(dir, O_RDONLY);
    if (dfd < 0) return -1;
    int rc = fsync(dfd);
    int saved = errno;
    close(dfd);
    if (rc != 0 && (saved == EINVAL || saved == EROFS || saved == EBADF)) {
        return 0; /* Filesystem does not support directory fsync */
    }
    return rc;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int atomic_write_file(const char *dir, const char *final_path,
                             const uint8_t *data, size_t len,
                             atomic_uint_fast64_t *tmp_seq) {
    uint64_t seq = atomic_fetch_add_explicit(tmp_seq, 1, memory_order_relaxed);
    char tmp_path[1200];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp-%d-%llu",
                     dir, (int)getpid(), (unsigned long long)seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) return -1;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if ((len > 0 && write_all_fd(fd, data, len) != 0) || fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path);
        return -1;
    }
    if (close(fd) != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (sync_parent_dir(dir) != 0) {
        return -1;
    }
    return 0;
}

static uint8_t *read_entire_file(const char *path, size_t *out_len, int *out_exists) {
    *out_len = 0;
    *out_exists = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) return NULL;
        return NULL;
    }
    *out_exists = 1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    if (sz == 0) {
        close(fd);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    *out_len = off;
    return buf;
}

/* =========================================================================
 * Synchronous Wrapper Helpers over `backing_ops`
 * ========================================================================= */

typedef struct SyncBackWait {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             done;
    int             status;
    uint8_t        *data;
    uint64_t        data_len;
    char            etag[256];
    uint64_t        etag_len;
} SyncBackWait;

static void sync_back_cb(void *cb_ctx, int status,
                         const uint8_t *data, uint64_t len,
                         const char *etag, uint64_t etag_len) {
    SyncBackWait *w = (SyncBackWait *)cb_ctx;
    pthread_mutex_lock(&w->mu);
    w->status = status;
    if (data && len > 0) {
        w->data = (uint8_t *)malloc((size_t)len);
        if (w->data) {
            memcpy(w->data, data, (size_t)len);
            w->data_len = len;
        } else {
            w->status = DB_OBJ_ERR;
        }
    }
    if (etag && etag_len > 0) {
        uint64_t take = etag_len > 255 ? 255 : etag_len;
        memcpy(w->etag, etag, (size_t)take);
        w->etag[take] = '\0';
        w->etag_len = take;
    }
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

static void sync_wait_init(SyncBackWait *w) {
    memset(w, 0, sizeof(*w));
    pthread_mutex_init(&w->mu, NULL);
    pthread_cond_init(&w->cv, NULL);
}

static void sync_wait_await(SyncBackWait *w) {
    pthread_mutex_lock(&w->mu);
    while (!w->done) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

static void sync_wait_destroy(SyncBackWait *w) {
    free(w->data);
    pthread_cond_destroy(&w->cv);
    pthread_mutex_destroy(&w->mu);
}

/* =========================================================================
 * Pending Proposal Waiters, Async Callback Queue & Peer Connections
 * ========================================================================= */

typedef struct PendingProp {
    uint64_t            req_id;
    uint64_t            index;
    uint64_t            term;
    uint64_t            deadline_ms;
    /* Either async db_obj_complete_cb OR internal synchronous condvar waiter */
    db_obj_complete_cb  cb;
    void               *cb_ctx;
    int                 is_sync;
    int                 sync_done;
    int                 sync_status;
    pthread_cond_t     *sync_cv;
    struct PendingProp *next;
} PendingProp;

/* A large write waiting for `upload_thread`. Byte fields point into the same allocation. */
typedef struct UploadJob {
    PendingProp      *prop;
    uint8_t           op;
    uint8_t           flags;
    uint8_t          *key;
    uint64_t          klen;
    uint8_t          *exp_etag;
    uint64_t          elen;
    uint8_t          *base_s3_etag;
    uint64_t          blen;
    uint8_t          *data;
    uint64_t          dlen;
    struct UploadJob *next;
} UploadJob;

typedef struct PendingRead {
    uint64_t            req_id;
    uint64_t            read_index;
    uint64_t            deadline_ms;
    int                 quorum_confirmed;
    int                 done;
    int                 status;
    pthread_cond_t     *cv;
    struct PendingRead *next;
} PendingRead;

typedef struct DoneCallback {
    db_obj_complete_cb   cb;
    void                *cb_ctx;
    int                  status;
    char                 etag[256];
    uint64_t             etag_len;
    struct DoneCallback *next;
} DoneCallback;

typedef struct PeerOut {
    uint64_t                node_id;
    char                    host[256];
    uint16_t                port;
    char                    tls_pin_sha256[65];
    struct sockaddr_storage addr;
    socklen_t               addr_len;
    int                     addr_valid;
    int                     fd;
    int                     connecting;
    RaftTlsConn            *tls;
    int                     tls_handshaking;
    uint32_t                ev_mask;
    uint8_t                *buf;
    size_t                  len;
    size_t                  cap;
    size_t                  off;
    uint64_t                last_try_ms;
    int                     removed;
    uint64_t                removed_at_ms;
} PeerOut;

typedef struct InboundConn {
    int          fd;
    RpcFramer   *framer;
    RaftTlsConn *tls;
    int          tls_handshaking;
    uint32_t     ev_mask;
} InboundConn;

struct RaftNodeHandle {
    uint64_t self_id;
    char     data_dir[1024];
    char     vote_path[1100];
    char     cp_path[1100];
    char     wal_path[1100];
    char     wal_new_path[1100];
    char     lock_path[1100];
    char     prefix[512];

    int      lock_fd;
    int      wal_fd;
    uint64_t wal_bytes;
    uint64_t wal_gen; /* bumped when log entries are removed: an unfinished rewrite is void */
    atomic_uint_fast64_t tmp_seq;

    /* Backing upstream cold/canonical store (S3 / mem / custom) */
    const db_object_store_ops *backing_ops;
    void                      *backing_ctx;
    int                        take_backing_ownership;

    /* Optional Mutual TLS 1.3 transport context (immutable once started) */
    RaftTlsContext            *tls_ctx;
    char                       tls_alpn[128];
    int                        tls_require_pin;

    /* Config */
    uint32_t flush_interval_ms;
    uint32_t flush_dirty_ops;
    uint64_t flush_dirty_bytes;
    uint32_t propose_timeout_ms;
    uint32_t pin_retain_count;
    int64_t  pin_gc_grace_ms;

    /* Core Raft + Write-Back Tier state guarded by `mu` */
    pthread_mutex_t mu;
    pthread_cond_t  applied_cv;
    RaftNode       *raft;
    TierState      *tier;
    uint64_t        next_req_id;
    PendingProp    *pending_head;
    PendingProp    *pending_tail;
    PendingRead    *read_head;
    PendingRead    *read_tail;

    /* Large writes, split into chunks by `upload_thread` one at a time */
    pthread_cond_t  upload_cv;
    UploadJob      *upload_head;
    UploadJob      *upload_tail;
    int             flush_waiting; /* flusher needs a moment with no upload open: start no new one */

    /* Stats counters guarded by `mu` */
    uint64_t        s3_flush_ok;
    uint64_t        s3_flush_err;
    uint64_t        s3_fenced_412;
    uint32_t        pinned_snap_count;

    /* Networking (owned exclusively by io_thread after start) */
    PeerOut        *peers[R_MAX_MEMBERS];
    size_t          n_peers;
    atomic_int      peers_dirty;
    char            listen_host[256];
    uint16_t        listen_port;
    int             listen_fd;
    int             wake_pipe[2];
    DaemonPoller    poller;
    InboundConn     inbounds[MAX_INBOUND_CONNS];
    size_t          n_inbounds;

    /* Optional snapshot-pin hooks (multi-DB daemon coordination) */
    pthread_mutex_t     pin_hook_mu;
    raft_pin_create_fn  on_pin_cb;
    raft_pin_retire_fn  on_retire_cb;
    void               *pin_cb_ctx;

    /* Outbound RPC send queue from any thread -> io_thread */
    pthread_mutex_t send_mu;
    struct QueuedRpc {
        uint64_t          target_id;
        uint8_t          *data;
        size_t            len;
        struct QueuedRpc *next;
    } *send_head, *send_tail;

    /* Async completion callback queue -> cb_thread (runs outside all locks) */
    pthread_mutex_t cb_mu;
    pthread_cond_t  cb_cv;
    DoneCallback   *cb_head;
    DoneCallback   *cb_tail;
    int             cb_closed;

    /* Follower attached engine & multi-DB head-notification mailbox -> notify_thread */
    pthread_mutex_t     notify_exec_mu; /* guards attached_engine & callbacks across detach */
    pthread_mutex_t     notify_mu;
    pthread_cond_t      notify_cv;
    db_engine          *attached_engine;
    raft_head_notify_fn on_head_cb;
    raft_snap_notify_fn on_snap_cb;
    void               *notify_cb_ctx;
    int                 has_attached;
    int                 has_pending_sync;
    struct PendingHeadNote {
        char                    key[512];
        uint8_t                 bytes[4096];
        char                    etag[256];
        uint64_t                etag_len;
        struct PendingHeadNote *next;
    } *head_note_head, *head_note_tail;

    /* Background cadence S3 flusher coordination */
    pthread_mutex_t flush_mu;
    pthread_cond_t  flush_cv;
    int             flush_requested;
    int             wal_rewrite_wanted;
    pthread_mutex_t flush_exec_mu; /* serializes manual + periodic S3 flushes */

    /* Lifecycle & fault injection */
    atomic_int stopping;
    atomic_int disk_faulted;
    atomic_int partitioned;
    pthread_t  io_thread;
    pthread_t  cb_thread;
    pthread_t  notify_thread;
    pthread_t  flush_thread;
    pthread_t  upload_thread;
    int        threads_started;
};

static void wake_io_thread(RaftNodeHandle *n) {
    uint8_t b = 1;
    ssize_t r = write(n->wake_pipe[1], &b, 1);
    (void)r;
}

static void enqueue_done_cb(RaftNodeHandle *n, db_obj_complete_cb cb, void *cb_ctx,
                            int status, const char *etag, uint64_t etag_len) {
    if (!cb) return;
    DoneCallback *dc = (DoneCallback *)calloc(1, sizeof(*dc));
    if (!dc) {
        /* OOM fallback: still must fire callback */
        cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return;
    }
    dc->cb = cb;
    dc->cb_ctx = cb_ctx;
    dc->status = status;
    if (etag && etag_len > 0) {
        uint64_t take = etag_len > 255 ? 255 : etag_len;
        memcpy(dc->etag, etag, (size_t)take);
        dc->etag[take] = '\0';
        dc->etag_len = take;
    }
    pthread_mutex_lock(&n->cb_mu);
    if (n->cb_tail) n->cb_tail->next = dc;
    else n->cb_head = dc;
    n->cb_tail = dc;
    pthread_cond_signal(&n->cb_cv);
    pthread_mutex_unlock(&n->cb_mu);
}

static void enqueue_send_rpc(RaftNodeHandle *n, uint64_t target_id,
                             const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    if (atomic_load_explicit(&n->partitioned, memory_order_acquire) != 0) return;
    struct QueuedRpc *q = (struct QueuedRpc *)malloc(sizeof(*q));
    if (!q) return;
    q->data = (uint8_t *)malloc(len);
    if (!q->data) {
        free(q);
        return;
    }
    memcpy(q->data, data, len);
    q->len = len;
    q->target_id = target_id;
    q->next = NULL;

    pthread_mutex_lock(&n->send_mu);
    if (n->send_tail) n->send_tail->next = q;
    else n->send_head = q;
    n->send_tail = q;
    pthread_mutex_unlock(&n->send_mu);
    wake_io_thread(n);
}

static void enqueue_head_notify(RaftNodeHandle *n,
                                const char *key, uint64_t klen,
                                const uint8_t *head_bytes, uint64_t head_len,
                                const char *etag, uint64_t etag_len) {
    if (!head_bytes || head_len != 4096) return;
    pthread_mutex_lock(&n->notify_mu);
    if (n->has_attached) {
        size_t kt = (key && klen > 0) ? (klen < 511 ? (size_t)klen : 511) : 0;
        /* Coalesce in-place if the same key already has a queued update */
        struct PendingHeadNote *slot = NULL;
        for (struct PendingHeadNote *p = n->head_note_head; p; p = p->next) {
            if (strlen(p->key) == kt && (kt == 0 || memcmp(p->key, key, kt) == 0)) {
                slot = p;
                break;
            }
        }
        if (!slot) {
            slot = (struct PendingHeadNote *)calloc(1, sizeof(*slot));
            if (slot) {
                if (kt > 0) memcpy(slot->key, key, kt);
                slot->key[kt] = '\0';
                if (n->head_note_tail) n->head_note_tail->next = slot;
                else n->head_note_head = slot;
                n->head_note_tail = slot;
            }
        }
        if (slot) {
            memcpy(slot->bytes, head_bytes, 4096);
            uint64_t take = etag_len > 255 ? 255 : etag_len;
            if (etag && take > 0) memcpy(slot->etag, etag, (size_t)take);
            slot->etag[take] = '\0';
            slot->etag_len = take;
            pthread_cond_signal(&n->notify_cv);
        }
    }
    pthread_mutex_unlock(&n->notify_mu);
}

static void enqueue_sync_notify(RaftNodeHandle *n) {
    pthread_mutex_lock(&n->notify_mu);
    if (n->has_attached) {
        n->has_pending_sync = 1;
        pthread_cond_signal(&n->notify_cv);
    }
    pthread_mutex_unlock(&n->notify_mu);
}

static void fail_all_reads_locked(RaftNodeHandle *n, int status) {
    PendingRead *r = n->read_head;
    n->read_head = NULL;
    n->read_tail = NULL;
    while (r) {
        PendingRead *next = r->next;
        r->status = status;
        r->done = 1;
        if (r->cv) pthread_cond_broadcast(r->cv);
        r = next;
    }
}

static void fail_timed_out_reads_locked(RaftNodeHandle *n, uint64_t now) {
    PendingRead **pp = &n->read_head;
    PendingRead *prev = NULL;
    while (*pp) {
        PendingRead *cur = *pp;
        if (now >= cur->deadline_ms) {
            *pp = cur->next;
            if (n->read_tail == cur) n->read_tail = prev;
            cur->status = DB_OBJ_ERR;
            cur->done = 1;
            if (cur->cv) pthread_cond_broadcast(cur->cv);
        } else {
            prev = cur;
            pp = &cur->next;
        }
    }
}

static void mark_read_confirmed_locked(RaftNodeHandle *n, uint64_t req_id, uint64_t read_index) {
    for (PendingRead *r = n->read_head; r != NULL; r = r->next) {
        if (r->req_id == req_id) {
            r->quorum_confirmed = 1;
            r->read_index = read_index;
            return;
        }
    }
}

static void resolve_ready_reads_locked(RaftNodeHandle *n) {
    uint64_t applied = raft_br_node_last_applied(n->raft);
    PendingRead **pp = &n->read_head;
    PendingRead *prev = NULL;
    while (*pp) {
        PendingRead *cur = *pp;
        if (cur->quorum_confirmed && applied >= cur->read_index) {
            *pp = cur->next;
            if (n->read_tail == cur) n->read_tail = prev;
            cur->status = DB_OBJ_OK;
            cur->done = 1;
            if (cur->cv) pthread_cond_broadcast(cur->cv);
        } else {
            prev = cur;
            pp = &cur->next;
        }
    }
}

static void fail_all_pending_locked(RaftNodeHandle *n, int status) {
    PendingProp *p = n->pending_head;
    n->pending_head = NULL;
    n->pending_tail = NULL;
    while (p) {
        PendingProp *next = p->next;
        if (p->is_sync) {
            p->sync_status = status;
            p->sync_done = 1;
            if (p->sync_cv) pthread_cond_broadcast(p->sync_cv);
        } else {
            enqueue_done_cb(n, p->cb, p->cb_ctx, status, NULL, 0);
            free(p);
        }
        p = next;
    }
}

static void fail_timed_out_pending_locked(RaftNodeHandle *n, uint64_t now) {
    PendingProp **pp = &n->pending_head;
    PendingProp *prev = NULL;
    while (*pp) {
        PendingProp *cur = *pp;
        if (now >= cur->deadline_ms) {
            *pp = cur->next;
            if (n->pending_tail == cur) n->pending_tail = prev;
            if (cur->is_sync) {
                cur->sync_status = DB_OBJ_ERR;
                cur->sync_done = 1;
                if (cur->sync_cv) pthread_cond_broadcast(cur->sync_cv);
            } else {
                enqueue_done_cb(n, cur->cb, cur->cb_ctx, DB_OBJ_ERR, NULL, 0);
                free(cur);
            }
        } else {
            prev = cur;
            pp = &cur->next;
        }
    }
}

static void resolve_pending_locked(RaftNodeHandle *n, uint64_t req_id, uint64_t index,
                                   int status, const char *etag, uint64_t etag_len) {
    PendingProp **pp = &n->pending_head;
    PendingProp *prev = NULL;
    while (*pp) {
        PendingProp *cur = *pp;
        if (cur->req_id == req_id) {
            *pp = cur->next;
            if (n->pending_tail == cur) n->pending_tail = prev;
            if (cur->is_sync) {
                cur->sync_status = status;
                cur->sync_done = 1;
                if (cur->sync_cv) pthread_cond_broadcast(cur->sync_cv);
            } else {
                enqueue_done_cb(n, cur->cb, cur->cb_ctx, status, etag, etag_len);
                free(cur);
            }
            return;
        }
        /* If another entry committed at `cur->index` with a different req_id, `cur` was overwritten */
        if (cur->index == index && cur->req_id != req_id) {
            *pp = cur->next;
            if (n->pending_tail == cur) n->pending_tail = prev;
            if (cur->is_sync) {
                cur->sync_status = DB_OBJ_ERR;
                cur->sync_done = 1;
                if (cur->sync_cv) pthread_cond_broadcast(cur->sync_cv);
            } else {
                enqueue_done_cb(n, cur->cb, cur->cb_ctx, DB_OBJ_ERR, NULL, 0);
                free(cur);
            }
            continue;
        }
        prev = cur;
        pp = &cur->next;
    }
}

static void trigger_disk_fault_locked(RaftNodeHandle *n);

/* =========================================================================
 * WAL Rewrite (drop entries covered by a checkpoint)
 * ========================================================================= */

/* Encode up to WAL_REWRITE_STEP_BYTES of the retained log from entry `*next` and advance it.
 * Returns NULL on OOM. */
static uint8_t *encode_wal_step_locked(RaftNodeHandle *n, uint64_t *next, uint64_t *out_len) {
    uint64_t from = *next;
    BytesBox *b = raft_br_node_encode_wal_range(n->raft, from, WAL_REWRITE_STEP_BYTES, next);
    uint64_t len = raft_br_bytes_len(b);
    uint8_t *buf = (uint8_t *)malloc(len > 0 ? (size_t)len : 1);
    if (buf && len > 0) raft_br_bytes_copy(b, buf, len);
    raft_br_bytes_free(b);
    *out_len = len;
    return buf;
}

/* Finish the new WAL in `fd` with `tail` and switch to it. On failure `raft.wal` is either
 * unchanged or replaced by a complete file, but this node can no longer tell which. */
static int install_new_wal_locked(RaftNodeHandle *n, int fd, uint64_t written,
                                  const uint8_t *tail, uint64_t tail_len) {
    if (write_all_fd(fd, tail, (size_t)tail_len) != 0 || fsync(fd) != 0 ||
        rename(n->wal_new_path, n->wal_path) != 0 || sync_parent_dir(n->data_dir) != 0) {
        return -1;
    }
    if (n->wal_fd >= 0) close(n->wal_fd);
    n->wal_fd = fd;
    n->wal_bytes = written + tail_len;
    return 0;
}

/* Always a new inode: `flush_thread` may still be writing to the one of a rewrite that a later
 * checkpoint has overtaken, and by then that later rewrite can be the live `raft.wal`. */
static int open_new_wal_locked(RaftNodeHandle *n) {
    (void)unlink(n->wal_new_path);
    return open(n->wal_new_path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0600);
}

/* Rewrite the WAL at once if what it keeps is short. Returns 1 if it is not, -1 on error. */
static int rewrite_short_wal_locked(RaftNodeHandle *n) {
    uint64_t next = raft_br_node_compact_index(n->raft) + 1;
    uint64_t len = 0;
    uint8_t *buf = encode_wal_step_locked(n, &next, &len);
    if (!buf) return -1;
    int rc = 1;
    if (next > raft_br_node_last_log_index(n->raft)) {
        int fd = open_new_wal_locked(n);
        rc = fd >= 0 ? install_new_wal_locked(n, fd, 0, buf, len) : -1;
        if (rc != 0 && fd >= 0) close(fd);
    }
    free(buf);
    return rc;
}

static void request_wal_rewrite(RaftNodeHandle *n) {
    pthread_mutex_lock(&n->flush_mu);
    n->wal_rewrite_wanted = 1;
    pthread_cond_signal(&n->flush_cv);
    pthread_mutex_unlock(&n->flush_mu);
}

/* Rewrite a long WAL without stalling the node: `mu` is held only to encode one step at a time,
 * and to append the last one. Until then `raft.wal` stays in use and valid, so giving up is safe. */
static void rewrite_long_wal(RaftNodeHandle *n) {
    int fd = -1;
    uint64_t gen = 0, next = 0, written = 0;

    pthread_mutex_lock(&n->mu);
    while (atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
        if (fd < 0 || gen != n->wal_gen) {
            if (fd >= 0) close(fd);
            fd = open_new_wal_locked(n);
            if (fd < 0) break;
            gen = n->wal_gen;
            next = raft_br_node_compact_index(n->raft) + 1;
            written = 0;
        }
        uint64_t len = 0;
        uint8_t *buf = encode_wal_step_locked(n, &next, &len);
        if (!buf) break;
        if (next > raft_br_node_last_log_index(n->raft)) {
            if (install_new_wal_locked(n, fd, written, buf, len) == 0) fd = -1;
            else trigger_disk_fault_locked(n);
            free(buf);
            break;
        }
        pthread_mutex_unlock(&n->mu);
        /* Sync every step: a backlog of dirty pages would slow down the fsyncs done under `mu` */
        int ok = write_all_fd(fd, buf, (size_t)len) == 0 && fsync(fd) == 0;
        free(buf);
        written += len;
        pthread_mutex_lock(&n->mu);
        if (!ok) break;
    }
    if (fd >= 0) {
        close(fd);
        (void)unlink(n->wal_new_path);
    }
    pthread_mutex_unlock(&n->mu);
}

/* =========================================================================
 * Execute Bedrock Raft Actions + Apply Committed Entries (Called under `n->mu`)
 * ========================================================================= */

static void trigger_disk_fault_locked(RaftNodeHandle *n) {
    atomic_store_explicit(&n->disk_faulted, 1, memory_order_release);
    atomic_store_explicit(&n->stopping, 1, memory_order_release);
    fail_all_pending_locked(n, DB_OBJ_ERR);
    fail_all_reads_locked(n, DB_OBJ_ERR);
    pthread_cond_broadcast(&n->applied_cv);
    pthread_cond_broadcast(&n->upload_cv);
    wake_io_thread(n);
}

static void execute_actions_and_apply_locked(RaftNodeHandle *n) {
    if (atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) {
        return;
    }
    /* Loop because applying OP_S3_CHECKPOINT emits compaction actions! */
    for (int pass = 0; pass < 4; pass++) {
        RaftActionBatch *acts = raft_br_node_drain_actions(n->raft);
        uint64_t nacts = raft_br_actions_len(acts);
        int need_apply = 0;
        int disk_failed = 0;

        for (uint64_t i = 0; i < nacts; i++) {
            uint8_t kind = raft_br_actions_kind(acts, i);
            uint64_t plen = raft_br_actions_payload_len(acts, i);
            uint8_t *pbuf = NULL;
            if (plen > 0) {
                pbuf = (uint8_t *)malloc((size_t)plen);
                if (!pbuf) {
                    disk_failed = 1;
                    break;
                }
                raft_br_actions_copy_payload(acts, i, pbuf, plen);
            }

            if (kind == R_ACT_PERSIST_CHECKPOINT) {
                if (!pbuf || plen == 0 ||
                    atomic_write_file(n->data_dir, n->cp_path, pbuf, (size_t)plen, &n->tmp_seq) != 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
            } else if (kind == R_ACT_PERSIST_VOTE) {
                if (!pbuf || plen == 0 ||
                    atomic_write_file(n->data_dir, n->vote_path, pbuf, (size_t)plen, &n->tmp_seq) != 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
            } else if (kind == R_ACT_PERSIST_APPEND || kind == R_ACT_PERSIST_TRUNCATE) {
                if (!pbuf || plen == 0 || n->wal_fd < 0 ||
                    write_all_fd(n->wal_fd, pbuf, (size_t)plen) != 0 ||
                    fsync(n->wal_fd) != 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
                n->wal_bytes += plen;
                if (kind == R_ACT_PERSIST_TRUNCATE) n->wal_gen++;
            } else if (kind == R_ACT_PERSIST_COMPACT) {
                /* Strict crash-safe order: `checkpoint.meta` and `vote.meta` were already fsynced
                 * by the preceding actions, and recovery skips WAL entries <= compact_index. So a
                 * long remainder (a large object being uploaded) can wait for `flush_thread`. */
                n->wal_gen++;
                int wrc = rewrite_short_wal_locked(n);
                if (wrc < 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
                if (wrc > 0) request_wal_rewrite(n);
            } else if (kind == R_ACT_S3_SNAP_INSTALLED) {
                uint64_t sidx = raft_br_actions_arg0(acts, i);
                uint64_t sterm = raft_br_actions_arg1(acts, i);
                (void)raft_br_tier_install_s3_snap(n->tier, sidx, sterm,
                                                   safe_ptr(pbuf, plen), plen);
                pthread_cond_broadcast(&n->applied_cv);
                enqueue_sync_notify(n);
            } else if (kind == R_ACT_READ_INDEX_READY) {
                uint64_t rid = raft_br_actions_arg0(acts, i);
                uint64_t ridx = raft_br_actions_arg1(acts, i);
                mark_read_confirmed_locked(n, rid, ridx);
            } else if (kind == R_ACT_CONFIG_CHANGED) {
                atomic_store_explicit(&n->peers_dirty, 1, memory_order_release);
                wake_io_thread(n);
            } else if (kind == R_ACT_COMMIT_ADVANCED) {
                need_apply = 1;
            } else if (kind == R_ACT_SEND_RPC) {
                uint64_t target = raft_br_actions_target(acts, i);
                if (pbuf && plen > 0) {
                    enqueue_send_rpc(n, target, pbuf, (size_t)plen);
                }
            }
            free(pbuf);
        }
        raft_br_actions_free(acts);

        if (disk_failed) {
            /* Fail closed: never send RPC acks or apply state after a durability error! */
            trigger_disk_fault_locked(n);
            return;
        }

        if (need_apply || raft_br_node_commit_index(n->raft) > raft_br_node_last_applied(n->raft)) {
            RaftApplyBatch *ab = raft_br_node_apply_committed(n->raft, n->tier);
            uint64_t nab = raft_br_apply_batch_len(ab);
            int trigger_early_flush = 0;

            for (uint64_t i = 0; i < nab; i++) {
                int32_t st = raft_br_apply_status(ab, i);
                uint64_t req_id = raft_br_apply_req_id(ab, i);
                uint64_t idx = raft_br_apply_index(ab, i);
                uint8_t op = raft_br_apply_op(ab, i);
                uint8_t hnotify = raft_br_apply_head_notify(ab, i);

                char etag[256];
                uint64_t elen = raft_br_apply_etag_len(ab, i);
                if (elen > 255) elen = 255;
                if (elen > 0) raft_br_apply_copy_etag(ab, i, (uint8_t *)etag, elen);
                etag[elen] = '\0';

                if (req_id != 0) {
                    resolve_pending_locked(n, req_id, idx, st, etag, elen);
                }

                if (hnotify == 1 && st == DB_OBJ_OK) {
                    /* Look up committed `meta/head` bytes to push to attached follower engine */
                    uint64_t klen = raft_br_apply_key_len(ab, i);
                    if (klen > 0 && klen < 4096) {
                        uint8_t kbuf[4096];
                        raft_br_apply_copy_key(ab, i, kbuf, klen);
                        TierLookup *lu = raft_br_tier_lookup(n->tier, kbuf, klen);
                        if (raft_br_lookup_kind(lu) == R_LOOKUP_HIT &&
                            raft_br_lookup_data_len(lu) == 4096) {
                            uint8_t hbytes[4096];
                            raft_br_lookup_copy_data(lu, hbytes, 4096);
                            enqueue_head_notify(n, (const char *)kbuf, klen, hbytes, 4096, etag, elen);
                        }
                        raft_br_lookup_free(lu);
                    }
                }

                if (op == R_OP_PUT_OBJ || op == R_OP_CAS_OBJ || op == R_OP_DEL_OBJ) {
                    trigger_early_flush = 1;
                }
            }
            raft_br_apply_batch_free(ab);
            if (nab > 0) {
                pthread_cond_broadcast(&n->applied_cv);
            }

            if (trigger_early_flush && n->flush_interval_ms > 0 &&
                raft_br_node_role(n->raft) == R_ROLE_LEADER) {
                uint64_t dcnt = raft_br_tier_dirty_count(n->tier);
                uint64_t dbytes = raft_br_tier_dirty_bytes(n->tier);
                if ((n->flush_dirty_ops > 0 && dcnt >= n->flush_dirty_ops) ||
                    (n->flush_dirty_bytes > 0 && dbytes >= n->flush_dirty_bytes)) {
                    pthread_mutex_lock(&n->flush_mu);
                    n->flush_requested = 1;
                    pthread_cond_signal(&n->flush_cv);
                    pthread_mutex_unlock(&n->flush_mu);
                }
            }
            resolve_ready_reads_locked(n);
            /* Fail any remaining uncommitted proposals/reads AFTER applying committed entries
             * (so a leader's own committed self-removal OP_CONFIG resolves cleanly as DB_OBJ_OK). */
            if (raft_br_node_role(n->raft) != R_ROLE_LEADER) {
                if (n->pending_head != NULL) fail_all_pending_locked(n, DB_OBJ_ERR);
                if (n->read_head != NULL) fail_all_reads_locked(n, DB_OBJ_ERR);
            }
        } else {
            resolve_ready_reads_locked(n);
            if (raft_br_node_role(n->raft) != R_ROLE_LEADER) {
                if (n->pending_head != NULL) fail_all_pending_locked(n, DB_OBJ_ERR);
                if (n->read_head != NULL) fail_all_reads_locked(n, DB_OBJ_ERR);
            }
            if (nacts == 0) break;
        }
    }
}

static int leads_term_locked(RaftNodeHandle *n, uint64_t term) {
    return atomic_load_explicit(&n->stopping, memory_order_acquire) == 0 &&
           raft_br_node_role(n->raft) == R_ROLE_LEADER &&
           raft_br_node_term(n->raft) == term;
}

/* Release `mu` until something happens to the applied state, for at most ~25ms. */
static void wait_applied_step_locked(RaftNodeHandle *n) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 25000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(&n->applied_cv, &n->mu, &ts);
}

/* Wait until another entry is applied. Fails if this node stops leading `term`, or if nothing
 * is applied for `propose_timeout_ms`. */
static int wait_applied_progress_locked(RaftNodeHandle *n, uint64_t term) {
    uint64_t seen = raft_br_node_last_applied(n->raft);
    uint64_t deadline = mono_ms() + n->propose_timeout_ms;
    while (raft_br_node_last_applied(n->raft) == seen) {
        if (!leads_term_locked(n, term) || mono_ms() >= deadline) return -1;
        wait_applied_step_locked(n);
    }
    return leads_term_locked(n, term) ? 0 : -1;
}

/* Raft §8 zero-WAL ReadIndex waiter (confirms leadership via quorum heartbeat, waits
 * until local TierState has applied through `read_index`, writing 0 bytes to raft.wal). */
static int read_index_sync(RaftNodeHandle *n, uint32_t timeout_ms) {
    pthread_cond_t cv;
    pthread_cond_init(&cv, NULL);

    PendingRead rd;
    memset(&rd, 0, sizeof(rd));
    rd.cv = &cv;

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }

    uint64_t now = mono_ms();
    rd.req_id = ++n->next_req_id;
    rd.deadline_ms = now + (timeout_ms > 0 ? timeout_ms : n->propose_timeout_ms);

    if (n->read_tail) n->read_tail->next = &rd;
    else n->read_head = &rd;
    n->read_tail = &rd;

    if (!raft_br_node_read_index(n->raft, rd.req_id, now)) {
        PendingRead **pp = &n->read_head;
        PendingRead *prev = NULL;
        while (*pp) {
            if (*pp == &rd) {
                *pp = rd.next;
                if (n->read_tail == &rd) n->read_tail = prev;
                break;
            }
            prev = *pp;
            pp = &(*pp)->next;
        }
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }

    execute_actions_and_apply_locked(n);

    while (!rd.done) {
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
            atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) {
            PendingRead **pp = &n->read_head;
            PendingRead *prev = NULL;
            while (*pp) {
                if (*pp == &rd) {
                    *pp = rd.next;
                    if (n->read_tail == &rd) n->read_tail = prev;
                    break;
                }
                prev = *pp;
                pp = &(*pp)->next;
            }
            rd.status = DB_OBJ_ERR;
            rd.done = 1;
            break;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 15000000L; /* 15ms poll step */
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&cv, &n->mu, &ts);
        fail_timed_out_reads_locked(n, mono_ms());
    }
    int st = rd.status;
    pthread_mutex_unlock(&n->mu);
    pthread_cond_destroy(&cv);
    return st;
}

/* =========================================================================
 * Synchronous Internal Proposal Helper (for OP_NOOP read barrier & OP_S3_CHECKPOINT)
 * ========================================================================= */

static int propose_sync(RaftNodeHandle *n, uint8_t op, uint8_t flags,
                        const uint8_t *key, uint64_t klen,
                        const uint8_t *exp_etag, uint64_t elen,
                        const uint8_t *base_s3_etag, uint64_t blen,
                        const uint8_t *data, uint64_t dlen,
                        uint32_t timeout_ms) {
    pthread_cond_t cv;
    pthread_cond_init(&cv, NULL);

    PendingProp prop;
    memset(&prop, 0, sizeof(prop));
    prop.is_sync = 1;
    prop.sync_cv = &cv;

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }

    uint64_t now = mono_ms();
    prop.req_id = ++n->next_req_id;
    prop.term = raft_br_node_term(n->raft);
    prop.deadline_ms = now + (timeout_ms > 0 ? timeout_ms : n->propose_timeout_ms);

    uint64_t idx = (op == R_OP_NOOP && flags == 0 && klen == 0)
        ? raft_br_node_propose_noop(n->raft, prop.req_id, now)
        : raft_br_node_propose(n->raft, op, flags, prop.req_id,
                               safe_ptr(key, klen), klen,
                               safe_ptr(exp_etag, elen), elen,
                               safe_ptr(base_s3_etag, blen), blen,
                               safe_ptr(data, dlen), dlen, now);
    if (idx == 0) {
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }
    prop.index = idx;

    if (n->pending_tail) n->pending_tail->next = &prop;
    else n->pending_head = &prop;
    n->pending_tail = &prop;

    execute_actions_and_apply_locked(n);

    while (!prop.sync_done) {
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0) {
            /* Unlink prop before returning */
            PendingProp **pp = &n->pending_head;
            PendingProp *prev = NULL;
            while (*pp) {
                if (*pp == &prop) {
                    *pp = prop.next;
                    if (n->pending_tail == &prop) n->pending_tail = prev;
                    break;
                }
                prev = *pp;
                pp = &(*pp)->next;
            }
            prop.sync_status = DB_OBJ_ERR;
            prop.sync_done = 1;
            break;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 25000000L; /* 25ms poll step */
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&cv, &n->mu, &ts);
        fail_timed_out_pending_locked(n, mono_ms());
    }
    int st = prop.sync_status;
    pthread_mutex_unlock(&n->mu);
    pthread_cond_destroy(&cv);
    return st;
}

static int propose_config_sync(RaftNodeHandle *n, uint8_t kind,
                               uint64_t node_id, uint8_t is_voter,
                               const char *raft_addr, const char *http_url,
                               const char *tls_pin, uint32_t timeout_ms) {
    pthread_cond_t cv;
    pthread_cond_init(&cv, NULL);

    PendingProp prop;
    memset(&prop, 0, sizeof(prop));
    prop.is_sync = 1;
    prop.sync_cv = &cv;

    uint64_t alen = raft_addr ? (uint64_t)strlen(raft_addr) : 0;
    uint64_t ulen = http_url ? (uint64_t)strlen(http_url) : 0;
    uint64_t plen = tls_pin ? (uint64_t)strlen(tls_pin) : 0;

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }

    uint64_t now = mono_ms();
    prop.req_id = ++n->next_req_id;
    prop.term = raft_br_node_term(n->raft);
    prop.deadline_ms = now + (timeout_ms > 0 ? timeout_ms : n->propose_timeout_ms);

    uint64_t idx = raft_br_node_propose_config(
        n->raft, prop.req_id, kind, node_id, is_voter,
        safe_ptr((const uint8_t *)raft_addr, alen), alen,
        safe_ptr((const uint8_t *)http_url, ulen), ulen,
        safe_ptr((const uint8_t *)tls_pin, plen), plen,
        now);
    if (idx == 0) {
        pthread_mutex_unlock(&n->mu);
        pthread_cond_destroy(&cv);
        return DB_OBJ_ERR;
    }
    prop.index = idx;

    if (n->pending_tail) n->pending_tail->next = &prop;
    else n->pending_head = &prop;
    n->pending_tail = &prop;

    execute_actions_and_apply_locked(n);

    while (!prop.sync_done) {
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
            atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) {
            PendingProp **pp = &n->pending_head;
            PendingProp *prev = NULL;
            while (*pp) {
                if (*pp == &prop) {
                    *pp = prop.next;
                    if (n->pending_tail == &prop) n->pending_tail = prev;
                    break;
                }
                prev = *pp;
                pp = &(*pp)->next;
            }
            prop.sync_status = DB_OBJ_ERR;
            prop.sync_done = 1;
            break;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 25000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&cv, &n->mu, &ts);
        fail_timed_out_pending_locked(n, mono_ms());
    }
    int st = prop.sync_status;
    pthread_mutex_unlock(&n->mu);
    pthread_cond_destroy(&cv);
    return st;
}

/* =========================================================================
 * Snapshot-Pinned S3 GC Coordination Helpers (Failover-Safe via meta/registry)
 * ========================================================================= */

typedef struct PinListEntry {
    char     name[128];
    uint64_t term;
    uint64_t idx;
    uint64_t created_ms;
} PinListEntry;

typedef struct PinListCollector {
    PinListEntry *items;
    size_t        count;
    size_t        cap;
    const char   *check_exists;
    int           found_exists;
} PinListCollector;

static int pin_list_cb(void *user_data, const db_snapshot_info *info) {
    PinListCollector *c = (PinListCollector *)user_data;
    if (!c || !info || !info->name) return 0;
    if (c->check_exists && strcmp(info->name, c->check_exists) == 0) {
        c->found_exists = 1;
    }
    if (strncmp(info->name, "raft-ckpt-", 10) != 0) return 0;
    unsigned long long term = 0, idx = 0;
    if (sscanf(info->name + 10, "%llu-%llu", &term, &idx) != 2) return 0;
    if (c->count == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 16;
        PinListEntry *ni = (PinListEntry *)realloc(c->items, ncap * sizeof(*ni));
        if (!ni) return 1;
        c->items = ni;
        c->cap = ncap;
    }
    PinListEntry *e = &c->items[c->count++];
    snprintf(e->name, sizeof(e->name), "%s", info->name);
    e->term = (uint64_t)term;
    e->idx = (uint64_t)idx;
    e->created_ms = info->created_at_ms;
    return 0;
}

static int pin_entry_cmp(const void *a, const void *b) {
    const PinListEntry *pa = (const PinListEntry *)a;
    const PinListEntry *pb = (const PinListEntry *)b;
    if (pa->term != pb->term) return pa->term < pb->term ? -1 : 1;
    if (pa->idx != pb->idx) return pa->idx < pb->idx ? -1 : 1;
    if (pa->created_ms != pb->created_ms) return pa->created_ms < pb->created_ms ? -1 : 1;
    return strcmp(pa->name, pb->name);
}

static int default_engine_pin_and_retire(db_engine *eng, const char *pin_name,
                                         uint32_t retain_count, int64_t grace_ms,
                                         uint32_t *out_live_pins) {
    if (!eng || !pin_name || !pin_name[0]) return -1;
    PinListCollector col;
    memset(&col, 0, sizeof(col));
    col.check_exists = pin_name;
    (void)db_engine_snapshot_list(eng, pin_list_cb, &col);

    int created_or_existed = 0;
    if (col.found_exists) {
        created_or_existed = 1;
    } else {
        int rc = db_engine_snapshot_create(eng, pin_name, NULL);
        if (rc == DB_OK) {
            created_or_existed = 1;
        }
    }
    free(col.items);
    if (!created_or_existed) return -1;

    /* Re-list all `raft-ckpt-*` pins from `meta/registry` (failover-safe across leaders!) */
    memset(&col, 0, sizeof(col));
    (void)db_engine_snapshot_list(eng, pin_list_cb, &col);
    if (col.count > 1) {
        qsort(col.items, col.count, sizeof(PinListEntry), pin_entry_cmp);
    }
    size_t deleted = 0;
    if (col.count > retain_count) {
        size_t to_del = col.count - retain_count;
        for (size_t i = 0; i < to_del; i++) {
            if (db_engine_snapshot_delete(eng, col.items[i].name) == DB_OK) {
                deleted++;
            }
        }
    }
    if (deleted > 0) {
        db_sweep_stats st;
        memset(&st, 0, sizeof(st));
        (void)db_engine_sweep_objects(eng, grace_ms, &st);
    }
    if (out_live_pins) {
        *out_live_pins = (uint32_t)(col.count >= deleted ? (col.count - deleted) : 0);
    }
    free(col.items);
    return 0;
}

/* =========================================================================
 * 4-Phase S3 Cadence Flusher (Strict Order + HTTP 412 Fencing + Compaction)
 * ========================================================================= */

/* Copy a body the flush plan left in the tier, releasing `mu` between chunks.
 * Returns -1 if the object is no longer the version written at `mod_index`. */
static int copy_deferred_body(RaftNodeHandle *n, const uint8_t *key, uint64_t klen,
                              uint64_t mod_index, uint8_t *dst, uint64_t len) {
    uint64_t off = 0;
    while (off < len) {
        uint64_t want = len - off < UPLOAD_CHUNK_BYTES ? len - off : UPLOAD_CHUNK_BYTES;
        pthread_mutex_lock(&n->mu);
        uint64_t got = raft_br_tier_copy_object_range(n->tier, key, klen, mod_index, off,
                                                      dst + off, want);
        pthread_mutex_unlock(&n->mu);
        if (got != want) return -1;
        off += got;
    }
    return 0;
}

static int run_one_s3_flush(RaftNodeHandle *n) {
    if (!n->backing_ops || !n->backing_ctx) return -1;

    pthread_mutex_lock(&n->flush_exec_mu);

    char pin_name[128] = "";
    uint32_t live_pins = 0;
    int have_live_pins = 0;

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_mutex_unlock(&n->flush_exec_mu);
        return -1;
    }
    uint64_t dirty_now = raft_br_tier_dirty_count(n->tier);
    uint64_t cur_term = raft_br_node_term(n->raft);
    uint64_t cur_applied = raft_br_node_last_applied(n->raft);
    pthread_mutex_unlock(&n->mu);

    if (dirty_now == 0) {
        pthread_mutex_unlock(&n->flush_exec_mu);
        return 0;
    }

    /* Optional snapshot-pinned S3 GC coordination (before capturing FlushPlan so new
     * meta/snaps/<uid> + updated meta/registry + expired deletes flush atomically in one pass). */
    if (n->pin_retain_count > 0) {
        char cand[128];
        snprintf(cand, sizeof(cand), "raft-ckpt-%llu-%llu",
                 (unsigned long long)cur_term, (unsigned long long)cur_applied);

        pthread_mutex_lock(&n->pin_hook_mu);
        if (n->on_pin_cb) {
            if (n->on_pin_cb(n->pin_cb_ctx, cand) == 0) {
                snprintf(pin_name, sizeof(pin_name), "%s", cand);
                if (n->on_retire_cb) {
                    int rem = n->on_retire_cb(n->pin_cb_ctx, n->pin_retain_count, n->pin_gc_grace_ms);
                    if (rem >= 0) {
                        live_pins = (uint32_t)rem;
                        have_live_pins = 1;
                    }
                }
            }
            pthread_mutex_unlock(&n->pin_hook_mu);
        } else {
            pthread_mutex_unlock(&n->pin_hook_mu);
            pthread_mutex_lock(&n->notify_exec_mu);
            db_engine *eng = n->attached_engine;
            if (eng) {
                if (default_engine_pin_and_retire(eng, cand, n->pin_retain_count,
                                                  n->pin_gc_grace_ms, &live_pins) == 0) {
                    snprintf(pin_name, sizeof(pin_name), "%s", cand);
                    have_live_pins = 1;
                }
            }
            pthread_mutex_unlock(&n->notify_exec_mu);
        }
    }

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_mutex_unlock(&n->flush_exec_mu);
        return -1;
    }
    /* Compacting the log mid-upload would lose its first chunks, so let any open one finish. */
    uint64_t plan_term = raft_br_node_term(n->raft);
    int blocked = 0;
    n->flush_waiting = 1;
    while (raft_br_tier_upload_open(n->tier) && !blocked) {
        blocked = wait_applied_progress_locked(n, plan_term) != 0;
    }
    FlushPlan *plan = blocked ? NULL : raft_br_tier_build_flush_plan(n->tier);
    n->flush_waiting = 0;
    pthread_cond_broadcast(&n->applied_cv);
    pthread_mutex_unlock(&n->mu);
    if (!plan) {
        pthread_mutex_unlock(&n->flush_exec_mu);
        return -1;
    }

    uint64_t nitems = raft_br_flush_plan_len(plan);

    if (nitems == 0) {
        raft_br_flush_plan_free(plan);
        pthread_mutex_unlock(&n->flush_exec_mu);
        return 0;
    }

    CheckpointBuilder *cpb = raft_br_cp_builder_new();
    int failed = 0;

    for (uint64_t i = 0; i < nitems; i++) {
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
            !raft_node_is_leader(n)) {
            failed = 1;
            break;
        }

        uint8_t action   = raft_br_flush_item_action(plan, i);
        uint8_t kkind    = raft_br_flush_item_key_kind(plan, i);
        uint8_t s3_ex    = raft_br_flush_item_s3_exists(plan, i);
        uint64_t klen    = raft_br_flush_item_key_len(plan, i);
        uint64_t selen   = raft_br_flush_item_s3_etag_len(plan, i);
        uint64_t helen   = raft_br_flush_item_hot_etag_len(plan, i);
        uint64_t deferred = raft_br_flush_item_deferred_len(plan, i);
        uint64_t dlen    = deferred > 0 ? deferred : raft_br_flush_item_data_len(plan, i);

        char *key = (char *)malloc((size_t)klen + 1);
        char s3_etag[256];
        char hot_etag[256];
        uint8_t *data = dlen > 0 ? (uint8_t *)malloc((size_t)dlen) : NULL;
        if (!key || (dlen > 0 && !data)) {
            free(key);
            free(data);
            failed = 1;
            break;
        }
        if (klen > 0) raft_br_flush_item_copy_key(plan, i, (uint8_t *)key, klen);
        key[klen] = '\0';

        if (selen > 255) selen = 255;
        if (selen > 0) raft_br_flush_item_copy_s3_etag(plan, i, (uint8_t *)s3_etag, selen);
        s3_etag[selen] = '\0';

        if (helen > 255) helen = 255;
        if (helen > 0) raft_br_flush_item_copy_hot_etag(plan, i, (uint8_t *)hot_etag, helen);
        hot_etag[helen] = '\0';

        if (deferred > 0) {
            if (copy_deferred_body(n, (const uint8_t *)key, klen,
                                   raft_br_flush_item_mod_index(plan, i), data, dlen) != 0) {
                /* Deleted since the plan was built; the next flush sees the new state */
                free(key);
                free(data);
                failed = 1;
                break;
            }
        } else if (dlen > 0) {
            raft_br_flush_item_copy_data(plan, i, data, dlen);
        }

        if (action == R_FLUSH_ACT_PUT_CREATE) {
            /* Phase 1: immutable seg/<id>.cow or meta/snaps/<uid> via create-only If-None-Match: * */
            SyncBackWait w;
            sync_wait_init(&w);
            int rc = n->backing_ops->put_cas_async(
                n->backing_ctx, key, NULL, 0,
                data ? data : g_empty_byte, dlen,
                sync_back_cb, &w);
            if (rc == DB_OBJ_OK) sync_wait_await(&w);
            else w.status = DB_OBJ_ERR;

            /* 412 on an immutable segment/snap means a prior crashed leader already uploaded it */
            if (w.status != DB_OBJ_OK && w.status != DB_OBJ_CAS_CONFLICT) {
                failed = 1;
            }
            sync_wait_destroy(&w);
        } else if (action == R_FLUSH_ACT_PUT_CAS) {
            /* Phase 2 & 3: mutable meta/heads/<uid>, meta/head, meta/registry via conditional CAS */
            SyncBackWait w;
            sync_wait_init(&w);
            const char *ifm = (s3_ex && selen > 0) ? s3_etag : NULL;
            uint64_t ifm_len = (s3_ex && selen > 0) ? selen : 0;
            int rc = n->backing_ops->put_cas_async(
                n->backing_ctx, key, ifm, ifm_len,
                data ? data : g_empty_byte, dlen,
                sync_back_cb, &w);
            if (rc == DB_OBJ_OK) sync_wait_await(&w);
            else w.status = DB_OBJ_ERR;

            if (w.status == DB_OBJ_OK) {
                raft_br_cp_builder_add(cpb,
                                       (const uint8_t *)key, klen,
                                       (const uint8_t *)hot_etag, helen,
                                       (const uint8_t *)w.etag, w.etag_len, 1);
            } else if (w.status == DB_OBJ_CAS_CONFLICT) {
                /* Strict HTTP 412 Fencing Check! */
                pthread_mutex_lock(&n->mu);
                n->s3_fenced_412++;
                pthread_mutex_unlock(&n->mu);

                /* Step 1: Verify via Raft quorum that we are STILL the legitimate leader */
                if (raft_node_read_barrier(n, 1000) != 0) {
                    failed = 1;
                } else {
                    /* Step 2: Inspect S3's live manifest txid / registry gen */
                    SyncBackWait wg;
                    sync_wait_init(&wg);
                    int grc = n->backing_ops->get_head_async(n->backing_ctx, key, sync_back_cb, &wg);
                    if (grc == DB_OBJ_OK) sync_wait_await(&wg);
                    else wg.status = DB_OBJ_ERR;

                    if (wg.status != DB_OBJ_OK || !wg.data || wg.etag_len == 0) {
                        failed = 1;
                    } else if (wg.data_len == dlen && memcmp(wg.data, data, (size_t)dlen) == 0) {
                        /* Exact bytes already landed before previous leader crashed! */
                        raft_br_cp_builder_add(cpb,
                                               (const uint8_t *)key, klen,
                                               (const uint8_t *)hot_etag, helen,
                                               (const uint8_t *)wg.etag, wg.etag_len, 1);
                    } else {
                        /* Compare monotonic version (LMCM txid or LMRG gen) to prevent rollback! */
                        uint64_t s3_ver = 0, our_ver = 0;
                        int can_advance = 0;
                        if (kkind == R_OBJ_KIND_MAIN_HEAD || kkind == R_OBJ_KIND_BRANCH_HEAD) {
                            if (raft_br_inspect_lmcm_txid(wg.data, wg.data_len, &s3_ver) &&
                                raft_br_inspect_lmcm_txid(data, dlen, &our_ver) &&
                                s3_ver < our_ver) {
                                can_advance = 1;
                            }
                        } else if (kkind == R_OBJ_KIND_REGISTRY) {
                            if (raft_br_inspect_lmrg_gen(wg.data, wg.data_len, &s3_ver) &&
                                raft_br_inspect_lmrg_gen(data, dlen, &our_ver) &&
                                s3_ver < our_ver) {
                                can_advance = 1;
                            }
                        }
                        if (!can_advance) {
                            /* S3 is ahead of us or diverged -> FENCED! */
                            failed = 1;
                        } else {
                            /* Verified quorum leader advancing stale S3 checkpoint from crashed prior leader */
                            SyncBackWait wr;
                            sync_wait_init(&wr);
                            int rrc = n->backing_ops->put_cas_async(
                                n->backing_ctx, key, wg.etag, wg.etag_len,
                                data ? data : g_empty_byte, dlen,
                                sync_back_cb, &wr);
                            if (rrc == DB_OBJ_OK) sync_wait_await(&wr);
                            else wr.status = DB_OBJ_ERR;

                            if (wr.status == DB_OBJ_OK) {
                                raft_br_cp_builder_add(cpb,
                                                       (const uint8_t *)key, klen,
                                                       (const uint8_t *)hot_etag, helen,
                                                       (const uint8_t *)wr.etag, wr.etag_len, 1);
                            } else {
                                failed = 1;
                            }
                            sync_wait_destroy(&wr);
                        }
                    }
                    sync_wait_destroy(&wg);
                }
            } else {
                failed = 1;
            }
            sync_wait_destroy(&w);
        } else if (action == R_FLUSH_ACT_DELETE) {
            /* Phase 4: Delete retired objects ONLY after Phase 2/3 manifests succeeded */
            SyncBackWait w;
            sync_wait_init(&w);
            int rc = n->backing_ops->delete_async(n->backing_ctx, key, sync_back_cb, &w);
            if (rc == DB_OBJ_OK) sync_wait_await(&w);
            else w.status = DB_OBJ_ERR;

            if (w.status != DB_OBJ_OK && w.status != DB_OBJ_NOT_FOUND) {
                failed = 1;
            }
            sync_wait_destroy(&w);
        }

        free(key);
        free(data);
        if (failed) break;
    }

    int result = -1;
    if (!failed) {
        /* Phase 5: Commit OP_S3_CHECKPOINT into Raft so all nodes update s3_etags,
         * evict clean immutable segments, record pinned snapshot + committed members,
         * and compact raft.wal <= target_idx! */
        uint64_t pin_len = (uint64_t)strlen(pin_name);
        pthread_mutex_lock(&n->mu);
        BytesBox *cp_box = raft_br_tier_encode_checkpoint_ex(
            n->raft, plan, cpb,
            safe_ptr((const uint8_t *)pin_name, pin_len), pin_len);
        pthread_mutex_unlock(&n->mu);

        uint64_t clen = raft_br_bytes_len(cp_box);
        uint8_t *cbuf = clen > 0 ? (uint8_t *)malloc((size_t)clen) : NULL;
        if (cbuf && clen > 0) raft_br_bytes_copy(cp_box, cbuf, clen);
        raft_br_bytes_free(cp_box);

        int cst = propose_sync(n, R_OP_S3_CHECKPOINT, 0,
                               NULL, 0, NULL, 0, NULL, 0,
                               cbuf, clen, n->propose_timeout_ms);
        free(cbuf);
        if (cst == DB_OBJ_OK) {
            pthread_mutex_lock(&n->mu);
            n->s3_flush_ok++;
            if (have_live_pins) n->pinned_snap_count = live_pins;
            pthread_mutex_unlock(&n->mu);
            result = 0;
        } else {
            pthread_mutex_lock(&n->mu);
            n->s3_flush_err++;
            pthread_mutex_unlock(&n->mu);
        }
    } else {
        pthread_mutex_lock(&n->mu);
        n->s3_flush_err++;
        pthread_mutex_unlock(&n->mu);
    }

    raft_br_cp_builder_free(cpb);
    raft_br_flush_plan_free(plan);
    pthread_mutex_unlock(&n->flush_exec_mu);
    return result;
}

/* =========================================================================
 * `db_object_store_ops` Vtable Implementation
 * ========================================================================= */

typedef struct MetaOnlyRelay {
    RaftNodeHandle    *node;
    char              *key;
    uint64_t           klen;
    char               hot_etag[256];
    uint64_t           hot_etag_len;
    db_obj_complete_cb cb;
    void              *cb_ctx;
} MetaOnlyRelay;

static void meta_only_relay_cb(void *cb_ctx, int status,
                               const uint8_t *data, uint64_t len,
                               const char *etag, uint64_t etag_len) {
    MetaOnlyRelay *r = (MetaOnlyRelay *)cb_ctx;
    if (status == DB_OBJ_OK && data && len > 0) {
        pthread_mutex_lock(&r->node->mu);
        TierLookup *lu = raft_br_tier_cache_cold_meta_checked(
            r->node->tier,
            (const uint8_t *)r->key, r->klen,
            safe_ptr((const uint8_t *)etag, etag_len), etag_len,
            data, len);
        pthread_mutex_unlock(&r->node->mu);

        uint8_t lkind = raft_br_lookup_kind(lu);
        if (lkind == R_LOOKUP_HIT) {
            char ret_etag[256];
            uint64_t relen = raft_br_lookup_etag_len(lu);
            if (relen > 255) relen = 255;
            if (relen > 0) raft_br_lookup_copy_etag(lu, (uint8_t *)ret_etag, relen);
            ret_etag[relen] = '\0';

            uint64_t rdlen = raft_br_lookup_data_len(lu);
            uint8_t *rbuf = rdlen > 0 ? (uint8_t *)malloc((size_t)rdlen) : NULL;
            if (rdlen > 0 && !rbuf) {
                raft_br_lookup_free(lu);
                r->cb(r->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            } else {
                if (rdlen > 0) raft_br_lookup_copy_data(lu, rbuf, rdlen);
                raft_br_lookup_free(lu);
                r->cb(r->cb_ctx, DB_OBJ_OK, rbuf, rdlen, relen > 0 ? ret_etag : NULL, relen);
                free(rbuf);
            }
        } else if (lkind == R_LOOKUP_DELETED) {
            raft_br_lookup_free(lu);
            r->cb(r->cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        } else {
            /* S3 ETag drifted while cold GET was in flight -> fail cleanly so caller retries */
            raft_br_lookup_free(lu);
            r->cb(r->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        }
    } else {
        r->cb(r->cb_ctx, status, NULL, 0, NULL, 0);
    }
    free(r->key);
    free(r);
}

static int raft_ops_get_range(void *ctx, const char *key, uint64_t offset, uint64_t length,
                              db_obj_complete_cb cb, void *cb_ctx) {
    RaftNodeHandle *n = (RaftNodeHandle *)ctx;
    uint64_t klen = (uint64_t)strlen(key);

    pthread_mutex_lock(&n->mu);
    TierLookup *lu = raft_br_tier_lookup_range(n->tier, (const uint8_t *)key, klen, offset, length);
    uint8_t lkind = raft_br_lookup_kind(lu);
    pthread_mutex_unlock(&n->mu);

    if (lkind == R_LOOKUP_HIT) {
        uint64_t take = raft_br_lookup_data_len(lu);
        uint8_t *buf = NULL;
        if (take > 0) {
            buf = (uint8_t *)malloc((size_t)take);
            if (!buf) {
                raft_br_lookup_free(lu);
                cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                return DB_OBJ_OK;
            }
            raft_br_lookup_copy_data(lu, buf, take);
        }
        char etag[256];
        uint64_t elen = raft_br_lookup_etag_len(lu);
        if (elen > 255) elen = 255;
        if (elen > 0) raft_br_lookup_copy_etag(lu, (uint8_t *)etag, elen);
        etag[elen] = '\0';
        raft_br_lookup_free(lu);

        cb(cb_ctx, DB_OBJ_OK, buf, take, elen > 0 ? etag : NULL, elen);
        free(buf);
        return DB_OBJ_OK;
    }

    raft_br_lookup_free(lu);
    if (lkind == R_LOOKUP_DELETED) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }

    if (!n->backing_ops || !n->backing_ctx) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    return n->backing_ops->get_range_async(n->backing_ctx, key, offset, length, cb, cb_ctx);
}

static int raft_ops_get_head_common(RaftNodeHandle *n, const char *key,
                                    const char *inm_etag, uint64_t inm_len,
                                    db_obj_complete_cb cb, void *cb_ctx) {
    uint64_t klen = (uint64_t)strlen(key);

    pthread_mutex_lock(&n->mu);
    TierLookup *lu = raft_br_tier_lookup(n->tier, (const uint8_t *)key, klen);
    uint8_t lkind = raft_br_lookup_kind(lu);
    pthread_mutex_unlock(&n->mu);

    if (lkind == R_LOOKUP_HIT) {
        char etag[256];
        uint64_t elen = raft_br_lookup_etag_len(lu);
        if (elen > 255) elen = 255;
        if (elen > 0) raft_br_lookup_copy_etag(lu, (uint8_t *)etag, elen);
        etag[elen] = '\0';

        if (inm_etag && inm_len > 0 && elen > 0 &&
            raft_br_etag_eq_normalized((const uint8_t *)etag, elen,
                                       (const uint8_t *)inm_etag, inm_len)) {
            raft_br_lookup_free(lu);
            cb(cb_ctx, DB_OBJ_NOT_MODIFIED, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }

        uint64_t dlen = raft_br_lookup_data_len(lu);
        uint8_t *buf = dlen > 0 ? (uint8_t *)malloc((size_t)dlen) : NULL;
        if (dlen > 0 && !buf) {
            raft_br_lookup_free(lu);
            cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }
        if (dlen > 0) raft_br_lookup_copy_data(lu, buf, dlen);
        raft_br_lookup_free(lu);

        cb(cb_ctx, DB_OBJ_OK, buf, dlen, elen > 0 ? etag : NULL, elen);
        free(buf);
        return DB_OBJ_OK;
    }

    if (lkind == R_LOOKUP_META_ONLY) {
        char hot_etag[256];
        uint64_t helen = raft_br_lookup_etag_len(lu);
        if (helen > 255) helen = 255;
        if (helen > 0) raft_br_lookup_copy_etag(lu, (uint8_t *)hot_etag, helen);
        hot_etag[helen] = '\0';
        raft_br_lookup_free(lu);

        if (inm_etag && inm_len > 0 && helen > 0 &&
            raft_br_etag_eq_normalized((const uint8_t *)hot_etag, helen,
                                       (const uint8_t *)inm_etag, inm_len)) {
            cb(cb_ctx, DB_OBJ_NOT_MODIFIED, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }
        if (!n->backing_ops || !n->backing_ctx) {
            cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }
        MetaOnlyRelay *r = (MetaOnlyRelay *)calloc(1, sizeof(*r));
        if (!r) {
            cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }
        r->node = n;
        r->key = (char *)malloc((size_t)klen + 1);
        if (!r->key) {
            free(r);
            cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            return DB_OBJ_OK;
        }
        memcpy(r->key, key, (size_t)klen + 1);
        r->klen = klen;
        memcpy(r->hot_etag, hot_etag, (size_t)helen + 1);
        r->hot_etag_len = helen;
        r->cb = cb;
        r->cb_ctx = cb_ctx;
        int rc = n->backing_ops->get_head_async(n->backing_ctx, key, meta_only_relay_cb, r);
        if (rc != DB_OBJ_OK) {
            free(r->key);
            free(r);
            return rc;
        }
        return DB_OBJ_OK;
    }

    raft_br_lookup_free(lu);
    if (lkind == R_LOOKUP_DELETED) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    if (!n->backing_ops || !n->backing_ctx) {
        cb(cb_ctx, DB_OBJ_NOT_FOUND, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    if (inm_etag && inm_len > 0 && n->backing_ops->get_head_if_none_match_async) {
        return n->backing_ops->get_head_if_none_match_async(
            n->backing_ctx, key, inm_etag, inm_len, cb, cb_ctx);
    }
    return n->backing_ops->get_head_async(n->backing_ctx, key, cb, cb_ctx);
}

static int raft_ops_get_head(void *ctx, const char *key,
                             db_obj_complete_cb cb, void *cb_ctx) {
    return raft_ops_get_head_common((RaftNodeHandle *)ctx, key, NULL, 0, cb, cb_ctx);
}

static int raft_ops_get_head_inm(void *ctx, const char *key,
                                 const char *inm_etag, uint64_t inm_len,
                                 db_obj_complete_cb cb, void *cb_ctx) {
    return raft_ops_get_head_common((RaftNodeHandle *)ctx, key, inm_etag, inm_len, cb, cb_ctx);
}

/* Propose `prop->req_id` and track `prop` until it commits. Returns -1 (leaving `prop` with the
 * caller) if the entry was not accepted. */
static int propose_tracked_locked(RaftNodeHandle *n, PendingProp *prop, uint8_t op, uint8_t flags,
                                  const uint8_t *key, uint64_t klen,
                                  const uint8_t *exp_etag, uint64_t elen,
                                  const uint8_t *base_s3_etag, uint64_t blen,
                                  const uint8_t *data, uint64_t dlen) {
    uint64_t now = mono_ms();
    prop->term = raft_br_node_term(n->raft);
    prop->deadline_ms = now + n->propose_timeout_ms;
    prop->index = raft_br_node_propose(
        n->raft, op, flags, prop->req_id,
        safe_ptr(key, klen), klen,
        safe_ptr(exp_etag, elen), elen,
        safe_ptr(base_s3_etag, blen), blen,
        safe_ptr(data, dlen), dlen, now);
    if (prop->index == 0) return -1;

    if (n->pending_tail) n->pending_tail->next = prop;
    else n->pending_head = prop;
    n->pending_tail = prop;

    execute_actions_and_apply_locked(n);
    return 0;
}

/* Replicate one large object: BEGIN, its chunks, then the PUT/CAS that publishes it. `mu` is
 * released after every chunk, so heartbeats and small writes keep flowing in between.
 * Returns -1 (leaving `job->prop` with the caller) if the final entry was never proposed. */
static int run_upload_locked(RaftNodeHandle *n, UploadJob *job) {
    while (n->flush_waiting && atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
        wait_applied_step_locked(n);
    }
    uint64_t term = raft_br_node_term(n->raft);
    if (!leads_term_locked(n, term)) return -1;

    uint64_t id = ++n->next_req_id;
    uint8_t total_be[8];
    for (int i = 0; i < 8; i++) total_be[i] = (uint8_t)(job->dlen >> (56 - 8 * i));

    uint8_t op = R_OP_UPLOAD_BEGIN;
    const uint8_t *piece = total_be;
    uint64_t plen = sizeof(total_be);
    uint64_t off = 0;
    int ok = 1;
    for (;;) {
        uint64_t idx = raft_br_node_propose(n->raft, op, 0, id, g_empty_byte, 0, g_empty_byte, 0,
                                            g_empty_byte, 0, piece, plen, mono_ms());
        if (idx == 0) return -1;
        execute_actions_and_apply_locked(n);

        while (ok && idx >= raft_br_node_last_applied(n->raft) + UPLOAD_MAX_UNAPPLIED) {
            ok = wait_applied_progress_locked(n, term) == 0;
        }
        if (!ok || off == job->dlen) break;

        /* A bare unlock/lock would usually win the mutex straight back from the io thread */
        pthread_mutex_unlock(&n->mu);
        struct timespec pause = { 0, 50000L };
        nanosleep(&pause, NULL);
        pthread_mutex_lock(&n->mu);
        ok = leads_term_locked(n, term);
        if (!ok) break;

        op = R_OP_UPLOAD_CHUNK;
        piece = job->data + off;
        plen = job->dlen - off < UPLOAD_CHUNK_BYTES ? job->dlen - off : UPLOAD_CHUNK_BYTES;
        off += plen;
    }

    if (ok) {
        job->prop->req_id = id;
        if (propose_tracked_locked(n, job->prop, job->op, job->flags | R_OP_FLAG_UPLOADED,
                                   job->key, job->klen, job->exp_etag, job->elen,
                                   job->base_s3_etag, job->blen, NULL, 0) == 0) {
            return 0;
        }
    }
    if (leads_term_locked(n, term)) {
        /* Still leading, so no new term will discard the partial upload: close it */
        memset(total_be, 0, sizeof(total_be));
        (void)raft_br_node_propose(n->raft, R_OP_UPLOAD_BEGIN, 0, id, g_empty_byte, 0,
                                   g_empty_byte, 0, g_empty_byte, 0,
                                   total_be, sizeof(total_be), mono_ms());
        execute_actions_and_apply_locked(n);
    }
    return -1;
}

static void *upload_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    pthread_mutex_lock(&n->mu);
    for (;;) {
        while (!n->upload_head && atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
            pthread_cond_wait(&n->upload_cv, &n->mu);
        }
        UploadJob *job = n->upload_head;
        if (!job) break;
        n->upload_head = job->next;
        if (!n->upload_head) n->upload_tail = NULL;

        if (run_upload_locked(n, job) != 0) {
            enqueue_done_cb(n, job->prop->cb, job->prop->cb_ctx, DB_OBJ_ERR, NULL, 0);
            free(job->prop);
        }
        free(job);
    }
    pthread_mutex_unlock(&n->mu);
    return NULL;
}

static uint8_t *append_bytes(uint8_t **at, const void *src, uint64_t len) {
    uint8_t *dst = *at;
    if (len > 0) memcpy(dst, src, (size_t)len);
    *at = dst + len;
    return dst;
}

static UploadJob *upload_job_new(PendingProp *prop, uint8_t op, uint8_t flags,
                                 const char *key, uint64_t klen,
                                 const char *exp_etag, uint64_t elen,
                                 const char *base_s3_etag, uint64_t blen,
                                 const uint8_t *data, uint64_t dlen) {
    if (dlen > MAX_UPLOAD_BYTES) return NULL;
    UploadJob *job = (UploadJob *)malloc(sizeof(*job) + (size_t)(klen + elen + blen + dlen));
    if (!job) return NULL;
    uint8_t *at = (uint8_t *)(job + 1);
    job->prop = prop;
    job->op = op;
    job->flags = flags;
    job->key = append_bytes(&at, key, klen);
    job->klen = klen;
    job->exp_etag = append_bytes(&at, exp_etag, elen);
    job->elen = elen;
    job->base_s3_etag = append_bytes(&at, base_s3_etag, blen);
    job->blen = blen;
    job->data = append_bytes(&at, data, dlen);
    job->dlen = dlen;
    job->next = NULL;
    return job;
}

static int submit_write_proposal(RaftNodeHandle *n, uint8_t op, uint8_t flags,
                                 const char *key,
                                 const char *exp_etag, uint64_t elen,
                                 const uint8_t *data, uint64_t dlen,
                                 db_obj_complete_cb cb, void *cb_ctx) {
    uint64_t klen = (uint64_t)strlen(key);
    uint8_t base_s3_exists = 0;
    char base_s3_etag[256];
    uint64_t base_s3_elen = 0;
    base_s3_etag[0] = '\0';

    /* If modifying a cold S3 key (not yet tracked in TierState) with an explicit If-Match
     * ETag OR a create-only CAS on a mutable meta key (cold-bucket bootstrap protection),
     * probe S3 once outside `n->mu` to seed `base_s3_exists`/`base_s3_etag`.
     * Steady-state hot keys and create-only immutable segments NEVER touch S3 on write! */
    if (op == R_OP_CAS_OBJ &&
        ((exp_etag && elen > 0) || raft_br_key_is_mutable_meta((const uint8_t *)key, klen))) {
        pthread_mutex_lock(&n->mu);
        int has = raft_br_tier_has_key(n->tier, (const uint8_t *)key, klen);
        pthread_mutex_unlock(&n->mu);
        if (!has && n->backing_ops && n->backing_ctx) {
            SyncBackWait w;
            sync_wait_init(&w);
            int rc = n->backing_ops->get_head_async(n->backing_ctx, key, sync_back_cb, &w);
            if (rc == DB_OBJ_OK) sync_wait_await(&w);
            else w.status = DB_OBJ_ERR;
            if (w.status == DB_OBJ_OK && w.etag_len > 0) {
                base_s3_exists = 1;
                base_s3_elen = w.etag_len;
                memcpy(base_s3_etag, w.etag, (size_t)w.etag_len + 1);
            } else if (w.status != DB_OBJ_NOT_FOUND) {
                sync_wait_destroy(&w);
                enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
                return DB_OBJ_OK;
            }
            sync_wait_destroy(&w);
        }
    } else if (op == R_OP_DEL_OBJ) {
        pthread_mutex_lock(&n->mu);
        int has = raft_br_tier_has_key(n->tier, (const uint8_t *)key, klen);
        pthread_mutex_unlock(&n->mu);
        if (!has) {
            /* Key may have been evicted to S3 earlier -> record tombstone so Phase 4 deletes in S3 */
            base_s3_exists = 1;
        }
    }

    if (base_s3_exists) {
        if (op == R_OP_PUT_OBJ) flags |= 2u;
        else flags |= 1u;
    }

    PendingProp *prop = (PendingProp *)calloc(1, sizeof(*prop));
    if (!prop) {
        enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
        return DB_OBJ_OK;
    }
    prop->cb = cb;
    prop->cb_ctx = cb_ctx;

    UploadJob *job = NULL;
    if (data && dlen > UPLOAD_CHUNK_BYTES) {
        job = upload_job_new(prop, op, flags, key, klen, exp_etag, elen,
                             base_s3_etag, base_s3_elen, data, dlen);
        if (!job) {
            free(prop);
            enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
            return DB_OBJ_OK;
        }
    }

    int accepted = 0;
    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) == 0 &&
        raft_br_node_role(n->raft) == R_ROLE_LEADER) {
        if (job) {
            if (n->upload_tail) n->upload_tail->next = job;
            else n->upload_head = job;
            n->upload_tail = job;
            pthread_cond_signal(&n->upload_cv);
            accepted = 1;
        } else {
            prop->req_id = ++n->next_req_id;
            accepted = propose_tracked_locked(
                n, prop, op, flags,
                (const uint8_t *)key, klen, (const uint8_t *)exp_etag, elen,
                (const uint8_t *)base_s3_etag, base_s3_elen, data, dlen) == 0;
        }
    }
    pthread_mutex_unlock(&n->mu);
    if (!accepted) {
        free(job);
        free(prop);
        enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
    }
    return DB_OBJ_OK;
}

static int raft_ops_put(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                        db_obj_complete_cb cb, void *cb_ctx) {
    return submit_write_proposal((RaftNodeHandle *)ctx, R_OP_PUT_OBJ, 0,
                                 key, NULL, 0, data, len, cb, cb_ctx);
}

static int raft_ops_put_cas(void *ctx, const char *key,
                            const char *if_match_etag, uint64_t etag_len,
                            const uint8_t *data, uint64_t len,
                            db_obj_complete_cb cb, void *cb_ctx) {
    return submit_write_proposal((RaftNodeHandle *)ctx, R_OP_CAS_OBJ, 0,
                                 key, if_match_etag, etag_len, data, len, cb, cb_ctx);
}

static int raft_ops_delete(void *ctx, const char *key,
                           db_obj_complete_cb cb, void *cb_ctx) {
    return submit_write_proposal((RaftNodeHandle *)ctx, R_OP_DEL_OBJ, 0,
                                 key, NULL, 0, NULL, 0, cb, cb_ctx);
}

static void raft_ops_destroy_noop(void *ctx) {
    (void)ctx; /* Caller manages RaftNodeHandle lifetime via `raft_node_stop` */
}

static const db_object_store_ops g_raft_node_ops = {
    .get_range_async              = raft_ops_get_range,
    .get_head_async               = raft_ops_get_head,
    .put_async                    = raft_ops_put,
    .put_cas_async                = raft_ops_put_cas,
    .delete_async                 = raft_ops_delete,
    .destroy                      = raft_ops_destroy_noop,
    .get_head_if_none_match_async = raft_ops_get_head_inm,
    .flags                        = DB_OBJ_STORE_HAS_REMOTE_READERS,
};

/* =========================================================================
 * Non-Blocking TCP Peer Transport (`io_thread`)
 * ========================================================================= */

static int set_nonblock_nodelay(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return 0;
}

static int resolve_host_port(const char *host, uint16_t port,
                             struct sockaddr_storage *out_addr, socklen_t *out_len) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG;

    struct addrinfo *res = NULL;
    if (getaddrinfo((host && host[0]) ? host : "127.0.0.1", port_str, &hints, &res) != 0 || !res) {
        hints.ai_flags = 0;
        if (getaddrinfo((host && host[0]) ? host : "127.0.0.1", port_str, &hints, &res) != 0 || !res) {
            return -1;
        }
    }
    int ok = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_addrlen <= sizeof(*out_addr)) {
            memset(out_addr, 0, sizeof(*out_addr));
            memcpy(out_addr, ai->ai_addr, ai->ai_addrlen);
            *out_len = (socklen_t)ai->ai_addrlen;
            ok = 0;
            break;
        }
    }
    freeaddrinfo(res);
    return ok;
}

static int bind_listen_socket(const char *host, uint16_t port) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    const char *bind_host = (!host || !host[0] || strcmp(host, "0.0.0.0") == 0) ? NULL : host;
    if (!bind_host) hints.ai_family = AF_INET;

    struct addrinfo *res = NULL;
    if (getaddrinfo(bind_host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        set_nonblock_nodelay(fd);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 32) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void format_raft_addr(const char *host, uint16_t port, char *out, size_t cap) {
    const char *h = (host && host[0]) ? host : "127.0.0.1";
    if (strchr(h, ':') != NULL) {
        snprintf(out, cap, "[%s]:%u", h, (unsigned)port);
    } else {
        snprintf(out, cap, "%s:%u", h, (unsigned)port);
    }
}

static void parse_raft_addr(const char *addr, char *host_out, size_t hcap, uint16_t *port_out) {
    snprintf(host_out, hcap, "127.0.0.1");
    *port_out = 0;
    if (!addr || !addr[0]) return;
    if (addr[0] == '[') {
        const char *rb = strchr(addr + 1, ']');
        if (!rb) return;
        size_t hlen = (size_t)(rb - (addr + 1));
        if (hlen >= hcap) hlen = hcap - 1;
        memcpy(host_out, addr + 1, hlen);
        host_out[hlen] = '\0';
        if (rb[1] == ':') {
            unsigned long p = strtoul(rb + 2, NULL, 10);
            if (p <= 65535UL) *port_out = (uint16_t)p;
        }
        return;
    }
    const char *col = strrchr(addr, ':');
    if (col) {
        size_t hlen = (size_t)(col - addr);
        if (hlen > 0) {
            if (hlen >= hcap) hlen = hcap - 1;
            memcpy(host_out, addr, hlen);
            host_out[hlen] = '\0';
        }
        unsigned long p = strtoul(col + 1, NULL, 10);
        if (p <= 65535UL) *port_out = (uint16_t)p;
    } else {
        snprintf(host_out, hcap, "%s", addr);
    }
}

/* Poller `udata` for sockets that have no PeerOut (wake pipe, listener, inbound conns).
 * PeerOut is heap-allocated, so its address is always even; the low bit marks an fd. */
static void *poll_udata_from_fd(int fd) {
    return (void *)(((uintptr_t)(unsigned)fd << 1) | 1u);
}

static int poll_udata_is_fd(const void *udata) {
    return (int)((uintptr_t)udata & 1u);
}

static int poll_udata_to_fd(const void *udata) {
    return (int)((uintptr_t)udata >> 1);
}

static void peer_set_ev_mask(RaftNodeHandle *n, PeerOut *p, uint32_t new_mask) {
    if (p->fd < 0 || p->ev_mask == new_mask) return;
    daemon_poller_update(&n->poller, p->fd, p->ev_mask, new_mask, p);
    p->ev_mask = new_mask;
}

static void peer_close_out(RaftNodeHandle *n, PeerOut *p) {
    if (p->fd >= 0) {
        daemon_poller_del(&n->poller, p->fd);
        if (p->tls) {
            raft_tls_conn_free(p->tls);
            p->tls = NULL;
        }
        close(p->fd);
        p->fd = -1;
        p->connecting = 0;
        p->tls_handshaking = 0;
        p->ev_mask = 0;
    }
    p->len = 0;
    p->off = 0;
}

static void peer_flush_out(RaftNodeHandle *n, PeerOut *p);

static void peer_drive_tls_handshake(RaftNodeHandle *n, PeerOut *p) {
    if (!p->tls || !p->tls_handshaking) return;
    int rc = raft_tls_handshake(p->tls);
    if (rc == RAFT_TLS_OK) {
        if (n->tls_alpn[0] && raft_tls_verify_alpn(p->tls, n->tls_alpn) != 0) {
            peer_close_out(n, p);
            return;
        }
        if (p->tls_pin_sha256[0] || n->tls_require_pin) {
            char got_hex[65];
            if (!p->tls_pin_sha256[0] ||
                raft_tls_peer_cert_sha256_hex(p->tls, got_hex) != 0 ||
                !raft_tls_pin_eq_ci(got_hex, p->tls_pin_sha256)) {
                peer_close_out(n, p);
                return;
            }
        }
        p->tls_handshaking = 0;
        peer_flush_out(n, p);
    } else if (rc == RAFT_TLS_WANT_READ) {
        peer_set_ev_mask(n, p, DAEMON_EV_READ);
    } else if (rc == RAFT_TLS_WANT_WRITE) {
        peer_set_ev_mask(n, p, DAEMON_EV_WRITE);
    } else {
        peer_close_out(n, p);
    }
}

static void peer_try_connect(RaftNodeHandle *n, PeerOut *p, uint64_t now) {
    if (p->fd >= 0) return;
    if (p->port == 0 || p->node_id == n->self_id) return;
    if (now < p->last_try_ms + 30) return;
    p->last_try_ms = now;

    if (!p->addr_valid) {
        if (resolve_host_port(p->host, p->port, &p->addr, &p->addr_len) != 0) return;
        p->addr_valid = 1;
    }

    int fd = socket(p->addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return;
    set_nonblock_nodelay(fd);

    int rc = connect(fd, (struct sockaddr *)&p->addr, p->addr_len);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return;
    }
    p->fd = fd;
    p->connecting = (rc < 0) ? 1 : 0;
    p->ev_mask = DAEMON_EV_WRITE;
    daemon_poller_set(&n->poller, fd, DAEMON_EV_WRITE, p);

    if (!p->connecting && n->tls_ctx) {
        p->tls = raft_tls_conn_new_client(n->tls_ctx, fd);
        if (!p->tls) {
            peer_close_out(n, p);
            return;
        }
        p->tls_handshaking = 1;
        peer_drive_tls_handshake(n, p);
    }
}

static void peer_flush_out(RaftNodeHandle *n, PeerOut *p) {
    if (p->fd < 0 || p->connecting || p->tls_handshaking) return;
    while (p->off < p->len) {
        if (p->tls) {
            int want = RAFT_TLS_OK;
            ssize_t w = raft_tls_write(p->tls, p->buf + p->off, p->len - p->off, &want);
            if (w > 0) {
                p->off += (size_t)w;
            } else if (want == RAFT_TLS_WANT_READ) {
                peer_set_ev_mask(n, p, DAEMON_EV_READ);
                return;
            } else if (want == RAFT_TLS_WANT_WRITE) {
                peer_set_ev_mask(n, p, DAEMON_EV_WRITE);
                return;
            } else {
                peer_close_out(n, p);
                return;
            }
        } else {
            ssize_t w = send(p->fd, p->buf + p->off, p->len - p->off,
#ifdef MSG_NOSIGNAL
                             MSG_NOSIGNAL
#else
                             0
#endif
            );
            if (w > 0) {
                p->off += (size_t)w;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                peer_close_out(n, p);
                return;
            }
        }
    }
    if (p->off == p->len) {
        p->off = 0;
        p->len = 0;
        peer_set_ev_mask(n, p, 0);
    } else {
        peer_set_ev_mask(n, p, DAEMON_EV_WRITE);
    }
}

static void peer_queue_bytes(RaftNodeHandle *n, PeerOut *p,
                             const uint8_t *data, size_t len, uint64_t now) {
    if (atomic_load_explicit(&n->partitioned, memory_order_acquire) != 0) return;
    if (p->off > 0 && p->off == p->len) {
        p->off = 0;
        p->len = 0;
    } else if (p->off > 65536 && p->off * 2 >= p->len) {
        memmove(p->buf, p->buf + p->off, p->len - p->off);
        p->len -= p->off;
        p->off = 0;
    }
    if (p->len - p->off + len > MAX_PEER_OUTBUF_BYTES) {
        peer_close_out(n, p);
        return;
    }
    if (p->len + len > p->cap) {
        size_t ncap = p->cap ? p->cap * 2 : 8192;
        while (ncap < p->len + len) ncap *= 2;
        uint8_t *nb = (uint8_t *)realloc(p->buf, ncap);
        if (!nb) {
            peer_close_out(n, p);
            return;
        }
        p->buf = nb;
        p->cap = ncap;
    }
    memcpy(p->buf + p->len, data, len);
    p->len += len;

    if (p->fd < 0) peer_try_connect(n, p, now);
    if (p->fd >= 0) peer_flush_out(n, p);
}

static void prune_removed_peers(RaftNodeHandle *n, uint64_t now, int force_all) {
    size_t i = 0;
    while (i < n->n_peers) {
        PeerOut *p = n->peers[i];
        int ready_to_close = 0;
        if (p->removed) {
            if (force_all) {
                ready_to_close = 1;
            } else if (p->off == p->len && now >= p->removed_at_ms + 250) {
                ready_to_close = 1;
            } else if (now >= p->removed_at_ms + 1000) {
                ready_to_close = 1;
            }
        }
        if (ready_to_close) {
            peer_close_out(n, p);
            free(p->buf);
            free(p);
            n->peers[i] = n->peers[n->n_peers - 1];
            n->peers[n->n_peers - 1] = NULL;
            n->n_peers--;
        } else {
            i++;
        }
    }
}

static void sync_peers_from_raft(RaftNodeHandle *n, uint64_t now) {
    RaftMemberInfo snap[R_MAX_MEMBERS];
    size_t scnt = raft_node_get_members(n, snap, R_MAX_MEMBERS);

    /* 1. Mark peers no longer in the active roster for graceful drain (so final
     *    AppendEntriesResp to a self-removing leader always flushes before close!). */
    for (size_t i = 0; i < n->n_peers; i++) {
        PeerOut *p = n->peers[i];
        size_t found = scnt;
        for (size_t j = 0; j < scnt; j++) {
            if (snap[j].node_id == p->node_id) {
                found = j;
                break;
            }
        }
        if (found >= scnt) {
            if (!p->removed) {
                p->removed = 1;
                p->removed_at_ms = now;
            }
        } else {
            p->removed = 0;
            char nhost[256];
            uint16_t nport = 0;
            parse_raft_addr(snap[found].raft_addr, nhost, sizeof(nhost), &nport);
            int changed = 0;
            if (snap[found].raft_addr[0] &&
                (strcmp(p->host, nhost) != 0 || p->port != nport)) {
                snprintf(p->host, sizeof(p->host), "%s", nhost);
                p->port = nport;
                p->addr_valid = 0;
                changed = 1;
            }
            if (strcmp(p->tls_pin_sha256, snap[found].tls_pin_sha256) != 0) {
                snprintf(p->tls_pin_sha256, sizeof(p->tls_pin_sha256), "%s",
                         snap[found].tls_pin_sha256);
                changed = 1;
            }
            if (changed) {
                peer_close_out(n, p);
            }
        }
    }

    /* 2. Add newly joined peers (reclaiming any removed slot first if table is full) */
    for (size_t j = 0; j < scnt; j++) {
        int exists = 0;
        for (size_t k = 0; k < n->n_peers; k++) {
            if (n->peers[k]->node_id == snap[j].node_id) {
                exists = 1;
                break;
            }
        }
        if (!exists) {
            if (n->n_peers >= R_MAX_MEMBERS) {
                prune_removed_peers(n, now, 1);
            }
            if (n->n_peers >= R_MAX_MEMBERS) continue;
            PeerOut *p = (PeerOut *)calloc(1, sizeof(*p));
            if (!p) continue;
            p->node_id = snap[j].node_id;
            parse_raft_addr(snap[j].raft_addr, p->host, sizeof(p->host), &p->port);
            snprintf(p->tls_pin_sha256, sizeof(p->tls_pin_sha256), "%s", snap[j].tls_pin_sha256);
            p->fd = -1;
            if (p->port > 0 && p->node_id != n->self_id) {
                if (resolve_host_port(p->host, p->port, &p->addr, &p->addr_len) == 0) {
                    p->addr_valid = 1;
                }
            }
            n->peers[n->n_peers++] = p;
        }
    }
}

static void send_queued_rpcs(RaftNodeHandle *n, uint64_t now) {
    pthread_mutex_lock(&n->send_mu);
    struct QueuedRpc *q = n->send_head;
    n->send_head = NULL;
    n->send_tail = NULL;
    pthread_mutex_unlock(&n->send_mu);

    while (q) {
        struct QueuedRpc *next = q->next;
        for (size_t i = 0; i < n->n_peers; i++) {
            if (n->peers[i]->node_id == q->target_id) {
                peer_queue_bytes(n, n->peers[i], q->data, q->len, now);
                break;
            }
        }
        free(q->data);
        free(q);
        q = next;
    }
}

static void drain_queued_sends(RaftNodeHandle *n, uint64_t now) {
    if (atomic_exchange_explicit(&n->peers_dirty, 0, memory_order_acq_rel) != 0) {
        sync_peers_from_raft(n, now);
    }
    send_queued_rpcs(n, now);
    prune_removed_peers(n, now, 0);
}

static void inbound_set_ev_mask(RaftNodeHandle *n, size_t idx, uint32_t new_mask) {
    if (idx >= n->n_inbounds) return;
    InboundConn *ic = &n->inbounds[idx];
    if (ic->ev_mask == new_mask) return;
    daemon_poller_update(&n->poller, ic->fd, ic->ev_mask, new_mask, poll_udata_from_fd(ic->fd));
    ic->ev_mask = new_mask;
}

static void close_inbound_at(RaftNodeHandle *n, size_t idx) {
    if (idx >= n->n_inbounds) return;
    daemon_poller_del(&n->poller, n->inbounds[idx].fd);
    if (n->inbounds[idx].tls) {
        raft_tls_conn_free(n->inbounds[idx].tls);
        n->inbounds[idx].tls = NULL;
    }
    close(n->inbounds[idx].fd);
    if (n->inbounds[idx].framer) raft_br_framer_free(n->inbounds[idx].framer);
    n->inbounds[idx] = n->inbounds[n->n_inbounds - 1];
    n->n_inbounds--;
}

static int inbound_verify_peer_pin(RaftNodeHandle *n, RaftTlsConn *tls) {
    char got_hex[65];
    if (raft_tls_peer_cert_sha256_hex(tls, got_hex) != 0) return -1;
    for (size_t i = 0; i < n->n_peers; i++) {
        if (!n->peers[i]->removed &&
            n->peers[i]->tls_pin_sha256[0] &&
            raft_tls_pin_eq_ci(got_hex, n->peers[i]->tls_pin_sha256)) {
            return 0;
        }
    }
    return -1;
}

static void handle_inbound_io(RaftNodeHandle *n, int fd) {
    size_t idx = n->n_inbounds;
    for (size_t i = 0; i < n->n_inbounds; i++) {
        if (n->inbounds[i].fd == fd) { idx = i; break; }
    }
    if (idx >= n->n_inbounds) return;

    if (n->inbounds[idx].tls && n->inbounds[idx].tls_handshaking) {
        int rc = raft_tls_handshake(n->inbounds[idx].tls);
        if (rc == RAFT_TLS_WANT_READ) {
            inbound_set_ev_mask(n, idx, DAEMON_EV_READ);
            return;
        }
        if (rc == RAFT_TLS_WANT_WRITE) {
            inbound_set_ev_mask(n, idx, DAEMON_EV_WRITE);
            return;
        }
        if (rc != RAFT_TLS_OK) {
            close_inbound_at(n, idx);
            return;
        }
        if (n->tls_alpn[0] && raft_tls_verify_alpn(n->inbounds[idx].tls, n->tls_alpn) != 0) {
            close_inbound_at(n, idx);
            return;
        }
        if (n->tls_require_pin && inbound_verify_peer_pin(n, n->inbounds[idx].tls) != 0) {
            close_inbound_at(n, idx);
            return;
        }
        n->inbounds[idx].tls_handshaking = 0;
        inbound_set_ev_mask(n, idx, DAEMON_EV_READ);
    }

    uint8_t rbuf[16384];
    for (;;) {
        ssize_t r = 0;
        int want = RAFT_TLS_OK;
        if (n->inbounds[idx].tls) {
            r = raft_tls_read(n->inbounds[idx].tls, rbuf, sizeof(rbuf), &want);
        } else {
            r = recv(fd, rbuf, sizeof(rbuf), 0);
        }

        if (r > 0) {
            if (atomic_load_explicit(&n->partitioned, memory_order_acquire) != 0) {
                /* Drop traffic while partitioned */
                continue;
            }
            if (!raft_br_framer_feed(n->inbounds[idx].framer, rbuf, (uint64_t)r)) {
                close_inbound_at(n, idx);
                return;
            }
            for (;;) {
                int32_t st = 0;
                RpcEnvelope *env = raft_br_framer_next(n->inbounds[idx].framer, &st);
                if (st == 0) {
                    raft_br_envelope_free(env);
                    break;
                }
                if (st < 0) {
                    raft_br_envelope_free(env);
                    close_inbound_at(n, idx);
                    return;
                }
                uint8_t mtype = raft_br_envelope_type(env);
                uint64_t plen = raft_br_envelope_len(env);
                uint8_t *pbuf = plen > 0 ? (uint8_t *)malloc((size_t)plen) : NULL;
                if (pbuf && plen > 0) raft_br_envelope_copy(env, pbuf, plen);
                raft_br_envelope_free(env);

                pthread_mutex_lock(&n->mu);
                (void)raft_br_node_step_rpc(n->raft, mtype, safe_ptr(pbuf, plen), plen, mono_ms());
                execute_actions_and_apply_locked(n);
                pthread_mutex_unlock(&n->mu);
                free(pbuf);

                /* Reply now rather than once the socket runs dry, which under a bulk transfer
                 * is not soon. A changed roster is left to the main loop: it can free the
                 * PeerOut that a later event of this poll batch points to. */
                if (atomic_load_explicit(&n->peers_dirty, memory_order_acquire) == 0) {
                    send_queued_rpcs(n, mono_ms());
                }
            }
        } else if (n->inbounds[idx].tls) {
            if (r < 0 && want == RAFT_TLS_WANT_READ) {
                inbound_set_ev_mask(n, idx, DAEMON_EV_READ);
                break;
            } else if (r < 0 && want == RAFT_TLS_WANT_WRITE) {
                inbound_set_ev_mask(n, idx, DAEMON_EV_WRITE);
                break;
            } else {
                close_inbound_at(n, idx);
                return;
            }
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            close_inbound_at(n, idx);
            return;
        }
    }
}

static void *io_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    DaemonPollEvent evs[64];
    uint64_t last_tick = mono_ms();
    int backlog = 0; /* committed entries left to apply: come straight back for them */

#ifndef SO_NOSIGPIPE
    /* OpenSSL writes with plain write(2), so a peer that hangs up raises SIGPIPE and would
     * kill the host process. Linux has no SO_NOSIGPIPE; block the signal on this thread only
     * (it owns every peer socket) and leave the process-wide handler alone. */
    sigset_t pipe_set;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    (void)pthread_sigmask(SIG_BLOCK, &pipe_set, NULL);
#endif

    while (atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
        uint64_t now = mono_ms();
        drain_queued_sends(n, now);

        int nev = daemon_poller_wait(&n->poller, evs, 64, backlog ? 0 : 15);
        now = mono_ms();

        for (int i = 0; i < nev; i++) {
            void *udata = evs[i].udata;
            int fd = poll_udata_is_fd(udata) ? poll_udata_to_fd(udata) : -1;
            if (fd >= 0 && fd == n->wake_pipe[0]) {
                uint8_t drain[64];
                while (read(n->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            } else if (fd >= 0 && fd == n->listen_fd) {
                for (;;) {
                    int cfd = accept(n->listen_fd, NULL, NULL);
                    if (cfd < 0) break;
                    if (n->n_inbounds >= MAX_INBOUND_CONNS) {
                        close(cfd);
                        continue;
                    }
                    set_nonblock_nodelay(cfd);
                    RaftTlsConn *tls = NULL;
                    if (n->tls_ctx) {
                        tls = raft_tls_conn_new_server(n->tls_ctx, cfd);
                        if (!tls) {
                            close(cfd);
                            continue;
                        }
                    }
                    InboundConn *ic = &n->inbounds[n->n_inbounds++];
                    ic->fd = cfd;
                    ic->framer = raft_br_framer_new();
                    ic->tls = tls;
                    ic->tls_handshaking = tls ? 1 : 0;
                    ic->ev_mask = DAEMON_EV_READ;
                    daemon_poller_set(&n->poller, cfd, DAEMON_EV_READ, poll_udata_from_fd(cfd));
                }
            } else if (fd < 0) {
                PeerOut *p = (PeerOut *)udata;
                /* kqueue can report READ and WRITE separately; the first may have closed it */
                if (p->fd < 0) continue;
                if (evs[i].events & (DAEMON_EV_ERR | DAEMON_EV_EOF)) {
                    peer_close_out(n, p);
                } else if (p->connecting && (evs[i].events & DAEMON_EV_WRITE)) {
                    int soerr = 0;
                    socklen_t slen = sizeof(soerr);
                    if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
                        peer_close_out(n, p);
                    } else {
                        p->connecting = 0;
                        if (n->tls_ctx) {
                            p->tls = raft_tls_conn_new_client(n->tls_ctx, p->fd);
                            if (!p->tls) {
                                peer_close_out(n, p);
                            } else {
                                p->tls_handshaking = 1;
                                peer_drive_tls_handshake(n, p);
                            }
                        } else {
                            peer_flush_out(n, p);
                        }
                    }
                } else if (p->tls_handshaking) {
                    peer_drive_tls_handshake(n, p);
                } else {
                    peer_flush_out(n, p);
                }
            } else {
                handle_inbound_io(n, fd);
            }
        }

        now = mono_ms();
        if (backlog || now >= last_tick + 10) {
            last_tick = now;
            pthread_mutex_lock(&n->mu);
            now = mono_ms();
            raft_br_node_tick(n->raft, now);
            fail_timed_out_pending_locked(n, now);
            fail_timed_out_reads_locked(n, now);
            execute_actions_and_apply_locked(n);
            backlog = raft_br_node_commit_index(n->raft) > raft_br_node_last_applied(n->raft);
            pthread_mutex_unlock(&n->mu);
        }
        drain_queued_sends(n, mono_ms());
    }

    /* Cleanup sockets owned by io_thread */
    while (n->n_inbounds > 0) close_inbound_at(n, n->n_inbounds - 1);
    for (size_t i = 0; i < n->n_peers; i++) {
        peer_close_out(n, n->peers[i]);
    }
    return NULL;
}

static void *cb_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    for (;;) {
        pthread_mutex_lock(&n->cb_mu);
        while (!n->cb_head && !n->cb_closed) {
            pthread_cond_wait(&n->cb_cv, &n->cb_mu);
        }
        DoneCallback *list = n->cb_head;
        n->cb_head = NULL;
        n->cb_tail = NULL;
        pthread_mutex_unlock(&n->cb_mu);
        if (!list) break;

        while (list) {
            DoneCallback *next = list->next;
            list->cb(list->cb_ctx, list->status, NULL, 0,
                     list->etag_len > 0 ? list->etag : NULL, list->etag_len);
            free(list);
            list = next;
        }
    }
    return NULL;
}

/* Run every callback queued so far, then end the thread. It outlives `stopping`, which a disk
 * fault sets too: writes that fail after that still have to be told. */
static void join_cb_thread(RaftNodeHandle *n) {
    pthread_mutex_lock(&n->cb_mu);
    n->cb_closed = 1;
    pthread_cond_broadcast(&n->cb_cv);
    pthread_mutex_unlock(&n->cb_mu);
    pthread_join(n->cb_thread, NULL);
}

static void *notify_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    for (;;) {
        int do_sync = 0;
        struct PendingHeadNote *notes = NULL;

        pthread_mutex_lock(&n->notify_mu);
        while (!n->head_note_head && !n->has_pending_sync &&
               atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
            pthread_cond_wait(&n->notify_cv, &n->notify_mu);
        }
        int stop = atomic_load_explicit(&n->stopping, memory_order_acquire);
        if (n->has_pending_sync) {
            do_sync = 1;
            n->has_pending_sync = 0;
        }
        notes = n->head_note_head;
        n->head_note_head = NULL;
        n->head_note_tail = NULL;
        pthread_mutex_unlock(&n->notify_mu);

        if (do_sync || notes) {
            pthread_mutex_lock(&n->notify_exec_mu);
            db_engine *eng = n->attached_engine;
            raft_head_notify_fn hcb = n->on_head_cb;
            raft_snap_notify_fn scb = n->on_snap_cb;
            void *cb_ctx = n->notify_cb_ctx;
            if (do_sync) {
                if (eng) {
                    int updated = 0;
                    (void)db_engine_sync_remote(eng, &updated);
                }
                if (scb) scb(cb_ctx);
            }
            for (struct PendingHeadNote *p = notes; p; p = p->next) {
                if (eng) {
                    int updated = 0;
                    (void)db_engine_apply_remote_head(eng, p->bytes, 4096,
                                                      p->etag, p->etag_len, &updated);
                }
                if (hcb) {
                    hcb(cb_ctx, p->key, p->bytes, 4096, p->etag, p->etag_len);
                }
            }
            pthread_mutex_unlock(&n->notify_exec_mu);
        }
        while (notes) {
            struct PendingHeadNote *next = notes->next;
            free(notes);
            notes = next;
        }
        if (stop) break;
    }
    return NULL;
}

static void *flush_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    for (;;) {
        pthread_mutex_lock(&n->flush_mu);
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0) {
            pthread_mutex_unlock(&n->flush_mu);
            break;
        }
        if (!n->flush_requested && !n->wal_rewrite_wanted) {
            if (n->flush_interval_ms > 0) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                uint64_t add_ns = (uint64_t)n->flush_interval_ms * 1000000ULL;
                ts.tv_sec += (time_t)(add_ns / 1000000000ULL);
                ts.tv_nsec += (long)(add_ns % 1000000000ULL);
                if (ts.tv_nsec >= 1000000000L) {
                    ts.tv_sec += 1;
                    ts.tv_nsec -= 1000000000L;
                }
                pthread_cond_timedwait(&n->flush_cv, &n->flush_mu, &ts);
            } else {
                pthread_cond_wait(&n->flush_cv, &n->flush_mu);
            }
        }
        int stop = atomic_load_explicit(&n->stopping, memory_order_acquire);
        int rewrite_wal = n->wal_rewrite_wanted;
        n->wal_rewrite_wanted = 0;
        int flush = !rewrite_wal || n->flush_requested;
        n->flush_requested = 0;
        pthread_mutex_unlock(&n->flush_mu);

        if (stop) break;
        if (rewrite_wal) rewrite_long_wal(n);
        if (!flush) continue;
        if (n->flush_interval_ms > 0 && raft_node_is_leader(n)) {
            (void)run_one_s3_flush(n);
        }
    }
    return NULL;
}

/* Start every worker thread, or none. */
static int start_threads(RaftNodeHandle *n) {
    if (pthread_create(&n->cb_thread, NULL, cb_thread_main, n) != 0) return -1;
    if (pthread_create(&n->notify_thread, NULL, notify_thread_main, n) != 0) goto stop_cb;
    if (pthread_create(&n->io_thread, NULL, io_thread_main, n) != 0) goto stop_notify;
    if (pthread_create(&n->upload_thread, NULL, upload_thread_main, n) != 0) goto stop_io;
    if (pthread_create(&n->flush_thread, NULL, flush_thread_main, n) != 0) goto stop_upload;
    return 0;

stop_upload:
    pthread_mutex_lock(&n->mu);
    atomic_store(&n->stopping, 1);
    pthread_cond_broadcast(&n->upload_cv);
    pthread_mutex_unlock(&n->mu);
    pthread_join(n->upload_thread, NULL);
stop_io:
    atomic_store(&n->stopping, 1);
    wake_io_thread(n);
    pthread_join(n->io_thread, NULL);
stop_notify:
    pthread_mutex_lock(&n->notify_mu);
    atomic_store(&n->stopping, 1);
    pthread_cond_broadcast(&n->notify_cv);
    pthread_mutex_unlock(&n->notify_mu);
    pthread_join(n->notify_thread, NULL);
stop_cb:
    join_cb_thread(n);
    return -1;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

int raft_node_start(const RaftNodeConfig *cfg, RaftNodeHandle **out) {
    if (!cfg || !out || !cfg->data_dir || cfg->n_peers == 0 || !cfg->peers) return -1;
    if (cfg->n_peers > R_MAX_MEMBERS) return -1;
    *out = NULL;

    if (mkdir_p(cfg->data_dir) != 0) return -1;

    RaftNodeHandle *n = (RaftNodeHandle *)calloc(1, sizeof(*n));
    if (!n) return -1;

    n->self_id = cfg->self_id;
    n->lock_fd = -1;
    n->wal_fd = -1;
    n->listen_fd = -1;
    n->wake_pipe[0] = -1;
    n->wake_pipe[1] = -1;
    daemon_poller_clear(&n->poller);
    atomic_init(&n->stopping, 0);
    atomic_init(&n->disk_faulted, 0);
    atomic_init(&n->partitioned, 0);
    atomic_init(&n->peers_dirty, 0);
    atomic_init(&n->tmp_seq, 1);

    snprintf(n->data_dir, sizeof(n->data_dir), "%s", cfg->data_dir);
    snprintf(n->vote_path, sizeof(n->vote_path), "%s/vote.meta", cfg->data_dir);
    snprintf(n->cp_path, sizeof(n->cp_path), "%s/checkpoint.meta", cfg->data_dir);
    snprintf(n->wal_path, sizeof(n->wal_path), "%s/raft.wal", cfg->data_dir);
    snprintf(n->wal_new_path, sizeof(n->wal_new_path), "%s/raft.wal.new", cfg->data_dir);
    snprintf(n->lock_path, sizeof(n->lock_path), "%s/raft.lock", cfg->data_dir);
    if (cfg->prefix) snprintf(n->prefix, sizeof(n->prefix), "%s", cfg->prefix);

    /* 1. Acquire exclusive OS flock on `<data_dir>/raft.lock` */
    n->lock_fd = open(n->lock_path, O_RDWR | O_CREAT, 0600);
    if (n->lock_fd < 0 || flock(n->lock_fd, LOCK_EX | LOCK_NB) != 0) {
        goto fail;
    }
    (void)unlink(n->wal_new_path); /* unfinished rewrite */

    /* 2. Wire backing cold object store (explicit ops OR built-in S3 HTTP/1.1 URI) */
    if (cfg->backing_ops && cfg->backing_ctx) {
        n->backing_ops = cfg->backing_ops;
        n->backing_ctx = cfg->backing_ctx;
        n->take_backing_ownership = cfg->take_backing_ownership;
    } else if (cfg->backing_s3_uri && cfg->backing_s3_uri[0]) {
        char uri_prefix[512] = "";
        n->backing_ctx = raft_s3_http_open_uri(cfg->backing_s3_uri, &n->backing_ops,
                                               uri_prefix, sizeof(uri_prefix));
        if (!n->backing_ctx) goto fail;
        n->take_backing_ownership = 1;
        if (!n->prefix[0] && uri_prefix[0]) {
            snprintf(n->prefix, sizeof(n->prefix), "%s", uri_prefix);
        }
    }

    /* 2b. Optional Mutual TLS 1.3 context (fail-closed: zero plaintext fallback) */
    if ((cfg->tls_cert_path && cfg->tls_cert_path[0]) ||
        (cfg->tls_key_path && cfg->tls_key_path[0])) {
        if (!cfg->tls_cert_path || !cfg->tls_cert_path[0] ||
            !cfg->tls_key_path || !cfg->tls_key_path[0]) {
            goto fail;
        }
        if (cfg->tls_alpn && cfg->tls_alpn[0]) {
            snprintf(n->tls_alpn, sizeof(n->tls_alpn), "%s", cfg->tls_alpn);
        } else {
            snprintf(n->tls_alpn, sizeof(n->tls_alpn), "mvcc-raft/1/%s",
                     n->prefix[0] ? n->prefix : "default");
        }
        n->tls_require_pin = cfg->tls_require_pin ? 1 : 0;
        RaftTlsConfig tcfg;
        memset(&tcfg, 0, sizeof(tcfg));
        tcfg.cert_path = cfg->tls_cert_path;
        tcfg.key_path = cfg->tls_key_path;
        tcfg.ca_path = (cfg->tls_ca_path && cfg->tls_ca_path[0]) ? cfg->tls_ca_path : NULL;
        tcfg.alpn_proto = n->tls_alpn;
        tcfg.require_pin = n->tls_require_pin;
        char err_buf[256] = "";
        n->tls_ctx = raft_tls_ctx_create(&tcfg, err_buf, sizeof(err_buf));
        if (!n->tls_ctx) {
            fprintf(stderr, "raft: TLS init failed: %s\n", err_buf);
            goto fail;
        }
    }

    n->flush_interval_ms = cfg->flush_interval_ms;
    n->flush_dirty_ops = cfg->flush_dirty_ops > 0 ? cfg->flush_dirty_ops : 64;
    n->flush_dirty_bytes = cfg->flush_dirty_bytes > 0 ? cfg->flush_dirty_bytes : (4ULL * 1024ULL * 1024ULL);
    n->propose_timeout_ms = cfg->propose_timeout_ms > 0 ? cfg->propose_timeout_ms : 5000;
    n->pin_retain_count = cfg->pin_retain_count;
    n->pin_gc_grace_ms = cfg->pin_gc_grace_ms;

    /* 3. Build initial Bedrock membership roster & find self listen address */
    MemberListBuilder *mb = raft_br_members_new();
    if (!mb) goto fail;
    int found_self = 0;
    for (size_t i = 0; i < cfg->n_peers; i++) {
        const char *phost = (cfg->peers[i].host && cfg->peers[i].host[0])
            ? cfg->peers[i].host : "127.0.0.1";
        char raddr[300];
        format_raft_addr(phost, cfg->peers[i].port, raddr, sizeof(raddr));
        const RaftPeerExt *ext = cfg->peers_ext ? &cfg->peers_ext[i] : NULL;
        const char *hurl = (ext && ext->http_url) ? ext->http_url : "";
        const char *tpin = (ext && ext->tls_pin_sha256) ? ext->tls_pin_sha256 : "";
        uint8_t is_voter = (ext && ext->is_learner) ? 0u : 1u;
        uint64_t alen = (uint64_t)strlen(raddr);
        uint64_t ulen = (uint64_t)strlen(hurl);
        uint64_t plen = (uint64_t)strlen(tpin);
        raft_br_members_push(mb, cfg->peers[i].node_id, is_voter,
                             safe_ptr((const uint8_t *)raddr, alen), alen,
                             safe_ptr((const uint8_t *)hurl, ulen), ulen,
                             safe_ptr((const uint8_t *)tpin, plen), plen);
        if (cfg->peers[i].node_id == cfg->self_id) {
            snprintf(n->listen_host, sizeof(n->listen_host), "%s", phost);
            n->listen_port = cfg->peers[i].port;
            found_self = 1;
        }
    }
    if (!found_self) {
        raft_br_members_free(mb);
        goto fail;
    }

    /* 4. Construct Bedrock RaftNode + TierState */
    uint64_t now = mono_ms();
    uint64_t seed = cfg->rng_seed ? cfg->rng_seed : (now ^ (cfg->self_id * 0x9e3779b97f4a7c15ULL));
    n->raft = raft_br_node_new_members(
        cfg->self_id, mb,
        cfg->heartbeat_ms > 0 ? cfg->heartbeat_ms : 40,
        cfg->election_min_ms > 0 ? cfg->election_min_ms : 150,
        cfg->election_max_ms > 0 ? cfg->election_max_ms : 300,
        seed, now);
    raft_br_members_free(mb);
    n->tier = raft_br_tier_new();
    if (!n->raft || !n->tier) goto fail;

    /* 5. Recover `vote.meta` + `checkpoint.meta` + `raft.wal` (truncating only incomplete crash tails) */
    {
        size_t vlen = 0;
        int vexists = 0;
        uint8_t *vbuf = read_entire_file(n->vote_path, &vlen, &vexists);
        if (vexists) {
            if (!vbuf || !raft_br_node_load_vote(n->raft, vbuf, (uint64_t)vlen)) {
                free(vbuf);
                goto fail;
            }
            free(vbuf);
        }

        size_t clen = 0;
        int cexists = 0;
        uint8_t *cbuf = read_entire_file(n->cp_path, &clen, &cexists);
        if (cexists) {
            if (!cbuf || !raft_br_node_load_checkpoint(n->raft, n->tier, cbuf, (uint64_t)clen)) {
                free(cbuf);
                goto fail; /* Fail closed on corrupt/stale checkpoint.meta! */
            }
            free(cbuf);
        } else if (raft_br_node_compact_index(n->raft) > 0) {
            /* Compacted past index 0 without durable checkpoint.meta -> fail closed! */
            goto fail;
        }

        size_t wlen = 0;
        int wexists = 0;
        uint8_t *wbuf = read_entire_file(n->wal_path, &wlen, &wexists);
        if (wexists && wlen > 0) {
            if (!wbuf) goto fail;
            uint64_t valid_bytes = 0;
            uint8_t trunc_tail = 0;
            if (!raft_br_node_replay_wal(n->raft, wbuf, (uint64_t)wlen, &valid_bytes, &trunc_tail)) {
                free(wbuf);
                goto fail; /* Fail closed on mid-WAL corruption! */
            }
            free(wbuf);
            if (trunc_tail && valid_bytes < (uint64_t)wlen) {
                if (truncate(n->wal_path, (off_t)valid_bytes) != 0) goto fail;
                int tfd = open(n->wal_path, O_WRONLY);
                if (tfd >= 0) { (void)fsync(tfd); close(tfd); }
            }
            n->wal_bytes = valid_bytes;
        }
        n->wal_fd = open(n->wal_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (n->wal_fd < 0) goto fail;
    }

    /* 6. Init poller, wake pipe & TCP listener (when n_peers > 1 or port > 0) */
    if (daemon_poller_init(&n->poller) != 0) goto fail;
    if (pipe(n->wake_pipe) != 0) goto fail;
    set_nonblock_nodelay(n->wake_pipe[0]);
    set_nonblock_nodelay(n->wake_pipe[1]);
    daemon_poller_set(&n->poller, n->wake_pipe[0], DAEMON_EV_READ, poll_udata_from_fd(n->wake_pipe[0]));

    if (n->listen_port > 0) {
        n->listen_fd = bind_listen_socket(n->listen_host, n->listen_port);
        if (n->listen_fd < 0) goto fail;
        daemon_poller_set(&n->poller, n->listen_fd, DAEMON_EV_READ, poll_udata_from_fd(n->listen_fd));
    }

    pthread_mutex_init(&n->mu, NULL);
    pthread_cond_init(&n->applied_cv, NULL);
    pthread_cond_init(&n->upload_cv, NULL);
    pthread_mutex_init(&n->send_mu, NULL);
    pthread_mutex_init(&n->cb_mu, NULL);
    pthread_cond_init(&n->cb_cv, NULL);
    pthread_mutex_init(&n->notify_exec_mu, NULL);
    pthread_mutex_init(&n->notify_mu, NULL);
    pthread_cond_init(&n->notify_cv, NULL);
    pthread_mutex_init(&n->flush_mu, NULL);
    pthread_cond_init(&n->flush_cv, NULL);
    pthread_mutex_init(&n->flush_exec_mu, NULL);
    pthread_mutex_init(&n->pin_hook_mu, NULL);

    /* Populate initial PeerOut table from post-recovery Bedrock membership roster */
    sync_peers_from_raft(n, now);
    atomic_store_explicit(&n->peers_dirty, 0, memory_order_release);

    /* 7. Launch worker threads */
    if (start_threads(n) != 0) goto fail_threads;
    n->threads_started = 1;

    *out = n;
    return 0;

fail_threads:
    pthread_mutex_destroy(&n->mu);
    pthread_cond_destroy(&n->applied_cv);
    pthread_cond_destroy(&n->upload_cv);
    pthread_mutex_destroy(&n->send_mu);
    pthread_mutex_destroy(&n->cb_mu);
    pthread_cond_destroy(&n->cb_cv);
    pthread_mutex_destroy(&n->notify_exec_mu);
    pthread_mutex_destroy(&n->notify_mu);
    pthread_cond_destroy(&n->notify_cv);
    pthread_mutex_destroy(&n->flush_mu);
    pthread_cond_destroy(&n->flush_cv);
    pthread_mutex_destroy(&n->flush_exec_mu);
    pthread_mutex_destroy(&n->pin_hook_mu);
fail:
    for (size_t i = 0; i < n->n_peers; i++) {
        if (n->peers[i]) {
            free(n->peers[i]->buf);
            free(n->peers[i]);
        }
    }
    if (n->listen_fd >= 0) close(n->listen_fd);
    if (n->wake_pipe[0] >= 0) close(n->wake_pipe[0]);
    if (n->wake_pipe[1] >= 0) close(n->wake_pipe[1]);
    daemon_poller_close(&n->poller);
    if (n->tls_ctx) raft_tls_ctx_destroy(n->tls_ctx);
    if (n->raft) raft_br_node_free(n->raft);
    if (n->tier) raft_br_tier_free(n->tier);
    if (n->wal_fd >= 0) close(n->wal_fd);
    if (n->lock_fd >= 0) { flock(n->lock_fd, LOCK_UN); close(n->lock_fd); }
    if (n->take_backing_ownership && n->backing_ops && n->backing_ops->destroy && n->backing_ctx) {
        n->backing_ops->destroy(n->backing_ctx);
    }
    free(n);
    return -1;
}

void raft_node_stop(RaftNodeHandle *n) {
    if (!n) return;
    atomic_store_explicit(&n->stopping, 1, memory_order_release);

    if (n->threads_started) {
        /* Wake all worker threads */
        pthread_mutex_lock(&n->flush_mu);
        pthread_cond_broadcast(&n->flush_cv);
        pthread_mutex_unlock(&n->flush_mu);

        wake_io_thread(n);

        pthread_mutex_lock(&n->pin_hook_mu);
        n->on_pin_cb = NULL;
        n->on_retire_cb = NULL;
        n->pin_cb_ctx = NULL;
        pthread_mutex_unlock(&n->pin_hook_mu);

        pthread_mutex_lock(&n->notify_exec_mu);
        n->attached_engine = NULL;
        n->on_head_cb = NULL;
        n->on_snap_cb = NULL;
        n->notify_cb_ctx = NULL;
        pthread_mutex_lock(&n->notify_mu);
        n->has_attached = 0;
        pthread_cond_broadcast(&n->notify_cv);
        pthread_mutex_unlock(&n->notify_mu);
        pthread_mutex_unlock(&n->notify_exec_mu);

        /* Wake the uploader and any wait_applied callers before joining */
        pthread_mutex_lock(&n->mu);
        pthread_cond_broadcast(&n->applied_cv);
        pthread_cond_broadcast(&n->upload_cv);
        pthread_mutex_unlock(&n->mu);

        /* Join these first so no more callbacks are enqueued, then fail leftovers, then join cb */
        pthread_join(n->flush_thread, NULL);
        pthread_join(n->upload_thread, NULL);
        pthread_join(n->io_thread, NULL);
        pthread_join(n->notify_thread, NULL);

        pthread_mutex_lock(&n->mu);
        fail_all_pending_locked(n, DB_OBJ_ERR);
        fail_all_reads_locked(n, DB_OBJ_ERR);
        pthread_mutex_unlock(&n->mu);

        join_cb_thread(n);
    }

    /* Drain any unsent RPC buffers */
    struct QueuedRpc *q = n->send_head;
    while (q) {
        struct QueuedRpc *next = q->next;
        free(q->data);
        free(q);
        q = next;
    }

    for (size_t i = 0; i < n->n_peers; i++) {
        if (n->peers[i]) {
            free(n->peers[i]->buf);
            free(n->peers[i]);
        }
    }

    if (n->listen_fd >= 0) close(n->listen_fd);
    if (n->wake_pipe[0] >= 0) close(n->wake_pipe[0]);
    if (n->wake_pipe[1] >= 0) close(n->wake_pipe[1]);
    daemon_poller_close(&n->poller);
    if (n->tls_ctx) raft_tls_ctx_destroy(n->tls_ctx);

    if (n->raft) raft_br_node_free(n->raft);
    if (n->tier) raft_br_tier_free(n->tier);
    if (n->wal_fd >= 0) close(n->wal_fd);
    if (n->lock_fd >= 0) {
        flock(n->lock_fd, LOCK_UN);
        close(n->lock_fd);
    }
    if (n->take_backing_ownership && n->backing_ops && n->backing_ops->destroy && n->backing_ctx) {
        n->backing_ops->destroy(n->backing_ctx);
    }

    struct PendingHeadNote *hn = n->head_note_head;
    while (hn) {
        struct PendingHeadNote *next = hn->next;
        free(hn);
        hn = next;
    }

    pthread_mutex_destroy(&n->mu);
    pthread_cond_destroy(&n->applied_cv);
    pthread_cond_destroy(&n->upload_cv);
    pthread_mutex_destroy(&n->send_mu);
    pthread_mutex_destroy(&n->cb_mu);
    pthread_cond_destroy(&n->cb_cv);
    pthread_mutex_destroy(&n->notify_exec_mu);
    pthread_mutex_destroy(&n->notify_mu);
    pthread_cond_destroy(&n->notify_cv);
    pthread_mutex_destroy(&n->flush_mu);
    pthread_cond_destroy(&n->flush_cv);
    pthread_mutex_destroy(&n->flush_exec_mu);
    pthread_mutex_destroy(&n->pin_hook_mu);
    free(n);
}

void raft_node_object_store_ops(RaftNodeHandle *n,
                                const db_object_store_ops **out_ops,
                                void **out_ctx) {
    if (out_ops) *out_ops = &g_raft_node_ops;
    if (out_ctx) *out_ctx = n;
}

void raft_node_attach_engine(RaftNodeHandle *n, db_engine *eng) {
    if (!n) return;
    pthread_mutex_lock(&n->notify_exec_mu);
    n->attached_engine = eng;
    pthread_mutex_lock(&n->notify_mu);
    n->has_attached = (n->attached_engine != NULL || n->on_head_cb != NULL || n->on_snap_cb != NULL) ? 1 : 0;
    pthread_mutex_unlock(&n->notify_mu);
    pthread_mutex_unlock(&n->notify_exec_mu);
}

void raft_node_set_notify_callbacks(RaftNodeHandle *n,
                                    raft_head_notify_fn on_head,
                                    raft_snap_notify_fn on_snap,
                                    void *ctx) {
    if (!n) return;
    pthread_mutex_lock(&n->notify_exec_mu);
    n->on_head_cb = on_head;
    n->on_snap_cb = on_snap;
    n->notify_cb_ctx = ctx;
    pthread_mutex_lock(&n->notify_mu);
    n->has_attached = (n->attached_engine != NULL || n->on_head_cb != NULL || n->on_snap_cb != NULL) ? 1 : 0;
    pthread_mutex_unlock(&n->notify_mu);
    pthread_mutex_unlock(&n->notify_exec_mu);
}

void raft_node_set_pin_hooks(RaftNodeHandle *n,
                             raft_pin_create_fn on_pin,
                             raft_pin_retire_fn on_retire,
                             void *ctx) {
    if (!n) return;
    pthread_mutex_lock(&n->pin_hook_mu);
    n->on_pin_cb = on_pin;
    n->on_retire_cb = on_retire;
    n->pin_cb_ctx = ctx;
    pthread_mutex_unlock(&n->pin_hook_mu);
}

int raft_node_add_learner(RaftNodeHandle *n, uint64_t node_id,
                          const char *host, uint16_t port,
                          const char *http_url, const char *tls_pin_sha256,
                          uint32_t timeout_ms) {
    if (!n || node_id == 0) return -1;
    char raddr[300] = "";
    if (host && host[0] && port > 0) {
        format_raft_addr(host, port, raddr, sizeof(raddr));
    }
    return propose_config_sync(n, R_CFG_ADD_LEARNER, node_id, 0u,
                               raddr, http_url ? http_url : "",
                               tls_pin_sha256 ? tls_pin_sha256 : "",
                               timeout_ms) == DB_OBJ_OK ? 0 : -1;
}

int raft_node_promote_voter(RaftNodeHandle *n, uint64_t node_id,
                            const char *host, uint16_t port,
                            const char *http_url, const char *tls_pin_sha256,
                            uint32_t timeout_ms) {
    if (!n || node_id == 0) return -1;
    char raddr[300] = "";
    if (host && host[0] && port > 0) {
        format_raft_addr(host, port, raddr, sizeof(raddr));
    }
    return propose_config_sync(n, R_CFG_PROMOTE_VOTER, node_id, 1u,
                               raddr, http_url ? http_url : "",
                               tls_pin_sha256 ? tls_pin_sha256 : "",
                               timeout_ms) == DB_OBJ_OK ? 0 : -1;
}

int raft_node_demote_learner(RaftNodeHandle *n, uint64_t node_id, uint32_t timeout_ms) {
    if (!n || node_id == 0) return -1;
    return propose_config_sync(n, R_CFG_DEMOTE_LEARNER, node_id, 0u,
                               "", "", "", timeout_ms) == DB_OBJ_OK ? 0 : -1;
}

int raft_node_remove_member(RaftNodeHandle *n, uint64_t node_id, uint32_t timeout_ms) {
    if (!n || node_id == 0) return -1;
    return propose_config_sync(n, R_CFG_REMOVE_NODE, node_id, 0u,
                               "", "", "", timeout_ms) == DB_OBJ_OK ? 0 : -1;
}

size_t raft_node_get_members(RaftNodeHandle *n,
                             RaftMemberInfo *out_members,
                             size_t max_members) {
    if (!n || !out_members || max_members == 0) return 0;
    pthread_mutex_lock(&n->mu);
    uint64_t cnt = raft_br_node_member_count(n->raft);
    size_t take = (size_t)cnt < max_members ? (size_t)cnt : max_members;
    for (size_t i = 0; i < take; i++) {
        RaftMemberInfo *m = &out_members[i];
        memset(m, 0, sizeof(*m));
        m->node_id = raft_br_node_member_id(n->raft, (uint64_t)i);
        m->is_voter = raft_br_node_member_is_voter(n->raft, (uint64_t)i);
        uint64_t alen = raft_br_node_member_addr_copy(
            n->raft, (uint64_t)i, (uint8_t *)m->raft_addr, sizeof(m->raft_addr) - 1);
        if (alen >= sizeof(m->raft_addr)) alen = sizeof(m->raft_addr) - 1;
        m->raft_addr[alen] = '\0';
        uint64_t ulen = raft_br_node_member_url_copy(
            n->raft, (uint64_t)i, (uint8_t *)m->http_url, sizeof(m->http_url) - 1);
        if (ulen >= sizeof(m->http_url)) ulen = sizeof(m->http_url) - 1;
        m->http_url[ulen] = '\0';
        uint64_t plen = raft_br_node_member_pin_copy(
            n->raft, (uint64_t)i, (uint8_t *)m->tls_pin_sha256, sizeof(m->tls_pin_sha256) - 1);
        if (plen >= sizeof(m->tls_pin_sha256)) plen = sizeof(m->tls_pin_sha256) - 1;
        m->tls_pin_sha256[plen] = '\0';
    }
    pthread_mutex_unlock(&n->mu);
    return take;
}

int raft_node_wait_applied(RaftNodeHandle *n, uint64_t min_index, uint32_t timeout_ms) {
    if (!n) return -1;
    if (min_index == 0) return 0;
    uint64_t deadline = mono_ms() + (timeout_ms > 0 ? timeout_ms : 1500);
    pthread_mutex_lock(&n->mu);
    while (raft_br_node_last_applied(n->raft) < min_index) {
        if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
            atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) {
            pthread_mutex_unlock(&n->mu);
            return -1;
        }
        uint64_t now = mono_ms();
        if (now >= deadline) {
            pthread_mutex_unlock(&n->mu);
            return -1;
        }
        uint64_t rem = deadline - now;
        uint64_t step = rem < 25 ? rem : 25;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += (long)(step * 1000000ULL);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += ts.tv_nsec / 1000000000L;
            ts.tv_nsec %= 1000000000L;
        }
        pthread_cond_timedwait(&n->applied_cv, &n->mu, &ts);
    }
    pthread_mutex_unlock(&n->mu);
    return 0;
}

int raft_node_flush_s3(RaftNodeHandle *n) {
    if (!n) return -1;
    return run_one_s3_flush(n);
}

/* Replicate a clean-prefix TierState cache invalidation (`OP_NOOP` flags=1, key=prefix)
 * so cross-shard tenant rehydration (`POST /v1/dbs/{db}/sync`) clears stale clean entries
 * on leader and followers without disturbing unflushed dirty writes. */
int32_t raft_node_invalidate_prefix_c(uint64_t raft_ptr,
                                      const uint8_t *prefix, uint64_t prefix_len,
                                      uint32_t timeout_ms) {
    if (raft_ptr == 0) return -1;
    RaftNodeHandle *n = (RaftNodeHandle *)(uintptr_t)raft_ptr;
    if (atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) return -1;
    int st = propose_sync(n, R_OP_NOOP, 1u,
                          prefix, prefix_len,
                          NULL, 0, NULL, 0, NULL, 0,
                          timeout_ms > 0 ? timeout_ms : 5000);
    return (st == DB_OBJ_OK) ? 0 : -1;
}

int raft_node_read_barrier(RaftNodeHandle *n, uint32_t timeout_ms) {
    if (!n || atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) return -1;
    int st = read_index_sync(n, timeout_ms);
    return st == DB_OBJ_OK ? 0 : -1;
}

int raft_node_sync_linearizable(RaftNodeHandle *n, db_engine *eng, uint32_t timeout_ms) {
    if (!n || !eng) return -1;
    if (raft_node_read_barrier(n, timeout_ms) != 0) return -1;
    int updated = 0;
    return db_engine_sync_remote(eng, &updated) == DB_OK ? 0 : -1;
}

int raft_node_is_leader(RaftNodeHandle *n) {
    if (!n || atomic_load_explicit(&n->disk_faulted, memory_order_acquire) != 0) return 0;
    pthread_mutex_lock(&n->mu);
    int r = (raft_br_node_role(n->raft) == R_ROLE_LEADER) ? 1 : 0;
    pthread_mutex_unlock(&n->mu);
    return r;
}

int raft_node_is_healthy(RaftNodeHandle *n) {
    if (!n) return 0;
    return (atomic_load_explicit(&n->disk_faulted, memory_order_acquire) == 0 &&
            atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) ? 1 : 0;
}

uint64_t raft_node_leader_id(RaftNodeHandle *n) {
    if (!n) return 0;
    pthread_mutex_lock(&n->mu);
    uint64_t lid = raft_br_node_leader_id(n->raft);
    pthread_mutex_unlock(&n->mu);
    return lid;
}

uint64_t raft_node_term(RaftNodeHandle *n) {
    if (!n) return 0;
    pthread_mutex_lock(&n->mu);
    uint64_t t = raft_br_node_term(n->raft);
    pthread_mutex_unlock(&n->mu);
    return t;
}

uint64_t raft_node_last_applied(RaftNodeHandle *n) {
    if (!n) return 0;
    pthread_mutex_lock(&n->mu);
    uint64_t la = raft_br_node_last_applied(n->raft);
    pthread_mutex_unlock(&n->mu);
    return la;
}

void raft_node_get_stats(RaftNodeHandle *n, RaftNodeStats *out) {
    if (!n || !out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&n->mu);
    out->role              = raft_br_node_role(n->raft);
    out->term              = raft_br_node_term(n->raft);
    out->leader_id         = raft_br_node_leader_id(n->raft);
    out->commit_index      = raft_br_node_commit_index(n->raft);
    out->last_applied      = raft_br_node_last_applied(n->raft);
    out->compact_index     = raft_br_node_compact_index(n->raft);
    out->last_log_index    = raft_br_node_last_log_index(n->raft);
    out->log_len           = raft_br_node_log_len(n->raft);
    out->s3_flushed_index  = raft_br_tier_s3_flushed_index(n->tier);
    out->dirty_objects     = raft_br_tier_dirty_count(n->tier);
    out->dirty_bytes       = raft_br_tier_dirty_bytes(n->tier);
    out->object_count      = raft_br_tier_object_count(n->tier);
    out->s3_flush_ok       = n->s3_flush_ok;
    out->s3_flush_err      = n->s3_flush_err;
    out->s3_fenced_412     = n->s3_fenced_412;
    out->wal_bytes         = n->wal_bytes;
    out->member_count      = (uint32_t)raft_br_node_member_count(n->raft);
    out->voter_count       = (uint32_t)raft_br_node_voter_count(n->raft);
    out->self_is_voter     = raft_br_node_self_is_voter(n->raft) ? 1u : 0u;
    out->tls_enabled       = n->tls_ctx ? 1u : 0u;
    out->pinned_snap_count = n->pinned_snap_count;
    uint64_t plen = raft_br_node_last_pinned_snap_copy(
        n->raft, (uint8_t *)out->last_pinned_snap, sizeof(out->last_pinned_snap) - 1);
    if (plen >= sizeof(out->last_pinned_snap)) plen = sizeof(out->last_pinned_snap) - 1;
    out->last_pinned_snap[plen] = '\0';
    pthread_mutex_unlock(&n->mu);
}

void raft_node_set_partitioned(RaftNodeHandle *n, int partitioned) {
    if (!n) return;
    atomic_store_explicit(&n->partitioned, partitioned ? 1 : 0, memory_order_release);
    wake_io_thread(n);
}
