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
#include "../daemon/poller.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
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

#define R_ACT_SEND_RPC          1u
#define R_ACT_PERSIST_VOTE      2u
#define R_ACT_PERSIST_APPEND    3u
#define R_ACT_PERSIST_TRUNCATE  4u
#define R_ACT_PERSIST_COMPACT   5u
#define R_ACT_COMMIT_ADVANCED    6u
#define R_ACT_S3_SNAP_INSTALLED  7u
#define R_ACT_PERSIST_CHECKPOINT 8u
#define R_ACT_READ_INDEX_READY   9u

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
    struct sockaddr_storage addr;
    socklen_t               addr_len;
    int                     addr_valid;
    int                     fd;
    int                     connecting;
    uint32_t                ev_mask;
    uint8_t                *buf;
    size_t                  len;
    size_t                  cap;
    size_t                  off;
    uint64_t                last_try_ms;
} PeerOut;

typedef struct InboundConn {
    int        fd;
    RpcFramer *framer;
} InboundConn;

struct RaftNodeHandle {
    uint64_t self_id;
    char     data_dir[1024];
    char     vote_path[1100];
    char     cp_path[1100];
    char     wal_path[1100];
    char     lock_path[1100];
    char     prefix[512];

    int      lock_fd;
    int      wal_fd;
    uint64_t wal_bytes;
    atomic_uint_fast64_t tmp_seq;

    /* Backing upstream cold/canonical store (S3 / mem / custom) */
    const db_object_store_ops *backing_ops;
    void                      *backing_ctx;
    int                        take_backing_ownership;

    /* Config */
    uint32_t flush_interval_ms;
    uint32_t flush_dirty_ops;
    uint64_t flush_dirty_bytes;
    uint32_t propose_timeout_ms;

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

    /* Stats counters guarded by `mu` */
    uint64_t        s3_flush_ok;
    uint64_t        s3_flush_err;
    uint64_t        s3_fenced_412;

    /* Networking (owned exclusively by io_thread after start) */
    PeerOut        *peers;
    size_t          n_peers;
    char            listen_host[256];
    uint16_t        listen_port;
    int             listen_fd;
    int             wake_pipe[2];
    DaemonPoller    poller;
    InboundConn     inbounds[MAX_INBOUND_CONNS];
    size_t          n_inbounds;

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
    pthread_mutex_t flush_exec_mu; /* serializes manual + periodic S3 flushes */

    /* Lifecycle & fault injection */
    atomic_int stopping;
    atomic_int disk_faulted;
    atomic_int partitioned;
    pthread_t  io_thread;
    pthread_t  cb_thread;
    pthread_t  notify_thread;
    pthread_t  flush_thread;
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

/* =========================================================================
 * Execute Bedrock Raft Actions + Apply Committed Entries (Called under `n->mu`)
 * ========================================================================= */

static void trigger_disk_fault_locked(RaftNodeHandle *n) {
    atomic_store_explicit(&n->disk_faulted, 1, memory_order_release);
    atomic_store_explicit(&n->stopping, 1, memory_order_release);
    fail_all_pending_locked(n, DB_OBJ_ERR);
    fail_all_reads_locked(n, DB_OBJ_ERR);
    pthread_cond_broadcast(&n->applied_cv);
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
            } else if (kind == R_ACT_PERSIST_COMPACT) {
                /* Strict crash-safe order: `checkpoint.meta` and `vote.meta` were already fsynced
                 * by the preceding actions! Now atomically rewrite `raft.wal` keeping only > compact_index. */
                BytesBox *rem = raft_br_node_encode_remaining_wal(n->raft);
                uint64_t rlen = raft_br_bytes_len(rem);
                uint8_t *rbuf = rlen > 0 ? (uint8_t *)malloc((size_t)rlen) : NULL;
                if (rlen > 0 && !rbuf) {
                    raft_br_bytes_free(rem);
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
                if (rbuf && rlen > 0) {
                    raft_br_bytes_copy(rem, rbuf, rlen);
                }
                raft_br_bytes_free(rem);
                int wrc = atomic_write_file(n->data_dir, n->wal_path,
                                            rbuf ? rbuf : g_empty_byte, (size_t)rlen, &n->tmp_seq);
                free(rbuf);
                if (wrc != 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
                if (n->wal_fd >= 0) close(n->wal_fd);
                n->wal_fd = open(n->wal_path, O_WRONLY | O_CREAT | O_APPEND, 0600);
                if (n->wal_fd < 0) {
                    free(pbuf);
                    disk_failed = 1;
                    break;
                }
                n->wal_bytes = rlen;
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

        if (raft_br_node_role(n->raft) != R_ROLE_LEADER) {
            if (n->pending_head != NULL) fail_all_pending_locked(n, DB_OBJ_ERR);
            if (n->read_head != NULL) fail_all_reads_locked(n, DB_OBJ_ERR);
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
        } else {
            resolve_ready_reads_locked(n);
            if (nacts == 0) break;
        }
    }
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

    uint64_t idx = (op == R_OP_NOOP)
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

/* =========================================================================
 * 4-Phase S3 Cadence Flusher (Strict Order + HTTP 412 Fencing + Compaction)
 * ========================================================================= */

static int run_one_s3_flush(RaftNodeHandle *n) {
    if (!n->backing_ops || !n->backing_ctx) return -1;

    pthread_mutex_lock(&n->flush_exec_mu);

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        pthread_mutex_unlock(&n->flush_exec_mu);
        return -1;
    }
    FlushPlan *plan = raft_br_tier_build_flush_plan(n->tier);
    pthread_mutex_unlock(&n->mu);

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
        uint64_t dlen    = raft_br_flush_item_data_len(plan, i);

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

        if (dlen > 0) raft_br_flush_item_copy_data(plan, i, data, dlen);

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
         * evict clean immutable segments, and compact raft.wal <= target_idx!
         * Built strictly from `plan` (as of `target_idx`), never post-flush live TierState. */
        BytesBox *cp_box = raft_br_tier_encode_checkpoint(plan, cpb);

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
    TierLookup *lu = raft_br_tier_lookup(n->tier, (const uint8_t *)key, klen);
    uint8_t lkind = raft_br_lookup_kind(lu);
    pthread_mutex_unlock(&n->mu);

    if (lkind == R_LOOKUP_HIT) {
        uint64_t total = raft_br_lookup_data_len(lu);
        uint64_t take = 0;
        uint8_t *buf = NULL;
        if (offset < total && length > 0) {
            uint64_t avail = total - offset;
            take = avail < length ? avail : length;
            buf = (uint8_t *)malloc((size_t)take);
            if (!buf) {
                raft_br_lookup_free(lu);
                cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                return DB_OBJ_OK;
            }
            take = raft_br_lookup_copy_range(lu, offset, take, buf, take);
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

    pthread_mutex_lock(&n->mu);
    if (atomic_load_explicit(&n->stopping, memory_order_acquire) != 0 ||
        raft_br_node_role(n->raft) != R_ROLE_LEADER) {
        pthread_mutex_unlock(&n->mu);
        free(prop);
        enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
        return DB_OBJ_OK;
    }

    uint64_t now = mono_ms();
    prop->req_id = ++n->next_req_id;
    prop->term = raft_br_node_term(n->raft);
    prop->deadline_ms = now + n->propose_timeout_ms;

    uint64_t idx = raft_br_node_propose(
        n->raft, op, flags, prop->req_id,
        safe_ptr((const uint8_t *)key, klen), klen,
        safe_ptr((const uint8_t *)exp_etag, elen), elen,
        safe_ptr((const uint8_t *)base_s3_etag, base_s3_elen), base_s3_elen,
        safe_ptr(data, dlen), dlen,
        now);
    if (idx == 0) {
        pthread_mutex_unlock(&n->mu);
        free(prop);
        enqueue_done_cb(n, cb, cb_ctx, DB_OBJ_ERR, NULL, 0);
        return DB_OBJ_OK;
    }
    prop->index = idx;

    if (n->pending_tail) n->pending_tail->next = prop;
    else n->pending_head = prop;
    n->pending_tail = prop;

    execute_actions_and_apply_locked(n);
    pthread_mutex_unlock(&n->mu);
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

static void peer_close_out(RaftNodeHandle *n, PeerOut *p) {
    if (p->fd >= 0) {
        daemon_poller_del(&n->poller, p->fd);
        close(p->fd);
        p->fd = -1;
        p->connecting = 0;
        p->ev_mask = 0;
    }
    p->len = 0;
    p->off = 0;
}

static void peer_try_connect(RaftNodeHandle *n, PeerOut *p, uint64_t now) {
    if (p->fd >= 0) return;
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
}

static void peer_flush_out(RaftNodeHandle *n, PeerOut *p) {
    if (p->fd < 0 || p->connecting) return;
    while (p->off < p->len) {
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
    if (p->off == p->len) {
        p->off = 0;
        p->len = 0;
        if (p->ev_mask != 0) {
            daemon_poller_update(&n->poller, p->fd, p->ev_mask, 0, p);
            p->ev_mask = 0;
        }
    } else if ((p->ev_mask & DAEMON_EV_WRITE) == 0) {
        uint32_t nm = p->ev_mask | DAEMON_EV_WRITE;
        daemon_poller_update(&n->poller, p->fd, p->ev_mask, nm, p);
        p->ev_mask = nm;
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

static void drain_queued_sends(RaftNodeHandle *n, uint64_t now) {
    pthread_mutex_lock(&n->send_mu);
    struct QueuedRpc *q = n->send_head;
    n->send_head = NULL;
    n->send_tail = NULL;
    pthread_mutex_unlock(&n->send_mu);

    while (q) {
        struct QueuedRpc *next = q->next;
        for (size_t i = 0; i < n->n_peers; i++) {
            if (n->peers[i].node_id == q->target_id) {
                peer_queue_bytes(n, &n->peers[i], q->data, q->len, now);
                break;
            }
        }
        free(q->data);
        free(q);
        q = next;
    }
}

static void close_inbound_at(RaftNodeHandle *n, size_t idx) {
    if (idx >= n->n_inbounds) return;
    daemon_poller_del(&n->poller, n->inbounds[idx].fd);
    close(n->inbounds[idx].fd);
    if (n->inbounds[idx].framer) raft_br_framer_free(n->inbounds[idx].framer);
    n->inbounds[idx] = n->inbounds[n->n_inbounds - 1];
    n->n_inbounds--;
}

static void handle_inbound_read(RaftNodeHandle *n, int fd, uint64_t now) {
    size_t idx = n->n_inbounds;
    for (size_t i = 0; i < n->n_inbounds; i++) {
        if (n->inbounds[i].fd == fd) { idx = i; break; }
    }
    if (idx >= n->n_inbounds) return;

    uint8_t rbuf[16384];
    for (;;) {
        ssize_t r = recv(fd, rbuf, sizeof(rbuf), 0);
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
                (void)raft_br_node_step_rpc(n->raft, mtype, safe_ptr(pbuf, plen), plen, now);
                execute_actions_and_apply_locked(n);
                pthread_mutex_unlock(&n->mu);
                free(pbuf);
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

    while (atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
        uint64_t now = mono_ms();
        drain_queued_sends(n, now);

        int nev = daemon_poller_wait(&n->poller, evs, 64, 15);
        now = mono_ms();

        for (int i = 0; i < nev; i++) {
            int fd = evs[i].fd;
            if (fd == n->wake_pipe[0]) {
                uint8_t drain[64];
                while (read(n->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            } else if (fd == n->listen_fd) {
                for (;;) {
                    int cfd = accept(n->listen_fd, NULL, NULL);
                    if (cfd < 0) break;
                    if (n->n_inbounds >= MAX_INBOUND_CONNS) {
                        close(cfd);
                        continue;
                    }
                    set_nonblock_nodelay(cfd);
                    InboundConn *ic = &n->inbounds[n->n_inbounds++];
                    ic->fd = cfd;
                    ic->framer = raft_br_framer_new();
                    daemon_poller_set(&n->poller, cfd, DAEMON_EV_READ, NULL);
                }
            } else if (evs[i].udata != NULL) {
                PeerOut *p = (PeerOut *)evs[i].udata;
                if (evs[i].events & (DAEMON_EV_ERR | DAEMON_EV_EOF)) {
                    peer_close_out(n, p);
                } else if (evs[i].events & DAEMON_EV_WRITE) {
                    int soerr = 0;
                    socklen_t slen = sizeof(soerr);
                    if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
                        peer_close_out(n, p);
                    } else {
                        p->connecting = 0;
                        peer_flush_out(n, p);
                    }
                }
            } else {
                handle_inbound_read(n, fd, now);
            }
        }

        if (now >= last_tick + 10) {
            last_tick = now;
            pthread_mutex_lock(&n->mu);
            raft_br_node_tick(n->raft, now);
            fail_timed_out_pending_locked(n, now);
            fail_timed_out_reads_locked(n, now);
            execute_actions_and_apply_locked(n);
            pthread_mutex_unlock(&n->mu);
        }
        drain_queued_sends(n, mono_ms());
    }

    /* Cleanup sockets owned by io_thread */
    while (n->n_inbounds > 0) close_inbound_at(n, n->n_inbounds - 1);
    for (size_t i = 0; i < n->n_peers; i++) {
        peer_close_out(n, &n->peers[i]);
    }
    return NULL;
}

static void *cb_thread_main(void *arg) {
    RaftNodeHandle *n = (RaftNodeHandle *)arg;
    for (;;) {
        pthread_mutex_lock(&n->cb_mu);
        while (!n->cb_head && atomic_load_explicit(&n->stopping, memory_order_acquire) == 0) {
            pthread_cond_wait(&n->cb_cv, &n->cb_mu);
        }
        DoneCallback *list = n->cb_head;
        n->cb_head = NULL;
        n->cb_tail = NULL;
        int stop = atomic_load_explicit(&n->stopping, memory_order_acquire);
        pthread_mutex_unlock(&n->cb_mu);

        while (list) {
            DoneCallback *next = list->next;
            list->cb(list->cb_ctx, list->status, NULL, 0,
                     list->etag_len > 0 ? list->etag : NULL, list->etag_len);
            free(list);
            list = next;
        }
        if (stop) break;
    }
    return NULL;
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
        if (!n->flush_requested) {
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
        n->flush_requested = 0;
        pthread_mutex_unlock(&n->flush_mu);

        if (stop) break;
        if (n->flush_interval_ms > 0 && raft_node_is_leader(n)) {
            (void)run_one_s3_flush(n);
        }
    }
    return NULL;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

int raft_node_start(const RaftNodeConfig *cfg, RaftNodeHandle **out) {
    if (!cfg || !out || !cfg->data_dir || cfg->n_peers == 0 || !cfg->peers) return -1;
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
    atomic_init(&n->tmp_seq, 1);

    snprintf(n->data_dir, sizeof(n->data_dir), "%s", cfg->data_dir);
    snprintf(n->vote_path, sizeof(n->vote_path), "%s/vote.meta", cfg->data_dir);
    snprintf(n->cp_path, sizeof(n->cp_path), "%s/checkpoint.meta", cfg->data_dir);
    snprintf(n->wal_path, sizeof(n->wal_path), "%s/raft.wal", cfg->data_dir);
    snprintf(n->lock_path, sizeof(n->lock_path), "%s/raft.lock", cfg->data_dir);
    if (cfg->prefix) snprintf(n->prefix, sizeof(n->prefix), "%s", cfg->prefix);

    /* 1. Acquire exclusive OS flock on `<data_dir>/raft.lock` */
    n->lock_fd = open(n->lock_path, O_RDWR | O_CREAT, 0600);
    if (n->lock_fd < 0 || flock(n->lock_fd, LOCK_EX | LOCK_NB) != 0) {
        goto fail;
    }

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

    n->flush_interval_ms = cfg->flush_interval_ms;
    n->flush_dirty_ops = cfg->flush_dirty_ops > 0 ? cfg->flush_dirty_ops : 64;
    n->flush_dirty_bytes = cfg->flush_dirty_bytes > 0 ? cfg->flush_dirty_bytes : (4ULL * 1024ULL * 1024ULL);
    n->propose_timeout_ms = cfg->propose_timeout_ms > 0 ? cfg->propose_timeout_ms : 5000;

    /* 3. Build peer list & find self listen address */
    n->n_peers = cfg->n_peers;
    n->peers = (PeerOut *)calloc(cfg->n_peers, sizeof(PeerOut));
    uint64_t *peer_ids = (uint64_t *)malloc(cfg->n_peers * sizeof(uint64_t));
    if (!n->peers || !peer_ids) {
        free(peer_ids);
        goto fail;
    }
    int found_self = 0;
    for (size_t i = 0; i < cfg->n_peers; i++) {
        n->peers[i].node_id = cfg->peers[i].node_id;
        snprintf(n->peers[i].host, sizeof(n->peers[i].host), "%s",
                 cfg->peers[i].host ? cfg->peers[i].host : "127.0.0.1");
        n->peers[i].port = cfg->peers[i].port;
        n->peers[i].fd = -1;
        if (n->peers[i].port > 0 && cfg->peers[i].node_id != cfg->self_id) {
            if (resolve_host_port(n->peers[i].host, n->peers[i].port,
                                  &n->peers[i].addr, &n->peers[i].addr_len) == 0) {
                n->peers[i].addr_valid = 1;
            }
        }
        peer_ids[i] = cfg->peers[i].node_id;
        if (cfg->peers[i].node_id == cfg->self_id) {
            snprintf(n->listen_host, sizeof(n->listen_host), "%s", n->peers[i].host);
            n->listen_port = n->peers[i].port;
            found_self = 1;
        }
    }
    if (!found_self) {
        free(peer_ids);
        goto fail;
    }

    /* 4. Construct Bedrock RaftNode + TierState */
    uint64_t now = mono_ms();
    uint64_t seed = cfg->rng_seed ? cfg->rng_seed : (now ^ (cfg->self_id * 0x9e3779b97f4a7c15ULL));
    n->raft = raft_br_node_new(
        cfg->self_id, peer_ids, (uint64_t)cfg->n_peers,
        cfg->heartbeat_ms > 0 ? cfg->heartbeat_ms : 40,
        cfg->election_min_ms > 0 ? cfg->election_min_ms : 150,
        cfg->election_max_ms > 0 ? cfg->election_max_ms : 300,
        seed, now);
    free(peer_ids);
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
    daemon_poller_set(&n->poller, n->wake_pipe[0], DAEMON_EV_READ, NULL);

    if (n->listen_port > 0) {
        n->listen_fd = bind_listen_socket(n->listen_host, n->listen_port);
        if (n->listen_fd < 0) goto fail;
        daemon_poller_set(&n->poller, n->listen_fd, DAEMON_EV_READ, NULL);
    }

    pthread_mutex_init(&n->mu, NULL);
    pthread_cond_init(&n->applied_cv, NULL);
    pthread_mutex_init(&n->send_mu, NULL);
    pthread_mutex_init(&n->cb_mu, NULL);
    pthread_cond_init(&n->cb_cv, NULL);
    pthread_mutex_init(&n->notify_exec_mu, NULL);
    pthread_mutex_init(&n->notify_mu, NULL);
    pthread_cond_init(&n->notify_cv, NULL);
    pthread_mutex_init(&n->flush_mu, NULL);
    pthread_cond_init(&n->flush_cv, NULL);
    pthread_mutex_init(&n->flush_exec_mu, NULL);

    /* 7. Launch worker threads */
    if (pthread_create(&n->cb_thread, NULL, cb_thread_main, n) != 0) goto fail_threads;
    if (pthread_create(&n->notify_thread, NULL, notify_thread_main, n) != 0) {
        atomic_store(&n->stopping, 1);
        pthread_cond_broadcast(&n->cb_cv);
        pthread_join(n->cb_thread, NULL);
        goto fail_threads;
    }
    if (pthread_create(&n->io_thread, NULL, io_thread_main, n) != 0) {
        atomic_store(&n->stopping, 1);
        pthread_cond_broadcast(&n->cb_cv);
        pthread_cond_broadcast(&n->notify_cv);
        pthread_join(n->cb_thread, NULL);
        pthread_join(n->notify_thread, NULL);
        goto fail_threads;
    }
    if (pthread_create(&n->flush_thread, NULL, flush_thread_main, n) != 0) {
        atomic_store(&n->stopping, 1);
        wake_io_thread(n);
        pthread_cond_broadcast(&n->cb_cv);
        pthread_cond_broadcast(&n->notify_cv);
        pthread_join(n->io_thread, NULL);
        pthread_join(n->cb_thread, NULL);
        pthread_join(n->notify_thread, NULL);
        goto fail_threads;
    }
    n->threads_started = 1;

    *out = n;
    return 0;

fail_threads:
    pthread_mutex_destroy(&n->mu);
    pthread_cond_destroy(&n->applied_cv);
    pthread_mutex_destroy(&n->send_mu);
    pthread_mutex_destroy(&n->cb_mu);
    pthread_cond_destroy(&n->cb_cv);
    pthread_mutex_destroy(&n->notify_exec_mu);
    pthread_mutex_destroy(&n->notify_mu);
    pthread_cond_destroy(&n->notify_cv);
    pthread_mutex_destroy(&n->flush_mu);
    pthread_cond_destroy(&n->flush_cv);
    pthread_mutex_destroy(&n->flush_exec_mu);
fail:
    if (n->listen_fd >= 0) close(n->listen_fd);
    if (n->wake_pipe[0] >= 0) close(n->wake_pipe[0]);
    if (n->wake_pipe[1] >= 0) close(n->wake_pipe[1]);
    daemon_poller_close(&n->poller);
    if (n->raft) raft_br_node_free(n->raft);
    if (n->tier) raft_br_tier_free(n->tier);
    if (n->wal_fd >= 0) close(n->wal_fd);
    if (n->lock_fd >= 0) { flock(n->lock_fd, LOCK_UN); close(n->lock_fd); }
    if (n->take_backing_ownership && n->backing_ops && n->backing_ops->destroy && n->backing_ctx) {
        n->backing_ops->destroy(n->backing_ctx);
    }
    free(n->peers);
    free(n);
    return -1;
}

void raft_node_stop(RaftNodeHandle *n) {
    if (!n) return;
    atomic_store_explicit(&n->stopping, 1, memory_order_release);

    if (n->threads_started) {
        /* Wake all 4 threads */
        pthread_mutex_lock(&n->flush_mu);
        pthread_cond_broadcast(&n->flush_cv);
        pthread_mutex_unlock(&n->flush_mu);

        wake_io_thread(n);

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

        /* Wake any wait_applied callers before joining */
        pthread_mutex_lock(&n->mu);
        pthread_cond_broadcast(&n->applied_cv);
        pthread_mutex_unlock(&n->mu);

        /* Join flush & io first so no more callbacks are enqueued, then fail leftovers, then join cb */
        pthread_join(n->flush_thread, NULL);
        pthread_join(n->io_thread, NULL);
        pthread_join(n->notify_thread, NULL);

        pthread_mutex_lock(&n->mu);
        fail_all_pending_locked(n, DB_OBJ_ERR);
        fail_all_reads_locked(n, DB_OBJ_ERR);
        pthread_mutex_unlock(&n->mu);

        pthread_mutex_lock(&n->cb_mu);
        pthread_cond_broadcast(&n->cb_cv);
        pthread_mutex_unlock(&n->cb_mu);
        pthread_join(n->cb_thread, NULL);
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
        free(n->peers[i].buf);
    }
    free(n->peers);

    if (n->listen_fd >= 0) close(n->listen_fd);
    if (n->wake_pipe[0] >= 0) close(n->wake_pipe[0]);
    if (n->wake_pipe[1] >= 0) close(n->wake_pipe[1]);
    daemon_poller_close(&n->poller);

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
    pthread_mutex_destroy(&n->send_mu);
    pthread_mutex_destroy(&n->cb_mu);
    pthread_cond_destroy(&n->cb_cv);
    pthread_mutex_destroy(&n->notify_exec_mu);
    pthread_mutex_destroy(&n->notify_mu);
    pthread_cond_destroy(&n->notify_cv);
    pthread_mutex_destroy(&n->flush_mu);
    pthread_cond_destroy(&n->flush_cv);
    pthread_mutex_destroy(&n->flush_exec_mu);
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
    out->role             = raft_br_node_role(n->raft);
    out->term             = raft_br_node_term(n->raft);
    out->leader_id        = raft_br_node_leader_id(n->raft);
    out->commit_index     = raft_br_node_commit_index(n->raft);
    out->last_applied     = raft_br_node_last_applied(n->raft);
    out->compact_index    = raft_br_node_compact_index(n->raft);
    out->last_log_index   = raft_br_node_last_log_index(n->raft);
    out->log_len          = raft_br_node_log_len(n->raft);
    out->s3_flushed_index = raft_br_tier_s3_flushed_index(n->tier);
    out->dirty_objects    = raft_br_tier_dirty_count(n->tier);
    out->dirty_bytes      = raft_br_tier_dirty_bytes(n->tier);
    out->object_count     = raft_br_tier_object_count(n->tier);
    out->s3_flush_ok      = n->s3_flush_ok;
    out->s3_flush_err     = n->s3_flush_err;
    out->s3_fenced_412    = n->s3_fenced_412;
    out->wal_bytes        = n->wal_bytes;
    pthread_mutex_unlock(&n->mu);
}

void raft_node_set_partitioned(RaftNodeHandle *n, int partitioned) {
    if (!n) return;
    atomic_store_explicit(&n->partitioned, partitioned ? 1 : 0, memory_order_release);
    wake_io_thread(n);
}
