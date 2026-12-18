/*
 * daemon/core.c — Protocol-Agnostic Session, Engine Registry, Async Worker Pool,
 *                 MVCC Guardrails & Branching/Admin Core for `sqlite-mvccd`.
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "core.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Time & Random Helpers
 * ========================================================================= */

uint64_t daemon_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void fill_random_bytes(uint8_t *dst, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd >= 0) {
        while (got < n) {
            ssize_t r = read(fd, dst + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
    }
    /* Fallback mixer if /dev/urandom was unavailable */
    if (got < n) {
        uint64_t s = daemon_now_ms() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)(uintptr_t)dst;
        for (size_t i = got; i < n; i++) {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            dst[i] = (uint8_t)((s * 2685821657736338717ULL) >> 56);
        }
    }
}

static bool is_object_uri_cstr(const char *s) {
    return s && (strncmp(s, "s3://", 5) == 0 || strncmp(s, "mem://", 6) == 0);
}

static void extract_s3_uri_prefix(const char *uri, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!uri) return;
    const char *rest = NULL;
    if (strncmp(uri, "s3://", 5) == 0) rest = uri + 5;
    else if (strncmp(uri, "mem://", 6) == 0) rest = uri + 6;
    else return;
    const char *q = strchr(rest, '?');
    const char *end = q ? q : (rest + strlen(rest));
    const char *slash = memchr(rest, '/', (size_t)(end - rest));
    if (!slash) return;
    const char *ps = slash + 1;
    while (ps < end && *ps == '/') ps++;
    const char *pe = end;
    while (pe > ps && pe[-1] == '/') pe--;
    size_t len = (size_t)(pe - ps);
    if (len >= cap) len = cap - 1;
    if (len > 0) memcpy(out, ps, len);
    out[len] = '\0';
}

/* =========================================================================
 * Raft Cluster Topology Helpers & Multi-DB Notification Callbacks
 * ========================================================================= */

const char *daemon_raft_role_str(const DaemonCore *core) {
    if (!core || !core->raft) return "standalone";
    RaftNodeStats st;
    memset(&st, 0, sizeof(st));
    raft_node_get_stats(core->raft, &st);
    switch (st.role) {
        case 2:  return "leader";
        case 1:  return "candidate";
        default: return "follower";
    }
}

bool daemon_raft_peer_url(const DaemonCore *core, uint64_t node_id,
                          char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!core || node_id == 0 || !out || cap == 0) return false;
    if (core->raft) {
        RaftMemberInfo mems[DAEMON_MAX_RAFT_PEERS];
        size_t n = raft_node_get_members(core->raft, mems, DAEMON_MAX_RAFT_PEERS);
        for (size_t i = 0; i < n; i++) {
            if (mems[i].node_id == node_id) {
                if (mems[i].http_url[0] != '\0') {
                    snprintf(out, cap, "%s", mems[i].http_url);
                    return true;
                }
                break;
            }
        }
    }
    for (size_t i = 0; i < core->cfg.raft_peer_count; i++) {
        if (core->cfg.raft_peers[i].node_id == node_id) {
            if (core->cfg.raft_peers[i].http_url[0] == '\0') return false;
            snprintf(out, cap, "%s", core->cfg.raft_peers[i].http_url);
            return true;
        }
    }
    return false;
}

bool daemon_raft_leader_url(const DaemonCore *core, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!core || !core->raft) return false;
    uint64_t lid = raft_node_leader_id(core->raft);
    if (lid == 0) return false;
    return daemon_raft_peer_url(core, lid, out, cap);
}

bool daemon_raft_self_url(const DaemonCore *core, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!core) return false;
    if (core->cfg.raft_enabled &&
        daemon_raft_peer_url(core, core->cfg.raft_id, out, cap)) {
        return true;
    }
    if (core->cfg.base_url[0] != '\0') {
        snprintf(out, cap, "%s", core->cfg.base_url);
        return true;
    }
    return false;
}

void daemon_format_not_leader_json(const DaemonCore *core, DaemonBuf *out,
                                   const char *message) {
    char lurl[256] = {0};
    bool has_lurl = daemon_raft_leader_url(core, lurl, sizeof(lurl));
    uint64_t lid = (core && core->raft) ? raft_node_leader_id(core->raft) : 0;
    daemon_buf_append_str(out, "{\"error\":{\"code\":\"NOT_LEADER\",\"message\":");
    daemon_buf_append_json_cstr(out, message ? message : "node is not the Raft leader");
    if (lid != 0) {
        daemon_buf_append_str(out, ",\"leader_id\":");
        daemon_buf_append_u64(out, lid);
    }
    if (has_lurl) {
        daemon_buf_append_str(out, ",\"leader_url\":");
        daemon_buf_append_json_cstr(out, lurl);
    }
    daemon_buf_append_str(out, "}}");
}

static void daemon_on_raft_head(void *ctx, const char *key,
                                const uint8_t *head_bytes, uint64_t head_len,
                                const char *etag, uint64_t etag_len) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !key || !head_bytes || head_len == 0) return;

    EngineEntry *matches[32];
    size_t n = 0;
    pthread_mutex_lock(&core->reg_mu);
    for (EngineEntry *e = core->engines_head; e && n < 32; e = e->next) {
        if (!e->closing && e->is_raft && e->raft_head_key[0] != '\0' &&
            strcmp(e->raft_head_key, key) == 0) {
            e->refcount++;
            matches[n++] = e;
        }
    }
    pthread_mutex_unlock(&core->reg_mu);

    for (size_t i = 0; i < n; i++) {
        int upd = 0;
        (void)db_engine_apply_remote_head(matches[i]->engine,
                                          head_bytes, (size_t)head_len,
                                          etag, (size_t)etag_len, &upd);
        daemon_registry_release(core, matches[i]);
    }
}

static void daemon_on_raft_snap(void *ctx) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core) return;

    EngineEntry *refs[64];
    size_t n = 0;
    pthread_mutex_lock(&core->reg_mu);
    for (EngineEntry *e = core->engines_head; e && n < 64; e = e->next) {
        if (!e->closing && e->is_raft && !e->is_readonly) {
            e->refcount++;
            refs[n++] = e;
        }
    }
    pthread_mutex_unlock(&core->reg_mu);

    for (size_t i = 0; i < n; i++) {
        int upd = 0;
        (void)db_engine_sync_remote(refs[i]->engine, &upd);
        daemon_registry_release(core, refs[i]);
    }
}

typedef struct DaemonPinItem {
    char     name[128];
    uint64_t term;
    uint64_t idx;
    uint64_t created_ms;
} DaemonPinItem;

typedef struct DaemonPinCol {
    DaemonPinItem *items;
    size_t         count;
    size_t         cap;
    const char    *check_name;
    int            found_name;
} DaemonPinCol;

static int daemon_pin_list_cb(void *user_data, const db_snapshot_info *info) {
    DaemonPinCol *c = (DaemonPinCol *)user_data;
    if (!c || !info || !info->name) return 0;
    if (c->check_name && strcmp(info->name, c->check_name) == 0) {
        c->found_name = 1;
    }
    if (strncmp(info->name, "raft-ckpt-", 10) != 0) return 0;
    unsigned long long term = 0, idx = 0;
    if (sscanf(info->name + 10, "%llu-%llu", &term, &idx) != 2) return 0;
    if (c->count == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 16;
        DaemonPinItem *ni = (DaemonPinItem *)realloc(c->items, ncap * sizeof(*ni));
        if (!ni) return 1;
        c->items = ni;
        c->cap = ncap;
    }
    DaemonPinItem *it = &c->items[c->count++];
    snprintf(it->name, sizeof(it->name), "%s", info->name);
    it->term = (uint64_t)term;
    it->idx = (uint64_t)idx;
    it->created_ms = info->created_at_ms;
    return 0;
}

static int daemon_pin_item_cmp(const void *a, const void *b) {
    const DaemonPinItem *pa = (const DaemonPinItem *)a;
    const DaemonPinItem *pb = (const DaemonPinItem *)b;
    if (pa->term != pb->term) return pa->term < pb->term ? -1 : 1;
    if (pa->idx != pb->idx) return pa->idx < pb->idx ? -1 : 1;
    if (pa->created_ms != pb->created_ms) return pa->created_ms < pb->created_ms ? -1 : 1;
    return strcmp(pa->name, pb->name);
}

static int daemon_on_raft_pin(void *ctx, const char *snap_name) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !snap_name || !snap_name[0]) return -1;
    if (atomic_load_explicit(&core->shutting_down, memory_order_acquire) != 0) return -1;

    EngineEntry *refs[64];
    size_t n = 0;
    pthread_mutex_lock(&core->reg_mu);
    for (EngineEntry *e = core->engines_head; e && n < 64; e = e->next) {
        if (!e->closing && e->is_raft && !e->is_readonly &&
            e->ref_kind == DB_REF_BRANCH && strcmp(e->ref_name, "main") == 0) {
            e->refcount++;
            refs[n++] = e;
        }
    }
    pthread_mutex_unlock(&core->reg_mu);

    int pinned_any = 0;
    for (size_t i = 0; i < n; i++) {
        DaemonPinCol col;
        memset(&col, 0, sizeof(col));
        col.check_name = snap_name;
        (void)db_engine_snapshot_list(refs[i]->engine, daemon_pin_list_cb, &col);
        if (col.found_name ||
            db_engine_snapshot_create(refs[i]->engine, snap_name, NULL) == DB_OK) {
            pinned_any = 1;
        }
        free(col.items);
        daemon_registry_release(core, refs[i]);
    }
    return pinned_any ? 0 : -1;
}

static int daemon_on_raft_retire(void *ctx, uint32_t retain_count, int64_t grace_ms) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || retain_count == 0) return -1;
    if (atomic_load_explicit(&core->shutting_down, memory_order_acquire) != 0) return -1;

    EngineEntry *refs[64];
    size_t n = 0;
    pthread_mutex_lock(&core->reg_mu);
    for (EngineEntry *e = core->engines_head; e && n < 64; e = e->next) {
        if (!e->closing && e->is_raft && !e->is_readonly &&
            e->ref_kind == DB_REF_BRANCH && strcmp(e->ref_name, "main") == 0) {
            e->refcount++;
            refs[n++] = e;
        }
    }
    pthread_mutex_unlock(&core->reg_mu);

    int max_live = 0;
    for (size_t i = 0; i < n; i++) {
        DaemonPinCol col;
        memset(&col, 0, sizeof(col));
        (void)db_engine_snapshot_list(refs[i]->engine, daemon_pin_list_cb, &col);
        if (col.count > 1) {
            qsort(col.items, col.count, sizeof(DaemonPinItem), daemon_pin_item_cmp);
        }
        size_t deleted = 0;
        if (col.count > retain_count) {
            size_t to_del = col.count - retain_count;
            for (size_t j = 0; j < to_del; j++) {
                if (db_engine_snapshot_delete(refs[i]->engine, col.items[j].name) == DB_OK) {
                    deleted++;
                }
            }
        }
        if (deleted > 0) {
            db_sweep_stats st;
            memset(&st, 0, sizeof(st));
            (void)db_engine_sweep_objects(refs[i]->engine, grace_ms, &st);
        }
        int live = (int)(col.count >= deleted ? (col.count - deleted) : 0);
        if (live > max_live) max_live = live;
        free(col.items);
        daemon_registry_release(core, refs[i]);
    }
    return max_live;
}

static void sync_raft_engine_if_needed(DaemonCore *core, EngineEntry *entry, bool force) {
    if (!core || !core->raft || !entry || !entry->is_raft || entry->is_readonly) return;
    uint64_t cur_applied = raft_node_last_applied(core->raft);
    uint64_t cur_term    = raft_node_term(core->raft);
    uint64_t prev_idx    = atomic_load_explicit(&entry->last_synced_raft_index, memory_order_acquire);
    uint64_t prev_term   = atomic_load_explicit(&entry->last_synced_term, memory_order_acquire);
    if (force || prev_idx < cur_applied || prev_term != cur_term) {
        int upd = 0;
        if (db_engine_sync_remote(entry->engine, &upd) == DB_OK) {
            atomic_store_explicit(&entry->last_synced_raft_index, cur_applied, memory_order_release);
            atomic_store_explicit(&entry->last_synced_term, cur_term, memory_order_release);
        }
    }
}

/* =========================================================================
 * Growable Byte Buffer (`DaemonBuf`)
 * ========================================================================= */

void daemon_buf_init(DaemonBuf *b, size_t initial_cap, size_t limit) {
    memset(b, 0, sizeof(*b));
    b->limit = limit;
    if (initial_cap > 0) {
        b->data = (char *)malloc(initial_cap);
        if (b->data) {
            b->cap = initial_cap;
            b->data[0] = '\0';
        }
    }
}

void daemon_buf_free(DaemonBuf *b) {
    if (!b) return;
    free(b->data);
    memset(b, 0, sizeof(*b));
}

static bool daemon_buf_reserve(DaemonBuf *b, size_t extra) {
    if (b->overflow) return false;
    if (extra > SIZE_MAX - b->len - 1) {
        b->overflow = true;
        return false;
    }
    size_t need = b->len + extra + 1;
    if (b->limit > 0 && b->len + extra > b->limit) {
        b->overflow = true;
        return false;
    }
    if (need <= b->cap) return true;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *p = (char *)realloc(b->data, ncap);
    if (!p) {
        b->overflow = true;
        return false;
    }
    b->data = p;
    b->cap = ncap;
    return true;
}

bool daemon_buf_append(DaemonBuf *b, const void *src, size_t n) {
    if (n == 0) return !b->overflow;
    if (!daemon_buf_reserve(b, n)) return false;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

bool daemon_buf_append_str(DaemonBuf *b, const char *s) {
    if (!s) return !b->overflow;
    return daemon_buf_append(b, s, strlen(s));
}

bool daemon_buf_append_char(DaemonBuf *b, char c) {
    return daemon_buf_append(b, &c, 1);
}

bool daemon_buf_append_i64(DaemonBuf *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
    if (n < 0) return false;
    return daemon_buf_append(b, tmp, (size_t)n);
}

bool daemon_buf_append_u64(DaemonBuf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
    if (n < 0) return false;
    return daemon_buf_append(b, tmp, (size_t)n);
}

bool daemon_buf_append_json_str(DaemonBuf *b, const char *s, size_t n) {
    uint8_t stack_buf[512];
    const uint8_t *src = (const uint8_t *)(s ? s : "");
    int64_t needed = daemon_json_quote(src, (uint64_t)n, stack_buf, sizeof(stack_buf));
    if (needed < 0) return false;
    if ((uint64_t)needed < sizeof(stack_buf)) {
        return daemon_buf_append(b, stack_buf, (size_t)needed);
    }
    size_t heap_cap = (size_t)needed + 1;
    uint8_t *heap_buf = (uint8_t *)malloc(heap_cap);
    if (!heap_buf) {
        b->overflow = true;
        return false;
    }
    int64_t got = daemon_json_quote(src, (uint64_t)n, heap_buf, (uint64_t)heap_cap);
    bool ok = (got >= 0) && daemon_buf_append(b, heap_buf, (size_t)got);
    free(heap_buf);
    return ok;
}

bool daemon_buf_append_json_cstr(DaemonBuf *b, const char *s) {
    if (!s) return daemon_buf_append_str(b, "null");
    return daemon_buf_append_json_str(b, s, strlen(s));
}

bool daemon_buf_append_tagged_val(DaemonBuf *b, int kind, int64_t ival, double fval,
                                  const uint8_t *data, size_t dlen) {
    uint8_t stack_buf[512];
    const uint8_t *src = data ? data : (const uint8_t *)"";
    int64_t needed = daemon_json_format_val(kind, ival, fval, src, (uint64_t)dlen,
                                            stack_buf, sizeof(stack_buf));
    if (needed < 0) return false;
    if ((uint64_t)needed < sizeof(stack_buf)) {
        return daemon_buf_append(b, stack_buf, (size_t)needed);
    }
    size_t heap_cap = (size_t)needed + 1;
    uint8_t *heap_buf = (uint8_t *)malloc(heap_cap);
    if (!heap_buf) {
        b->overflow = true;
        return false;
    }
    int64_t got = daemon_json_format_val(kind, ival, fval, src, (uint64_t)dlen,
                                         heap_buf, (uint64_t)heap_cap);
    bool ok = (got >= 0) && daemon_buf_append(b, heap_buf, (size_t)got);
    free(heap_buf);
    return ok;
}

void daemon_format_error_json(DaemonBuf *out, const char *code,
                              int sqlite_code, const char *message) {
    daemon_buf_append_str(out, "{\"error\":{\"code\":");
    daemon_buf_append_json_cstr(out, code ? code : "INTERNAL");
    if (sqlite_code != 0) {
        daemon_buf_append_str(out, ",\"sqlite_code\":");
        daemon_buf_append_i64(out, sqlite_code);
    }
    daemon_buf_append_str(out, ",\"message\":");
    daemon_buf_append_json_cstr(out, message ? message : "error");
    daemon_buf_append_str(out, "}}");
}

/* =========================================================================
 * Default Configuration & Alias Derivation
 * ========================================================================= */

void daemon_config_init_defaults(DaemonConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->storage_mode        = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg->listen_addr, sizeof(cfg->listen_addr), "127.0.0.1:8080");
    long ncpu = 4;
#ifdef _SC_NPROCESSORS_ONLN
    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
#endif
    if (ncpu < 1) ncpu = 2;
    if (ncpu > 16) ncpu = 16;
    cfg->num_workers         = (uint32_t)ncpu;
    cfg->auto_create_dbs     = true;
    cfg->cache_mb            = 64;
    cfg->max_stale_ms        = DB_SYNC_STALE_DISABLED;
    cfg->idle_tx_ms          = 30000;
    cfg->stmt_timeout_ms     = 30000;
    cfg->max_snapshot_lag    = 0;
    cfg->max_conns           = 1024;
    cfg->max_sessions        = 1024;
    cfg->max_open_engines    = 64;
    cfg->engine_idle_ms      = 300000;
    cfg->max_header_bytes    = 16384;
    cfg->max_body_bytes      = 16ULL * 1024ULL * 1024ULL;
    cfg->max_rows_per_stmt   = 100000;
    cfg->max_response_bytes  = 32ULL * 1024ULL * 1024ULL;
    cfg->checkpoint_interval_ms = 0;
    cfg->sweep_interval_ms   = 0;
    cfg->raft_flush_ms       = 5000;
}

static void derive_single_db_alias(const char *uri, char *out, size_t cap) {
    out[0] = '\0';
    if (!uri || !*uri) return;
    /* Strip query string if present */
    const char *q = strchr(uri, '?');
    size_t len = q ? (size_t)(q - uri) : strlen(uri);
    while (len > 0 && uri[len - 1] == '/') len--;
    if (len == 0) return;
    size_t start = len;
    while (start > 0 && uri[start - 1] != '/') start--;
    size_t blen = len - start;
    const char *base = uri + start;
    /* Strip common local db suffixes */
    if (blen > 3 && memcmp(base + blen - 3, ".db", 3) == 0) blen -= 3;
    else if (blen > 7 && memcmp(base + blen - 7, ".sqlite", 7) == 0) blen -= 7;
    else if (blen > 8 && memcmp(base + blen - 8, ".sqlite3", 8) == 0) blen -= 8;
    if (blen > 0 && blen < cap &&
        daemon_valid_db_name((const uint8_t *)base, (uint64_t)blen)) {
        memcpy(out, base, blen);
        out[blen] = '\0';
    }
}

/* =========================================================================
 * Authentication (Constant-Time Token Verification via Bedrock)
 * ========================================================================= */

DaemonRole daemon_authenticate(const DaemonCore *core, const char *bearer, size_t len) {
    const DaemonConfig *cfg = &core->cfg;
    bool has_admin = (cfg->admin_token[0] != '\0');
    bool has_auth  = (cfg->auth_token[0] != '\0');
    bool has_ro    = (cfg->ro_token[0] != '\0');

    if (!has_admin && !has_auth && !has_ro) {
        return DAEMON_ROLE_ADMIN;
    }
    if (!bearer || len == 0) {
        return DAEMON_ROLE_NONE;
    }
    if (has_admin && daemon_ct_eq((const uint8_t *)bearer, (uint64_t)len,
                                  (const uint8_t *)cfg->admin_token,
                                  (uint64_t)strlen(cfg->admin_token))) {
        return DAEMON_ROLE_ADMIN;
    }
    if (has_auth && daemon_ct_eq((const uint8_t *)bearer, (uint64_t)len,
                                 (const uint8_t *)cfg->auth_token,
                                 (uint64_t)strlen(cfg->auth_token))) {
        return has_admin ? DAEMON_ROLE_READWRITE : DAEMON_ROLE_ADMIN;
    }
    if (has_ro && daemon_ct_eq((const uint8_t *)bearer, (uint64_t)len,
                               (const uint8_t *)cfg->ro_token,
                               (uint64_t)strlen(cfg->ro_token))) {
        return DAEMON_ROLE_READONLY;
    }
    return DAEMON_ROLE_NONE;
}

/* =========================================================================
 * SQL Security & Read-Only Authorizers
 * ========================================================================= */

static int daemon_rw_authorizer(void *ctx, int action,
                                const char *a1, const char *a2,
                                const char *dbn, const char *trig) {
    (void)ctx; (void)a1; (void)a2; (void)dbn; (void)trig;
    if (action == SQLITE_ATTACH || action == SQLITE_DETACH) {
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static bool is_safe_ro_pragma(const char *name, const char *arg) {
    if (!name) return false;
    /* Read-only introspection pragmas that take a table/index name argument */
    if (strcasecmp(name, "table_info") == 0 ||
        strcasecmp(name, "table_xinfo") == 0 ||
        strcasecmp(name, "index_list") == 0 ||
        strcasecmp(name, "foreign_key_list") == 0 ||
        strcasecmp(name, "database_list") == 0 ||
        strcasecmp(name, "mvcc_stats") == 0 ||
        strcasecmp(name, "page_cache_stats") == 0 ||
        strcasecmp(name, "integrity_check") == 0 ||
        strcasecmp(name, "quick_check") == 0) {
        return true;
    }
    /* Value-query pragmas allowed only when reading (arg == NULL or empty) */
    if (arg && *arg) return false;
    if (strcasecmp(name, "page_size") == 0 ||
        strcasecmp(name, "encoding") == 0 ||
        strcasecmp(name, "user_version") == 0 ||
        strcasecmp(name, "journal_mode") == 0 ||
        strcasecmp(name, "synchronous") == 0 ||
        strcasecmp(name, "foreign_keys") == 0 ||
        strcasecmp(name, "cache_size") == 0 ||
        strcasecmp(name, "busy_timeout") == 0 ||
        strcasecmp(name, "sync_ms") == 0 ||
        strcasecmp(name, "max_stale_ms") == 0) {
        return true;
    }
    return false;
}

static int daemon_ro_authorizer(void *ctx, int action,
                                const char *a1, const char *a2,
                                const char *dbn, const char *trig) {
    (void)ctx; (void)dbn; (void)trig;
    switch (action) {
        case SQLITE_SELECT:
        case SQLITE_READ:
        case SQLITE_FUNCTION:
        case SQLITE_RECURSIVE:
            return SQLITE_OK;
        case SQLITE_TRANSACTION:
            /* Allow BEGIN / COMMIT / ROLLBACK; write ops inside tx are denied */
            return SQLITE_OK;
        case SQLITE_PRAGMA:
            return is_safe_ro_pragma(a1, a2) ? SQLITE_OK : SQLITE_DENY;
        default:
            return SQLITE_DENY;
    }
}

/* =========================================================================
 * Target Resolution & Shared Engine Registry
 * ========================================================================= */

static void normalize_ref(bool is_obj, int ref_kind, const char *ref_in,
                          int *out_kind, char *out_ref, size_t out_cap) {
    *out_kind = ref_kind;
    if (ref_kind == DB_REF_SNAPSHOT) {
        snprintf(out_ref, out_cap, "%s", ref_in ? ref_in : "");
    } else if (is_obj) {
        if (!ref_in || !*ref_in) {
            snprintf(out_ref, out_cap, "main");
        } else {
            snprintf(out_ref, out_cap, "%s", ref_in);
        }
    } else {
        out_ref[0] = '\0';
    }
}

static bool append_query_kv(char *buf, size_t cap, bool *has_q,
                            const char *key, const char *val) {
    size_t cur = strlen(buf);
    int n = snprintf(buf + cur, cap - cur, "%c%s=%s", (*has_q ? '&' : '?'), key, val);
    if (n < 0 || cur + (size_t)n >= cap) return false;
    *has_q = true;
    return true;
}

static bool append_query_u64(char *buf, size_t cap, bool *has_q,
                             const char *key, uint64_t val) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%" PRIu64, val);
    return append_query_kv(buf, cap, has_q, key, tmp);
}

static int resolve_target_uri(const DaemonCore *core,
                              const char *db_name,
                              int ref_kind,
                              const char *ref_name,
                              bool readonly_req,
                              char *canon_db, size_t canon_db_cap,
                              int *canon_ref_kind,
                              char *canon_ref, size_t canon_ref_cap,
                              char *out_uri, size_t out_uri_cap,
                              bool *out_is_obj,
                              int *out_http_status,
                              char *err_buf, size_t err_cap) {
    const DaemonConfig *cfg = &core->cfg;
    *out_http_status = 400;
    err_buf[0] = '\0';

    if (!db_name || !*db_name ||
        !daemon_valid_db_name((const uint8_t *)db_name, (uint64_t)strlen(db_name))) {
        snprintf(err_buf, err_cap, "invalid database name");
        return -1;
    }

    if (cfg->storage_mode == DAEMON_STORAGE_SINGLE_DB) {
        bool ok_name = (strcmp(db_name, "default") == 0) ||
                       (cfg->single_db_alias[0] != '\0' &&
                        strcmp(db_name, cfg->single_db_alias) == 0);
        if (!ok_name) {
            *out_http_status = 404;
            snprintf(err_buf, err_cap, "database '%s' not found", db_name);
            return -1;
        }
        snprintf(canon_db, canon_db_cap, "default");
        bool is_obj = is_object_uri_cstr(cfg->single_db_uri);
        *out_is_obj = is_obj;
        if (!is_obj) {
            if (ref_kind == DB_REF_SNAPSHOT ||
                (ref_name && *ref_name && strcmp(ref_name, "main") != 0)) {
                *out_http_status = 400;
                snprintf(err_buf, err_cap,
                         "branches and snapshots require an s3:// or mem:// backend");
                return -1;
            }
            normalize_ref(false, DB_REF_BRANCH, "", canon_ref_kind, canon_ref, canon_ref_cap);
            snprintf(out_uri, out_uri_cap, "%s", cfg->single_db_uri);
            return 0;
        }
        normalize_ref(true, ref_kind, ref_name, canon_ref_kind, canon_ref, canon_ref_cap);
        snprintf(out_uri, out_uri_cap, "%s", cfg->single_db_uri);
        bool has_q = (strchr(out_uri, '?') != NULL);
        if (*canon_ref_kind == DB_REF_SNAPSHOT) {
            if (!append_query_kv(out_uri, out_uri_cap, &has_q, "snapshot", canon_ref)) {
                snprintf(err_buf, err_cap, "resolved URI too long");
                return -1;
            }
        } else if (strcmp(canon_ref, "main") != 0) {
            if (!append_query_kv(out_uri, out_uri_cap, &has_q, "branch", canon_ref)) {
                snprintf(err_buf, err_cap, "resolved URI too long");
                return -1;
            }
        }
        if (cfg->cache_dir[0] && !strstr(out_uri, "cache_dir=")) {
            append_query_kv(out_uri, out_uri_cap, &has_q, "cache_dir", cfg->cache_dir);
            if (cfg->cache_mb > 0)
                append_query_u64(out_uri, out_uri_cap, &has_q, "cache_mb", cfg->cache_mb);
        }
        return 0;
    }

    if (cfg->storage_mode == DAEMON_STORAGE_DATA_DIR) {
        *out_is_obj = false;
        if (ref_kind == DB_REF_SNAPSHOT ||
            (ref_name && *ref_name && strcmp(ref_name, "main") != 0)) {
            *out_http_status = 400;
            snprintf(err_buf, err_cap,
                     "branches and snapshots require an s3:// or mem:// backend");
            return -1;
        }
        snprintf(canon_db, canon_db_cap, "%s", db_name);
        normalize_ref(false, DB_REF_BRANCH, "", canon_ref_kind, canon_ref, canon_ref_cap);
        int n = snprintf(out_uri, out_uri_cap, "%s/%s.db", cfg->data_dir, db_name);
        if (n < 0 || (size_t)n >= out_uri_cap) {
            snprintf(err_buf, err_cap, "database path too long");
            return -1;
        }
        if ((readonly_req || !cfg->auto_create_dbs) && access(out_uri, F_OK) != 0) {
            *out_http_status = 404;
            snprintf(err_buf, err_cap, "database '%s' does not exist", db_name);
            return -1;
        }
        return 0;
    }

    /* DAEMON_STORAGE_S3_PREFIX */
    *out_is_obj = true;
    snprintf(canon_db, canon_db_cap, "%s", db_name);
    normalize_ref(true, ref_kind, ref_name, canon_ref_kind, canon_ref, canon_ref_cap);

    const char *base = cfg->s3_base_uri;
    const char *q = strchr(base, '?');
    size_t plen = q ? (size_t)(q - base) : strlen(base);
    while (plen > 0 && base[plen - 1] == '/') plen--;

    int n = snprintf(out_uri, out_uri_cap, "%.*s/%s", (int)plen, base, db_name);
    if (n < 0 || (size_t)n >= out_uri_cap) {
        snprintf(err_buf, err_cap, "resolved S3 URI too long");
        return -1;
    }
    bool has_q = false;
    if (q && q[1] != '\0') {
        size_t cur = strlen(out_uri);
        int m = snprintf(out_uri + cur, out_uri_cap - cur, "?%s", q + 1);
        if (m < 0 || cur + (size_t)m >= out_uri_cap) {
            snprintf(err_buf, err_cap, "resolved S3 URI too long");
            return -1;
        }
        has_q = true;
    }
    if (*canon_ref_kind == DB_REF_SNAPSHOT) {
        append_query_kv(out_uri, out_uri_cap, &has_q, "snapshot", canon_ref);
    } else if (strcmp(canon_ref, "main") != 0) {
        append_query_kv(out_uri, out_uri_cap, &has_q, "branch", canon_ref);
    }
    if (cfg->cache_dir[0] && !strstr(out_uri, "cache_dir=")) {
        append_query_kv(out_uri, out_uri_cap, &has_q, "cache_dir", cfg->cache_dir);
        if (cfg->cache_mb > 0)
            append_query_u64(out_uri, out_uri_cap, &has_q, "cache_mb", cfg->cache_mb);
    }
    return 0;
}

static EngineEntry *registry_find_locked(DaemonCore *core,
                                         const char *canon_db,
                                         int ref_kind,
                                         const char *canon_ref) {
    for (EngineEntry *e = core->engines_head; e; e = e->next) {
        if (!e->closing &&
            e->ref_kind == ref_kind &&
            strcmp(e->db_name, canon_db) == 0 &&
            strcmp(e->ref_name, canon_ref) == 0) {
            return e;
        }
    }
    return NULL;
}

static void engine_entry_close_now(EngineEntry *e) {
    if (!e) return;
    if (e->engine) {
        if (e->is_object && !e->is_readonly) {
            db_engine_flush(e->engine);
        }
        db_engine_close(e->engine);
        e->engine = NULL;
    }
    free(e);
}

static void registry_unlink_locked(DaemonCore *core, EngineEntry *target) {
    EngineEntry **pp = &core->engines_head;
    while (*pp) {
        if (*pp == target) {
            *pp = target->next;
            target->next = NULL;
            if (core->open_engine_count > 0) core->open_engine_count--;
            atomic_store_explicit(&core->metrics.engines_open,
                                  core->open_engine_count, memory_order_relaxed);
            return;
        }
        pp = &(*pp)->next;
    }
}

static EngineEntry *registry_pop_lru_idle_locked(DaemonCore *core) {
    EngineEntry *victim = NULL;
    for (EngineEntry *e = core->engines_head; e; e = e->next) {
        if (e->refcount == 0 && e->active_sessions == 0) {
            if (!victim || e->last_used_ms < victim->last_used_ms) {
                victim = e;
            }
        }
    }
    if (victim) {
        registry_unlink_locked(core, victim);
        atomic_fetch_add_explicit(&core->metrics.engines_evicted, 1, memory_order_relaxed);
    }
    return victim;
}

int daemon_registry_acquire(DaemonCore *core,
                            const char *db_name,
                            int ref_kind,
                            const char *ref_name,
                            bool readonly_req,
                            EngineEntry **out_entry,
                            int *out_http_status,
                            char *err_buf, size_t err_cap) {
    *out_entry = NULL;
    char canon_db[65];
    char canon_ref[129];
    int  canon_ref_kind = DB_REF_BRANCH;
    char uri[1536];
    bool is_obj = false;

    if (resolve_target_uri(core, db_name, ref_kind, ref_name, readonly_req,
                           canon_db, sizeof(canon_db),
                           &canon_ref_kind, canon_ref, sizeof(canon_ref),
                           uri, sizeof(uri), &is_obj,
                           out_http_status, err_buf, err_cap) != 0) {
        return -1;
    }

    uint64_t now = daemon_now_ms();
    pthread_mutex_lock(&core->reg_mu);
    EngineEntry *hit = registry_find_locked(core, canon_db, canon_ref_kind, canon_ref);
    if (hit) {
        hit->refcount++;
        hit->last_used_ms = now;
        pthread_mutex_unlock(&core->reg_mu);
        sync_raft_engine_if_needed(core, hit, false);
        *out_entry = hit;
        return 0;
    }
    pthread_mutex_unlock(&core->reg_mu);

    /* Open engine outside lock so slow S3 metadata fetches don't block other DBs. */
    int open_flags = (canon_ref_kind == DB_REF_SNAPSHOT)
                     ? SQLITE_OPEN_READONLY
                     : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    db_engine *eng = NULL;
    char raft_prefix[512] = {0};
    char raft_head_key[576] = {0};
    int rc = DB_OK;

    if (core->raft != NULL && is_obj) {
        if (core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
            snprintf(raft_prefix, sizeof(raft_prefix), "%s", core->raft_base_prefix);
        } else if (core->raft_base_prefix[0] != '\0') {
            snprintf(raft_prefix, sizeof(raft_prefix), "%s/%s",
                     core->raft_base_prefix, canon_db);
        } else {
            snprintf(raft_prefix, sizeof(raft_prefix), "%s", canon_db);
        }
        if (canon_ref_kind == DB_REF_BRANCH && strcmp(canon_ref, "main") == 0) {
            if (raft_prefix[0] != '\0') {
                snprintf(raft_head_key, sizeof(raft_head_key), "%s/meta/head", raft_prefix);
            } else {
                snprintf(raft_head_key, sizeof(raft_head_key), "meta/head");
            }
        }
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(core->raft, &rops, &rctx);
        const char *cdir = core->cfg.cache_dir[0] ? core->cfg.cache_dir : NULL;
        rc = db_engine_open_object_ex(
            raft_prefix, rops, rctx, 0,
            cdir, core->cfg.cache_mb, 16,
            canon_ref_kind, canon_ref, open_flags, &eng);
    } else {
        rc = db_engine_open(uri, open_flags, &eng);
    }
    if (rc != DB_OK || !eng) {
        if (rc == DB_NOTFOUND || rc == DB_CANTOPEN) {
            *out_http_status = 404;
            snprintf(err_buf, err_cap, "database or ref not found (rc=%d)", rc);
        } else if (rc == DB_NOTADB) {
            *out_http_status = 400;
            snprintf(err_buf, err_cap, "file is not a valid MVCC SQLite database");
        } else {
            *out_http_status = 500;
            snprintf(err_buf, err_cap, "failed to open database engine (rc=%d)", rc);
        }
        return -1;
    }

    /* Apply daemon-level MVCC & S3 policies */
    if (core->cfg.max_snapshot_lag > 0) {
        db_engine_set_max_snapshot_lag(eng, core->cfg.max_snapshot_lag);
    }
    if (is_obj) {
        if (core->cfg.linger_ms > 0 || core->cfg.flush_ms > 0 ||
            core->cfg.flush_max_commits > 0) {
            db_engine_set_commit_policy(eng, core->cfg.linger_ms,
                                        core->cfg.flush_ms,
                                        core->cfg.flush_max_commits);
        }
        if (core->cfg.sync_ms > 0 ||
            core->cfg.max_stale_ms != DB_SYNC_STALE_DISABLED) {
            db_engine_set_sync_policy(eng, core->cfg.sync_ms, core->cfg.max_stale_ms);
        }
    }

    EngineEntry *entry = (EngineEntry *)calloc(1, sizeof(EngineEntry));
    if (!entry) {
        db_engine_close(eng);
        *out_http_status = 500;
        snprintf(err_buf, err_cap, "out of memory");
        return -1;
    }
    snprintf(entry->db_name, sizeof(entry->db_name), "%s", canon_db);
    entry->ref_kind = canon_ref_kind;
    snprintf(entry->ref_name, sizeof(entry->ref_name), "%s", canon_ref);
    snprintf(entry->resolved_uri, sizeof(entry->resolved_uri), "%s", uri);
    snprintf(entry->raft_prefix, sizeof(entry->raft_prefix), "%s", raft_prefix);
    snprintf(entry->raft_head_key, sizeof(entry->raft_head_key), "%s", raft_head_key);
    entry->engine      = eng;
    entry->is_object   = is_obj;
    entry->is_raft     = (core->raft != NULL && is_obj);
    entry->is_readonly = (canon_ref_kind == DB_REF_SNAPSHOT);
    entry->refcount    = 1;
    entry->last_used_ms = daemon_now_ms();
    atomic_init(&entry->last_synced_raft_index,
                core->raft ? raft_node_last_applied(core->raft) : 0);
    atomic_init(&entry->last_synced_term,
                core->raft ? raft_node_term(core->raft) : 0);

    EngineEntry *evicted = NULL;
    pthread_mutex_lock(&core->reg_mu);
    /* Check if another thread opened the same target concurrently */
    EngineEntry *race = registry_find_locked(core, canon_db, canon_ref_kind, canon_ref);
    if (race) {
        race->refcount++;
        race->last_used_ms = entry->last_used_ms;
        pthread_mutex_unlock(&core->reg_mu);
        engine_entry_close_now(entry);
        *out_entry = race;
        return 0;
    }
    if (core->cfg.max_open_engines > 0 &&
        core->open_engine_count >= core->cfg.max_open_engines) {
        evicted = registry_pop_lru_idle_locked(core);
    }
    entry->next = core->engines_head;
    core->engines_head = entry;
    core->open_engine_count++;
    atomic_store_explicit(&core->metrics.engines_open,
                          core->open_engine_count, memory_order_relaxed);
    pthread_mutex_unlock(&core->reg_mu);

    if (evicted) engine_entry_close_now(evicted);
    *out_entry = entry;
    return 0;
}

void daemon_registry_release(DaemonCore *core, EngineEntry *entry) {
    if (!core || !entry) return;
    bool should_close = false;
    pthread_mutex_lock(&core->reg_mu);
    if (entry->refcount > 0) entry->refcount--;
    entry->last_used_ms = daemon_now_ms();
    if (entry->closing && entry->refcount == 0 && entry->active_sessions == 0) {
        registry_unlink_locked(core, entry);
        should_close = true;
    }
    pthread_mutex_unlock(&core->reg_mu);
    if (should_close) engine_entry_close_now(entry);
}

void daemon_registry_evict_idle(DaemonCore *core) {
    if (!core || core->cfg.engine_idle_ms == 0) return;
    uint64_t now = daemon_now_ms();
    EngineEntry *to_close = NULL;

    pthread_mutex_lock(&core->reg_mu);
    EngineEntry **pp = &core->engines_head;
    while (*pp) {
        EngineEntry *e = *pp;
        if (e->refcount == 0 && e->active_sessions == 0 &&
            now >= e->last_used_ms &&
            (now - e->last_used_ms) >= core->cfg.engine_idle_ms) {
            *pp = e->next;
            e->next = to_close;
            to_close = e;
            if (core->open_engine_count > 0) core->open_engine_count--;
            atomic_fetch_add_explicit(&core->metrics.engines_evicted, 1, memory_order_relaxed);
        } else {
            pp = &e->next;
        }
    }
    atomic_store_explicit(&core->metrics.engines_open,
                          core->open_engine_count, memory_order_relaxed);
    pthread_mutex_unlock(&core->reg_mu);

    while (to_close) {
        EngineEntry *next = to_close->next;
        to_close->next = NULL;
        engine_entry_close_now(to_close);
        to_close = next;
    }
}

void daemon_registry_maintenance_tick(DaemonCore *core) {
    if (!core) return;
    daemon_registry_evict_idle(core);

    if (core->cfg.checkpoint_interval_ms == 0 && core->cfg.sweep_interval_ms == 0) {
        return;
    }
    /* Snapshot refs to open engines cleanly before running maintenance I/O */
    EngineEntry *refs[128];
    size_t n = 0;
    pthread_mutex_lock(&core->reg_mu);
    for (EngineEntry *e = core->engines_head; e && n < 128; e = e->next) {
        if (!e->closing && !e->is_readonly) {
            e->refcount++;
            refs[n++] = e;
        }
    }
    pthread_mutex_unlock(&core->reg_mu);

    for (size_t i = 0; i < n; i++) {
        EngineEntry *e = refs[i];
        if (!e->is_object && core->cfg.checkpoint_interval_ms > 0) {
            uint64_t frames = 0;
            db_engine_checkpoint(e->engine, &frames);
        } else if (e->is_object && core->cfg.sweep_interval_ms > 0 &&
                   e->ref_kind == DB_REF_BRANCH && strcmp(e->ref_name, "main") == 0 &&
                   (!core->raft || raft_node_is_leader(core->raft))) {
            db_sweep_stats st;
            db_engine_sweep_objects(e->engine, -1, &st);
        }
        daemon_registry_release(core, e);
    }
}

/* =========================================================================
 * Core Lifecycle
 * ========================================================================= */

static void dbw_wake_bridge(void *user_data) {
    DaemonWorker *w = (DaemonWorker *)user_data;
    if (w && w->wake_fn) {
        w->wake_fn(w->wake_ctx);
    }
}

DaemonCore *daemon_core_create(const DaemonConfig *cfg) {
    DaemonCore *core = (DaemonCore *)calloc(1, sizeof(DaemonCore));
    if (!core) return NULL;
    core->cfg = *cfg;
    if (core->cfg.num_workers == 0) core->cfg.num_workers = 1;
    if (core->cfg.num_workers > 64) core->cfg.num_workers = 64;
    if (core->cfg.baton_secret_len == 0) {
        fill_random_bytes(core->cfg.baton_secret, sizeof(core->cfg.baton_secret));
        core->cfg.baton_secret_len = sizeof(core->cfg.baton_secret);
    }
    if (core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB &&
        core->cfg.single_db_alias[0] == '\0') {
        derive_single_db_alias(core->cfg.single_db_uri,
                               core->cfg.single_db_alias,
                               sizeof(core->cfg.single_db_alias));
    }

    core->start_time_ms = daemon_now_ms();
    pthread_mutex_init(&core->reg_mu, NULL);

    /* Optional Raft multi-node write-back tier */
    if (core->cfg.raft_enabled) {
        if (core->cfg.raft_id == 0 || core->cfg.raft_dir[0] == '\0' ||
            core->cfg.raft_peer_count == 0 ||
            core->cfg.raft_peer_count > DAEMON_MAX_RAFT_PEERS) {
            pthread_mutex_destroy(&core->reg_mu);
            free(core);
            return NULL;
        }
        const char *backing_uri = NULL;
        if (core->cfg.storage_mode == DAEMON_STORAGE_S3_PREFIX) {
            backing_uri = core->cfg.s3_base_uri;
        } else if (core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
            backing_uri = core->cfg.single_db_uri;
        } else {
            pthread_mutex_destroy(&core->reg_mu);
            free(core);
            return NULL;
        }
        if (!core->cfg.raft_backing_ops &&
            (!backing_uri || strncmp(backing_uri, "s3://", 5) != 0)) {
            pthread_mutex_destroy(&core->reg_mu);
            free(core);
            return NULL;
        }
        if (backing_uri) {
            extract_s3_uri_prefix(backing_uri, core->raft_base_prefix,
                                  sizeof(core->raft_base_prefix));
        }
        if (core->cfg.base_url[0] == '\0') {
            char self_url[256] = {0};
            if (daemon_raft_peer_url(core, core->cfg.raft_id, self_url, sizeof(self_url))) {
                snprintf(core->cfg.base_url, sizeof(core->cfg.base_url), "%s", self_url);
            }
        }

        RaftPeerAddr rpeers[DAEMON_MAX_RAFT_PEERS];
        RaftPeerExt  rpeers_ext[DAEMON_MAX_RAFT_PEERS];
        memset(rpeers, 0, sizeof(rpeers));
        memset(rpeers_ext, 0, sizeof(rpeers_ext));
        for (size_t i = 0; i < core->cfg.raft_peer_count; i++) {
            rpeers[i].node_id          = core->cfg.raft_peers[i].node_id;
            rpeers[i].host             = core->cfg.raft_peers[i].raft_host;
            rpeers[i].port             = core->cfg.raft_peers[i].raft_port;
            rpeers_ext[i].is_learner   = core->cfg.raft_peers[i].is_learner ? 1 : 0;
            rpeers_ext[i].http_url     = core->cfg.raft_peers[i].http_url[0]
                                           ? core->cfg.raft_peers[i].http_url : NULL;
            rpeers_ext[i].tls_pin_sha256 = core->cfg.raft_peers[i].tls_pin[0]
                                           ? core->cfg.raft_peers[i].tls_pin : NULL;
        }
        RaftNodeConfig rcfg;
        memset(&rcfg, 0, sizeof(rcfg));
        rcfg.self_id         = core->cfg.raft_id;
        rcfg.peers           = rpeers;
        rcfg.peers_ext       = rpeers_ext;
        rcfg.n_peers         = core->cfg.raft_peer_count;
        rcfg.data_dir        = core->cfg.raft_dir;
        rcfg.prefix          = core->raft_base_prefix;
        if (core->cfg.raft_backing_ops && core->cfg.raft_backing_ctx) {
            rcfg.backing_ops            = core->cfg.raft_backing_ops;
            rcfg.backing_ctx            = core->cfg.raft_backing_ctx;
            rcfg.take_backing_ownership = core->cfg.raft_take_backing_ownership;
        } else {
            rcfg.backing_s3_uri         = backing_uri;
        }
        rcfg.flush_interval_ms = core->cfg.raft_flush_ms;
        rcfg.heartbeat_ms      = core->cfg.raft_heartbeat_ms;
        rcfg.election_min_ms   = core->cfg.raft_election_min_ms;
        rcfg.election_max_ms   = core->cfg.raft_election_max_ms;
        if (core->cfg.raft_tls_cert[0]) {
            rcfg.tls_cert_path   = core->cfg.raft_tls_cert;
            rcfg.tls_key_path    = core->cfg.raft_tls_key;
            rcfg.tls_ca_path     = core->cfg.raft_tls_ca[0] ? core->cfg.raft_tls_ca : NULL;
            rcfg.tls_alpn        = core->cfg.raft_tls_alpn[0] ? core->cfg.raft_tls_alpn : NULL;
            rcfg.tls_require_pin = core->cfg.raft_tls_require_pin ? 1 : 0;
        }
        rcfg.pin_retain_count  = core->cfg.raft_pin_checkpoints;
        rcfg.pin_gc_grace_ms   = core->cfg.raft_pin_grace_ms;

        if (raft_node_start(&rcfg, &core->raft) != 0 || !core->raft) {
            pthread_mutex_destroy(&core->reg_mu);
            free(core);
            return NULL;
        }
        raft_node_set_notify_callbacks(core->raft, daemon_on_raft_head,
                                       daemon_on_raft_snap, core);
        if (core->cfg.raft_pin_checkpoints > 0) {
            raft_node_set_pin_hooks(core->raft, daemon_on_raft_pin,
                                    daemon_on_raft_retire, core);
        }
    }

    core->num_workers = core->cfg.num_workers;
    core->workers = (DaemonWorker *)calloc(core->num_workers, sizeof(DaemonWorker));
    if (!core->workers) {
        if (core->raft) {
            raft_node_set_pin_hooks(core->raft, NULL, NULL, NULL);
            raft_node_set_notify_callbacks(core->raft, NULL, NULL, NULL);
            raft_node_stop(core->raft);
            core->raft = NULL;
        }
        pthread_mutex_destroy(&core->reg_mu);
        free(core);
        return NULL;
    }

    uint32_t per_worker_slots = (core->cfg.max_sessions + core->num_workers - 1) / core->num_workers;
    if (per_worker_slots < 16) per_worker_slots = 16;

    for (uint32_t i = 0; i < core->num_workers; i++) {
        DaemonWorker *w = &core->workers[i];
        w->core = core;
        w->worker_id = (uint16_t)i;
        w->dbw = db_worker_create_async(16, 0);
        w->slot_cap = per_worker_slots;
        w->slots = (SessionSlot *)calloc(per_worker_slots, sizeof(SessionSlot));
        w->next_generation = 1 + ((uint64_t)i << 32);
        w->running_fd = -1;
        pthread_mutex_init(&w->watch_mu, NULL);
        for (uint32_t s = 0; s < per_worker_slots; s++) {
            w->slots[s].slot_id = s;
        }
        if (w->dbw) {
            db_worker_set_wake_cb(w->dbw, dbw_wake_bridge, w);
        }
    }
    return core;
}

void daemon_core_begin_shutdown(DaemonCore *core) {
    if (!core) return;
    atomic_store_explicit(&core->shutting_down, 1, memory_order_release);
}

void daemon_core_destroy(DaemonCore *core) {
    if (!core) return;
    daemon_core_begin_shutdown(core);

    if (core->workers) {
        for (uint32_t i = 0; i < core->num_workers; i++) {
            DaemonWorker *w = &core->workers[i];
            if (w->dbw) db_worker_set_wake_cb(w->dbw, NULL, NULL);
            daemon_worker_drain_all(w);
            if (w->dbw) {
                db_worker_destroy(w->dbw);
                w->dbw = NULL;
            }
            free(w->slots);
            w->slots = NULL;
            pthread_mutex_destroy(&w->watch_mu);
        }
        free(core->workers);
        core->workers = NULL;
    }

    /* Detach Raft notify & pin hooks BEFORE closing open engines */
    if (core->raft) {
        raft_node_set_pin_hooks(core->raft, NULL, NULL, NULL);
        raft_node_set_notify_callbacks(core->raft, NULL, NULL, NULL);
    }

    /* Flush & close all remaining open engines cleanly */
    pthread_mutex_lock(&core->reg_mu);
    EngineEntry *cur = core->engines_head;
    core->engines_head = NULL;
    core->open_engine_count = 0;
    pthread_mutex_unlock(&core->reg_mu);

    while (cur) {
        EngineEntry *next = cur->next;
        cur->next = NULL;
        engine_entry_close_now(cur);
        cur = next;
    }

    if (core->raft) {
        raft_node_stop(core->raft);
        core->raft = NULL;
    }

    pthread_mutex_destroy(&core->reg_mu);
    free(core);
}

void daemon_worker_set_wake_fn(DaemonWorker *w, DaemonWorkerWakeFn fn, void *ctx) {
    if (!w) return;
    w->wake_fn = fn;
    w->wake_ctx = ctx;
}

/* =========================================================================
 * Task Allocation & Active List Helpers
 * ========================================================================= */

PipelineTask *daemon_task_new(DaemonCore *core,
                              ParsedPipeline *parsed,
                              const char *db_name,
                              int ref_kind,
                              const char *ref_name,
                              bool is_execute_shorthand,
                              bool readonly_enforced,
                              bool has_baton,
                              const BatonInfo *baton_info,
                              uint16_t target_worker_id,
                              uint16_t origin_worker_id,
                              DaemonTaskDoneCb done_cb,
                              void *done_ctx) {
    PipelineTask *t = (PipelineTask *)calloc(1, sizeof(PipelineTask));
    if (!t) return NULL;
    t->core = core;
    t->parsed = parsed;
    snprintf(t->db_name, sizeof(t->db_name), "%s", db_name ? db_name : "");
    t->ref_kind = ref_kind;
    snprintf(t->ref_name, sizeof(t->ref_name), "%s", ref_name ? ref_name : "");
    t->is_execute_shorthand = is_execute_shorthand;
    t->readonly_enforced = readonly_enforced;
    t->has_baton = has_baton;
    if (has_baton && baton_info) t->baton_info = *baton_info;
    t->target_worker_id = target_worker_id;
    t->origin_worker_id = origin_worker_id;
    t->client_fd = -1;
    t->done_cb = done_cb;
    t->done_ctx = done_ctx;
    t->op_count = parsed ? (size_t)daemon_pipeline_op_count(parsed) : 0;
    t->http_status = 200;
    daemon_buf_init(&t->resp_json, 512, (size_t)core->cfg.max_response_bytes);
    return t;
}

void daemon_task_free(PipelineTask *task) {
    if (!task) return;
    if (task->cur_stmt) {
        db_finalize(task->cur_stmt);
        task->cur_stmt = NULL;
    }
    free(task->cur_sql_buf);
    task->cur_sql_buf = NULL;
    if (task->parsed) {
        daemon_pipeline_free(task->parsed);
        task->parsed = NULL;
    }
    daemon_buf_free(&task->resp_json);
    free(task);
}

static void active_link(DaemonWorker *w, PipelineTask *t) {
    if (t->prev_active || t->next_active || w->active_head == t) return;
    t->prev_active = w->active_tail;
    t->next_active = NULL;
    if (w->active_tail) w->active_tail->next_active = t;
    else w->active_head = t;
    w->active_tail = t;
}

static void active_unlink(DaemonWorker *w, PipelineTask *t) {
    if (t->prev_active) t->prev_active->next_active = t->next_active;
    else if (w->active_head == t) w->active_head = t->next_active;
    if (t->next_active) t->next_active->prev_active = t->prev_active;
    else if (w->active_tail == t) w->active_tail = t->prev_active;
    t->prev_active = NULL;
    t->next_active = NULL;
}

/* =========================================================================
 * Session Slot Management (Exclusively Accessed on Owning Worker Thread)
 * ========================================================================= */

static void worker_close_slot(DaemonWorker *w, SessionSlot *s, bool expired) {
    if (!s || !s->in_use) return;
    if (s->conn) {
        db_rollback(s->conn);
        db_conn_close(s->conn);
        s->conn = NULL;
    }
    if (s->engine_entry) {
        EngineEntry *e = s->engine_entry;
        s->engine_entry = NULL;
        pthread_mutex_lock(&w->core->reg_mu);
        if (e->active_sessions > 0) e->active_sessions--;
        pthread_mutex_unlock(&w->core->reg_mu);
        daemon_registry_release(w->core, e);
    }
    s->in_use = false;
    s->busy = false;
    atomic_fetch_sub_explicit(&w->core->metrics.sessions_active, 1, memory_order_relaxed);
    if (expired) {
        atomic_fetch_add_explicit(&w->core->metrics.sessions_expired, 1, memory_order_relaxed);
    }
}

static SessionSlot *worker_alloc_slot(DaemonWorker *w) {
    for (uint32_t i = 0; i < w->slot_cap; i++) {
        if (!w->slots[i].in_use) {
            return &w->slots[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Async Pipeline Execution State Machine
 * ========================================================================= */

static const char *sqlite_rc_error_code(int rc, bool is_conflict, bool is_timeout) {
    if (is_conflict || rc == DB_CONFLICT || rc == SQLITE_BUSY_SNAPSHOT) return "CONFLICT";
    if (is_timeout) return "TIMEOUT";
    if (rc == SQLITE_INTERRUPT) return "INTERRUPTED";
    if (rc == DB_READONLY || rc == SQLITE_READONLY) return "READONLY";
    if (rc == SQLITE_AUTH) return "FORBIDDEN";
    if ((rc & 0xff) == SQLITE_CONSTRAINT) return "CONSTRAINT";
    if (rc == DB_NOMEM) return "NOMEM";
    if (rc == DB_NOTFOUND) return "NOT_FOUND";
    return "SQL_ERROR";
}

static void task_append_op_comma(PipelineTask *t) {
    if (t->cur_op_has_result > 0) {
        daemon_buf_append_char(&t->resp_json, ',');
    }
    t->cur_op_has_result++;
}

static void task_append_op_error(PipelineTask *t, const char *code,
                                 int sqlite_code, const char *msg) {
    task_append_op_comma(t);
    daemon_buf_append_str(&t->resp_json, "{\"type\":\"error\",\"error\":{\"code\":");
    daemon_buf_append_json_cstr(&t->resp_json, code ? code : "SQL_ERROR");
    if (sqlite_code != 0) {
        daemon_buf_append_str(&t->resp_json, ",\"sqlite_code\":");
        daemon_buf_append_i64(&t->resp_json, sqlite_code);
    }
    daemon_buf_append_str(&t->resp_json, ",\"message\":");
    daemon_buf_append_json_cstr(&t->resp_json, msg ? msg : "error");
    daemon_buf_append_str(&t->resp_json, "}}");
}

static void task_finish_error_envelope(DaemonWorker *w, PipelineTask *t,
                                       int http_status, const char *code,
                                       int sqlite_code, const char *msg) {
    active_unlink(w, t);
    if (t->cur_stmt) {
        db_finalize(t->cur_stmt);
        t->cur_stmt = NULL;
    }
    if (t->owns_temp_conn && t->conn) {
        db_rollback(t->conn);
        db_conn_close(t->conn);
        t->conn = NULL;
        t->owns_temp_conn = false;
    }
    if (!t->session && t->engine_entry) {
        daemon_registry_release(t->core, t->engine_entry);
        t->engine_entry = NULL;
    }
    if (t->session) {
        t->session->busy = false;
    }
    daemon_buf_free(&t->resp_json);
    daemon_buf_init(&t->resp_json, 256, 0);
    daemon_format_error_json(&t->resp_json, code, sqlite_code, msg);
    t->http_status = http_status;
    t->finished = true;
    atomic_fetch_add_explicit(&t->core->metrics.errors_total, 1, memory_order_relaxed);
    if (t->done_cb) t->done_cb(t, t->done_ctx);
}

static void task_finish_pipeline(DaemonWorker *w, PipelineTask *t, bool explicit_close) {
    active_unlink(w, t);
    if (t->cur_stmt) {
        db_finalize(t->cur_stmt);
        t->cur_stmt = NULL;
    }

    sqlite3 *raw_db = t->conn ? db_conn_sqlite3(t->conn) : NULL;
    int autocommit = raw_db ? sqlite3_get_autocommit(raw_db) : 1;
    int txn_st = raw_db ? sqlite3_txn_state(raw_db, "main") : SQLITE_TXN_NONE;
    bool in_txn = (autocommit == 0);
    uint64_t now = daemon_now_ms();

    bool keep_session = in_txn && !t->interrupted && !explicit_close &&
                        !t->resp_json.overflow &&
                        atomic_load_explicit(&w->core->shutting_down, memory_order_relaxed) == 0;

    /* Speculative-RO execution on a Raft follower:
     *   - If a write was rejected as read-only (for an RW-authorized caller), OR
     *   - If an unclassified SQL BEGIN attempted to open a new interactive tx on a follower
     *     (without an explicit `{"type":"begin","mode":"read_only"}`),
     * discard the side-effect-free speculative run and signal the HTTP layer to
     * transparently forward to the Raft leader (or return 503 NOT_LEADER if disabled). */
    if (t->follower_speculative_ro &&
        (t->any_readonly || (keep_session && !t->session && !t->explicit_ro_begin))) {
        if (t->owns_temp_conn && t->conn) {
            db_rollback(t->conn);
            db_conn_close(t->conn);
            t->conn = NULL;
            t->owns_temp_conn = false;
        }
        if (!t->session && t->engine_entry) {
            daemon_registry_release(w->core, t->engine_entry);
            t->engine_entry = NULL;
        }
        if (t->session) {
            t->session->busy = false;
        }
        t->needs_leader_forward = true;
        t->finished = true;
        if (t->done_cb) t->done_cb(t, t->done_ctx);
        return;
    }

    if (keep_session) {
        if (!t->session) {
            /* Promote temporary connection to a pinned interactive SessionSlot */
            SessionSlot *slot = worker_alloc_slot(w);
            if (!slot) {
                task_finish_error_envelope(w, t, 503, "MAX_SESSIONS", 0,
                                           "maximum concurrent interactive sessions reached");
                return;
            }
            slot->in_use = true;
            slot->busy = false;
            slot->flags = t->readonly_enforced ? DAEMON_BATON_FLAG_READONLY : 0;
            slot->generation = ++w->next_generation;
            slot->seq = 1;
            snprintf(slot->db_name, sizeof(slot->db_name), "%s", t->engine_entry->db_name);
            slot->ref_kind = t->engine_entry->ref_kind;
            snprintf(slot->ref_name, sizeof(slot->ref_name), "%s", t->engine_entry->ref_name);
            slot->db_hash = daemon_target_hash(
                (const uint8_t *)slot->db_name, (uint64_t)strlen(slot->db_name),
                (uint8_t)slot->ref_kind,
                (const uint8_t *)slot->ref_name, (uint64_t)strlen(slot->ref_name));
            slot->engine_entry = t->engine_entry;
            slot->conn = t->conn;
            slot->last_active_ms = now;

            pthread_mutex_lock(&w->core->reg_mu);
            slot->engine_entry->active_sessions++;
            pthread_mutex_unlock(&w->core->reg_mu);

            t->session = slot;
            t->owns_temp_conn = false;
            t->engine_entry = NULL; /* transferred to slot */
            atomic_fetch_add_explicit(&w->core->metrics.sessions_created, 1, memory_order_relaxed);
            atomic_fetch_add_explicit(&w->core->metrics.sessions_active, 1, memory_order_relaxed);
        } else {
            /* Rotate sequence counter on existing interactive session */
            t->session->seq++;
            t->session->last_active_ms = now;
            t->session->busy = false;
        }

        int64_t blen = 0;
        if (w->core->raft != NULL) {
            blen = daemon_baton_sign_node(
                w->core->cfg.baton_secret, (uint64_t)w->core->cfg.baton_secret_len,
                w->worker_id, t->session->flags, t->session->slot_id,
                t->session->generation, t->session->seq, t->session->db_hash,
                (uint32_t)w->core->cfg.raft_id,
                (uint8_t *)t->out_baton, sizeof(t->out_baton));
        } else {
            blen = daemon_baton_sign(
                w->core->cfg.baton_secret, (uint64_t)w->core->cfg.baton_secret_len,
                w->worker_id, t->session->flags, t->session->slot_id,
                t->session->generation, t->session->seq, t->session->db_hash,
                (uint8_t *)t->out_baton, sizeof(t->out_baton));
        }
        t->has_out_baton = (blen > 0);
    } else {
        /* Transaction ended, closed, or aborted — release resources cleanly */
        if (t->session) {
            worker_close_slot(w, t->session, false);
            t->session = NULL;
            t->conn = NULL;
        } else if (t->owns_temp_conn) {
            if (t->conn) {
                db_rollback(t->conn);
                db_conn_close(t->conn);
                t->conn = NULL;
            }
            t->owns_temp_conn = false;
            if (t->engine_entry) {
                daemon_registry_release(w->core, t->engine_entry);
                t->engine_entry = NULL;
            }
        }
        t->has_out_baton = false;
        txn_st = SQLITE_TXN_NONE;
    }

    if (t->resp_json.overflow) {
        daemon_buf_free(&t->resp_json);
        daemon_buf_init(&t->resp_json, 256, 0);
        daemon_format_error_json(&t->resp_json, "LIMIT_EXCEEDED", 0,
                                 "response exceeded max_response_bytes limit");
        t->http_status = 422;
        t->finished = true;
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
        if (t->done_cb) t->done_cb(t, t->done_ctx);
        return;
    }

    /* Leader stepped down while executing a write: return clean 503 NOT_LEADER */
    if (w->core->raft != NULL && t->any_error && !t->any_conflict &&
        !t->any_timeout && !t->any_readonly && !t->readonly_enforced &&
        !raft_node_is_leader(w->core->raft)) {
        daemon_buf_free(&t->resp_json);
        daemon_buf_init(&t->resp_json, 256, 0);
        daemon_format_not_leader_json(w->core, &t->resp_json,
                                      "leadership lost while executing write");
        t->http_status = 503;
        t->lost_leadership = true;
        t->out_raft_index = raft_node_last_applied(w->core->raft);
        t->finished = true;
        atomic_fetch_add_explicit(&w->core->metrics.raft_not_leader_total, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
        if (t->done_cb) t->done_cb(t, t->done_ctx);
        return;
    }

    /* Close JSON envelope: ],"baton":...,"tx_state":...} */
    daemon_buf_append_str(&t->resp_json, "],\"baton\":");
    if (t->has_out_baton) {
        daemon_buf_append_json_cstr(&t->resp_json, t->out_baton);
        daemon_buf_append_str(&t->resp_json, ",\"expires_in_ms\":");
        daemon_buf_append_u64(&t->resp_json, w->core->cfg.idle_tx_ms);
    } else {
        daemon_buf_append_str(&t->resp_json, "null");
    }
    if (w->core->cfg.base_url[0] != '\0') {
        daemon_buf_append_str(&t->resp_json, ",\"base_url\":");
        daemon_buf_append_json_cstr(&t->resp_json, w->core->cfg.base_url);
    }
    const char *tx_str = (txn_st == SQLITE_TXN_WRITE) ? "write"
                       : (txn_st == SQLITE_TXN_READ)  ? "read" : "none";
    daemon_buf_append_str(&t->resp_json, ",\"tx_state\":");
    daemon_buf_append_json_cstr(&t->resp_json, tx_str);
    if (w->core->raft != NULL) {
        t->out_raft_index = raft_node_last_applied(w->core->raft);
        daemon_buf_append_str(&t->resp_json, ",\"raft_index\":");
        daemon_buf_append_u64(&t->resp_json, t->out_raft_index);
    }
    daemon_buf_append_char(&t->resp_json, '}');

    if (t->any_conflict) {
        t->http_status = 409;
        atomic_fetch_add_explicit(&w->core->metrics.conflicts_total, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
    } else if (t->any_timeout) {
        t->http_status = 504;
        atomic_fetch_add_explicit(&w->core->metrics.timeouts_total, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
    } else if (t->any_readonly) {
        t->http_status = 403;
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
    } else if (t->is_execute_shorthand && t->any_error) {
        t->http_status = 400;
        atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
    } else {
        t->http_status = 200;
        if (t->any_error) {
            atomic_fetch_add_explicit(&w->core->metrics.errors_total, 1, memory_order_relaxed);
        }
    }

    t->finished = true;
    if (t->done_cb) t->done_cb(t, t->done_ctx);
}

static bool write_stmt_header(PipelineTask *t) {
    task_append_op_comma(t);
    daemon_buf_append_str(&t->resp_json, "{\"type\":\"execute\",\"ok\":true,\"cols\":[");
    int ncols = db_column_count(t->cur_stmt);
    sqlite3_stmt *raw_stmt = sqlite3_next_stmt(db_conn_sqlite3(t->conn), NULL);
    for (int c = 0; c < ncols; c++) {
        if (c > 0) daemon_buf_append_char(&t->resp_json, ',');
        const char *cname = db_column_name(t->cur_stmt, c);
        const char *dtype = raw_stmt ? sqlite3_column_decltype(raw_stmt, c) : NULL;
        daemon_buf_append_str(&t->resp_json, "{\"name\":");
        daemon_buf_append_json_cstr(&t->resp_json, cname ? cname : "");
        daemon_buf_append_str(&t->resp_json, ",\"decltype\":");
        if (dtype) daemon_buf_append_json_cstr(&t->resp_json, dtype);
        else daemon_buf_append_str(&t->resp_json, "null");
        daemon_buf_append_char(&t->resp_json, '}');
    }
    daemon_buf_append_str(&t->resp_json, "],\"rows\":[");
    t->stmt_hdr_written = true;
    t->stmt_rows_open = true;
    return !t->resp_json.overflow;
}

static int daemon_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static bool daemon_parse_uuid16(const uint8_t *s, size_t len, uint8_t out16[16]) {
    if (!s) return false;
    if (len == 32) {
        for (size_t i = 0; i < 16; i++) {
            int h1 = daemon_hex_val(s[i * 2]), h2 = daemon_hex_val(s[i * 2 + 1]);
            if (h1 < 0 || h2 < 0) return false;
            out16[i] = (uint8_t)((h1 << 4) | h2);
        }
        return true;
    }
    if (len == 36) {
        if (s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
        size_t pos = 0;
        for (size_t i = 0; i < 16; i++) {
            if (pos == 8 || pos == 13 || pos == 18 || pos == 23) pos++;
            int h1 = daemon_hex_val(s[pos]), h2 = daemon_hex_val(s[pos + 1]);
            if (h1 < 0 || h2 < 0) return false;
            out16[i] = (uint8_t)((h1 << 4) | h2);
            pos += 2;
        }
        return true;
    }
    return false;
}

static bool append_stmt_row(PipelineTask *t) {
    if (t->stmt_rows > 0) daemon_buf_append_char(&t->resp_json, ',');
    daemon_buf_append_char(&t->resp_json, '[');
    int ncols = db_column_count(t->cur_stmt);
    for (int c = 0; c < ncols; c++) {
        if (c > 0) daemon_buf_append_char(&t->resp_json, ',');
        int col_type = db_column_type(t->cur_stmt, c);
        unsigned int col_sub = db_column_subtype(t->cur_stmt, c);
        switch (col_type) {
            case SQLITE_NULL:
                daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_NULL, 0, 0.0, NULL, 0);
                break;
            case SQLITE_INTEGER: {
                int64_t iv = db_column_int64(t->cur_stmt, c);
                if (col_sub == DB_SUBTYPE_BOOL) {
                    daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_BOOL, iv ? 1 : 0, 0.0, NULL, 0);
                } else {
                    daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_INTEGER, iv, 0.0, NULL, 0);
                }
                break;
            }
            case SQLITE_FLOAT: {
                double fv = db_column_double(t->cur_stmt, c);
                daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_FLOAT, 0, fv, NULL, 0);
                break;
            }
            case SQLITE_TEXT: {
                int vkind = (col_sub == DB_SUBTYPE_JSON) ? DAEMON_VAL_JSON : DAEMON_VAL_TEXT;
                const char *ptr = NULL;
                size_t len = 0;
                if (db_column_text_span(t->cur_stmt, c, &ptr, &len)) {
                    daemon_buf_append_tagged_val(&t->resp_json, vkind, 0, 0.0,
                                                 (const uint8_t *)ptr, len);
                } else {
                    const char *txt = db_column_text(t->cur_stmt, c);
                    int nb = db_column_bytes(t->cur_stmt, c);
                    daemon_buf_append_tagged_val(&t->resp_json, vkind, 0, 0.0,
                                                 (const uint8_t *)(txt ? txt : ""),
                                                 nb > 0 ? (size_t)nb : 0);
                }
                break;
            }
            case SQLITE_BLOB: {
                if (col_sub == DB_SUBTYPE_UUID || col_sub == DB_SUBTYPE_JSONB || col_sub == DB_SUBTYPE_ARRAY) {
                    int vkind = (col_sub == DB_SUBTYPE_UUID) ? DAEMON_VAL_UUID
                              : (col_sub == DB_SUBTYPE_ARRAY) ? DAEMON_VAL_ARRAY
                              : DAEMON_VAL_JSON;
                    const char *ptr = NULL;
                    size_t len = 0;
                    if (db_column_text_span(t->cur_stmt, c, &ptr, &len)) {
                        daemon_buf_append_tagged_val(&t->resp_json, vkind, 0, 0.0,
                                                     (const uint8_t *)ptr, len);
                    } else {
                        const char *txt = db_column_text(t->cur_stmt, c);
                        daemon_buf_append_tagged_val(&t->resp_json, vkind, 0, 0.0,
                                                     (const uint8_t *)(txt ? txt : ""),
                                                     txt ? strlen(txt) : 0);
                    }
                    break;
                }
                const void *blob = db_column_blob(t->cur_stmt, c);
                int nb = db_column_bytes(t->cur_stmt, c);
                daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_BLOB, 0, 0.0,
                                             (const uint8_t *)(blob ? blob : ""),
                                             nb > 0 ? (size_t)nb : 0);
                break;
            }
            default:
                daemon_buf_append_tagged_val(&t->resp_json, DAEMON_VAL_NULL, 0, 0.0, NULL, 0);
                break;
        }
    }
    daemon_buf_append_char(&t->resp_json, ']');
    return !t->resp_json.overflow;
}

static int bind_op_args(PipelineTask *t, size_t op_idx) {
    uint64_t astart = daemon_pipeline_op_arg_start(t->parsed, (uint64_t)op_idx);
    uint64_t acount = daemon_pipeline_op_arg_count(t->parsed, (uint64_t)op_idx);
    if (acount == 0) return DB_OK;

    sqlite3_stmt *raw_stmt = sqlite3_next_stmt(db_conn_sqlite3(t->conn), NULL);
    int pos_idx = 1;

    for (uint64_t i = 0; i < acount; i++) {
        uint64_t aidx = astart + i;
        int is_named = daemon_pipeline_arg_is_named(t->parsed, aidx);
        int bind_idx = 0;
        if (is_named) {
            char name_buf[256];
            int64_t nlen = daemon_pipeline_arg_name_copy(t->parsed, aidx,
                                                         (uint8_t *)name_buf, sizeof(name_buf));
            if (nlen <= 0 || (size_t)nlen >= sizeof(name_buf) || !raw_stmt) {
                return DB_ERROR;
            }
            bind_idx = sqlite3_bind_parameter_index(raw_stmt, name_buf);
            if (bind_idx <= 0) {
                /* Also try prepending ':' if client omitted prefix */
                char prefixed[260];
                snprintf(prefixed, sizeof(prefixed), ":%s", name_buf);
                bind_idx = sqlite3_bind_parameter_index(raw_stmt, prefixed);
            }
            if (bind_idx <= 0) return DB_ERROR;
        } else {
            bind_idx = pos_idx++;
        }

        int kind = daemon_pipeline_arg_kind(t->parsed, aidx);
        int rc = DB_OK;
        switch (kind) {
            case DAEMON_VAL_NULL:
                rc = db_bind_null(t->cur_stmt, bind_idx);
                break;
            case DAEMON_VAL_INTEGER:
                rc = db_bind_int64(t->cur_stmt, bind_idx,
                                   daemon_pipeline_arg_ival(t->parsed, aidx));
                break;
            case DAEMON_VAL_FLOAT:
                rc = db_bind_double(t->cur_stmt, bind_idx,
                                    daemon_pipeline_arg_fval(t->parsed, aidx));
                break;
            case DAEMON_VAL_TEXT:
            case DAEMON_VAL_BLOB:
            case DAEMON_VAL_JSON:
            case DAEMON_VAL_ARRAY: {
                uint64_t dlen = daemon_pipeline_arg_data_len(t->parsed, aidx);
                uint8_t stack_buf[512];
                uint8_t *buf = stack_buf;
                if (dlen > sizeof(stack_buf)) {
                    buf = (uint8_t *)malloc((size_t)dlen);
                    if (!buf) return DB_NOMEM;
                }
                if (dlen > 0) {
                    daemon_pipeline_arg_data_copy(t->parsed, aidx, buf, dlen);
                }
                if (kind == DAEMON_VAL_TEXT) {
                    rc = db_bind_text(t->cur_stmt, bind_idx, (const char *)buf, (int)dlen);
                } else if (kind == DAEMON_VAL_JSON) {
                    rc = db_bind_json(t->cur_stmt, bind_idx, (const char *)buf, (int)dlen);
                } else if (kind == DAEMON_VAL_ARRAY) {
                    rc = db_bind_array_json(t->cur_stmt, bind_idx, (const char *)buf, (int)dlen);
                } else {
                    rc = db_bind_blob(t->cur_stmt, bind_idx, buf, (int)dlen);
                }
                if (buf != stack_buf) free(buf);
                break;
            }
            case DAEMON_VAL_BOOL:
                rc = db_bind_bool(t->cur_stmt, bind_idx,
                                  daemon_pipeline_arg_ival(t->parsed, aidx) ? 1 : 0);
                break;
            case DAEMON_VAL_UUID: {
                uint64_t dlen = daemon_pipeline_arg_data_len(t->parsed, aidx);
                if (dlen > 64) return DB_ERROR;
                uint8_t ubuf[64];
                if (dlen > 0) daemon_pipeline_arg_data_copy(t->parsed, aidx, ubuf, dlen);
                uint8_t raw16[16];
                if (!daemon_parse_uuid16(ubuf, (size_t)dlen, raw16)) return DB_ERROR;
                rc = db_bind_uuid(t->cur_stmt, bind_idx, raw16);
                break;
            }
            default:
                return DB_ERROR;
        }
        if (rc != DB_OK) return rc;
    }
    return DB_OK;
}

static bool has_non_ws_sql(const char *p) {
    if (!p) return false;
    while (*p) {
        if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ';') {
            p++;
            continue;
        }
        return true;
    }
    return false;
}

static inline bool task_is_object_db(const PipelineTask *t) {
    const EngineEntry *e = t->engine_entry ? t->engine_entry
                         : (t->session ? t->session->engine_entry : NULL);
    return e && e->is_object;
}

static void daemon_task_pump(DaemonWorker *w, PipelineTask *t) {
    if (!t || t->finished) return;
    bool explicit_close = false;

    while (!t->finished && t->op_idx < t->op_count) {
        /* 1. Resume / step an active prepared statement */
        if (t->cur_stmt) {
            for (;;) {
                if (t->interrupted) {
                    db_finalize(t->cur_stmt);
                    t->cur_stmt = NULL;
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                uint64_t now = daemon_now_ms();
                if (w->core->cfg.stmt_timeout_ms > 0 &&
                    now >= t->stmt_start_ms &&
                    (now - t->stmt_start_ms) >= w->core->cfg.stmt_timeout_ms) {
                    sqlite3_interrupt(db_conn_sqlite3(t->conn));
                    db_finalize(t->cur_stmt);
                    t->cur_stmt = NULL;
                    if (t->stmt_rows_open) {
                        /* Close partially opened result with overflow/timeout envelope */
                        daemon_buf_free(&t->resp_json);
                        daemon_buf_init(&t->resp_json, 256, 0);
                        daemon_buf_append_str(&t->resp_json, "{\"results\":[");
                        t->cur_op_has_result = 0;
                        t->stmt_rows_open = false;
                    }
                    task_append_op_error(t, "TIMEOUT", SQLITE_INTERRUPT,
                                         "statement exceeded stmt_timeout_ms");
                    t->any_timeout = true;
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }

                uint64_t timeout_ms = w->core->cfg.stmt_timeout_ms;
                sqlite3 *raw_db = db_conn_sqlite3(t->conn);
                if (raw_db && (timeout_ms > 0 || t->client_fd >= 0)) {
                    pthread_mutex_lock(&w->watch_mu);
                    w->running_db = raw_db;
                    w->running_fd = t->client_fd;
                    w->running_deadline_ms = timeout_ms > 0 ? (t->stmt_start_ms + timeout_ms) : 0;
                    w->running_timed_out = false;
                    w->running_disconnected = false;
                    pthread_mutex_unlock(&w->watch_mu);
                }
                int rc = db_step(t->cur_stmt);
                bool watchdog_fired = false;
                bool disc_fired = false;
                if (raw_db && (timeout_ms > 0 || t->client_fd >= 0)) {
                    pthread_mutex_lock(&w->watch_mu);
                    watchdog_fired = w->running_timed_out;
                    disc_fired = w->running_disconnected;
                    w->running_db = NULL;
                    w->running_fd = -1;
                    w->running_deadline_ms = 0;
                    w->running_timed_out = false;
                    w->running_disconnected = false;
                    pthread_mutex_unlock(&w->watch_mu);
                }
                if (disc_fired) {
                    t->interrupted = true;
                    atomic_fetch_add_explicit(&w->core->metrics.interrupts_total, 1, memory_order_relaxed);
                }
                if (rc == DB_WAIT_IO || rc == DB_YIELD) {
                    active_link(w, t);
                    if (rc == DB_YIELD && w->wake_fn) {
                        w->wake_fn(w->wake_ctx);
                    }
                    return; /* Non-blocking park! Worker continues serving other tasks. */
                }
                if (rc == DB_ROW) {
                    if (!t->stmt_hdr_written) {
                        if (!write_stmt_header(t)) {
                            db_finalize(t->cur_stmt);
                            t->cur_stmt = NULL;
                            t->op_idx = t->op_count;
                            break;
                        }
                    }
                    if (t->stmt_want_rows) {
                        if (w->core->cfg.max_rows_per_stmt > 0 &&
                            t->stmt_rows >= w->core->cfg.max_rows_per_stmt) {
                            db_finalize(t->cur_stmt);
                            t->cur_stmt = NULL;
                            t->resp_json.overflow = true;
                            t->op_idx = t->op_count;
                            break;
                        }
                        if (!append_stmt_row(t)) {
                            db_finalize(t->cur_stmt);
                            t->cur_stmt = NULL;
                            t->op_idx = t->op_count;
                            break;
                        }
                    }
                    t->stmt_rows++;
                    continue;
                }
                if (rc == DB_DONE) {
                    if (t->cur_op_kind == DAEMON_OP_BEGIN) {
                        db_finalize(t->cur_stmt);
                        t->cur_stmt = NULL;
                        t->cur_op_kind = DAEMON_OP_EXECUTE;
                        task_append_op_comma(t);
                        daemon_buf_append_str(&t->resp_json, "{\"type\":\"begin\",\"ok\":true,\"mode\":");
                        daemon_buf_append_json_cstr(&t->resp_json,
                                                    t->cur_begin_mode ? "read_write" : "read_only");
                        daemon_buf_append_char(&t->resp_json, '}');
                        t->op_idx++;
                        break;
                    }
                    if (t->cur_op_kind == DAEMON_OP_COMMIT) {
                        db_finalize(t->cur_stmt);
                        t->cur_stmt = NULL;
                        t->cur_op_kind = DAEMON_OP_EXECUTE;
                        task_append_op_comma(t);
                        daemon_buf_append_str(&t->resp_json, "{\"type\":\"commit\",\"ok\":true}");
                        t->op_idx++;
                        break;
                    }
                    bool more_sql = has_non_ws_sql(t->cur_sql_tail);
                    if (!more_sql) {
                        if (!t->stmt_hdr_written) {
                            write_stmt_header(t);
                        }
                        daemon_buf_append_str(&t->resp_json, "],\"affected_row_count\":");
                        daemon_buf_append_i64(&t->resp_json, db_changes(t->conn));
                        daemon_buf_append_str(&t->resp_json, ",\"last_insert_rowid\":");
                        daemon_buf_append_i64(&t->resp_json, db_last_insert_rowid(t->conn));
                        daemon_buf_append_char(&t->resp_json, '}');
                        t->stmt_rows_open = false;
                        db_finalize(t->cur_stmt);
                        t->cur_stmt = NULL;
                        free(t->cur_sql_buf);
                        t->cur_sql_buf = NULL;
                        t->cur_sql_tail = NULL;
                        t->op_idx++;
                        break;
                    }
                    /* Multi-statement SQL script within one execute op: finalize & prepare next */
                    if (t->stmt_rows_open) {
                        /* Discard intermediate statement output; keep final statement result */
                        /* (Simple & clean: finish previous only if no more SQL; for scripts,
                         * intermediate DDL/DML produces 0 rows and didn't write hdr yet!) */
                        daemon_buf_append_str(&t->resp_json, "],\"affected_row_count\":");
                        daemon_buf_append_i64(&t->resp_json, db_changes(t->conn));
                        daemon_buf_append_str(&t->resp_json, ",\"last_insert_rowid\":");
                        daemon_buf_append_i64(&t->resp_json, db_last_insert_rowid(t->conn));
                        daemon_buf_append_char(&t->resp_json, '}');
                        t->stmt_rows_open = false;
                    }
                    db_finalize(t->cur_stmt);
                    t->cur_stmt = NULL;
                    const char *next_tail = NULL;
                    int prc = db_prepare(t->conn, t->cur_sql_tail, -1, &t->cur_stmt, &next_tail);
                    t->cur_sql_tail = next_tail;
                    if (prc != DB_OK) {
                        int errc = db_errcode(t->conn);
                        const char *emsg = db_errmsg(t->conn);
                        bool is_ro = (prc == DB_READONLY || errc == SQLITE_READONLY ||
                                      (errc == SQLITE_AUTH && t->readonly_enforced));
                        task_append_op_error(t, sqlite_rc_error_code(errc ? errc : prc, false, false),
                                             errc ? errc : prc, emsg);
                        t->any_error = true;
                        if (is_ro) t->any_readonly = true;
                        t->op_idx = t->op_count;
                        break;
                    }
                    if (!t->cur_stmt) {
                        task_append_op_comma(t);
                        daemon_buf_append_str(&t->resp_json,
                            "{\"type\":\"execute\",\"ok\":true,\"cols\":[],\"rows\":[],"
                            "\"affected_row_count\":0,\"last_insert_rowid\":0}");
                        free(t->cur_sql_buf);
                        t->cur_sql_buf = NULL;
                        t->cur_sql_tail = NULL;
                        t->op_idx++;
                        break;
                    }
                    if (t->readonly_enforced) {
                        sqlite3_stmt *raw_s = sqlite3_next_stmt(db_conn_sqlite3(t->conn), NULL);
                        if (raw_s && !sqlite3_stmt_readonly(raw_s)) {
                            db_finalize(t->cur_stmt);
                            t->cur_stmt = NULL;
                            task_append_op_error(t, "READONLY", SQLITE_READONLY,
                                                 "write statement denied on read-only connection");
                            t->any_readonly = true;
                            t->any_error = true;
                            t->op_idx = t->op_count;
                            break;
                        }
                    }
                    t->cur_op_kind = DAEMON_OP_EXECUTE;
                t->stmt_hdr_written = false;
                    t->stmt_rows_open = false;
                    t->stmt_rows = 0;
                    continue;
                }

                /* Error from db_step */
                int failed_op_kind = t->cur_op_kind;
                t->cur_op_kind = DAEMON_OP_EXECUTE;
                int errc = db_errcode(t->conn);
                const char *emsg = db_errmsg(t->conn);
                bool is_conflict = (rc == DB_CONFLICT || errc == SQLITE_BUSY_SNAPSHOT);
                bool is_timeout = watchdog_fired ||
                                  ((rc == SQLITE_INTERRUPT || errc == SQLITE_INTERRUPT) &&
                                   timeout_ms > 0 && daemon_now_ms() >= t->stmt_start_ms + timeout_ms);
                bool is_ro = (rc == DB_READONLY || errc == SQLITE_READONLY ||
                              (errc == SQLITE_AUTH && t->readonly_enforced));
                db_finalize(t->cur_stmt);
                t->cur_stmt = NULL;
                if (t->stmt_rows_open) {
                    /* Abort partially written execute result cleanly */
                    daemon_buf_free(&t->resp_json);
                    daemon_buf_init(&t->resp_json, 256, 0);
                    daemon_buf_append_str(&t->resp_json, "{\"results\":[");
                    t->cur_op_has_result = 0;
                    t->stmt_rows_open = false;
                }
                task_append_op_error(t,
                    sqlite_rc_error_code(errc ? errc : rc, is_conflict, is_timeout),
                    is_conflict ? SQLITE_BUSY_SNAPSHOT : (errc ? errc : rc),
                    is_timeout ? "statement exceeded stmt_timeout_ms"
                               : (is_conflict ? "database snapshot conflict (SSI)" : emsg));
                if (failed_op_kind == DAEMON_OP_COMMIT) {
                    /* Match db_commit() semantics: clean up active tx after failed COMMIT (e.g. SSI/FK). */
                    db_rollback(t->conn);
                }
                t->any_error = true;
                if (is_conflict) t->any_conflict = true;
                if (is_timeout) t->any_timeout = true;
                if (is_ro) t->any_readonly = true;
                t->op_idx = t->op_count;
                break;
            }
            continue;
        }

        /* 2. Dispatch next pipeline operation */
        int kind = daemon_pipeline_op_kind(t->parsed, (uint64_t)t->op_idx);
        switch (kind) {
            case DAEMON_OP_BEGIN: {
                int mode = daemon_pipeline_op_tx_mode(t->parsed, (uint64_t)t->op_idx);
                if (mode != DB_READ_ONLY && t->readonly_enforced) {
                    task_append_op_error(t, "READONLY", SQLITE_READONLY,
                                         "cannot start read_write transaction on read-only connection");
                    t->any_readonly = true;
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                if (task_is_object_db(t)) {
                    /* Run BEGIN inside the async fiber so stale-head sync yields DB_WAIT_IO. */
                    const char *begin_sql = (mode == DB_READ_ONLY) ? "BEGIN READONLY" : "BEGIN";
                    int prc = db_prepare(t->conn, begin_sql, -1, &t->cur_stmt, NULL);
                    if (prc != DB_OK || !t->cur_stmt) {
                        int errc = db_errcode(t->conn);
                        task_append_op_error(t, sqlite_rc_error_code(errc ? errc : prc, false, false),
                                             errc ? errc : prc, db_errmsg(t->conn));
                        t->any_error = true;
                        if (prc == DB_READONLY || errc == SQLITE_READONLY) t->any_readonly = true;
                        t->op_idx = t->op_count;
                        break;
                    }
                    t->cur_op_kind = DAEMON_OP_BEGIN;
                    t->cur_begin_mode = mode;
                    t->stmt_hdr_written = false;
                    t->stmt_rows_open = false;
                    t->stmt_want_rows = false;
                    t->stmt_rows = 0;
                    t->stmt_start_ms = daemon_now_ms();
                    break;
                }
                int rc = db_begin(t->conn, mode ? DB_READ_WRITE : DB_READ_ONLY);
                if (rc != DB_OK) {
                    int errc = db_errcode(t->conn);
                    task_append_op_error(t, sqlite_rc_error_code(errc ? errc : rc, false, false),
                                         errc ? errc : rc, db_errmsg(t->conn));
                    t->any_error = true;
                    if (rc == DB_READONLY) t->any_readonly = true;
                    t->op_idx = t->op_count;
                    break;
                }
                task_append_op_comma(t);
                daemon_buf_append_str(&t->resp_json, "{\"type\":\"begin\",\"ok\":true,\"mode\":");
                daemon_buf_append_json_cstr(&t->resp_json, mode ? "read_write" : "read_only");
                daemon_buf_append_char(&t->resp_json, '}');
                t->op_idx++;
                break;
            }
            case DAEMON_OP_COMMIT: {
                if (task_is_object_db(t)) {
                    /* Run COMMIT inside the async fiber so object-store PUT/CAS yields DB_WAIT_IO
                     * instead of blocking the reactor OS thread while keeping full S3 durability. */
                    int prc = db_prepare(t->conn, "COMMIT", 6, &t->cur_stmt, NULL);
                    if (prc != DB_OK || !t->cur_stmt) {
                        int errc = db_errcode(t->conn);
                        task_append_op_error(t, sqlite_rc_error_code(errc ? errc : prc, false, false),
                                             errc ? errc : prc, db_errmsg(t->conn));
                        t->any_error = true;
                        t->op_idx = t->op_count;
                        break;
                    }
                    t->cur_op_kind = DAEMON_OP_COMMIT;
                    t->stmt_hdr_written = false;
                    t->stmt_rows_open = false;
                    t->stmt_want_rows = false;
                    t->stmt_rows = 0;
                    t->stmt_start_ms = daemon_now_ms();
                    break;
                }
                int rc = db_commit(t->conn);
                if (rc == DB_CONFLICT) {
                    task_append_op_error(t, "CONFLICT", SQLITE_BUSY_SNAPSHOT,
                                         "database snapshot conflict (SSI)");
                    t->any_conflict = true;
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                if (rc != DB_OK) {
                    int errc = db_errcode(t->conn);
                    task_append_op_error(t, sqlite_rc_error_code(errc ? errc : rc, false, false),
                                         errc ? errc : rc, db_errmsg(t->conn));
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                task_append_op_comma(t);
                daemon_buf_append_str(&t->resp_json, "{\"type\":\"commit\",\"ok\":true}");
                t->op_idx++;
                break;
            }
            case DAEMON_OP_ROLLBACK: {
                int rc = db_rollback(t->conn);
                if (rc != DB_OK) {
                    int errc = db_errcode(t->conn);
                    task_append_op_error(t, sqlite_rc_error_code(errc ? errc : rc, false, false),
                                         errc ? errc : rc, db_errmsg(t->conn));
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                task_append_op_comma(t);
                daemon_buf_append_str(&t->resp_json, "{\"type\":\"rollback\",\"ok\":true}");
                t->op_idx++;
                break;
            }
            case DAEMON_OP_CLOSE: {
                db_rollback(t->conn);
                explicit_close = true;
                task_append_op_comma(t);
                daemon_buf_append_str(&t->resp_json, "{\"type\":\"close\",\"ok\":true}");
                t->op_idx++;
                break;
            }
            case DAEMON_OP_EXECUTE: {
                uint8_t probe[1];
                int64_t sqllen = daemon_pipeline_op_sql_copy(t->parsed, (uint64_t)t->op_idx,
                                                             probe, 0);
                if (sqllen < 0) {
                    task_append_op_error(t, "BAD_REQUEST", 0, "invalid SQL statement");
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                free(t->cur_sql_buf);
                t->cur_sql_buf = (char *)malloc((size_t)sqllen + 1);
                if (!t->cur_sql_buf) {
                    task_append_op_error(t, "NOMEM", SQLITE_NOMEM, "out of memory");
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                daemon_pipeline_op_sql_copy(t->parsed, (uint64_t)t->op_idx,
                                            (uint8_t *)t->cur_sql_buf, (uint64_t)sqllen + 1);
                t->cur_sql_tail = NULL;
                int prc = db_prepare(t->conn, t->cur_sql_buf, (int)sqllen,
                                     &t->cur_stmt, &t->cur_sql_tail);
                if (prc != DB_OK) {
                    int errc = db_errcode(t->conn);
                    const char *emsg = db_errmsg(t->conn);
                    bool is_ro = (prc == DB_READONLY || errc == SQLITE_READONLY ||
                                  (errc == SQLITE_AUTH && t->readonly_enforced));
                    bool is_auth = (errc == SQLITE_AUTH);
                    task_append_op_error(t,
                        is_ro ? "READONLY" : (is_auth ? "FORBIDDEN" : "SQL_ERROR"),
                        errc ? errc : prc, emsg);
                    t->any_error = true;
                    if (is_ro || is_auth) t->any_readonly = true;
                    t->op_idx = t->op_count;
                    break;
                }
                if (!t->cur_stmt) {
                    /* Empty or comment-only SQL */
                    task_append_op_comma(t);
                    daemon_buf_append_str(&t->resp_json,
                        "{\"type\":\"execute\",\"ok\":true,\"cols\":[],\"rows\":[],"
                        "\"affected_row_count\":0,\"last_insert_rowid\":0}");
                    free(t->cur_sql_buf);
                    t->cur_sql_buf = NULL;
                    t->cur_sql_tail = NULL;
                    t->op_idx++;
                    break;
                }
                if (t->readonly_enforced) {
                    sqlite3_stmt *raw_s = sqlite3_next_stmt(db_conn_sqlite3(t->conn), NULL);
                    if (raw_s && !sqlite3_stmt_readonly(raw_s)) {
                        db_finalize(t->cur_stmt);
                        t->cur_stmt = NULL;
                        task_append_op_error(t, "READONLY", SQLITE_READONLY,
                                             "write statement denied on read-only connection");
                        t->any_readonly = true;
                        t->any_error = true;
                        t->op_idx = t->op_count;
                        break;
                    }
                }
                int brc = bind_op_args(t, t->op_idx);
                if (brc != DB_OK) {
                    db_finalize(t->cur_stmt);
                    t->cur_stmt = NULL;
                    task_append_op_error(t, "BAD_REQUEST", brc,
                                         "failed to bind SQL statement argument");
                    t->any_error = true;
                    t->op_idx = t->op_count;
                    break;
                }
                t->cur_op_kind = DAEMON_OP_EXECUTE;
                t->stmt_hdr_written = false;
                t->stmt_rows_open = false;
                t->stmt_want_rows = (daemon_pipeline_op_want_rows(t->parsed, (uint64_t)t->op_idx) != 0);
                t->stmt_rows = 0;
                t->stmt_start_ms = daemon_now_ms();
                break;
            }
            default:
                task_append_op_error(t, "BAD_REQUEST", 0, "unknown pipeline operation");
                t->any_error = true;
                t->op_idx = t->op_count;
                break;
        }
    }

    task_finish_pipeline(w, t, explicit_close);
}

void daemon_worker_start_task(DaemonWorker *w, PipelineTask *t) {
    if (!w || !t) return;
    if (atomic_load_explicit(&w->core->shutting_down, memory_order_acquire) != 0) {
        task_finish_error_envelope(w, t, 503, "SHUTTING_DOWN", 0, "daemon is shutting down");
        return;
    }

    if (t->has_baton) {
        uint32_t sid = t->baton_info.slot_id;
        if (sid >= w->slot_cap) {
            task_finish_error_envelope(w, t, 410, "SESSION_EXPIRED", 0,
                                       "session expired or invalid");
            return;
        }
        SessionSlot *slot = &w->slots[sid];
        if (!slot->in_use || slot->generation != t->baton_info.generation) {
            task_finish_error_envelope(w, t, 410, "SESSION_EXPIRED", 0,
                                       "session expired or closed");
            return;
        }
        /* Validate baton matches the target (db, ref_kind, ref_name) */
        char canon_db[65];
        char canon_ref[129];
        int  canon_rk = DB_REF_BRANCH;
        if (w->core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
            snprintf(canon_db, sizeof(canon_db), "default");
        } else {
            snprintf(canon_db, sizeof(canon_db), "%s", t->db_name);
        }
        normalize_ref(slot->engine_entry->is_object, t->ref_kind, t->ref_name,
                      &canon_rk, canon_ref, sizeof(canon_ref));
        uint32_t want_hash = daemon_target_hash(
            (const uint8_t *)canon_db, (uint64_t)strlen(canon_db),
            (uint8_t)canon_rk,
            (const uint8_t *)canon_ref, (uint64_t)strlen(canon_ref));
        if (slot->db_hash != want_hash) {
            task_finish_error_envelope(w, t, 400, "BATON_MISMATCH", 0,
                                       "baton does not match target database or branch");
            return;
        }
        if (slot->busy) {
            task_finish_error_envelope(w, t, 409, "SESSION_BUSY", 0,
                                       "another request is currently executing on this session");
            return;
        }
        if (slot->seq != t->baton_info.seq) {
            task_finish_error_envelope(w, t, 409, "STALE_BATON", 0,
                                       "baton sequence is stale or already consumed");
            return;
        }
        slot->busy = true;
        slot->last_active_ms = daemon_now_ms();
        t->session = slot;
        t->conn = slot->conn;
        t->owns_temp_conn = false;
        if (slot->flags & DAEMON_BATON_FLAG_READONLY) {
            t->readonly_enforced = true;
        }
        sync_raft_engine_if_needed(w->core, slot->engine_entry, t->strong_barrier_verified);
    } else {
        int http_st = 500;
        char err[256];
        EngineEntry *entry = NULL;
        if (daemon_registry_acquire(w->core, t->db_name, t->ref_kind, t->ref_name,
                                    t->readonly_enforced, &entry, &http_st,
                                    err, sizeof(err)) != 0) {
            /* On a Raft follower, opening a brand-new DB whose `meta/head` does not exist yet
             * fails because only the leader may bootstrap `meta/head`. Forward RW callers! */
            if (t->follower_speculative_ro && http_st != 400) {
                t->needs_leader_forward = true;
                t->finished = true;
                if (t->done_cb) t->done_cb(t, t->done_ctx);
                return;
            }
            const char *code = (http_st == 404) ? "NOT_FOUND"
                             : (http_st == 400) ? "BAD_REQUEST" : "INTERNAL";
            task_finish_error_envelope(w, t, http_st, code, 0, err);
            return;
        }
        if (entry->is_readonly) {
            t->readonly_enforced = true;
            t->follower_speculative_ro = false;
        }
        sync_raft_engine_if_needed(w->core, entry,
                                   t->strong_barrier_verified || t->min_raft_index > 0);
        db_conn *conn = NULL;
        int rc = db_conn_open(entry->engine, w->dbw, &conn);
        if (rc != DB_OK || !conn) {
            daemon_registry_release(w->core, entry);
            task_finish_error_envelope(w, t, 500, "INTERNAL", rc, "failed to open connection");
            return;
        }
        sqlite3_set_authorizer(db_conn_sqlite3(conn),
                               t->readonly_enforced ? daemon_ro_authorizer : daemon_rw_authorizer,
                               NULL);
        t->engine_entry = entry;
        t->conn = conn;
        t->owns_temp_conn = true;
    }

    daemon_buf_append_str(&t->resp_json, "{\"results\":[");
    daemon_task_pump(w, t);
}

void daemon_worker_pump_ready(DaemonWorker *w) {
    if (!w || !w->dbw) return;
    db_worker_poll(w->dbw, 0);
    int budget = 256;
    while (budget-- > 0) {
        db_stmt *st = db_worker_next_ready(w->dbw);
        if (!st) break;
        PipelineTask *match = NULL;
        for (PipelineTask *t = w->active_head; t; t = t->next_active) {
            if (t->cur_stmt == st) {
                match = t;
                break;
            }
        }
        if (match) {
            daemon_task_pump(w, match);
        }
    }
    if (budget < 0 && w->wake_fn) {
        w->wake_fn(w->wake_ctx);
    }
    if (db_worker_ready_count(w->dbw) > 0 && w->wake_fn) {
        w->wake_fn(w->wake_ctx);
    }
}

void daemon_worker_cancel_task(DaemonWorker *w, PipelineTask *t) {
    if (!w || !t || t->finished) return;
    t->interrupted = true;
    if (t->conn) {
        sqlite3_interrupt(db_conn_sqlite3(t->conn));
        atomic_fetch_add_explicit(&w->core->metrics.interrupts_total, 1, memory_order_relaxed);
    }
    daemon_task_pump(w, t);
}

void daemon_worker_housekeeping(DaemonWorker *w) {
    if (!w) return;
    uint64_t now = daemon_now_ms();

    /* 1. Reap idle interactive sessions past idle_tx_ms (MVCC snapshot-pin guardrail) */
    uint64_t idle_ttl = w->core->cfg.idle_tx_ms;
    if (idle_ttl > 0) {
        for (uint32_t i = 0; i < w->slot_cap; i++) {
            SessionSlot *s = &w->slots[i];
            if (s->in_use && !s->busy &&
                now >= s->last_active_ms &&
                (now - s->last_active_ms) >= idle_ttl) {
                worker_close_slot(w, s, true);
            }
        }
    }

    /* 2. Interrupt parked active tasks whose statement exceeded stmt_timeout_ms */
    uint64_t stmt_to = w->core->cfg.stmt_timeout_ms;
    if (stmt_to > 0) {
        PipelineTask *cur = w->active_head;
        while (cur) {
            PipelineTask *next = cur->next_active;
            if (cur->cur_stmt && now >= cur->stmt_start_ms &&
                (now - cur->stmt_start_ms) >= stmt_to) {
                sqlite3_interrupt(db_conn_sqlite3(cur->conn));
                daemon_task_pump(w, cur);
            }
            cur = next;
        }
    }
}

void daemon_core_watchdog_tick(DaemonCore *core) {
    if (!core || !core->workers) return;
    uint64_t now = daemon_now_ms();
    for (uint32_t i = 0; i < core->num_workers; i++) {
        DaemonWorker *w = &core->workers[i];
        pthread_mutex_lock(&w->watch_mu);
        if (w->running_db) {
            if (w->running_deadline_ms > 0 && now >= w->running_deadline_ms) {
                w->running_timed_out = true;
                sqlite3_interrupt(w->running_db);
            } else if (w->running_fd >= 0) {
                uint8_t peek = 0;
                ssize_t pr = recv(w->running_fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
                if (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    w->running_disconnected = true;
                    sqlite3_interrupt(w->running_db);
                }
            }
        }
        pthread_mutex_unlock(&w->watch_mu);
    }
}

void daemon_worker_drain_all(DaemonWorker *w) {
    if (!w) return;
    while (w->active_head) {
        PipelineTask *t = w->active_head;
        daemon_worker_cancel_task(w, t);
        if (!t->finished) {
            task_finish_error_envelope(w, t, 503, "SHUTTING_DOWN", 0, "daemon shutting down");
        }
    }
    for (uint32_t i = 0; i < w->slot_cap; i++) {
        if (w->slots[i].in_use) {
            worker_close_slot(w, &w->slots[i], false);
        }
    }
}

/* =========================================================================
 * Protocol-Agnostic Admin, Branching, Snapshot, Diff & Metrics Handlers
 * ========================================================================= */

int daemon_handle_list_dbs(DaemonCore *core, DaemonBuf *out) {
    daemon_buf_append_str(out, "{\"storage_mode\":");
    const char *sm = (core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) ? "single_db"
                   : (core->cfg.storage_mode == DAEMON_STORAGE_DATA_DIR)  ? "data_dir"
                   : "s3_prefix";
    daemon_buf_append_json_cstr(out, sm);
    daemon_buf_append_str(out, ",\"databases\":[");
    bool first = true;

    if (core->cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
        daemon_buf_append_str(out, "{\"name\":\"default\"");
        if (core->cfg.single_db_alias[0]) {
            daemon_buf_append_str(out, ",\"alias\":");
            daemon_buf_append_json_cstr(out, core->cfg.single_db_alias);
        }
        daemon_buf_append_char(out, '}');
        first = false;
    } else if (core->cfg.storage_mode == DAEMON_STORAGE_DATA_DIR) {
        DIR *dir = opendir(core->cfg.data_dir);
        if (dir) {
            struct dirent *de;
            while ((de = readdir(dir)) != NULL) {
                size_t len = strlen(de->d_name);
                if (len > 3 && strcmp(de->d_name + len - 3, ".db") == 0) {
                    char nm[65];
                    size_t nlen = len - 3;
                    if (nlen < sizeof(nm) &&
                        daemon_valid_db_name((const uint8_t *)de->d_name, (uint64_t)nlen)) {
                        memcpy(nm, de->d_name, nlen);
                        nm[nlen] = '\0';
                        if (!first) daemon_buf_append_char(out, ',');
                        daemon_buf_append_str(out, "{\"name\":");
                        daemon_buf_append_json_cstr(out, nm);
                        daemon_buf_append_char(out, '}');
                        first = false;
                    }
                }
            }
            closedir(dir);
        }
    } else {
        /* List currently open S3 DBs/refs from the registry */
        pthread_mutex_lock(&core->reg_mu);
        for (EngineEntry *e = core->engines_head; e; e = e->next) {
            if (e->closing) continue;
            if (!first) daemon_buf_append_char(out, ',');
            daemon_buf_append_str(out, "{\"name\":");
            daemon_buf_append_json_cstr(out, e->db_name);
            daemon_buf_append_str(out, ",\"ref_kind\":");
            daemon_buf_append_json_cstr(out, e->ref_kind == DB_REF_SNAPSHOT ? "snapshot" : "branch");
            daemon_buf_append_str(out, ",\"ref\":");
            daemon_buf_append_json_cstr(out, e->ref_name);
            daemon_buf_append_str(out, ",\"active_sessions\":");
            daemon_buf_append_u64(out, e->active_sessions);
            daemon_buf_append_char(out, '}');
            first = false;
        }
        pthread_mutex_unlock(&core->reg_mu);
    }

    daemon_buf_append_str(out, "]}");
    return 200;
}

int daemon_handle_db_stats(DaemonCore *core, const char *db_name, int ref_kind,
                           const char *ref_name, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, ref_kind, ref_name, true,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    db_stats ds;
    memset(&ds, 0, sizeof(ds));
    db_engine_stats(entry->engine, &ds);

    daemon_buf_append_str(out, "{\"db\":");
    daemon_buf_append_json_cstr(out, entry->db_name);
    daemon_buf_append_str(out, ",\"ref_kind\":");
    daemon_buf_append_json_cstr(out, entry->ref_kind == DB_REF_SNAPSHOT ? "snapshot" : "branch");
    daemon_buf_append_str(out, ",\"ref\":");
    daemon_buf_append_json_cstr(out, entry->ref_name[0] ? entry->ref_name : "main");
    daemon_buf_append_str(out, ",\"is_object\":");
    daemon_buf_append_str(out, entry->is_object ? "true" : "false");
    daemon_buf_append_str(out, ",\"commits\":");
    daemon_buf_append_u64(out, ds.commits);
    daemon_buf_append_str(out, ",\"group_commits\":");
    daemon_buf_append_u64(out, ds.group_commits);
    daemon_buf_append_str(out, ",\"conflicts\":");
    daemon_buf_append_u64(out, ds.conflicts);
    daemon_buf_append_str(out, ",\"commit_seq\":");
    daemon_buf_append_u64(out, ds.commit_seq);
    daemon_buf_append_str(out, ",\"active_snapshots\":");
    daemon_buf_append_u64(out, ds.active_snapshots);
    daemon_buf_append_str(out, ",\"fsyncs\":");
    daemon_buf_append_u64(out, ds.fsyncs);
    daemon_buf_append_str(out, ",\"checkpoints\":");
    daemon_buf_append_u64(out, ds.checkpoints);
    daemon_buf_append_str(out, ",\"wal_bytes\":");
    daemon_buf_append_u64(out, ds.wal_bytes);
    daemon_buf_append_str(out, ",\"epoch_retired\":");
    daemon_buf_append_u64(out, ds.epoch_retired);
    daemon_buf_append_str(out, ",\"epoch_reclaimed\":");
    daemon_buf_append_u64(out, ds.epoch_reclaimed);
    daemon_buf_append_str(out, ",\"max_snapshot_lag\":");
    daemon_buf_append_u64(out, ds.max_snapshot_lag);

    if (entry->is_object) {
        db_obj_stats os;
        memset(&os, 0, sizeof(os));
        if (db_engine_obj_stats(entry->engine, &os) == DB_OK) {
            daemon_buf_append_str(out, ",\"object_stats\":{\"gets\":");
            daemon_buf_append_u64(out, os.gets);
            daemon_buf_append_str(out, ",\"puts\":");
            daemon_buf_append_u64(out, os.puts);
            daemon_buf_append_str(out, ",\"cas_puts\":");
            daemon_buf_append_u64(out, os.cas_puts);
            daemon_buf_append_str(out, ",\"cas_conflicts\":");
            daemon_buf_append_u64(out, os.cas_conflicts);
            daemon_buf_append_str(out, ",\"deletes\":");
            daemon_buf_append_u64(out, os.deletes);
            daemon_buf_append_str(out, ",\"disk_cache_hits\":");
            daemon_buf_append_u64(out, os.disk_cache_hits);
            daemon_buf_append_str(out, ",\"ring_cache_hits\":");
            daemon_buf_append_u64(out, os.ring_cache_hits);
            daemon_buf_append_str(out, ",\"coalesced_hits\":");
            daemon_buf_append_u64(out, os.coalesced_hits);
            daemon_buf_append_str(out, ",\"bytes_read\":");
            daemon_buf_append_u64(out, os.bytes_read);
            daemon_buf_append_str(out, ",\"bytes_written\":");
            daemon_buf_append_u64(out, os.bytes_written);
            daemon_buf_append_char(out, '}');
        }
    }
    daemon_buf_append_char(out, '}');
    daemon_registry_release(core, entry);
    return 200;
}

int daemon_handle_checkpoint(DaemonCore *core, const char *db_name, int ref_kind,
                             const char *ref_name, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, ref_kind, ref_name, false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    uint64_t frames = 0;
    int rc = entry->is_object ? db_engine_flush(entry->engine)
                              : db_engine_checkpoint(entry->engine, &frames);
    bool is_raft_entry = entry->is_raft;
    daemon_registry_release(core, entry);
    if (rc != DB_OK) {
        daemon_format_error_json(out, "INTERNAL", rc, "checkpoint/flush failed");
        return 500;
    }
    if (is_raft_entry && core->raft != NULL) {
        if (raft_node_flush_s3(core->raft) != 0) {
            if (!raft_node_is_leader(core->raft)) {
                daemon_format_not_leader_json(core, out, "only the Raft leader can flush to S3");
                return 503;
            }
            daemon_format_error_json(out, "INTERNAL", 0, "Raft S3 flush failed");
            return 500;
        }
        RaftNodeStats rs;
        memset(&rs, 0, sizeof(rs));
        raft_node_get_stats(core->raft, &rs);
        daemon_buf_append_str(out, "{\"ok\":true,\"frames_written\":0,\"s3_flushed_index\":");
        daemon_buf_append_u64(out, rs.s3_flushed_index);
        daemon_buf_append_char(out, '}');
        return 200;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"frames_written\":");
    daemon_buf_append_u64(out, frames);
    daemon_buf_append_char(out, '}');
    return 200;
}

int daemon_handle_sync(DaemonCore *core, const char *db_name, int ref_kind,
                       const char *ref_name, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, ref_kind, ref_name, true,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "sync is only supported on object-storage databases");
        return 400;
    }
    int updated = 0;
    int rc = db_engine_sync_remote(entry->engine, &updated);
    daemon_registry_release(core, entry);
    if (rc != DB_OK) {
        daemon_format_error_json(out, "INTERNAL", rc, "remote sync failed");
        return 500;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"updated\":");
    daemon_buf_append_str(out, updated ? "true}" : "false}");
    return 200;
}

int daemon_handle_sweep(DaemonCore *core, const char *db_name, int has_grace_ms,
                        int64_t grace_ms, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "sweep is only supported on object-storage databases");
        return 400;
    }
    db_sweep_stats ss;
    memset(&ss, 0, sizeof(ss));
    int rc = db_engine_sweep_objects(entry->engine, has_grace_ms ? grace_ms : -1, &ss);
    daemon_registry_release(core, entry);
    if (rc != DB_OK) {
        daemon_format_error_json(out, "INTERNAL", rc, "object sweep failed");
        return 500;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"branches_scanned\":");
    daemon_buf_append_u64(out, ss.branches_scanned);
    daemon_buf_append_str(out, ",\"snapshots_scanned\":");
    daemon_buf_append_u64(out, ss.snapshots_scanned);
    daemon_buf_append_str(out, ",\"live_segs\":");
    daemon_buf_append_u64(out, ss.live_segs);
    daemon_buf_append_str(out, ",\"segs_deleted\":");
    daemon_buf_append_u64(out, ss.segs_deleted);
    daemon_buf_append_str(out, ",\"heads_deleted\":");
    daemon_buf_append_u64(out, ss.heads_deleted);
    daemon_buf_append_str(out, ",\"segs_kept_grace\":");
    daemon_buf_append_u64(out, ss.segs_kept_grace);
    daemon_buf_append_str(out, ",\"segs_dropped_live\":");
    daemon_buf_append_u64(out, ss.segs_dropped_live);
    daemon_buf_append_char(out, '}');
    return 200;
}

typedef struct ListJsonCtx {
    DaemonBuf *out;
    bool       first;
} ListJsonCtx;

static int branch_list_cb(void *user_data, const db_branch_info *info) {
    ListJsonCtx *ctx = (ListJsonCtx *)user_data;
    if (!ctx->first) daemon_buf_append_char(ctx->out, ',');
    ctx->first = false;
    daemon_buf_append_str(ctx->out, "{\"name\":");
    daemon_buf_append_json_cstr(ctx->out, info->name ? info->name : "");
    daemon_buf_append_str(ctx->out, ",\"parent\":");
    if (info->parent && *info->parent) daemon_buf_append_json_cstr(ctx->out, info->parent);
    else daemon_buf_append_str(ctx->out, "null");
    daemon_buf_append_str(ctx->out, ",\"parent_is_snapshot\":");
    daemon_buf_append_str(ctx->out, info->parent_is_snapshot ? "true" : "false");
    daemon_buf_append_str(ctx->out, ",\"fork_txid\":");
    daemon_buf_append_u64(ctx->out, info->fork_txid);
    daemon_buf_append_str(ctx->out, ",\"created_at_ms\":");
    daemon_buf_append_u64(ctx->out, info->created_at_ms);
    daemon_buf_append_char(ctx->out, '}');
    return ctx->out->overflow ? 1 : 0;
}

static int snapshot_list_cb(void *user_data, const db_snapshot_info *info) {
    ListJsonCtx *ctx = (ListJsonCtx *)user_data;
    if (!ctx->first) daemon_buf_append_char(ctx->out, ',');
    ctx->first = false;
    daemon_buf_append_str(ctx->out, "{\"name\":");
    daemon_buf_append_json_cstr(ctx->out, info->name ? info->name : "");
    daemon_buf_append_str(ctx->out, ",\"source_branch\":");
    daemon_buf_append_json_cstr(ctx->out, info->source_branch ? info->source_branch : "main");
    daemon_buf_append_str(ctx->out, ",\"txid\":");
    daemon_buf_append_u64(ctx->out, info->txid);
    daemon_buf_append_str(ctx->out, ",\"created_at_ms\":");
    daemon_buf_append_u64(ctx->out, info->created_at_ms);
    daemon_buf_append_char(ctx->out, '}');
    return ctx->out->overflow ? 1 : 0;
}

static void flush_cached_branch_if_open(DaemonCore *core, const char *canon_db,
                                        const char *branch_name) {
    if (!branch_name || !*branch_name) return;
    EngineEntry *hit = NULL;
    pthread_mutex_lock(&core->reg_mu);
    hit = registry_find_locked(core, canon_db, DB_REF_BRANCH, branch_name);
    if (hit) hit->refcount++;
    pthread_mutex_unlock(&core->reg_mu);
    if (hit) {
        db_engine_flush(hit->engine);
        daemon_registry_release(core, hit);
    }
}

static void sync_cached_ref_if_open(DaemonCore *core, const char *canon_db,
                                    int ref_kind, const char *ref_name) {
    EngineEntry *hit = NULL;
    pthread_mutex_lock(&core->reg_mu);
    hit = registry_find_locked(core, canon_db, ref_kind, ref_name);
    if (hit) hit->refcount++;
    pthread_mutex_unlock(&core->reg_mu);
    if (hit) {
        int updated = 0;
        db_engine_sync_remote(hit->engine, &updated);
        daemon_registry_release(core, hit);
    }
}

static int close_cached_ref_if_idle(DaemonCore *core, const char *canon_db,
                                    int ref_kind, const char *ref_name) {
    EngineEntry *evict = NULL;
    pthread_mutex_lock(&core->reg_mu);
    EngineEntry *hit = registry_find_locked(core, canon_db, ref_kind, ref_name);
    if (hit) {
        if (hit->active_sessions > 0 || hit->refcount > 0) {
            pthread_mutex_unlock(&core->reg_mu);
            return -1; /* Busy */
        }
        registry_unlink_locked(core, hit);
        evict = hit;
    }
    pthread_mutex_unlock(&core->reg_mu);
    if (evict) engine_entry_close_now(evict);
    return 0;
}

int daemon_handle_branch_list(DaemonCore *core, const char *db_name, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", true,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "branches require an object-storage database");
        return 400;
    }
    daemon_buf_append_str(out, "{\"branches\":[");
    ListJsonCtx ctx = { out, true };
    int rc = db_engine_branch_list(entry->engine, branch_list_cb, &ctx);
    daemon_registry_release(core, entry);
    if (rc != DB_OK) {
        daemon_buf_free(out);
        daemon_buf_init(out, 256, 0);
        daemon_format_error_json(out, "INTERNAL", rc, "failed to list branches");
        return 500;
    }
    daemon_buf_append_str(out, "]}");
    return 200;
}

int daemon_handle_branch_create(DaemonCore *core, const char *db_name,
                                const ParsedAdminReq *req, DaemonBuf *out) {
    if (!req || !daemon_admin_has_name(req)) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "missing branch 'name'");
        return 400;
    }
    char bname[129];
    daemon_admin_name_copy(req, (uint8_t *)bname, sizeof(bname));
    char from_name[129];
    from_name[0] = '\0';
    int from_kind = DB_REF_BRANCH;
    if (daemon_admin_has_from(req)) {
        from_kind = daemon_admin_from_kind(req);
        daemon_admin_from_copy(req, (uint8_t *)from_name, sizeof(from_name));
    }

    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "branches require an object-storage database");
        return 400;
    }
    /* Ensure source branch is flushed if open in our cache */
    if (from_kind == DB_REF_BRANCH && from_name[0] && strcmp(from_name, "main") != 0) {
        EngineEntry *src_e = NULL;
        pthread_mutex_lock(&core->reg_mu);
        src_e = registry_find_locked(core, entry->db_name, DB_REF_BRANCH, from_name);
        if (src_e) src_e->refcount++;
        pthread_mutex_unlock(&core->reg_mu);
        if (src_e) {
            db_engine_flush(src_e->engine);
            daemon_registry_release(core, src_e);
        }
    } else {
        db_engine_flush(entry->engine);
    }

    int rc = db_engine_branch_create(entry->engine, bname, from_kind,
                                     from_name[0] ? from_name : NULL);
    daemon_registry_release(core, entry);
    if (rc == DB_CONFLICT || rc == DB_CONSTRAINT) {
        daemon_format_error_json(out, "CONFLICT", rc, "branch already exists or conflict");
        return 409;
    }
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "source branch or snapshot not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to create branch");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"branch\":");
    daemon_buf_append_json_cstr(out, bname);
    daemon_buf_append_char(out, '}');
    return 201;
}

int daemon_handle_branch_delete(DaemonCore *core, const char *db_name,
                                const char *branch_name, DaemonBuf *out) {
    if (!branch_name || !*branch_name || strcmp(branch_name, "main") == 0) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "cannot delete branch 'main'");
        return 400;
    }
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "branches require an object-storage database");
        return 400;
    }
    if (close_cached_ref_if_idle(core, entry->db_name, DB_REF_BRANCH, branch_name) != 0) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "CONFLICT", 0,
                                 "branch has active sessions or in-flight requests");
        return 409;
    }
    int rc = db_engine_branch_delete(entry->engine, branch_name);
    daemon_registry_release(core, entry);
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "branch not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to delete branch");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"deleted\":");
    daemon_buf_append_json_cstr(out, branch_name);
    daemon_buf_append_char(out, '}');
    return 200;
}

int daemon_handle_branch_promote(DaemonCore *core, const char *db_name,
                                 const char *src_branch, const ParsedAdminReq *req,
                                 DaemonBuf *out) {
    char target[129];
    snprintf(target, sizeof(target), "main");
    int flags = DB_PROMOTE_FAST_FORWARD;
    if (req) {
        if (daemon_admin_has_target(req)) {
            daemon_admin_target_copy(req, (uint8_t *)target, sizeof(target));
        }
        if (daemon_admin_force(req)) flags = DB_PROMOTE_FORCE;
    }

    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "branches require an object-storage database");
        return 400;
    }
    /* Flush source branch if open locally */
    EngineEntry *src_e = NULL;
    pthread_mutex_lock(&core->reg_mu);
    src_e = registry_find_locked(core, entry->db_name, DB_REF_BRANCH, src_branch);
    if (src_e) src_e->refcount++;
    pthread_mutex_unlock(&core->reg_mu);
    if (src_e) {
        db_engine_flush(src_e->engine);
        daemon_registry_release(core, src_e);
    }

    int rc = db_engine_branch_promote(entry->engine, src_branch, target, flags);
    if (rc == DB_OK) {
        int updated = 0;
        db_engine_sync_remote(entry->engine, &updated);
        if (strcmp(target, "main") != 0) {
            sync_cached_ref_if_open(core, entry->db_name, DB_REF_BRANCH, target);
        }
    }
    daemon_registry_release(core, entry);
    if (rc == DB_CONFLICT) {
        daemon_format_error_json(out, "CONFLICT", rc,
                                 "target branch diverged (pass force=true to overwrite)");
        return 409;
    }
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "branch not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to promote branch");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"source\":");
    daemon_buf_append_json_cstr(out, src_branch);
    daemon_buf_append_str(out, ",\"target\":");
    daemon_buf_append_json_cstr(out, target);
    daemon_buf_append_char(out, '}');
    return 200;
}

int daemon_handle_branch_reset(DaemonCore *core, const char *db_name,
                               const char *target_branch, const ParsedAdminReq *req,
                               DaemonBuf *out) {
    if (!req || !daemon_admin_has_from(req)) {
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "missing 'from' or 'from_snapshot' ref");
        return 400;
    }
    char from_name[129];
    daemon_admin_from_copy(req, (uint8_t *)from_name, sizeof(from_name));
    int from_kind = daemon_admin_from_kind(req);

    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "branches require an object-storage database");
        return 400;
    }
    int rc = db_engine_branch_reset(entry->engine, target_branch, from_kind, from_name);
    if (rc == DB_OK) {
        int updated = 0;
        db_engine_sync_remote(entry->engine, &updated);
        if (target_branch && strcmp(target_branch, "main") != 0) {
            sync_cached_ref_if_open(core, entry->db_name, DB_REF_BRANCH, target_branch);
        }
    }
    daemon_registry_release(core, entry);
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "branch or source ref not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to reset branch");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"branch\":");
    daemon_buf_append_json_cstr(out, target_branch);
    daemon_buf_append_str(out, ",\"reset_to\":");
    daemon_buf_append_json_cstr(out, from_name);
    daemon_buf_append_char(out, '}');
    return 200;
}

int daemon_handle_snapshot_list(DaemonCore *core, const char *db_name, DaemonBuf *out) {
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", true,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "snapshots require an object-storage database");
        return 400;
    }
    daemon_buf_append_str(out, "{\"snapshots\":[");
    ListJsonCtx ctx = { out, true };
    int rc = db_engine_snapshot_list(entry->engine, snapshot_list_cb, &ctx);
    daemon_registry_release(core, entry);
    if (rc != DB_OK) {
        daemon_buf_free(out);
        daemon_buf_init(out, 256, 0);
        daemon_format_error_json(out, "INTERNAL", rc, "failed to list snapshots");
        return 500;
    }
    daemon_buf_append_str(out, "]}");
    return 200;
}

int daemon_handle_snapshot_create(DaemonCore *core, const char *db_name,
                                  const ParsedAdminReq *req, DaemonBuf *out) {
    if (!req || !daemon_admin_has_name(req)) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "missing snapshot 'name'");
        return 400;
    }
    char sname[129];
    daemon_admin_name_copy(req, (uint8_t *)sname, sizeof(sname));
    char src_branch[129];
    src_branch[0] = '\0';
    if (daemon_admin_has_from(req)) {
        daemon_admin_from_copy(req, (uint8_t *)src_branch, sizeof(src_branch));
    }

    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "snapshots require an object-storage database");
        return 400;
    }
    if (src_branch[0] && strcmp(src_branch, "main") != 0) {
        EngineEntry *src_e = NULL;
        pthread_mutex_lock(&core->reg_mu);
        src_e = registry_find_locked(core, entry->db_name, DB_REF_BRANCH, src_branch);
        if (src_e) src_e->refcount++;
        pthread_mutex_unlock(&core->reg_mu);
        if (src_e) {
            db_engine_flush(src_e->engine);
            daemon_registry_release(core, src_e);
        }
    } else {
        db_engine_flush(entry->engine);
    }

    int rc = db_engine_snapshot_create(entry->engine, sname,
                                       src_branch[0] ? src_branch : NULL);
    daemon_registry_release(core, entry);
    if (rc == DB_CONFLICT || rc == DB_CONSTRAINT) {
        daemon_format_error_json(out, "CONFLICT", rc, "snapshot already exists");
        return 409;
    }
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "source branch not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to create snapshot");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"snapshot\":");
    daemon_buf_append_json_cstr(out, sname);
    daemon_buf_append_char(out, '}');
    return 201;
}

int daemon_handle_snapshot_delete(DaemonCore *core, const char *db_name,
                                  const char *snap_name, DaemonBuf *out) {
    if (!snap_name || !*snap_name) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "missing snapshot name");
        return 400;
    }
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", false,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "snapshots require an object-storage database");
        return 400;
    }
    if (close_cached_ref_if_idle(core, entry->db_name, DB_REF_SNAPSHOT, snap_name) != 0) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "CONFLICT", 0,
                                 "snapshot has active sessions or in-flight requests");
        return 409;
    }
    int rc = db_engine_snapshot_delete(entry->engine, snap_name);
    daemon_registry_release(core, entry);
    if (rc == DB_NOTFOUND) {
        daemon_format_error_json(out, "NOT_FOUND", rc, "snapshot not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_format_error_json(out, "BAD_REQUEST", rc, "failed to delete snapshot");
        return 400;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"deleted\":");
    daemon_buf_append_json_cstr(out, snap_name);
    daemon_buf_append_char(out, '}');
    return 200;
}

static const char *diff_kind_name(int k) {
    switch (k) {
        case DB_DIFF_TABLE_ADD:    return "table_add";
        case DB_DIFF_TABLE_DROP:   return "table_drop";
        case DB_DIFF_TABLE_SCHEMA: return "table_schema";
        case DB_DIFF_INDEX_ADD:    return "index_add";
        case DB_DIFF_INDEX_DROP:   return "index_drop";
        case DB_DIFF_ROW_INSERT:   return "row_insert";
        case DB_DIFF_ROW_DELETE:   return "row_delete";
        case DB_DIFF_ROW_UPDATE:   return "row_update";
        default:                   return "unknown";
    }
}

static void append_b64_json_field(DaemonBuf *out, const uint8_t *bytes, size_t len) {
    if (!bytes || len == 0) {
        daemon_buf_append_str(out, "null");
        return;
    }
    size_t cap = ((len + 2) / 3) * 4 + 2;
    uint8_t *tmp = (uint8_t *)malloc(cap);
    if (!tmp) {
        out->overflow = true;
        return;
    }
    int64_t elen = daemon_b64_encode(bytes, (uint64_t)len, tmp, (uint64_t)cap);
    if (elen >= 0) {
        daemon_buf_append_char(out, '"');
        daemon_buf_append(out, tmp, (size_t)elen);
        daemon_buf_append_char(out, '"');
    } else {
        daemon_buf_append_str(out, "null");
    }
    free(tmp);
}

static int diff_entry_cb(void *user_data, const db_diff_entry *e) {
    ListJsonCtx *ctx = (ListJsonCtx *)user_data;
    if (!ctx->first) daemon_buf_append_char(ctx->out, ',');
    ctx->first = false;
    daemon_buf_append_str(ctx->out, "{\"kind\":");
    daemon_buf_append_json_cstr(ctx->out, diff_kind_name(e->kind));
    daemon_buf_append_str(ctx->out, ",\"table_id\":");
    daemon_buf_append_u64(ctx->out, e->table_id);
    daemon_buf_append_str(ctx->out, ",\"rowid\":");
    daemon_buf_append_i64(ctx->out, e->rowid);
    daemon_buf_append_str(ctx->out, ",\"name\":");
    daemon_buf_append_json_cstr(ctx->out, e->name ? e->name : "");
    bool is_schema = (e->kind <= DB_DIFF_INDEX_DROP);
    if (is_schema) {
        daemon_buf_append_str(ctx->out, ",\"old_sql\":");
        if (e->old_bytes && e->old_len > 0)
            daemon_buf_append_json_str(ctx->out, (const char *)e->old_bytes, e->old_len);
        else daemon_buf_append_str(ctx->out, "null");
        daemon_buf_append_str(ctx->out, ",\"new_sql\":");
        if (e->new_bytes && e->new_len > 0)
            daemon_buf_append_json_str(ctx->out, (const char *)e->new_bytes, e->new_len);
        else daemon_buf_append_str(ctx->out, "null");
    } else {
        daemon_buf_append_str(ctx->out, ",\"old_record_base64\":");
        append_b64_json_field(ctx->out, e->old_bytes, e->old_len);
        daemon_buf_append_str(ctx->out, ",\"new_record_base64\":");
        append_b64_json_field(ctx->out, e->new_bytes, e->new_len);
    }
    daemon_buf_append_char(ctx->out, '}');
    return ctx->out->overflow ? 1 : 0;
}

int daemon_handle_diff(DaemonCore *core, const char *db_name,
                       int from_kind, const char *from_name,
                       int to_kind, const char *to_name,
                       int include_add_drop, DaemonBuf *out) {
    if (!from_name || !*from_name || !to_name || !*to_name) {
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "diff requires 'from' and 'to' query parameters");
        return 400;
    }
    EngineEntry *entry = NULL;
    int st = 500;
    char err[256];
    if (daemon_registry_acquire(core, db_name, DB_REF_BRANCH, "main", true,
                                &entry, &st, err, sizeof(err)) != 0) {
        daemon_format_error_json(out, st == 404 ? "NOT_FOUND" : "BAD_REQUEST", 0, err);
        return st;
    }
    if (!entry->is_object) {
        daemon_registry_release(core, entry);
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "diff requires an object-storage database");
        return 400;
    }

    if (from_kind == DB_REF_BRANCH) flush_cached_branch_if_open(core, entry->db_name, from_name);
    if (to_kind == DB_REF_BRANCH) flush_cached_branch_if_open(core, entry->db_name, to_name);

    daemon_buf_append_str(out, "{\"entries\":[");
    ListJsonCtx ctx = { out, true };
    db_diff_stats ds;
    memset(&ds, 0, sizeof(ds));
    int rc = db_engine_diff(entry->engine, from_kind, from_name, to_kind, to_name,
                            include_add_drop ? DB_DIFF_INCLUDE_ADD_DROP_ROWS : DB_DIFF_DEFAULT,
                            diff_entry_cb, &ctx, &ds);
    daemon_registry_release(core, entry);

    if (rc == DB_NOTFOUND) {
        daemon_buf_free(out);
        daemon_buf_init(out, 256, 0);
        daemon_format_error_json(out, "NOT_FOUND", rc, "diff ref not found");
        return 404;
    }
    if (rc != DB_OK) {
        daemon_buf_free(out);
        daemon_buf_init(out, 256, 0);
        daemon_format_error_json(out, "INTERNAL", rc, "diff failed");
        return 500;
    }
    daemon_buf_append_str(out, "],\"stats\":{\"entry_count\":");
    daemon_buf_append_u64(out, ds.entry_count);
    daemon_buf_append_str(out, ",\"subtrees_pruned\":");
    daemon_buf_append_u64(out, ds.subtrees_pruned);
    daemon_buf_append_str(out, ",\"pages_loaded\":");
    daemon_buf_append_u64(out, ds.pages_loaded);
    daemon_buf_append_str(out, "}}");
    return 200;
}

int daemon_handle_metrics_prometheus(DaemonCore *core, DaemonBuf *out) {
    const DaemonMetrics *m = &core->metrics;
    char tmp[1024];
    int n = snprintf(tmp, sizeof(tmp),
        "# TYPE sqlite_mvccd_requests_total counter\n"
        "sqlite_mvccd_requests_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_requests_in_flight gauge\n"
        "sqlite_mvccd_requests_in_flight %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_errors_total counter\n"
        "sqlite_mvccd_errors_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_conflicts_total counter\n"
        "sqlite_mvccd_conflicts_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_sessions_created_total counter\n"
        "sqlite_mvccd_sessions_created_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_sessions_active gauge\n"
        "sqlite_mvccd_sessions_active %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_sessions_expired_total counter\n"
        "sqlite_mvccd_sessions_expired_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_timeouts_total counter\n"
        "sqlite_mvccd_timeouts_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_interrupts_total counter\n"
        "sqlite_mvccd_interrupts_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_engines_open gauge\n"
        "sqlite_mvccd_engines_open %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_engines_evicted_total counter\n"
        "sqlite_mvccd_engines_evicted_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_bytes_in_total counter\n"
        "sqlite_mvccd_bytes_in_total %" PRIu64 "\n"
        "# TYPE sqlite_mvccd_bytes_out_total counter\n"
        "sqlite_mvccd_bytes_out_total %" PRIu64 "\n",
        atomic_load_explicit(&m->requests_total, memory_order_relaxed),
        atomic_load_explicit(&m->requests_in_flight, memory_order_relaxed),
        atomic_load_explicit(&m->errors_total, memory_order_relaxed),
        atomic_load_explicit(&m->conflicts_total, memory_order_relaxed),
        atomic_load_explicit(&m->sessions_created, memory_order_relaxed),
        atomic_load_explicit(&m->sessions_active, memory_order_relaxed),
        atomic_load_explicit(&m->sessions_expired, memory_order_relaxed),
        atomic_load_explicit(&m->timeouts_total, memory_order_relaxed),
        atomic_load_explicit(&m->interrupts_total, memory_order_relaxed),
        atomic_load_explicit(&m->engines_open, memory_order_relaxed),
        atomic_load_explicit(&m->engines_evicted, memory_order_relaxed),
        atomic_load_explicit(&m->bytes_in, memory_order_relaxed),
        atomic_load_explicit(&m->bytes_out, memory_order_relaxed));
    if (n > 0) daemon_buf_append(out, tmp, (size_t)n);
    if (core->raft != NULL) {
        RaftNodeStats rs;
        memset(&rs, 0, sizeof(rs));
        raft_node_get_stats(core->raft, &rs);
        char rtmp[1024];
        int rn = snprintf(rtmp, sizeof(rtmp),
            "# TYPE sqlite_mvccd_raft_forwarded_total counter\n"
            "sqlite_mvccd_raft_forwarded_total %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_not_leader_total counter\n"
            "sqlite_mvccd_raft_not_leader_total %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_ryw_waits_total counter\n"
            "sqlite_mvccd_raft_ryw_waits_total %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_role gauge\n"
            "sqlite_mvccd_raft_role %u\n"
            "# TYPE sqlite_mvccd_raft_term gauge\n"
            "sqlite_mvccd_raft_term %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_commit_index gauge\n"
            "sqlite_mvccd_raft_commit_index %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_last_applied gauge\n"
            "sqlite_mvccd_raft_last_applied %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_s3_flushed_index gauge\n"
            "sqlite_mvccd_raft_s3_flushed_index %" PRIu64 "\n"
            "# TYPE sqlite_mvccd_raft_dirty_objects gauge\n"
            "sqlite_mvccd_raft_dirty_objects %" PRIu64 "\n",
            atomic_load_explicit(&m->raft_forwarded_total, memory_order_relaxed),
            atomic_load_explicit(&m->raft_not_leader_total, memory_order_relaxed),
            atomic_load_explicit(&m->raft_ryw_waits_total, memory_order_relaxed),
            (unsigned)rs.role,
            rs.term,
            rs.commit_index,
            rs.last_applied,
            rs.s3_flushed_index,
            rs.dirty_objects);
        if (rn > 0) daemon_buf_append(out, rtmp, (size_t)rn);
    }
    return 200;
}

int daemon_handle_cluster_info(DaemonCore *core, DaemonBuf *out) {
    if (!core->raft) {
        daemon_buf_append_str(out, "{\"mode\":\"standalone\",\"role\":\"standalone\"");
        if (core->cfg.base_url[0] != '\0') {
            daemon_buf_append_str(out, ",\"base_url\":");
            daemon_buf_append_json_cstr(out, core->cfg.base_url);
        }
        daemon_buf_append_char(out, '}');
        return 200;
    }

    RaftNodeStats rs;
    memset(&rs, 0, sizeof(rs));
    raft_node_get_stats(core->raft, &rs);
    int healthy = raft_node_is_healthy(core->raft);
    const char *role_str = (rs.role == 2) ? "leader" : (rs.role == 1 ? "candidate" : "follower");

    char lurl[256] = {0};
    bool has_lurl = (rs.leader_id != 0) &&
                    daemon_raft_peer_url(core, rs.leader_id, lurl, sizeof(lurl));
    char surl[256] = {0};
    bool has_surl = daemon_raft_self_url(core, surl, sizeof(surl));

    daemon_buf_append_str(out, "{\"mode\":\"raft\",\"node_id\":");
    daemon_buf_append_u64(out, core->cfg.raft_id);
    daemon_buf_append_str(out, ",\"role\":");
    daemon_buf_append_json_cstr(out, role_str);
    daemon_buf_append_str(out, ",\"healthy\":");
    daemon_buf_append_str(out, healthy ? "true" : "false");
    daemon_buf_append_str(out, ",\"term\":");
    daemon_buf_append_u64(out, rs.term);
    daemon_buf_append_str(out, ",\"leader_id\":");
    if (rs.leader_id != 0) daemon_buf_append_u64(out, rs.leader_id);
    else daemon_buf_append_str(out, "null");
    daemon_buf_append_str(out, ",\"leader_url\":");
    if (has_lurl) daemon_buf_append_json_cstr(out, lurl);
    else daemon_buf_append_str(out, "null");
    daemon_buf_append_str(out, ",\"self_url\":");
    if (has_surl) daemon_buf_append_json_cstr(out, surl);
    else daemon_buf_append_str(out, "null");
    daemon_buf_append_str(out, ",\"commit_index\":");
    daemon_buf_append_u64(out, rs.commit_index);
    daemon_buf_append_str(out, ",\"last_applied\":");
    daemon_buf_append_u64(out, rs.last_applied);
    daemon_buf_append_str(out, ",\"s3_flushed_index\":");
    daemon_buf_append_u64(out, rs.s3_flushed_index);
    daemon_buf_append_str(out, ",\"dirty_objects\":");
    daemon_buf_append_u64(out, rs.dirty_objects);
    daemon_buf_append_str(out, ",\"dirty_bytes\":");
    daemon_buf_append_u64(out, rs.dirty_bytes);
    daemon_buf_append_str(out, ",\"wal_bytes\":");
    daemon_buf_append_u64(out, rs.wal_bytes);
    daemon_buf_append_str(out, ",\"forwarding_enabled\":");
    daemon_buf_append_str(out, core->cfg.raft_no_forward ? "false" : "true");
    daemon_buf_append_str(out, ",\"member_count\":");
    daemon_buf_append_u64(out, rs.member_count);
    daemon_buf_append_str(out, ",\"voter_count\":");
    daemon_buf_append_u64(out, rs.voter_count);
    daemon_buf_append_str(out, ",\"self_is_voter\":");
    daemon_buf_append_str(out, rs.self_is_voter ? "true" : "false");
    daemon_buf_append_str(out, ",\"tls_enabled\":");
    daemon_buf_append_str(out, rs.tls_enabled ? "true" : "false");
    daemon_buf_append_str(out, ",\"last_pinned_snap\":");
    if (rs.last_pinned_snap[0]) daemon_buf_append_json_cstr(out, rs.last_pinned_snap);
    else daemon_buf_append_str(out, "null");
    daemon_buf_append_str(out, ",\"pinned_snap_count\":");
    daemon_buf_append_u64(out, rs.pinned_snap_count);
    daemon_buf_append_str(out, ",\"peers\":[");
    RaftMemberInfo mems[DAEMON_MAX_RAFT_PEERS];
    size_t n_mems = raft_node_get_members(core->raft, mems, DAEMON_MAX_RAFT_PEERS);
    for (size_t i = 0; i < n_mems; i++) {
        const RaftMemberInfo *m = &mems[i];
        if (i > 0) daemon_buf_append_char(out, ',');
        daemon_buf_append_str(out, "{\"node_id\":");
        daemon_buf_append_u64(out, m->node_id);
        daemon_buf_append_str(out, ",\"role\":");
        daemon_buf_append_json_cstr(out, m->is_voter ? "voter" : "learner");
        daemon_buf_append_str(out, ",\"raft_addr\":");
        daemon_buf_append_json_cstr(out, m->raft_addr);
        daemon_buf_append_str(out, ",\"http_url\":");
        if (m->http_url[0]) daemon_buf_append_json_cstr(out, m->http_url);
        else daemon_buf_append_str(out, "null");
        daemon_buf_append_str(out, ",\"tls_pin\":");
        if (m->tls_pin_sha256[0]) daemon_buf_append_json_cstr(out, m->tls_pin_sha256);
        else daemon_buf_append_str(out, "null");
        daemon_buf_append_str(out, ",\"is_self\":");
        daemon_buf_append_str(out, m->node_id == core->cfg.raft_id ? "true" : "false");
        daemon_buf_append_str(out, ",\"is_leader\":");
        daemon_buf_append_str(out, (rs.leader_id != 0 && m->node_id == rs.leader_id) ? "true" : "false");
        daemon_buf_append_char(out, '}');
    }
    daemon_buf_append_str(out, "]}");
    return 200;
}

static bool split_raft_host_port(const char *addr, char *host_out, size_t hcap, uint16_t *port_out) {
    if (!addr || !addr[0]) return false;
    *port_out = 0;
    if (addr[0] == '[') {
        const char *rb = strchr(addr + 1, ']');
        if (!rb || rb[1] != ':') return false;
        size_t hl = (size_t)(rb - (addr + 1));
        if (hl == 0 || hl >= hcap) return false;
        memcpy(host_out, addr + 1, hl);
        host_out[hl] = '\0';
        char *end = NULL;
        unsigned long p = strtoul(rb + 2, &end, 10);
        if (!end || *end != '\0' || p == 0 || p > 65535UL) return false;
        *port_out = (uint16_t)p;
        return true;
    }
    const char *col = strrchr(addr, ':');
    if (!col) return false;
    size_t hl = (size_t)(col - addr);
    if (hl == 0 || hl >= hcap) return false;
    memcpy(host_out, addr, hl);
    host_out[hl] = '\0';
    char *end = NULL;
    unsigned long p = strtoul(col + 1, &end, 10);
    if (!end || *end != '\0' || p == 0 || p > 65535UL) return false;
    *port_out = (uint16_t)p;
    return true;
}

int daemon_handle_cluster_member_upsert(DaemonCore *core,
                                        const ParsedMemberReq *req,
                                        DaemonBuf *out) {
    if (!core || !core->raft) {
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "cluster membership API requires Raft mode");
        return 400;
    }
    if (!req || !daemon_member_ok(req)) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "invalid member request");
        return 400;
    }
    if (!raft_node_is_leader(core->raft)) {
        daemon_format_not_leader_json(core, out, "membership changes require the Raft leader");
        return 503;
    }

    uint64_t nid = daemon_member_node_id(req);
    int role = daemon_member_role(req);
    char raddr[300] = {0};
    char hurl[256]  = {0};
    char tpin[65]   = {0};
    daemon_member_raft_addr_copy(req, (uint8_t *)raddr, sizeof(raddr));
    daemon_member_http_url_copy(req, (uint8_t *)hurl, sizeof(hurl));
    daemon_member_tls_pin_copy(req, (uint8_t *)tpin, sizeof(tpin));

    char host[256] = {0};
    uint16_t port = 0;
    if (raddr[0] != '\0') {
        if (!split_raft_host_port(raddr, host, sizeof(host), &port)) {
            daemon_format_error_json(out, "BAD_REQUEST", 0,
                                     "invalid raft_addr (expected host:port or [ipv6]:port)");
            return 400;
        }
    }

    int rc = -1;
    if (role == DAEMON_MEMBER_ROLE_LEARNER) {
        rc = raft_node_add_learner(core->raft, nid, host[0] ? host : NULL, port,
                                   hurl[0] ? hurl : NULL, tpin[0] ? tpin : NULL, 5000);
    } else if (role == DAEMON_MEMBER_ROLE_VOTER) {
        rc = raft_node_promote_voter(core->raft, nid, host[0] ? host : NULL, port,
                                     hurl[0] ? hurl : NULL, tpin[0] ? tpin : NULL, 5000);
    } else if (role == DAEMON_MEMBER_ROLE_DEMOTE) {
        rc = raft_node_demote_learner(core->raft, nid, 5000);
    }

    if (rc != 0) {
        if (!raft_node_is_leader(core->raft)) {
            daemon_format_not_leader_json(core, out, "lost leadership during membership change");
            return 503;
        }
        daemon_format_error_json(out, "CONFLICT", 0,
                                 "membership change rejected (invalid transition or change in flight)");
        return 409;
    }
    return daemon_handle_cluster_info(core, out);
}

int daemon_handle_cluster_member_delete(DaemonCore *core,
                                        uint64_t node_id,
                                        DaemonBuf *out) {
    if (!core || !core->raft) {
        daemon_format_error_json(out, "BAD_REQUEST", 0,
                                 "cluster membership API requires Raft mode");
        return 400;
    }
    if (node_id == 0) {
        daemon_format_error_json(out, "BAD_REQUEST", 0, "invalid node_id");
        return 400;
    }
    if (!raft_node_is_leader(core->raft)) {
        daemon_format_not_leader_json(core, out, "membership removal requires the Raft leader");
        return 503;
    }
    if (raft_node_remove_member(core->raft, node_id, 5000) != 0) {
        if (!raft_node_is_leader(core->raft)) {
            daemon_format_not_leader_json(core, out, "lost leadership during membership removal");
            return 503;
        }
        daemon_format_error_json(out, "CONFLICT", 0,
                                 "membership removal rejected (unknown node, last voter, or change in flight)");
        return 409;
    }
    daemon_buf_append_str(out, "{\"ok\":true,\"removed_node_id\":");
    daemon_buf_append_u64(out, node_id);
    daemon_buf_append_char(out, '}');
    return 200;
}
