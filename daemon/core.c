/*
 * daemon/core.c — Minimal POSIX OS & Raft Shims + C Lifecycle Wrapper over the
 *                 Zero-Unsafe Bedrock Daemon Core (`daemon/core.rkt`).
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Minimal POSIX OS Shims Imported by `daemon/sqlite-client.rkt`
 * ========================================================================= */

uint64_t daemon_os_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint32_t daemon_os_default_workers(void) {
    long ncpu = 4;
#ifdef _SC_NPROCESSORS_ONLN
    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
#endif
    if (ncpu < 1) ncpu = 2;
    if (ncpu > 16) ncpu = 16;
    return (uint32_t)ncpu;
}

void daemon_os_fill_random(uint8_t *dst, uint64_t n) {
    if (!dst || n == 0) return;
    int fd = open("/dev/urandom", O_RDONLY);
    uint64_t got = 0;
    if (fd >= 0) {
        while (got < n) {
            ssize_t r = read(fd, dst + got, (size_t)(n - got));
            if (r <= 0) break;
            got += (uint64_t)r;
        }
        close(fd);
    }
    if (got < n) {
        uint64_t s = daemon_os_now_ms() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)(uintptr_t)dst;
        for (uint64_t i = got; i < n; i++) {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            dst[i] = (uint8_t)((s * 2685821657736338717ULL) >> 56);
        }
    }
}

int32_t daemon_os_file_exists(const uint8_t *path, uint64_t len) {
    (void)len;
    if (!path || !path[0]) return 0;
    return (access((const char *)path, F_OK) == 0) ? 1 : 0;
}

int32_t daemon_os_peek_disconnected(int32_t fd) {
    if (fd < 0) return 0;
    uint8_t peek = 0;
    ssize_t pr = recv((int)fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
    if (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        return 1;
    }
    return 0;
}

typedef void (*DaemonDirListCb)(uint8_t *ctx, const uint8_t *name, uint64_t nlen);

void daemon_os_list_db_files(const uint8_t *dir, uint64_t dlen,
                             DaemonDirListCb cb, uint8_t *ctx) {
    (void)dlen;
    if (!dir || !dir[0] || !cb) return;
    DIR *d = opendir((const char *)dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t len = strlen(de->d_name);
        if (len > 0) {
            cb(ctx, (const uint8_t *)de->d_name, (uint64_t)len);
        }
    }
    closedir(d);
}

/* =========================================================================
 * Minimal Raft C-ABI Shims Imported by `daemon/sqlite-client.rkt`
 * ========================================================================= */

typedef struct DaemonRaftStatsC {
    uint8_t  role;
    uint8_t  self_is_voter;
    uint8_t  tls_enabled;
    uint8_t  pad0;
    uint32_t member_count;
    uint32_t voter_count;
    uint32_t pinned_snap_count;
    uint64_t term;
    uint64_t leader_id;
    uint64_t commit_index;
    uint64_t last_applied;
    uint64_t s3_flushed_index;
    uint64_t dirty_objects;
    uint64_t dirty_bytes;
    uint64_t wal_bytes;
} DaemonRaftStatsC;

typedef struct DaemonRaftMemberC {
    uint64_t       node_id;
    uint8_t        is_voter;
    const uint8_t *raft_addr;
    uint64_t       raft_addr_len;
    const uint8_t *http_url;
    uint64_t       http_url_len;
    const uint8_t *tls_pin;
    uint64_t       tls_pin_len;
} DaemonRaftMemberC;

typedef void (*DaemonRaftMemberCb)(uint8_t *ud, const DaemonRaftMemberC *info);

int32_t daemon_raft_open_engine(uint64_t raft_ptr,
                                const uint8_t *prefix, uint64_t prefix_len,
                                const uint8_t *cache_dir, uint64_t cache_dir_len,
                                uint64_t cache_mb,
                                int32_t ref_kind,
                                const uint8_t *ref_name, uint64_t ref_name_len,
                                int32_t open_flags,
                                uint8_t **out_eng) {
    (void)prefix_len;
    (void)ref_name_len;
    if (out_eng) *out_eng = NULL;
    if (raft_ptr == 0 || !out_eng) return DB_ERROR;
    RaftNodeHandle *raft = (RaftNodeHandle *)(uintptr_t)raft_ptr;
    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(raft, &rops, &rctx);
    const char *pfx = (prefix && prefix[0]) ? (const char *)prefix : "";
    const char *cdir = (cache_dir && cache_dir_len > 0 && cache_dir[0])
                           ? (const char *)cache_dir : NULL;
    const char *rname = (ref_name && ref_name[0]) ? (const char *)ref_name : "main";
    db_engine *eng = NULL;
    int rc = db_engine_open_object_ex(
        pfx, rops, rctx, 0,
        cdir, cache_mb, 16,
        ref_kind, rname, open_flags, &eng);
    if (rc == DB_OK && eng) {
        *out_eng = (uint8_t *)eng;
    }
    return (int32_t)rc;
}

int32_t daemon_raft_is_leader(uint64_t raft_ptr) {
    if (raft_ptr == 0) return 0;
    return raft_node_is_leader((RaftNodeHandle *)(uintptr_t)raft_ptr) ? 1 : 0;
}

int32_t daemon_raft_is_healthy(uint64_t raft_ptr) {
    if (raft_ptr == 0) return 0;
    return raft_node_is_healthy((RaftNodeHandle *)(uintptr_t)raft_ptr) ? 1 : 0;
}

uint64_t daemon_raft_leader_id(uint64_t raft_ptr) {
    if (raft_ptr == 0) return 0;
    return raft_node_leader_id((RaftNodeHandle *)(uintptr_t)raft_ptr);
}

uint64_t daemon_raft_term(uint64_t raft_ptr) {
    if (raft_ptr == 0) return 0;
    return raft_node_term((RaftNodeHandle *)(uintptr_t)raft_ptr);
}

uint64_t daemon_raft_last_applied(uint64_t raft_ptr) {
    if (raft_ptr == 0) return 0;
    return raft_node_last_applied((RaftNodeHandle *)(uintptr_t)raft_ptr);
}

int32_t daemon_raft_flush_s3(uint64_t raft_ptr) {
    if (raft_ptr == 0) return -1;
    return (int32_t)raft_node_flush_s3((RaftNodeHandle *)(uintptr_t)raft_ptr);
}

int32_t daemon_raft_read_barrier(uint64_t raft_ptr, uint32_t timeout_ms) {
    if (raft_ptr == 0) return -1;
    return (int32_t)raft_node_read_barrier((RaftNodeHandle *)(uintptr_t)raft_ptr, timeout_ms);
}

int64_t daemon_raft_peer_url_copy(uint64_t raft_ptr, uint64_t node_id,
                                  uint8_t *dst, uint64_t cap) {
    if (raft_ptr == 0 || node_id == 0 || !dst || cap == 0) return 0;
    RaftNodeHandle *raft = (RaftNodeHandle *)(uintptr_t)raft_ptr;
    RaftMemberInfo mems[DAEMON_MAX_RAFT_PEERS];
    size_t n = raft_node_get_members(raft, mems, DAEMON_MAX_RAFT_PEERS);
    for (size_t i = 0; i < n; i++) {
        if (mems[i].node_id == node_id) {
            size_t ulen = strlen(mems[i].http_url);
            if (ulen == 0) return 0;
            size_t take = (ulen < (size_t)cap) ? ulen : (size_t)cap;
            memcpy(dst, mems[i].http_url, take);
            return (int64_t)take;
        }
    }
    return 0;
}

void daemon_raft_get_stats_c(uint64_t raft_ptr, DaemonRaftStatsC *out,
                             uint8_t *snap_dst, uint64_t snap_cap,
                             uint64_t *out_snap_len) {
    if (out) memset(out, 0, sizeof(*out));
    if (out_snap_len) *out_snap_len = 0;
    if (raft_ptr == 0 || !out) return;
    RaftNodeStats rs;
    memset(&rs, 0, sizeof(rs));
    raft_node_get_stats((RaftNodeHandle *)(uintptr_t)raft_ptr, &rs);
    out->role              = rs.role;
    out->self_is_voter     = rs.self_is_voter;
    out->tls_enabled       = rs.tls_enabled;
    out->member_count      = rs.member_count;
    out->voter_count       = rs.voter_count;
    out->pinned_snap_count = rs.pinned_snap_count;
    out->term              = rs.term;
    out->leader_id         = rs.leader_id;
    out->commit_index      = rs.commit_index;
    out->last_applied      = rs.last_applied;
    out->s3_flushed_index  = rs.s3_flushed_index;
    out->dirty_objects     = rs.dirty_objects;
    out->dirty_bytes       = rs.dirty_bytes;
    out->wal_bytes         = rs.wal_bytes;
    if (snap_dst && snap_cap > 0 && rs.last_pinned_snap[0]) {
        size_t slen = strlen(rs.last_pinned_snap);
        size_t take = (slen < (size_t)snap_cap) ? slen : (size_t)snap_cap;
        memcpy(snap_dst, rs.last_pinned_snap, take);
        if (out_snap_len) *out_snap_len = (uint64_t)take;
    }
}

void daemon_raft_list_members_c(uint64_t raft_ptr, DaemonRaftMemberCb cb, uint8_t *ud) {
    if (raft_ptr == 0 || !cb) return;
    RaftMemberInfo mems[DAEMON_MAX_RAFT_PEERS];
    size_t n = raft_node_get_members((RaftNodeHandle *)(uintptr_t)raft_ptr,
                                     mems, DAEMON_MAX_RAFT_PEERS);
    for (size_t i = 0; i < n; i++) {
        DaemonRaftMemberC item;
        item.node_id       = mems[i].node_id;
        item.is_voter      = mems[i].is_voter;
        item.raft_addr     = (const uint8_t *)mems[i].raft_addr;
        item.raft_addr_len = (uint64_t)strlen(mems[i].raft_addr);
        item.http_url      = (const uint8_t *)mems[i].http_url;
        item.http_url_len  = (uint64_t)strlen(mems[i].http_url);
        item.tls_pin       = (const uint8_t *)mems[i].tls_pin_sha256;
        item.tls_pin_len   = (uint64_t)strlen(mems[i].tls_pin_sha256);
        cb(ud, &item);
    }
}

int32_t daemon_raft_member_upsert_c(uint64_t raft_ptr, int32_t role, uint64_t node_id,
                                    const uint8_t *host, uint64_t host_len, uint16_t port,
                                    const uint8_t *http_url, uint64_t http_url_len,
                                    const uint8_t *tls_pin, uint64_t tls_pin_len,
                                    uint32_t timeout_ms) {
    if (raft_ptr == 0) return -1;
    RaftNodeHandle *raft = (RaftNodeHandle *)(uintptr_t)raft_ptr;
    const char *h = (host && host_len > 0 && host[0]) ? (const char *)host : NULL;
    const char *u = (http_url && http_url_len > 0 && http_url[0]) ? (const char *)http_url : NULL;
    const char *p = (tls_pin && tls_pin_len > 0 && tls_pin[0]) ? (const char *)tls_pin : NULL;
    if (role == DAEMON_MEMBER_ROLE_LEARNER) {
        return (int32_t)raft_node_add_learner(raft, node_id, h, port, u, p, timeout_ms);
    }
    if (role == DAEMON_MEMBER_ROLE_VOTER) {
        return (int32_t)raft_node_promote_voter(raft, node_id, h, port, u, p, timeout_ms);
    }
    if (role == DAEMON_MEMBER_ROLE_DEMOTE) {
        return (int32_t)raft_node_demote_learner(raft, node_id, timeout_ms);
    }
    return -1;
}

int32_t daemon_raft_member_remove_c(uint64_t raft_ptr, uint64_t node_id, uint32_t timeout_ms) {
    if (raft_ptr == 0) return -1;
    return (int32_t)raft_node_remove_member((RaftNodeHandle *)(uintptr_t)raft_ptr, node_id, timeout_ms);
}

/* =========================================================================
 * Raft Topology Helpers & Multi-DB Callbacks -> Bedrock Core
 * ========================================================================= */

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

static void daemon_on_raft_head(void *ctx, const char *key,
                                const uint8_t *head_bytes, uint64_t head_len,
                                const char *etag, uint64_t etag_len) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !core->br || !key || !head_bytes || head_len == 0) return;
    static const uint8_t empty_byte = 0;
    daemon_br_core_on_raft_head(core->br,
                                (const uint8_t *)key, (uint64_t)strlen(key),
                                head_bytes, head_len,
                                (etag && etag_len > 0) ? (const uint8_t *)etag : &empty_byte,
                                (etag && etag_len > 0) ? etag_len : 0);
}

static void daemon_on_raft_snap(void *ctx) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !core->br) return;
    daemon_br_core_on_raft_snap(core->br);
}

static int daemon_on_raft_pin(void *ctx, const char *snap_name) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !core->br || !snap_name || !snap_name[0]) return -1;
    return (int)daemon_br_core_on_raft_pin(core->br,
                                           (const uint8_t *)snap_name,
                                           (uint64_t)strlen(snap_name));
}

static int daemon_on_raft_retire(void *ctx, uint32_t retain_count, int64_t grace_ms) {
    DaemonCore *core = (DaemonCore *)ctx;
    if (!core || !core->br || retain_count == 0) return -1;
    return (int)daemon_br_core_on_raft_retire(core->br, retain_count, grace_ms);
}

/* =========================================================================
 * C Lifecycle & Compatibility Wrappers
 * ========================================================================= */

uint64_t daemon_now_ms(void) {
    return daemon_os_now_ms();
}

void daemon_config_init_defaults(DaemonConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->storage_mode           = DAEMON_STORAGE_SINGLE_DB;
    snprintf(cfg->listen_addr, sizeof(cfg->listen_addr), "127.0.0.1:8080");
    cfg->num_workers            = daemon_os_default_workers();
    cfg->auto_create_dbs        = true;
    cfg->cache_mb               = 64;
    cfg->max_stale_ms           = DB_SYNC_STALE_DISABLED;
    cfg->idle_tx_ms             = 30000;
    cfg->stmt_timeout_ms        = 30000;
    cfg->time_slice_us          = 1000;
    cfg->max_snapshot_lag       = 0;
    cfg->max_conns              = 1024;
    cfg->max_sessions           = 1024;
    cfg->max_open_engines       = 64;
    cfg->engine_idle_ms         = 300000;
    cfg->max_header_bytes       = 16384;
    cfg->max_body_bytes         = 16ULL * 1024ULL * 1024ULL;
    cfg->max_rows_per_stmt      = 100000;
    cfg->max_response_bytes     = 32ULL * 1024ULL * 1024ULL;
    cfg->checkpoint_interval_ms = 0;
    cfg->sweep_interval_ms      = 0;
    cfg->raft_flush_ms          = 5000;
}

static void cfg_push_cstr(DaemonCoreCfg *bc, int32_t fid, const char *s) {
    if (s && s[0] != '\0') {
        daemon_br_cfg_set_str(bc, fid, (const uint8_t *)s, (uint64_t)strlen(s));
    }
}

DaemonCore *daemon_core_create(const DaemonConfig *cfg) {
    if (!cfg) return NULL;

    DaemonConfig cfg_copy = *cfg;
    RaftNodeHandle *raft = NULL;
    char raft_base_prefix[512] = {0};

    /* Optional Raft multi-node write-back tier */
    if (cfg_copy.raft_enabled) {
        if (cfg_copy.raft_id == 0 || cfg_copy.raft_dir[0] == '\0' ||
            cfg_copy.raft_peer_count == 0 ||
            cfg_copy.raft_peer_count > DAEMON_MAX_RAFT_PEERS) {
            return NULL;
        }
        const char *backing_uri = NULL;
        if (cfg_copy.storage_mode == DAEMON_STORAGE_S3_PREFIX) {
            backing_uri = cfg_copy.s3_base_uri;
        } else if (cfg_copy.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
            backing_uri = cfg_copy.single_db_uri;
        } else {
            return NULL;
        }
        if (!cfg_copy.raft_backing_ops &&
            (!backing_uri || strncmp(backing_uri, "s3://", 5) != 0)) {
            return NULL;
        }
        if (backing_uri) {
            extract_s3_uri_prefix(backing_uri, raft_base_prefix, sizeof(raft_base_prefix));
        }
        if (cfg_copy.base_url[0] == '\0') {
            for (size_t i = 0; i < cfg_copy.raft_peer_count; i++) {
                if (cfg_copy.raft_peers[i].node_id == cfg_copy.raft_id &&
                    cfg_copy.raft_peers[i].http_url[0] != '\0') {
                    snprintf(cfg_copy.base_url, sizeof(cfg_copy.base_url), "%s",
                             cfg_copy.raft_peers[i].http_url);
                    break;
                }
            }
        }

        RaftPeerAddr rpeers[DAEMON_MAX_RAFT_PEERS];
        RaftPeerExt  rpeers_ext[DAEMON_MAX_RAFT_PEERS];
        memset(rpeers, 0, sizeof(rpeers));
        memset(rpeers_ext, 0, sizeof(rpeers_ext));
        for (size_t i = 0; i < cfg_copy.raft_peer_count; i++) {
            rpeers[i].node_id          = cfg_copy.raft_peers[i].node_id;
            rpeers[i].host             = cfg_copy.raft_peers[i].raft_host;
            rpeers[i].port             = cfg_copy.raft_peers[i].raft_port;
            rpeers_ext[i].is_learner   = cfg_copy.raft_peers[i].is_learner ? 1 : 0;
            rpeers_ext[i].http_url     = cfg_copy.raft_peers[i].http_url[0]
                                           ? cfg_copy.raft_peers[i].http_url : NULL;
            rpeers_ext[i].tls_pin_sha256 = cfg_copy.raft_peers[i].tls_pin[0]
                                           ? cfg_copy.raft_peers[i].tls_pin : NULL;
        }
        RaftNodeConfig rcfg;
        memset(&rcfg, 0, sizeof(rcfg));
        rcfg.self_id         = cfg_copy.raft_id;
        rcfg.peers           = rpeers;
        rcfg.peers_ext       = rpeers_ext;
        rcfg.n_peers         = cfg_copy.raft_peer_count;
        rcfg.data_dir        = cfg_copy.raft_dir;
        rcfg.prefix          = raft_base_prefix;
        if (cfg_copy.raft_backing_ops && cfg_copy.raft_backing_ctx) {
            rcfg.backing_ops            = cfg_copy.raft_backing_ops;
            rcfg.backing_ctx            = cfg_copy.raft_backing_ctx;
            rcfg.take_backing_ownership = cfg_copy.raft_take_backing_ownership;
        } else {
            rcfg.backing_s3_uri         = backing_uri;
        }
        rcfg.flush_interval_ms = cfg_copy.raft_flush_ms;
        rcfg.heartbeat_ms      = cfg_copy.raft_heartbeat_ms;
        rcfg.election_min_ms   = cfg_copy.raft_election_min_ms;
        rcfg.election_max_ms   = cfg_copy.raft_election_max_ms;
        if (cfg_copy.raft_tls_cert[0]) {
            rcfg.tls_cert_path   = cfg_copy.raft_tls_cert;
            rcfg.tls_key_path    = cfg_copy.raft_tls_key;
            rcfg.tls_ca_path     = cfg_copy.raft_tls_ca[0] ? cfg_copy.raft_tls_ca : NULL;
            rcfg.tls_alpn        = cfg_copy.raft_tls_alpn[0] ? cfg_copy.raft_tls_alpn : NULL;
            rcfg.tls_require_pin = cfg_copy.raft_tls_require_pin ? 1 : 0;
        }
        rcfg.pin_retain_count  = cfg_copy.raft_pin_checkpoints;
        rcfg.pin_gc_grace_ms   = cfg_copy.raft_pin_grace_ms;

        if (raft_node_start(&rcfg, &raft) != 0 || !raft) {
            return NULL;
        }
    }

    DaemonCoreCfg *bc = daemon_br_cfg_new();
    if (!bc) {
        if (raft) raft_node_stop(raft);
        return NULL;
    }

    daemon_br_cfg_set_u64(bc, 0,  (uint64_t)cfg_copy.storage_mode);
    daemon_br_cfg_set_u64(bc, 1,  cfg_copy.auto_create_dbs ? 1 : 0);
    daemon_br_cfg_set_u64(bc, 2,  cfg_copy.quiet ? 1 : 0);
    daemon_br_cfg_set_u64(bc, 3,  cfg_copy.num_workers);
    daemon_br_cfg_set_u64(bc, 4,  cfg_copy.linger_ms);
    daemon_br_cfg_set_u64(bc, 5,  cfg_copy.flush_ms);
    daemon_br_cfg_set_u64(bc, 6,  cfg_copy.flush_max_commits);
    daemon_br_cfg_set_u64(bc, 7,  cfg_copy.sync_ms);
    daemon_br_cfg_set_u64(bc, 8,  cfg_copy.max_stale_ms);
    daemon_br_cfg_set_u64(bc, 9,  cfg_copy.max_conns);
    daemon_br_cfg_set_u64(bc, 10, cfg_copy.max_sessions);
    daemon_br_cfg_set_u64(bc, 11, cfg_copy.max_open_engines);
    daemon_br_cfg_set_u64(bc, 12, cfg_copy.cache_mb);
    daemon_br_cfg_set_u64(bc, 13, cfg_copy.idle_tx_ms);
    daemon_br_cfg_set_u64(bc, 14, cfg_copy.stmt_timeout_ms);
    daemon_br_cfg_set_u64(bc, 15, cfg_copy.max_snapshot_lag);
    daemon_br_cfg_set_u64(bc, 16, cfg_copy.engine_idle_ms);
    daemon_br_cfg_set_u64(bc, 17, cfg_copy.max_header_bytes);
    daemon_br_cfg_set_u64(bc, 18, cfg_copy.max_body_bytes);
    daemon_br_cfg_set_u64(bc, 19, cfg_copy.max_rows_per_stmt);
    daemon_br_cfg_set_u64(bc, 20, cfg_copy.max_response_bytes);
    daemon_br_cfg_set_u64(bc, 21, cfg_copy.checkpoint_interval_ms);
    daemon_br_cfg_set_u64(bc, 22, cfg_copy.sweep_interval_ms);
    daemon_br_cfg_set_u64(bc, 23, cfg_copy.raft_enabled ? 1 : 0);
    daemon_br_cfg_set_u64(bc, 24, cfg_copy.raft_id);
    daemon_br_cfg_set_u64(bc, 25, cfg_copy.raft_no_forward ? 1 : 0);
    daemon_br_cfg_set_u64(bc, 26, (uint64_t)(uintptr_t)raft);
    daemon_br_cfg_set_u64(bc, 27, cfg_copy.time_slice_us);

    cfg_push_cstr(bc, 0, cfg_copy.single_db_uri);
    cfg_push_cstr(bc, 1, cfg_copy.single_db_alias);
    cfg_push_cstr(bc, 2, cfg_copy.data_dir);
    cfg_push_cstr(bc, 3, cfg_copy.s3_base_uri);
    cfg_push_cstr(bc, 4, cfg_copy.cache_dir);
    cfg_push_cstr(bc, 5, cfg_copy.auth_token);
    cfg_push_cstr(bc, 6, cfg_copy.ro_token);
    cfg_push_cstr(bc, 7, cfg_copy.admin_token);
    if (cfg_copy.baton_secret_len > 0) {
        daemon_br_cfg_set_str(bc, 8, cfg_copy.baton_secret, (uint64_t)cfg_copy.baton_secret_len);
    }
    cfg_push_cstr(bc, 9, cfg_copy.base_url);
    cfg_push_cstr(bc, 10, raft_base_prefix);

    DaemonCoreHandle *br = daemon_br_core_new(bc);
    if (!br) {
        if (raft) raft_node_stop(raft);
        return NULL;
    }

    DaemonCore *core = (DaemonCore *)calloc(1, sizeof(DaemonCore));
    if (!core) {
        daemon_br_core_free(br);
        if (raft) raft_node_stop(raft);
        return NULL;
    }
    core->cfg = cfg_copy;
    core->br = br;
    core->raft = raft;
    snprintf(core->raft_base_prefix, sizeof(core->raft_base_prefix), "%s", raft_base_prefix);
    core->num_workers = daemon_br_core_num_workers(br);
    core->cfg.num_workers = core->num_workers;
    core->workers = (DaemonWorkerState **)calloc(core->num_workers, sizeof(DaemonWorkerState *));
    if (!core->workers) {
        daemon_core_destroy(core);
        return NULL;
    }
    for (uint32_t i = 0; i < core->num_workers; i++) {
        core->workers[i] = daemon_br_worker_new(br, (uint16_t)i);
        if (!core->workers[i]) {
            daemon_core_destroy(core);
            return NULL;
        }
    }

    if (core->raft) {
        raft_node_set_notify_callbacks(core->raft, daemon_on_raft_head,
                                       daemon_on_raft_snap, core);
        if (core->cfg.raft_pin_checkpoints > 0) {
            raft_node_set_pin_hooks(core->raft, daemon_on_raft_pin,
                                    daemon_on_raft_retire, core);
        }
    }
    return core;
}

void daemon_core_begin_shutdown(DaemonCore *core) {
    if (!core || !core->br) return;
    daemon_br_core_begin_shutdown(core->br);
}

void daemon_core_destroy(DaemonCore *core) {
    if (!core) return;
    daemon_core_begin_shutdown(core);
    if (core->workers) {
        for (uint32_t i = 0; i < core->num_workers; i++) {
            if (core->workers[i]) {
                daemon_br_worker_set_wake(core->workers[i], 0, 0);
                daemon_br_worker_drain_all(core->workers[i]);
                daemon_br_worker_free(core->workers[i]);
                core->workers[i] = NULL;
            }
        }
        free(core->workers);
        core->workers = NULL;
    }
    /* Detach Raft notify & pin hooks BEFORE closing open engines */
    if (core->raft) {
        raft_node_set_pin_hooks(core->raft, NULL, NULL, NULL);
        raft_node_set_notify_callbacks(core->raft, NULL, NULL, NULL);
    }
    if (core->br) {
        daemon_br_core_clear_registry(core->br);
        daemon_br_core_free(core->br);
        core->br = NULL;
    }
    if (core->raft) {
        raft_node_stop(core->raft);
        core->raft = NULL;
    }
    free(core);
}

void daemon_core_watchdog_tick(DaemonCore *core) {
    if (!core || !core->br) return;
    daemon_br_core_watchdog_tick(core->br);
}

void daemon_registry_maintenance_tick(DaemonCore *core) {
    if (!core || !core->br) return;
    daemon_br_core_maintenance_tick(core->br);
}

uint64_t daemon_core_metric_get(const DaemonCore *core, int metric_id) {
    if (!core || !core->br) return 0;
    return daemon_br_core_metric_get(core->br, (int32_t)metric_id);
}

void daemon_core_metric_add(DaemonCore *core, int metric_id, uint64_t delta) {
    if (!core || !core->br) return;
    daemon_br_core_metric_add(core->br, (int32_t)metric_id, delta);
}

void daemon_core_metric_sub(DaemonCore *core, int metric_id, uint64_t delta) {
    if (!core || !core->br) return;
    daemon_br_core_metric_sub(core->br, (int32_t)metric_id, delta);
}
