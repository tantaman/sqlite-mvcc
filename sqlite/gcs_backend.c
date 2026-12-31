/*
 * gcs_backend.c — Native Google Cloud Storage XML API dialect plugin.
 *
 * Implements `ObjHttpDialect` (`g_gcs_dialect`) and the `s3_os_create_gcs_client`
 * FFI entrypoint on top of the backend-agnostic HTTP/1.1 & libcurl reactors in
 * `sqlite/s3_store.c` (`obj_http_internal.h`):
 *   - OAuth2 Bearer authentication via `gcs_auth.c` (auto/bearer/token_file/adc/metadata/none)
 *   - Native `GOOG4-HMAC-SHA256` signing via 0-unsafe Z3-verified `bedrock_gcs_goog4_sign`
 *     (zero `x-amz-*` headers; signs `x-goog-if-generation-match` and `x-goog-user-project`)
 *   - Strict numeric `x-goog-if-generation-match` CAS preconditions (no unsafe `If-Match` fallback)
 *   - Composite `g:<generation>;e:<etag>` concurrency tokens + `If-None-Match` ETag extraction
 *   - GCS retryability (408/429/500/502/503/504), ambiguous CAS settling, and full-jitter backoff
 *
 * Can be omitted at compile time with `make ENABLE_GCS=0`.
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

#include "obj_http_internal.h"
#include "gcs_auth.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Verified 0-unsafe Bedrock GOOG4-HMAC-SHA256 signer (`sqlite/s3/s3-crypto.rkt`). */
extern int32_t bedrock_gcs_goog4_sign(
    const uint8_t *method,          uint64_t mlen,
    const uint8_t *canonical_uri,   uint64_t ulen,
    const uint8_t *canonical_query, uint64_t qlen,
    const uint8_t *host_hdr,        uint64_t hlen,
    const uint8_t *region,          uint64_t rlen,
    const uint8_t *access_key,      uint64_t aklen,
    const uint8_t *secret_key,      uint64_t sklen,
    const uint8_t *range_hdr,       uint64_t rglen,
    const uint8_t *if_none_match,   uint64_t inmlen,
    const uint8_t *goog_gen_match,  uint64_t gmlen,
    const uint8_t *goog_user_proj,  uint64_t uplen,
    const uint8_t *body,            uint64_t blen,
    const uint8_t *goog_date,       uint64_t dlen,
    uint8_t *out_payload_hex,       uint64_t phcap,
    uint8_t *out_auth,              uint64_t acap);

typedef struct GcsDialectCtx {
    GcsAuthProvider *auth;
    char             user_project[128];
} GcsDialectCtx;

static const uint8_t *gcs_nonnull_bytes(const void *p) {
    static const uint8_t k_empty[1] = { 0 };
    return p ? (const uint8_t *)p : k_empty;
}

/* =========================================================================
 * 1. Composite `g:<generation>;e:<etag>` Concurrency Token Helpers
 * ========================================================================= */

static int gcs_is_ascii_digits(const char *s, size_t len) {
    if (!s || len == 0) return 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

/* Compose GCS concurrency token `g:<generation>;e:<etag>` (or `g:<gen>` if no ETag). */
static size_t gcs_dialect_compose_token(const char *raw_etag, size_t etag_len,
                                        const char *raw_gen, size_t gen_len,
                                        char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (raw_gen && gen_len > 0 && gcs_is_ascii_digits(raw_gen, gen_len)) {
        int n;
        if (raw_etag && etag_len > 0) {
            n = snprintf(out, cap, "g:%.*s;e:%.*s",
                         (int)gen_len, raw_gen, (int)etag_len, raw_etag);
        } else {
            n = snprintf(out, cap, "g:%.*s", (int)gen_len, raw_gen);
        }
        if (n < 0) {
            out[0] = '\0';
            return 0;
        }
        return (size_t)n < cap ? (size_t)n : (cap - 1U);
    }
    if (raw_etag && etag_len > 0) {
        size_t cp = etag_len < (cap - 1U) ? etag_len : (cap - 1U);
        memcpy(out, raw_etag, cp);
        out[cp] = '\0';
        return cp;
    }
    return 0;
}

/* Extract strict decimal `<generation>` from `g:<generation>[;e:<etag>]`. Returns 1 if valid. */
static int gcs_extract_generation(const char *token, size_t tok_len, char *out, size_t cap) {
    if (!token || tok_len < 3 || token[0] != 'g' || token[1] != ':') return 0;
    const char *p = token + 2;
    const char *end = token + tok_len;
    const char *semi = (const char *)memchr(p, ';', (size_t)(end - p));
    size_t glen = semi ? (size_t)(semi - p) : (size_t)(end - p);
    if (glen == 0 || glen >= cap || !gcs_is_ascii_digits(p, glen)) return 0;
    memcpy(out, p, glen);
    out[glen] = '\0';
    return 1;
}

/* Extract `<etag>` from `g:<generation>;e:<etag>` (or pass through non-`g:` raw ETag). */
static int gcs_extract_etag(const char *token, size_t tok_len, char *out, size_t cap) {
    if (!token || tok_len == 0 || cap == 0) return 0;
    if (tok_len >= 2 && token[0] == 'g' && token[1] == ':') {
        const char *end = token + tok_len;
        const char *semi = (const char *)memchr(token, ';', tok_len);
        if (!semi || (size_t)(end - semi) < 4 || semi[1] != 'e' || semi[2] != ':') {
            return 0;
        }
        const char *ep = semi + 3;
        size_t elen = (size_t)(end - ep);
        if (elen == 0 || elen >= cap) return 0;
        memcpy(out, ep, elen);
        out[elen] = '\0';
        return 1;
    }
    if (tok_len >= cap) return 0;
    memcpy(out, token, tok_len);
    out[tok_len] = '\0';
    return 1;
}

/* =========================================================================
 * 2. ObjHttpDialect Callbacks for Google Cloud Storage XML API
 * ========================================================================= */

static int gcs_dialect_prepare_cas_precond(void *dialect_ctx,
                                           const char *if_match_etag, uint64_t etag_len,
                                           const char **out_hdr_name, char **out_hdr_val) {
    (void)dialect_ctx;
    *out_hdr_name = "x-goog-if-generation-match";
    if (!if_match_etag || etag_len == 0) {
        *out_hdr_val = obj_strdup_n("0", 1);
        return *out_hdr_val ? DB_OBJ_OK : DB_OBJ_ERR;
    }
    char gbuf[65];
    if (!gcs_extract_generation(if_match_etag, (size_t)etag_len, gbuf, sizeof(gbuf))) {
        /* Never fall back to If-Match on GCS XML API PUT: GCS ignores If-Match on PUT,
         * which would silently turn CAS into an unconditional clobber! */
        return DB_OBJ_ERR;
    }
    *out_hdr_val = obj_strdup_n(gbuf, strlen(gbuf));
    return *out_hdr_val ? DB_OBJ_OK : DB_OBJ_ERR;
}

static int gcs_dialect_prepare_inm(void *dialect_ctx,
                                   const char *etag, uint64_t etag_len,
                                   char **out_inm) {
    (void)dialect_ctx;
    *out_inm = NULL;
    if (!etag || etag_len == 0) return DB_OBJ_OK;
    if (obj_str_has_ctrl(etag, (size_t)etag_len)) return DB_OBJ_ERR;
    char ebuf[OBJ_MAX_ETAG_LEN + 1];
    if (!gcs_extract_etag(etag, (size_t)etag_len, ebuf, sizeof(ebuf))) {
        return DB_OBJ_OK;
    }
    size_t elen = strlen(ebuf);
    *out_inm = obj_strdup_n(ebuf, elen);
    return *out_inm ? DB_OBJ_OK : DB_OBJ_ERR;
}

static int gcs_dialect_try_get_bearer(void *dialect_ctx,
                                      char *out_buf, size_t out_cap,
                                      size_t *out_len, uint64_t *out_gen,
                                      obj_auth_wake_cb wake_cb, void *wake_ctx) {
    GcsDialectCtx *gctx = (GcsDialectCtx *)dialect_ctx;
    if (!gctx || !gctx->auth ||
        gcs_auth_uses_hmac(gctx->auth) || gcs_auth_is_none(gctx->auth)) {
        if (out_buf && out_cap > 0) out_buf[0] = '\0';
        if (out_len) *out_len = 0;
        if (out_gen) *out_gen = 0;
        return OBJ_AUTH_NO_HEADER;
    }
    int arc = gcs_auth_try_get_token(gctx->auth, out_buf, out_cap,
                                     out_len, out_gen, wake_cb, wake_ctx);
    if (arc == GCS_AUTH_OK) return OBJ_AUTH_OK;
    if (arc == GCS_AUTH_PENDING) return OBJ_AUTH_PENDING;
    return OBJ_AUTH_ERR;
}

static int gcs_dialect_on_401(void *dialect_ctx, uint64_t failed_gen,
                              obj_auth_wake_cb wake_cb, void *wake_ctx) {
    GcsDialectCtx *gctx = (GcsDialectCtx *)dialect_ctx;
    if (!gctx || !gctx->auth ||
        gcs_auth_uses_hmac(gctx->auth) || gcs_auth_is_none(gctx->auth)) {
        return OBJ_AUTH_NO_HEADER;
    }
    int arc = gcs_auth_invalidate_and_refresh(gctx->auth, failed_gen, wake_cb, wake_ctx);
    if (arc == GCS_AUTH_OK) return OBJ_AUTH_OK;
    if (arc == GCS_AUTH_PENDING) return OBJ_AUTH_PENDING;
    return OBJ_AUTH_ERR;
}

static int gcs_dialect_emit_headers(void *dialect_ctx, const ObjSignReq *sreq,
                                    obj_emit_header_fn emit, void *emit_ctx) {
    GcsDialectCtx *gctx = (GcsDialectCtx *)dialect_ctx;
    if (!gctx || !gctx->auth || !sreq || !sreq->cfg) return -1;

    int err = 0;
    if (sreq->range_hdr && sreq->range_hdr[0]) {
        err |= emit(emit_ctx, "Accept-Encoding", "identity");
    }
    if (gctx->user_project[0]) {
        err |= emit(emit_ctx, "x-goog-user-project", gctx->user_project);
    }
    if (err != 0) return -1;

    if (gcs_auth_uses_hmac(gctx->auth)) {
        const ObjEndpointCfg *cfg = sreq->cfg;
        time_t now = time(NULL);
        struct tm tm_utc;
        gmtime_r(&now, &tm_utc);
        char goog_date[17];
        if (strftime(goog_date, sizeof(goog_date), "%Y%m%dT%H%M%SZ", &tm_utc) != 16) {
            return -1;
        }

        const char *gen_match =
            (sreq->precond_name && strcmp(sreq->precond_name, "x-goog-if-generation-match") == 0)
            ? sreq->precond_value : NULL;

        char payload_hash[65];
        char auth_header[1024];
        memset(payload_hash, 0, sizeof(payload_hash));
        memset(auth_header, 0, sizeof(auth_header));

        int32_t rc = bedrock_gcs_goog4_sign(
            gcs_nonnull_bytes(sreq->method),
            sreq->method ? (uint64_t)strlen(sreq->method) : 0,
            gcs_nonnull_bytes(sreq->canonical_uri),
            sreq->canonical_uri ? (uint64_t)strlen(sreq->canonical_uri) : 0,
            gcs_nonnull_bytes(""), 0,
            gcs_nonnull_bytes(cfg->host_hdr), (uint64_t)strlen(cfg->host_hdr),
            gcs_nonnull_bytes(cfg->region),   (uint64_t)strlen(cfg->region),
            gcs_nonnull_bytes(cfg->access_key), (uint64_t)strlen(cfg->access_key),
            gcs_nonnull_bytes(cfg->secret_key), (uint64_t)strlen(cfg->secret_key),
            gcs_nonnull_bytes(sreq->range_hdr),
            sreq->range_hdr ? (uint64_t)strlen(sreq->range_hdr) : 0,
            gcs_nonnull_bytes(sreq->if_none_match),
            sreq->if_none_match ? (uint64_t)strlen(sreq->if_none_match) : 0,
            gcs_nonnull_bytes(gen_match),
            gen_match ? (uint64_t)strlen(gen_match) : 0,
            gcs_nonnull_bytes(gctx->user_project),
            (uint64_t)strlen(gctx->user_project),
            gcs_nonnull_bytes(sreq->body), (uint64_t)sreq->body_len,
            (const uint8_t *)goog_date, 16,
            (uint8_t *)payload_hash, (uint64_t)sizeof(payload_hash),
            (uint8_t *)auth_header,  (uint64_t)sizeof(auth_header));
        if (rc <= 0) {
            obj_secure_zero(payload_hash, sizeof(payload_hash));
            obj_secure_zero(auth_header, sizeof(auth_header));
            return -1;
        }

        err |= emit(emit_ctx, "x-goog-content-sha256", payload_hash);
        err |= emit(emit_ctx, "x-goog-date", goog_date);
        err |= emit(emit_ctx, "Authorization", auth_header);
        obj_secure_zero(payload_hash, sizeof(payload_hash));
        obj_secure_zero(auth_header, sizeof(auth_header));
        return err == 0 ? 0 : -1;
    }

    if (sreq->bearer_tok && sreq->bearer_tok[0]) {
        size_t tlen = strlen(sreq->bearer_tok);
        char abuf[OBJ_MAX_AUTH_TOKEN_LEN + 16];
        if (7U + tlen >= sizeof(abuf)) return -1;
        memcpy(abuf, "Bearer ", 7);
        memcpy(abuf + 7, sreq->bearer_tok, tlen + 1);
        int rc = emit(emit_ctx, "Authorization", abuf);
        obj_secure_zero(abuf, sizeof(abuf));
        return rc;
    }

    return 0;
}

static int gcs_dialect_map_status(long code, ObjHttpReqKind kind) {
    if (code == 200 || code == 201 || code == 204 || code == 206) return DB_OBJ_OK;
    if (code == 304) return DB_OBJ_NOT_MODIFIED;
    if (code == 404) return (kind == OBJ_REQ_DELETE) ? DB_OBJ_OK : DB_OBJ_NOT_FOUND;
    if (code == 412) return DB_OBJ_CAS_CONFLICT;
    return DB_OBJ_ERR;
}

static int gcs_dialect_is_retryable(long code) {
    return code == 408L || code == 429L ||
           code == 500L || code == 502L || code == 503L || code == 504L;
}

static int gcs_dialect_cas_retry_is_ambiguous(ObjHttpReqKind kind, long code) {
    return kind == OBJ_REQ_PUT_CAS && code != 429L;
}

static void gcs_dialect_destroy_ctx(void *dialect_ctx) {
    GcsDialectCtx *gctx = (GcsDialectCtx *)dialect_ctx;
    if (!gctx) return;
    if (gctx->auth) {
        gcs_auth_destroy(gctx->auth);
        gctx->auth = NULL;
    }
    obj_secure_zero(gctx, sizeof(*gctx));
    free(gctx);
}

static const ObjHttpDialect g_gcs_dialect = {
    .prepare_cas_precond    = gcs_dialect_prepare_cas_precond,
    .prepare_inm_value      = gcs_dialect_prepare_inm,
    .try_get_bearer         = gcs_dialect_try_get_bearer,
    .on_401                 = gcs_dialect_on_401,
    .emit_request_headers   = gcs_dialect_emit_headers,
    .map_status             = gcs_dialect_map_status,
    .is_retryable           = gcs_dialect_is_retryable,
    .cas_retry_is_ambiguous = gcs_dialect_cas_retry_is_ambiguous,
    .backoff_ms             = obj_backoff_full_jitter,
    .compose_token          = gcs_dialect_compose_token,
    .destroy_ctx            = gcs_dialect_destroy_ctx
};

/* =========================================================================
 * 3. Bedrock FFI Entrypoint: `s3_os_create_gcs_client`
 * ========================================================================= */

static int gcs_slice_has_ctrl(const uint8_t *s, uint64_t len) {
    return (s && len > 0) ? obj_str_has_ctrl((const char *)s, (size_t)len) : 0;
}

int32_t s3_os_create_gcs_client(
    int32_t is_https, int32_t port, int32_t force_curl, int32_t gcs_flags,
    const uint8_t *host, uint64_t host_len,
    const uint8_t *host_hdr, uint64_t host_hdr_len,
    const uint8_t *base_path, uint64_t base_path_len,
    const uint8_t *bucket, uint64_t bucket_len,
    const uint8_t *region, uint64_t region_len,
    const uint8_t *ak, uint64_t ak_len,
    const uint8_t *sk, uint64_t sk_len,
    const uint8_t *gcs_auth, uint64_t gcs_auth_len,
    const uint8_t *gcs_tok, uint64_t gcs_tok_len,
    const uint8_t *gcs_tf, uint64_t gcs_tf_len,
    const uint8_t *gcs_proj, uint64_t gcs_proj_len,
    const uint8_t *gcs_adc, uint64_t gcs_adc_len,
    const uint8_t *gcs_meta, uint64_t gcs_meta_len,
    uint64_t *out_ops, uint64_t *out_ctx) {
    ObjEndpointCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.is_https = (int)is_https;
    cfg.path_style = 1; /* GCS XML API always uses path-style `/<bucket>/<object>` */
    cfg.port = (int)port;
    cfg.force_curl = (int)force_curl;

    char auth_mode_str[64] = "";
    if (host_len >= sizeof(cfg.host) || host_hdr_len >= sizeof(cfg.host_hdr) ||
        base_path_len >= sizeof(cfg.base_path) || bucket_len >= sizeof(cfg.bucket) ||
        region_len >= sizeof(cfg.region) || ak_len >= sizeof(cfg.access_key) ||
        sk_len >= sizeof(cfg.secret_key) || gcs_auth_len >= sizeof(auth_mode_str) ||
        gcs_tok_len >= GCS_AUTH_MAX_TOKEN_LEN || gcs_tf_len >= 4096U ||
        gcs_adc_len >= 4096U || gcs_meta_len >= 256U || gcs_proj_len >= 128U) {
        return -1;
    }

    /* Validate raw slices (including embedded NUL / CRLF) before C-string copy. */
    if (gcs_slice_has_ctrl(host, host_len) ||
        gcs_slice_has_ctrl(host_hdr, host_hdr_len) ||
        gcs_slice_has_ctrl(base_path, base_path_len) ||
        gcs_slice_has_ctrl(bucket, bucket_len) ||
        gcs_slice_has_ctrl(region, region_len) ||
        gcs_slice_has_ctrl(ak, ak_len) ||
        gcs_slice_has_ctrl(sk, sk_len) ||
        gcs_slice_has_ctrl(gcs_auth, gcs_auth_len) ||
        gcs_slice_has_ctrl(gcs_tok, gcs_tok_len) ||
        gcs_slice_has_ctrl(gcs_tf, gcs_tf_len) ||
        gcs_slice_has_ctrl(gcs_proj, gcs_proj_len) ||
        gcs_slice_has_ctrl(gcs_adc, gcs_adc_len) ||
        gcs_slice_has_ctrl(gcs_meta, gcs_meta_len)) {
        return -1;
    }

    obj_copy_slice_to_cstr(host, host_len, cfg.host, sizeof(cfg.host));
    obj_copy_slice_to_cstr(host_hdr, host_hdr_len, cfg.host_hdr, sizeof(cfg.host_hdr));
    obj_copy_slice_to_cstr(base_path, base_path_len, cfg.base_path, sizeof(cfg.base_path));
    obj_copy_slice_to_cstr(bucket, bucket_len, cfg.bucket, sizeof(cfg.bucket));
    obj_copy_slice_to_cstr(region, region_len, cfg.region, sizeof(cfg.region));
    obj_copy_slice_to_cstr(ak, ak_len, cfg.access_key, sizeof(cfg.access_key));
    obj_copy_slice_to_cstr(sk, sk_len, cfg.secret_key, sizeof(cfg.secret_key));

    obj_copy_slice_to_cstr(gcs_auth, gcs_auth_len, auth_mode_str, sizeof(auth_mode_str));

    GcsAuthConfig gcfg;
    memset(&gcfg, 0, sizeof(gcfg));
    if (gcs_auth_parse_mode(auth_mode_str, &gcfg.mode) != 0) {
        obj_secure_zero(&cfg, sizeof(cfg));
        return -1;
    }
    obj_copy_slice_to_cstr(gcs_tok, gcs_tok_len, gcfg.bearer_token, sizeof(gcfg.bearer_token));
    obj_copy_slice_to_cstr(gcs_tf, gcs_tf_len, gcfg.token_file, sizeof(gcfg.token_file));
    obj_copy_slice_to_cstr(gcs_adc, gcs_adc_len, gcfg.adc_path, sizeof(gcfg.adc_path));
    obj_copy_slice_to_cstr(gcs_meta, gcs_meta_len, gcfg.metadata_host, sizeof(gcfg.metadata_host));
    gcfg.has_hmac = (cfg.access_key[0] && cfg.secret_key[0]) ? 1 : 0;
    gcfg.adc_is_explicit = (gcs_flags & 1) ? 1 : 0;
    gcfg.hmac_from_uri   = (gcs_flags & 2) ? 1 : 0;

    GcsDialectCtx *gctx = (GcsDialectCtx *)calloc(1, sizeof(GcsDialectCtx));
    if (!gctx) {
        obj_secure_zero(&gcfg, sizeof(gcfg));
        obj_secure_zero(&cfg, sizeof(cfg));
        return -1;
    }
    obj_copy_slice_to_cstr(gcs_proj, gcs_proj_len, gctx->user_project, sizeof(gctx->user_project));

    gctx->auth = gcs_auth_create(&gcfg);
    obj_secure_zero(&gcfg, sizeof(gcfg));
    if (!gctx->auth) {
        obj_secure_zero(&cfg, sizeof(cfg));
        gcs_dialect_destroy_ctx(gctx);
        return -1;
    }

    int32_t rc = obj_http_create_client(&cfg, &g_gcs_dialect, gctx, out_ops, out_ctx);
    obj_secure_zero(&cfg, sizeof(cfg));
    if (rc != 0) {
        gcs_dialect_destroy_ctx(gctx);
        return -1;
    }
    return 0;
}
