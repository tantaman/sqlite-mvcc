/*
 * gcs_auth.h — Native Google Cloud Storage OAuth2 Bearer token provider.
 *
 * Self-contained, thread-safe C11 token provider shared per S3SharedClientEntry:
 *   1. Explicit Bearer token (URI `bearer_token` / `GCS_ACCESS_TOKEN` / `GOOGLE_OAUTH_ACCESS_TOKEN`)
 *   2. Rotating token file (URI `token_file` / `GCS_TOKEN_FILE`, auto re-read on mtime/size/TTL/401)
 *   3. ADC JSON (`GOOGLE_APPLICATION_CREDENTIALS` or `~/.config/gcloud/application_default_credentials.json`)
 *      supporting both `authorized_user` (refresh_token) and `service_account` (RS256 JWT via dlopen libcrypto)
 *   4. GCE / Cloud Run / GKE metadata server (`GCE_METADATA_HOST` or `metadata.google.internal`)
 *   5. Optional GCS HMAC GOOG4-HMAC-SHA256 fallback (`GCS_HMAC_KEY_ID` + `GCS_HMAC_SECRET`)
 *   6. `auth=none` for public buckets and local emulators (`fake-gcs-server`)
 *
 * All network token refreshes execute on a dedicated background helper thread so
 * database I/O reactor threads never block on synchronous OAuth2/metadata HTTP calls.
 */

#ifndef SQLITE_GCS_AUTH_H
#define SQLITE_GCS_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum GcsAuthMode {
    GCS_AUTH_AUTO       = 0,
    GCS_AUTH_BEARER     = 1,
    GCS_AUTH_TOKEN_FILE = 2,
    GCS_AUTH_METADATA   = 3,
    GCS_AUTH_ADC        = 4,
    GCS_AUTH_HMAC       = 5,
    GCS_AUTH_NONE       = 6
} GcsAuthMode;

#define GCS_AUTH_OK       0
#define GCS_AUTH_PENDING  1
#define GCS_AUTH_ERR     -1

#define GCS_AUTH_MAX_TOKEN_LEN 4096

typedef struct GcsAuthConfig {
    GcsAuthMode mode;
    char        bearer_token[GCS_AUTH_MAX_TOKEN_LEN];
    char        token_file[4096];
    char        adc_path[4096];
    char        metadata_host[256];
    int         has_hmac;
    int         adc_is_explicit;  /* 1 if GOOGLE_APPLICATION_CREDENTIALS was explicitly set */
    int         hmac_from_uri;    /* 1 if access_key/secret_key came from the gs:// URI */
} GcsAuthConfig;

typedef struct GcsAuthProvider GcsAuthProvider;

typedef void (*gcs_auth_wake_cb)(void *ctx);

/* Parse auth mode string ("auto", "bearer", "token_file", "metadata", "adc", "hmac", "none").
 * Empty/NULL string maps to GCS_AUTH_AUTO. Returns 0 on success, -1 on unknown mode. */
int gcs_auth_parse_mode(const char *s, GcsAuthMode *out_mode);

/* Securely zero sensitive memory (compiler will not elide). */
void gcs_secure_zero(void *ptr, size_t len);

/* Create a new provider from resolved configuration. Returns NULL on invalid/OOM config. */
GcsAuthProvider *gcs_auth_create(const GcsAuthConfig *cfg);

/* Stop helper thread (if running), scrub all secrets, and free provider. */
void gcs_auth_destroy(GcsAuthProvider *p);

/* Returns the resolved concrete mode (never GCS_AUTH_AUTO). */
GcsAuthMode gcs_auth_resolved_mode(const GcsAuthProvider *p);

/* Non-zero if requests should be signed with GCS HMAC (`GOOG4-HMAC-SHA256`) instead of Bearer auth. */
int gcs_auth_uses_hmac(const GcsAuthProvider *p);

/* Non-zero if no Authorization header should be sent (`auth=none`). */
int gcs_auth_is_none(const GcsAuthProvider *p);

/* Non-blocking token fetch for reactor threads.
 *   GCS_AUTH_OK      : valid token copied to out_buf (NUL-terminated), *out_len & *out_gen set.
 *                      May also kick a proactive background refresh if close to expiry.
 *   GCS_AUTH_PENDING : background refresh in flight; wake_cb(wake_ctx) will fire when ready.
 *   GCS_AUTH_ERR     : auth failed or unconfigured. */
int gcs_auth_try_get_token(GcsAuthProvider *p,
                           char *out_buf, size_t out_cap,
                           size_t *out_len, uint64_t *out_gen,
                           gcs_auth_wake_cb wake_cb, void *wake_ctx);

/* Called when an HTTP 401 is received for a request sent with `failed_gen`.
 * Single-flight: only the first caller where current_gen == failed_gen triggers a refresh.
 *   GCS_AUTH_OK      : token was ALREADY rotated (current_gen > failed_gen); retry immediately.
 *   GCS_AUTH_PENDING : single-flight refresh started or already in flight; wake_cb will fire.
 *   GCS_AUTH_ERR     : mode cannot refresh (e.g. static bearer) or refresh already failed. */
int gcs_auth_invalidate_and_refresh(GcsAuthProvider *p, uint64_t failed_gen,
                                    gcs_auth_wake_cb wake_cb, void *wake_ctx);

/* Remove any pending wake callback registered for (wake_cb, wake_ctx). */
void gcs_auth_unregister_wake(GcsAuthProvider *p, gcs_auth_wake_cb wake_cb, void *wake_ctx);

/* Synchronous token fetch helper (for unit tests / diagnostics). */
int gcs_auth_get_token_sync(GcsAuthProvider *p,
                            char *out_buf, size_t out_cap,
                            size_t *out_len, uint64_t *out_gen);

/* Diagnostic counter: total number of completed token refresh operations. */
uint64_t gcs_auth_refresh_count(const GcsAuthProvider *p);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_GCS_AUTH_H */
