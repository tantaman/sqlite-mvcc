/*
 * raft/tls.c — Zero-Build-Dependency Mutual TLS 1.3 Transport (`dlopen` libssl/libcrypto)
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "tls.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stable OpenSSL / LibreSSL ABI constants (verified across OpenSSL 3.x & LibreSSL 3.x) */
#define R_SSL_FILETYPE_PEM               1
#define R_SSL_VERIFY_NONE                0x00
#define R_SSL_VERIFY_PEER                0x01
#define R_SSL_VERIFY_FAIL_IF_NO_PEER_CERT 0x02
#define R_SSL_CTRL_MODE                  33
#define R_SSL_CTRL_SET_MIN_PROTO_VERSION 123
#define R_TLS1_3_VERSION                 0x0304L
#define R_SSL_MODE_PARTIAL_MOVING        0x03L /* PARTIAL_WRITE | ACCEPT_MOVING_WRITE_BUFFER */
#define R_SSL_ERROR_NONE                 0
#define R_SSL_ERROR_SSL                  1
#define R_SSL_ERROR_WANT_READ            2
#define R_SSL_ERROR_WANT_WRITE           3
#define R_SSL_ERROR_SYSCALL              5
#define R_SSL_ERROR_ZERO_RETURN          6
#define R_SSL_TLSEXT_ERR_OK              0
#define R_SSL_TLSEXT_ERR_ALERT_FATAL     2
#define R_X509_V_OK                      0

typedef int (*R_AlpnSelectCb)(void *ssl,
                              const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen,
                              void *arg);
typedef int (*R_VerifyCb)(int preverify_ok, void *x509_ctx);

typedef struct RaftSslApi {
    void *dl_ssl;
    void *dl_crypto;
    int   loaded;

    const void *(*TLS_server_method)(void);
    const void *(*TLS_client_method)(void);
    void *(*SSL_CTX_new)(const void *meth);
    void  (*SSL_CTX_free)(void *ctx);
    long  (*SSL_CTX_ctrl)(void *ctx, int cmd, long larg, void *parg);
    int   (*SSL_CTX_use_certificate_chain_file)(void *ctx, const char *file);
    int   (*SSL_CTX_use_PrivateKey_file)(void *ctx, const char *file, int type);
    int   (*SSL_CTX_check_private_key)(const void *ctx);
    int   (*SSL_CTX_load_verify_locations)(void *ctx, const char *cafile, const char *capath);
    void  (*SSL_CTX_set_verify)(void *ctx, int mode, R_VerifyCb cb);
    void  (*SSL_CTX_set_verify_depth)(void *ctx, int depth);
    int   (*SSL_CTX_set_alpn_protos)(void *ctx, const unsigned char *protos, unsigned int len);
    void  (*SSL_CTX_set_alpn_select_cb)(void *ctx, R_AlpnSelectCb cb, void *arg);

    void *(*SSL_new)(void *ctx);
    void  (*SSL_free)(void *ssl);
    int   (*SSL_set_fd)(void *ssl, int fd);
    int   (*SSL_connect)(void *ssl);
    int   (*SSL_accept)(void *ssl);
    int   (*SSL_read)(void *ssl, void *buf, int num);
    int   (*SSL_write)(void *ssl, const void *buf, int num);
    int   (*SSL_shutdown)(void *ssl);
    int   (*SSL_get_error)(const void *ssl, int ret);
    long  (*SSL_get_verify_result)(const void *ssl);
    void *(*SSL_get1_peer_certificate)(const void *ssl); /* OpenSSL 3+ */
    void *(*SSL_get_peer_certificate)(const void *ssl);  /* LibreSSL / OpenSSL 1.1 */
    void  (*SSL_get0_alpn_selected)(const void *ssl, const unsigned char **data, unsigned int *len);

    void  (*X509_free)(void *x);
    int   (*i2d_X509)(void *x, unsigned char **out);
    unsigned char *(*SHA256)(const unsigned char *d, size_t n, unsigned char *md);
} RaftSslApi;

static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;
static RaftSslApi     g_ssl;

static int load_sym(void *h, const char *name, void *dst, size_t sz) {
    void *s = dlsym(h, name);
    if (!s) return -1;
    memcpy(dst, &s, sz);
    return 0;
}

static void tls_init_once(void) {
    memset(&g_ssl, 0, sizeof(g_ssl));
    typedef struct LibPair { const char *ssl; const char *crypto; } LibPair;
    static const LibPair candidates[] = {
#if defined(__APPLE__)
        { "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib" },
        { "/usr/local/opt/openssl@3/lib/libssl.3.dylib",    "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib" },
        { "libssl.3.dylib",                                 "libcrypto.3.dylib" },
        { "/usr/lib/libssl.48.dylib",                       "/usr/lib/libcrypto.46.dylib" },
        { "/usr/lib/libssl.46.dylib",                       "/usr/lib/libcrypto.44.dylib" },
#else
        { "libssl.so.3",   "libcrypto.so.3" },
        { "libssl.so.1.1", "libcrypto.so.1.1" },
        { "libssl.so",     "libcrypto.so" },
#endif
    };

    void *hs = NULL, *hc = NULL;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        hc = dlopen(candidates[i].crypto, RTLD_LAZY | RTLD_LOCAL);
        hs = dlopen(candidates[i].ssl, RTLD_LAZY | RTLD_LOCAL);
        if (hs && hc) break;
        if (hs) { dlclose(hs); hs = NULL; }
        if (hc) { dlclose(hc); hc = NULL; }
    }
    if (!hs || !hc) return;

    int err = 0;
    err |= load_sym(hs, "TLS_server_method", &g_ssl.TLS_server_method, sizeof(g_ssl.TLS_server_method));
    err |= load_sym(hs, "TLS_client_method", &g_ssl.TLS_client_method, sizeof(g_ssl.TLS_client_method));
    err |= load_sym(hs, "SSL_CTX_new", &g_ssl.SSL_CTX_new, sizeof(g_ssl.SSL_CTX_new));
    err |= load_sym(hs, "SSL_CTX_free", &g_ssl.SSL_CTX_free, sizeof(g_ssl.SSL_CTX_free));
    err |= load_sym(hs, "SSL_CTX_ctrl", &g_ssl.SSL_CTX_ctrl, sizeof(g_ssl.SSL_CTX_ctrl));
    err |= load_sym(hs, "SSL_CTX_use_certificate_chain_file", &g_ssl.SSL_CTX_use_certificate_chain_file, sizeof(g_ssl.SSL_CTX_use_certificate_chain_file));
    err |= load_sym(hs, "SSL_CTX_use_PrivateKey_file", &g_ssl.SSL_CTX_use_PrivateKey_file, sizeof(g_ssl.SSL_CTX_use_PrivateKey_file));
    err |= load_sym(hs, "SSL_CTX_check_private_key", &g_ssl.SSL_CTX_check_private_key, sizeof(g_ssl.SSL_CTX_check_private_key));
    err |= load_sym(hs, "SSL_CTX_load_verify_locations", &g_ssl.SSL_CTX_load_verify_locations, sizeof(g_ssl.SSL_CTX_load_verify_locations));
    err |= load_sym(hs, "SSL_CTX_set_verify", &g_ssl.SSL_CTX_set_verify, sizeof(g_ssl.SSL_CTX_set_verify));
    err |= load_sym(hs, "SSL_CTX_set_verify_depth", &g_ssl.SSL_CTX_set_verify_depth, sizeof(g_ssl.SSL_CTX_set_verify_depth));
    err |= load_sym(hs, "SSL_CTX_set_alpn_protos", &g_ssl.SSL_CTX_set_alpn_protos, sizeof(g_ssl.SSL_CTX_set_alpn_protos));
    err |= load_sym(hs, "SSL_CTX_set_alpn_select_cb", &g_ssl.SSL_CTX_set_alpn_select_cb, sizeof(g_ssl.SSL_CTX_set_alpn_select_cb));
    err |= load_sym(hs, "SSL_new", &g_ssl.SSL_new, sizeof(g_ssl.SSL_new));
    err |= load_sym(hs, "SSL_free", &g_ssl.SSL_free, sizeof(g_ssl.SSL_free));
    err |= load_sym(hs, "SSL_set_fd", &g_ssl.SSL_set_fd, sizeof(g_ssl.SSL_set_fd));
    err |= load_sym(hs, "SSL_connect", &g_ssl.SSL_connect, sizeof(g_ssl.SSL_connect));
    err |= load_sym(hs, "SSL_accept", &g_ssl.SSL_accept, sizeof(g_ssl.SSL_accept));
    err |= load_sym(hs, "SSL_read", &g_ssl.SSL_read, sizeof(g_ssl.SSL_read));
    err |= load_sym(hs, "SSL_write", &g_ssl.SSL_write, sizeof(g_ssl.SSL_write));
    err |= load_sym(hs, "SSL_shutdown", &g_ssl.SSL_shutdown, sizeof(g_ssl.SSL_shutdown));
    err |= load_sym(hs, "SSL_get_error", &g_ssl.SSL_get_error, sizeof(g_ssl.SSL_get_error));
    err |= load_sym(hs, "SSL_get_verify_result", &g_ssl.SSL_get_verify_result, sizeof(g_ssl.SSL_get_verify_result));
    err |= load_sym(hs, "SSL_get0_alpn_selected", &g_ssl.SSL_get0_alpn_selected, sizeof(g_ssl.SSL_get0_alpn_selected));

    (void)load_sym(hs, "SSL_get1_peer_certificate", &g_ssl.SSL_get1_peer_certificate, sizeof(g_ssl.SSL_get1_peer_certificate));
    (void)load_sym(hs, "SSL_get_peer_certificate", &g_ssl.SSL_get_peer_certificate, sizeof(g_ssl.SSL_get_peer_certificate));
    if (!g_ssl.SSL_get1_peer_certificate && !g_ssl.SSL_get_peer_certificate) err |= 1;

    err |= load_sym(hc, "X509_free", &g_ssl.X509_free, sizeof(g_ssl.X509_free));
    err |= load_sym(hc, "i2d_X509", &g_ssl.i2d_X509, sizeof(g_ssl.i2d_X509));
    err |= load_sym(hc, "SHA256", &g_ssl.SHA256, sizeof(g_ssl.SHA256));

    if (err != 0) {
        dlclose(hs);
        dlclose(hc);
        memset(&g_ssl, 0, sizeof(g_ssl));
        return;
    }
    g_ssl.dl_ssl = hs;
    g_ssl.dl_crypto = hc;
    g_ssl.loaded = 1;
}

struct RaftTlsContext {
    void         *srv_ctx;
    void         *cli_ctx;
    unsigned char alpn_proto[256];
    unsigned char alpn_len;
    int           has_ca;
    int           require_pin;
};

struct RaftTlsConn {
    RaftTlsContext *ctx;
    void           *ssl;
    int             is_server;
    int             handshake_done;
};

static int pin_only_verify_cb(int preverify_ok, void *x509_ctx) {
    (void)preverify_ok;
    (void)x509_ctx;
    /* In pin-only mode (no CA bundle), allow self-signed leaf certs through TLS
     * handshake so the caller immediately enforces exact leaf DER SHA-256 pinning
     * before exchanging a single RPC or HTTP byte. */
    return 1;
}

static int alpn_select_cb(void *ssl,
                          const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen,
                          void *arg) {
    (void)ssl;
    RaftTlsContext *tctx = (RaftTlsContext *)arg;
    if (!tctx || tctx->alpn_len == 0) return R_SSL_TLSEXT_ERR_ALERT_FATAL;
    unsigned int pos = 0;
    while (pos < inlen) {
        unsigned char plen = in[pos++];
        if (pos + plen > inlen) break;
        if (plen == tctx->alpn_len && memcmp(in + pos, tctx->alpn_proto, plen) == 0) {
            *out = tctx->alpn_proto;
            *outlen = tctx->alpn_len;
            return R_SSL_TLSEXT_ERR_OK;
        }
        pos += plen;
    }
    /* Strict cluster-bound ALPN rejection -> fatal TLS alert */
    return R_SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int configure_one_ctx(void *ssl_ctx, const RaftTlsConfig *cfg,
                             RaftTlsContext *tctx, int is_server,
                             char *err_buf, size_t err_cap) {
    if (g_ssl.SSL_CTX_ctrl(ssl_ctx, R_SSL_CTRL_SET_MIN_PROTO_VERSION,
                           R_TLS1_3_VERSION, NULL) != 1) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to enforce TLS 1.3 minimum");
        return -1;
    }
    g_ssl.SSL_CTX_ctrl(ssl_ctx, R_SSL_CTRL_MODE, R_SSL_MODE_PARTIAL_MOVING, NULL);

    if (g_ssl.SSL_CTX_use_certificate_chain_file(ssl_ctx, cfg->cert_path) != 1) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to load TLS cert '%s'", cfg->cert_path);
        return -1;
    }
    if (g_ssl.SSL_CTX_use_PrivateKey_file(ssl_ctx, cfg->key_path, R_SSL_FILETYPE_PEM) != 1) {
        if (err_buf) snprintf(err_buf, err_cap, "failed to load TLS key '%s'", cfg->key_path);
        return -1;
    }
    if (g_ssl.SSL_CTX_check_private_key(ssl_ctx) != 1) {
        if (err_buf) snprintf(err_buf, err_cap, "TLS private key does not match certificate");
        return -1;
    }

    int vmode = R_SSL_VERIFY_PEER | R_SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    if (cfg->ca_path && cfg->ca_path[0]) {
        if (g_ssl.SSL_CTX_load_verify_locations(ssl_ctx, cfg->ca_path, NULL) != 1) {
            if (err_buf) snprintf(err_buf, err_cap, "failed to load TLS CA '%s'", cfg->ca_path);
            return -1;
        }
        g_ssl.SSL_CTX_set_verify(ssl_ctx, vmode, NULL);
        g_ssl.SSL_CTX_set_verify_depth(ssl_ctx, 4);
    } else if (cfg->require_pin) {
        g_ssl.SSL_CTX_set_verify(ssl_ctx, vmode, pin_only_verify_cb);
    } else {
        if (err_buf) snprintf(err_buf, err_cap, "mTLS requires either ca_path or require_pin=1");
        return -1;
    }

    if (tctx->alpn_len > 0) {
        if (is_server) {
            g_ssl.SSL_CTX_set_alpn_select_cb(ssl_ctx, alpn_select_cb, tctx);
        } else {
            unsigned char wire[257];
            wire[0] = tctx->alpn_len;
            memcpy(wire + 1, tctx->alpn_proto, tctx->alpn_len);
            if (g_ssl.SSL_CTX_set_alpn_protos(ssl_ctx, wire, (unsigned int)tctx->alpn_len + 1) != 0) {
                if (err_buf) snprintf(err_buf, err_cap, "failed to configure client ALPN");
                return -1;
            }
        }
    }
    return 0;
}

RaftTlsContext *raft_tls_ctx_create(const RaftTlsConfig *cfg, char *err_buf, size_t err_cap) {
    if (err_buf && err_cap > 0) err_buf[0] = '\0';
    if (!cfg || !cfg->cert_path || !cfg->cert_path[0] ||
        !cfg->key_path || !cfg->key_path[0]) {
        if (err_buf) snprintf(err_buf, err_cap, "TLS config requires cert_path and key_path");
        return NULL;
    }

    pthread_once(&g_tls_once, tls_init_once);
    if (!g_ssl.loaded) {
        if (err_buf) snprintf(err_buf, err_cap, "OpenSSL/LibreSSL shared library not available");
        return NULL;
    }

    RaftTlsContext *tctx = (RaftTlsContext *)calloc(1, sizeof(*tctx));
    if (!tctx) return NULL;
    tctx->has_ca = (cfg->ca_path && cfg->ca_path[0]) ? 1 : 0;
    tctx->require_pin = cfg->require_pin ? 1 : 0;
    if (cfg->alpn_proto && cfg->alpn_proto[0]) {
        size_t alen = strlen(cfg->alpn_proto);
        if (alen > 200) {
            if (err_buf) snprintf(err_buf, err_cap, "ALPN protocol too long");
            free(tctx);
            return NULL;
        }
        memcpy(tctx->alpn_proto, cfg->alpn_proto, alen);
        tctx->alpn_len = (unsigned char)alen;
    }

    tctx->srv_ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_server_method());
    tctx->cli_ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    if (!tctx->srv_ctx || !tctx->cli_ctx) {
        if (err_buf) snprintf(err_buf, err_cap, "SSL_CTX_new failed");
        raft_tls_ctx_destroy(tctx);
        return NULL;
    }

    if (configure_one_ctx(tctx->srv_ctx, cfg, tctx, 1, err_buf, err_cap) != 0 ||
        configure_one_ctx(tctx->cli_ctx, cfg, tctx, 0, err_buf, err_cap) != 0) {
        raft_tls_ctx_destroy(tctx);
        return NULL;
    }
    return tctx;
}

void raft_tls_ctx_destroy(RaftTlsContext *ctx) {
    if (!ctx) return;
    if (ctx->srv_ctx) g_ssl.SSL_CTX_free(ctx->srv_ctx);
    if (ctx->cli_ctx) g_ssl.SSL_CTX_free(ctx->cli_ctx);
    free(ctx);
}

static RaftTlsConn *conn_new_common(RaftTlsContext *ctx, int fd, int is_server) {
    if (!ctx || fd < 0) return NULL;
    RaftTlsConn *c = (RaftTlsConn *)calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->ctx = ctx;
    c->is_server = is_server;
    c->ssl = g_ssl.SSL_new(is_server ? ctx->srv_ctx : ctx->cli_ctx);
    if (!c->ssl) {
        free(c);
        return NULL;
    }
    if (g_ssl.SSL_set_fd(c->ssl, fd) != 1) {
        g_ssl.SSL_free(c->ssl);
        free(c);
        return NULL;
    }
    return c;
}

RaftTlsConn *raft_tls_conn_new_server(RaftTlsContext *ctx, int fd) {
    return conn_new_common(ctx, fd, 1);
}

RaftTlsConn *raft_tls_conn_new_client(RaftTlsContext *ctx, int fd) {
    return conn_new_common(ctx, fd, 0);
}

void raft_tls_conn_free(RaftTlsConn *conn) {
    if (!conn) return;
    if (conn->ssl) {
        if (conn->handshake_done) {
            (void)g_ssl.SSL_shutdown(conn->ssl);
        }
        g_ssl.SSL_free(conn->ssl);
    }
    free(conn);
}

int raft_tls_handshake(RaftTlsConn *conn) {
    if (!conn || !conn->ssl) return RAFT_TLS_ERR;
    if (conn->handshake_done) return RAFT_TLS_OK;

    int rc = conn->is_server ? g_ssl.SSL_accept(conn->ssl)
                             : g_ssl.SSL_connect(conn->ssl);
    if (rc == 1) {
        /* Fail-closed checks: verify peer cert present, CA valid (when CA used), and ALPN exact */
        void *cert = g_ssl.SSL_get1_peer_certificate
                     ? g_ssl.SSL_get1_peer_certificate(conn->ssl)
                     : g_ssl.SSL_get_peer_certificate(conn->ssl);
        if (!cert) return RAFT_TLS_ERR;
        g_ssl.X509_free(cert);
        if (conn->ctx->has_ca && g_ssl.SSL_get_verify_result(conn->ssl) != R_X509_V_OK) {
            return RAFT_TLS_ERR;
        }
        if (conn->ctx->alpn_len > 0) {
            const unsigned char *sel = NULL;
            unsigned int slen = 0;
            g_ssl.SSL_get0_alpn_selected(conn->ssl, &sel, &slen);
            if (!sel || slen != conn->ctx->alpn_len ||
                memcmp(sel, conn->ctx->alpn_proto, slen) != 0) {
                return RAFT_TLS_ERR;
            }
        }
        conn->handshake_done = 1;
        return RAFT_TLS_OK;
    }

    int err = g_ssl.SSL_get_error(conn->ssl, rc);
    if (err == R_SSL_ERROR_WANT_READ)  return RAFT_TLS_WANT_READ;
    if (err == R_SSL_ERROR_WANT_WRITE) return RAFT_TLS_WANT_WRITE;
    return RAFT_TLS_ERR;
}

int raft_tls_verify_alpn(RaftTlsConn *conn, const char *expected) {
    if (!conn || !conn->ssl || !expected) return -1;
    const unsigned char *sel = NULL;
    unsigned int slen = 0;
    g_ssl.SSL_get0_alpn_selected(conn->ssl, &sel, &slen);
    size_t elen = strlen(expected);
    if (!sel || slen != elen || memcmp(sel, expected, elen) != 0) return -1;
    return 0;
}

static void sha256_to_hex(const unsigned char digest[32], char out_hex[65]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out_hex[64] = '\0';
}

int raft_tls_peer_cert_sha256_hex(RaftTlsConn *conn, char out_hex[65]) {
    if (out_hex) out_hex[0] = '\0';
    if (!conn || !conn->ssl || !out_hex) return -1;
    void *cert = g_ssl.SSL_get1_peer_certificate
                 ? g_ssl.SSL_get1_peer_certificate(conn->ssl)
                 : g_ssl.SSL_get_peer_certificate(conn->ssl);
    if (!cert) return -1;

    int der_len = g_ssl.i2d_X509(cert, NULL);
    if (der_len <= 0 || der_len > 1024 * 1024) {
        g_ssl.X509_free(cert);
        return -1;
    }
    unsigned char *der = (unsigned char *)malloc((size_t)der_len);
    if (!der) {
        g_ssl.X509_free(cert);
        return -1;
    }
    unsigned char *p = der;
    int wrote = g_ssl.i2d_X509(cert, &p);
    g_ssl.X509_free(cert);
    if (wrote != der_len) {
        free(der);
        return -1;
    }
    unsigned char md[32];
    g_ssl.SHA256(der, (size_t)der_len, md);
    free(der);
    sha256_to_hex(md, out_hex);
    return 0;
}

ssize_t raft_tls_read(RaftTlsConn *conn, void *buf, size_t len, int *out_want) {
    if (out_want) *out_want = RAFT_TLS_OK;
    if (!conn || !conn->ssl || !buf || len == 0) {
        if (out_want) *out_want = RAFT_TLS_ERR;
        return -1;
    }
    int ask = (len > (size_t)0x7fffffff) ? 0x7fffffff : (int)len;
    int r = g_ssl.SSL_read(conn->ssl, buf, ask);
    if (r > 0) return (ssize_t)r;
    int err = g_ssl.SSL_get_error(conn->ssl, r);
    if (err == R_SSL_ERROR_ZERO_RETURN) return 0;
    if (err == R_SSL_ERROR_WANT_READ) {
        if (out_want) *out_want = RAFT_TLS_WANT_READ;
        return -1;
    }
    if (err == R_SSL_ERROR_WANT_WRITE) {
        if (out_want) *out_want = RAFT_TLS_WANT_WRITE;
        return -1;
    }
    if (err == R_SSL_ERROR_SYSCALL && r == 0) return 0;
    if (out_want) *out_want = RAFT_TLS_ERR;
    return -1;
}

ssize_t raft_tls_write(RaftTlsConn *conn, const void *buf, size_t len, int *out_want) {
    if (out_want) *out_want = RAFT_TLS_OK;
    if (!conn || !conn->ssl || !buf || len == 0) {
        if (out_want) *out_want = RAFT_TLS_ERR;
        return -1;
    }
    int ask = (len > (size_t)0x7fffffff) ? 0x7fffffff : (int)len;
    int w = g_ssl.SSL_write(conn->ssl, buf, ask);
    if (w > 0) return (ssize_t)w;
    int err = g_ssl.SSL_get_error(conn->ssl, w);
    if (err == R_SSL_ERROR_WANT_READ) {
        if (out_want) *out_want = RAFT_TLS_WANT_READ;
        return -1;
    }
    if (err == R_SSL_ERROR_WANT_WRITE) {
        if (out_want) *out_want = RAFT_TLS_WANT_WRITE;
        return -1;
    }
    if (out_want) *out_want = RAFT_TLS_ERR;
    return -1;
}

int raft_tls_pin_eq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a), lb = strlen(b);
    if (la != 64 || lb != 64) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < 64; i++) {
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)tolower((unsigned char)b[i]);
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0 ? 1 : 0;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int raft_tls_cert_file_sha256_hex(const char *pem_path, char out_hex[65]) {
    if (out_hex) out_hex[0] = '\0';
    if (!pem_path || !out_hex) return -1;
    pthread_once(&g_tls_once, tls_init_once);
    if (!g_ssl.loaded) return -1;

    FILE *fp = fopen(pem_path, "rb");
    if (!fp) return -1;
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 1024 * 1024) { fclose(fp); return -1; }
    fseek(fp, 0, SEEK_SET);
    char *pem = (char *)malloc((size_t)fsz + 1);
    if (!pem) { fclose(fp); return -1; }
    size_t nr = fread(pem, 1, (size_t)fsz, fp);
    fclose(fp);
    pem[nr] = '\0';

    const char *beg = strstr(pem, "-----BEGIN CERTIFICATE-----");
    if (!beg) { free(pem); return -1; }
    beg += strlen("-----BEGIN CERTIFICATE-----");
    const char *end = strstr(beg, "-----END CERTIFICATE-----");
    if (!end) { free(pem); return -1; }

    unsigned char *der = (unsigned char *)malloc((size_t)(end - beg) + 4);
    if (!der) { free(pem); return -1; }
    size_t dlen = 0;
    int vals[4];
    int nvals = 0;
    for (const char *p = beg; p < end; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '=' || isspace(c)) continue;
        int v = b64_val(c);
        if (v < 0) continue;
        vals[nvals++] = v;
        if (nvals == 4) {
            der[dlen++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
            der[dlen++] = (unsigned char)(((vals[1] & 0x0f) << 4) | (vals[2] >> 2));
            der[dlen++] = (unsigned char)(((vals[2] & 0x03) << 6) | vals[3]);
            nvals = 0;
        }
    }
    if (nvals == 3) {
        der[dlen++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
        der[dlen++] = (unsigned char)(((vals[1] & 0x0f) << 4) | (vals[2] >> 2));
    } else if (nvals == 2) {
        der[dlen++] = (unsigned char)((vals[0] << 2) | (vals[1] >> 4));
    }
    free(pem);
    if (dlen == 0) { free(der); return -1; }

    unsigned char md[32];
    g_ssl.SHA256(der, dlen, md);
    free(der);
    sha256_to_hex(md, out_hex);
    return 0;
}
