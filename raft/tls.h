/*
 * raft/tls.h — Zero-Build-Dependency Mutual TLS 1.3 Peer Transport
 *
 * Dynamically loads OpenSSL 3 / LibreSSL / OpenSSL 1.1 via `dlopen` (no
 * build-time `-lssl` or header dependency, matching `raft/s3_http_client.c`).
 *
 * Security invariants (fail-closed, zero plaintext fallback):
 *   - Enforces TLS 1.3 minimum (`TLS1_3_VERSION = 0x0304`) on both client & server.
 *   - Enforces mutual TLS (`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`).
 *   - Supports CA-signed mTLS (`ca_path != NULL`), exact leaf DER SHA-256
 *     certificate pinning (`require_pin != 0`, even with self-signed certs), or BOTH.
 *   - Enforces exact cluster-bound ALPN (`mvcc-raft/1/<cluster>`) via fatal TLS alert.
 *   - Full non-blocking `kqueue`/`epoll` integration (`WANT_READ` / `WANT_WRITE`).
 */

#ifndef MVCC_RAFT_TLS_H
#define MVCC_RAFT_TLS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAFT_TLS_OK          0
#define RAFT_TLS_WANT_READ   1
#define RAFT_TLS_WANT_WRITE  2
#define RAFT_TLS_ERR        -1

typedef struct RaftTlsContext RaftTlsContext;
typedef struct RaftTlsConn    RaftTlsConn;

typedef struct RaftTlsConfig {
    const char *cert_path;   /* Required: PEM certificate (or chain) */
    const char *key_path;    /* Required: PEM private key matching cert_path */
    const char *ca_path;     /* Optional: CA PEM bundle; if NULL, require_pin MUST be 1 */
    const char *alpn_proto;  /* Optional: exact ALPN protocol string (<= 200 bytes) */
    int         require_pin; /* 1 = caller enforces exact leaf DER SHA-256 pin after handshake */
} RaftTlsConfig;

/* Create shared server+client TLS 1.3 mTLS context pair. Returns NULL on failure. */
RaftTlsContext *raft_tls_ctx_create(const RaftTlsConfig *cfg, char *err_buf, size_t err_cap);
void            raft_tls_ctx_destroy(RaftTlsContext *ctx);

/* Wrap a connected non-blocking TCP socket as TLS server or TLS client.
 * Note: `raft_tls_conn_free` does NOT close `fd`; caller owns socket lifetime. */
RaftTlsConn *raft_tls_conn_new_server(RaftTlsContext *ctx, int fd);
RaftTlsConn *raft_tls_conn_new_client(RaftTlsContext *ctx, int fd);
void         raft_tls_conn_free(RaftTlsConn *conn);

/* Drive non-blocking TLS 1.3 handshake. Returns RAFT_TLS_OK / WANT_READ / WANT_WRITE / ERR. */
int raft_tls_handshake(RaftTlsConn *conn);

/* Verify negotiated ALPN matches `expected` (returns 0 on match, -1 on mismatch). */
int raft_tls_verify_alpn(RaftTlsConn *conn, const char *expected);

/* Extract authenticated peer leaf X.509 DER SHA-256 hex digest (64 lowercase hex + NUL).
 * Returns 0 on success, -1 if no peer certificate was presented. */
int raft_tls_peer_cert_sha256_hex(RaftTlsConn *conn, char out_hex[65]);

/* Non-blocking TLS read/write.
 * Returns >0 bytes transferred, 0 on clean TLS EOF, or -1 with `*out_want` set to
 * RAFT_TLS_WANT_READ, RAFT_TLS_WANT_WRITE, or RAFT_TLS_ERR. */
ssize_t raft_tls_read(RaftTlsConn *conn, void *buf, size_t len, int *out_want);
ssize_t raft_tls_write(RaftTlsConn *conn, const void *buf, size_t len, int *out_want);

/* Constant-time case-insensitive 64-hex pin comparison (returns 1 if equal, 0 otherwise). */
int raft_tls_pin_eq_ci(const char *a, const char *b);

/* Compute the leaf DER SHA-256 hex digest directly from a PEM certificate file (helper). */
int raft_tls_cert_file_sha256_hex(const char *pem_path, char out_hex[65]);

#ifdef __cplusplus
}
#endif

#endif /* MVCC_RAFT_TLS_H */
