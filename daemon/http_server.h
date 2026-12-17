/*
 * daemon/http_server.h — Multi-Core Non-Blocking HTTP/1.1 Server Frontend
 *                        mounted on top of `DaemonCore`.
 */

#ifndef DAEMON_HTTP_SERVER_H
#define DAEMON_HTTP_SERVER_H

#include <stdint.h>
#include "core.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DaemonHttpServer DaemonHttpServer;

/* Create server bound to TCP (`cfg->listen_addr`) and/or Unix socket (`cfg->unix_path`).
 * Supports ephemeral port `127.0.0.1:0` (inspect via `daemon_http_server_bound_port`). */
DaemonHttpServer *daemon_http_server_create(DaemonCore *core, char *err_buf, size_t err_cap);

/* Start acceptor + N worker threads in the background. */
int      daemon_http_server_start(DaemonHttpServer *srv);

/* Query the actual TCP port bound (0 if Unix-only). */
uint16_t daemon_http_server_bound_port(const DaemonHttpServer *srv);

/* Request graceful stop, drain in-flight requests, join all threads, and release server. */
void     daemon_http_server_stop(DaemonHttpServer *srv);
void     daemon_http_server_destroy(DaemonHttpServer *srv);

#ifdef __cplusplus
}
#endif

#endif /* DAEMON_HTTP_SERVER_H */
