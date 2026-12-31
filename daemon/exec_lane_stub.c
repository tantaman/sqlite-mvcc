/*
 * daemon/exec_lane_stub.c — Default standalone stub for the colocated execution lane plugin ABI.
 *
 * Linked by default into standalone `sqlite-mvccd` builds when no external `EXEC_LANE_LIB`
 * plugin is provided. Every manifest/exec call returns HTTP 501 Not Implemented.
 */

#include "exec_lane.h"

#include <stdlib.h>
#include <string.h>

static const char kNotImplJson[] =
    "{\"error\":{\"code\":\"NOT_IMPLEMENTED\",\"message\":\"colocated exec lane is not linked in this build\"}}";

static int32_t write_not_implemented(uint8_t **out_ptr, size_t *out_len) {
    if (!out_ptr) {
        if (out_len) *out_len = 0;
        return 501;
    }
    size_t len = sizeof(kNotImplJson) - 1;
    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) {
        *out_ptr = NULL;
        if (out_len) *out_len = 0;
        return 501;
    }
    memcpy(buf, kNotImplJson, len);
    *out_ptr = buf;
    if (out_len) *out_len = len;
    return 501;
}

int32_t mvcc_exec_lane_is_enabled(void) {
    return 0;
}

int32_t mvcc_exec_lane_set_manifest_dir(const uint8_t *dir_ptr, size_t dir_len) {
    (void)dir_ptr;
    (void)dir_len;
    return 0;
}

int32_t mvcc_exec_lane_register_manifest(const uint8_t *json_ptr, size_t json_len,
                                         uint8_t **out_ptr, size_t *out_len) {
    (void)json_ptr;
    (void)json_len;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_list_manifests(uint8_t **out_ptr, size_t *out_len) {
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_delete_manifest(const uint8_t *sha_ptr, size_t sha_len,
                                       uint8_t **out_ptr, size_t *out_len) {
    (void)sha_ptr;
    (void)sha_len;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_req_is_tx(const uint8_t *req_ptr, size_t req_len) {
    (void)req_ptr;
    (void)req_len;
    return 0;
}

int64_t mvcc_exec_lane_req_branch(const uint8_t *req_ptr, size_t req_len,
                                  uint8_t *dst, size_t cap) {
    (void)req_ptr;
    (void)req_len;
    (void)dst;
    (void)cap;
    return -1;
}

int32_t mvcc_exec_lane_exec(const uint8_t *req_ptr, size_t req_len,
                            int32_t readonly_token,
                            const ExecLaneSqlVtable *vtable,
                            void *sql_ctx,
                            int32_t *out_exec_status,
                            uint8_t **out_ptr, size_t *out_len) {
    (void)req_ptr;
    (void)req_len;
    (void)readonly_token;
    (void)vtable;
    (void)sql_ctx;
    if (out_exec_status) *out_exec_status = 501;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_ivm_step(const uint8_t *req_ptr, size_t req_len,
                                int32_t readonly_token,
                                const ExecLaneIvmVtable *vtable,
                                void *ivm_ctx,
                                uint8_t **out_ptr, size_t *out_len) {
    (void)req_ptr;
    (void)req_len;
    (void)readonly_token;
    (void)vtable;
    (void)ivm_ctx;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_ivm_sub_register(const uint8_t *req_ptr, size_t req_len,
                                        int32_t readonly_token,
                                        const ExecLaneIvmVtable *vtable,
                                        void *ivm_ctx,
                                        uint8_t **out_ptr, size_t *out_len) {
    (void)req_ptr;
    (void)req_len;
    (void)readonly_token;
    (void)vtable;
    (void)ivm_ctx;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_ivm_sub_ready(const uint8_t *sub_id_ptr, size_t sub_id_len) {
    (void)sub_id_ptr;
    (void)sub_id_len;
    return -1;
}

int32_t mvcc_exec_lane_ivm_sub_poll(const uint8_t *sub_id_ptr, size_t sub_id_len,
                                    uint8_t **out_ptr, size_t *out_len) {
    (void)sub_id_ptr;
    (void)sub_id_len;
    return write_not_implemented(out_ptr, out_len);
}

int32_t mvcc_exec_lane_ivm_sub_remove(const uint8_t *sub_id_ptr, size_t sub_id_len,
                                      uint8_t **out_ptr, size_t *out_len) {
    (void)sub_id_ptr;
    (void)sub_id_len;
    return write_not_implemented(out_ptr, out_len);
}

void mvcc_exec_lane_set_ivm_sub_idle_ttl_ms(int64_t ttl_ms) {
    (void)ttl_ms;
}

void mvcc_exec_lane_evict_engine(uint64_t engine_id) {
    (void)engine_id;
}

void mvcc_exec_lane_free_buf(uint8_t *ptr, size_t len) {
    (void)len;
    free(ptr);
}
