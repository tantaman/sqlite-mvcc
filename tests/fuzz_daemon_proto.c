/*
 * tests/fuzz_daemon_proto.c — Coverage-Guided libFuzzer & Standalone ASan/UBSan
 *                             Fuzz Harness for `sqlite-mvccd` Protocol Kernel.
 *
 * Targets (first byte selects target % 6):
 *   0: Incremental HTTP/1.1 request parser (`daemon_http_req_feed`, chunked, pipelining,
 *      consistency/routing/hop/min_raft_index headers, smuggling)
 *   1: Strict URL route & DB/branch/snapshot/manifest/IVM/cluster validator (`daemon_route_parse`,
 *      `daemon_valid_db_name`) + security invariant assertions on every accepted route ID
 *   2: Pipeline & Execute JSON parser (`daemon_pipeline_parse`, walking all ops, tagged args &
 *      Raft consistency/min_raft_index fields)
 *   3: Admin JSON parser (`daemon_admin_parse`, walking all fields)
 *   4: Base64/Base64URL, HMAC-SHA256 baton sign/verify (`daemon_baton_sign` & `daemon_baton_sign_node`)
 *      + bit-flip tamper check, JSON quote & tagged formatter (every value is valid UTF-8 and JSON,
 *      and reads back as the same value)
 *   5: Cluster member JSON parser (`daemon_member_parse`, walking role, node_id, raft_addr, http_url, tls_pin)
 *
 * Build modes:
 *   - Coverage-guided libFuzzer (Linux): `make fuzz-daemon-libfuzzer`
 *   - Standalone ASan / UBSan mutator:   `make build/fuzz_daemon_proto_asan build/fuzz_daemon_proto_ubsan`
 */

#define _POSIX_C_SOURCE 200809L

#include "../build/daemon_proto.h"

#include <assert.h>
#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void fuzz_target_http(const uint8_t *data, size_t size) {
    if (size < 2) return;
    static const size_t strides[] = { 1, 2, 3, 7, 16, 64, 4096 };
    size_t stride = strides[data[0] % (sizeof(strides) / sizeof(strides[0]))];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    HttpReqParser *parser = daemon_http_req_new(2048, 8192);
    if (!parser) return;

    uint8_t scratch[512];
    int turns = 0;
    while (rem > 0 && turns < 4) {
        size_t chunk = rem < stride ? rem : stride;
        int rc = daemon_http_req_feed(parser, p, (uint64_t)chunk);
        uint64_t consumed = daemon_http_req_consumed(parser);
        if (consumed > chunk) abort();
        p += consumed;
        rem -= (size_t)consumed;
        if (rc == 1) {
            (void)daemon_http_req_method(parser);
            (void)daemon_http_req_keep_alive(parser);
            (void)daemon_http_req_consistency(parser);
            (void)daemon_http_req_routing(parser);
            (void)daemon_http_req_hop(parser);
            (void)daemon_http_req_min_raft_index(parser);
            (void)daemon_http_req_target_copy(parser, scratch, sizeof(scratch));
            (void)daemon_http_req_bearer_copy(parser, scratch, sizeof(scratch));
            uint64_t blen = daemon_http_req_body_len(parser);
            if (blen > 0) {
                uint64_t cap = blen < sizeof(scratch) ? blen : sizeof(scratch);
                (void)daemon_http_req_body_copy(parser, scratch, cap);
            }
            daemon_http_req_reset(parser);
            turns++;
        } else if (rc < 0) {
            int st = daemon_http_req_err_status(parser);
            if (st < 400 || st > 599) abort();
            break;
        } else if (consumed == 0) {
            break;
        }
    }
    daemon_http_req_free(parser);
}

static int route_requires_db_name(int32_t rid) {
    return (rid >= 20 && rid <= 27) ||
           (rid >= 29 && rid <= 34) ||
           (rid >= 40 && rid <= 42) ||
           rid == 45;
}

static void fuzz_target_route(const uint8_t *data, size_t size) {
    if (size < 2) return;
    int32_t method = (int32_t)(data[0] % 7);
    const uint8_t *target = data + 1;
    size_t tlen = size - 1;

    (void)daemon_valid_db_name(target, (uint64_t)tlen);
    DaemonRoute *r = daemon_route_parse(method, target, (uint64_t)tlen);
    if (!r) return;

    int32_t rid = daemon_route_id(r);
    uint8_t db[128] = {0}, ref[256] = {0}, from[256] = {0}, to[256] = {0};
    int64_t dlen = daemon_route_db_copy(r, db, sizeof(db));
    int64_t rlen = daemon_route_ref_copy(r, ref, sizeof(ref));
    (void)daemon_route_from_copy(r, from, sizeof(from));
    (void)daemon_route_to_copy(r, to, sizeof(to));
    (void)daemon_route_ref_kind(r);
    (void)daemon_route_from_kind(r);
    (void)daemon_route_to_kind(r);
    (void)daemon_route_include_add_drop(r);
    (void)daemon_route_has_grace_ms(r);
    (void)daemon_route_grace_ms(r);
    (void)daemon_route_ready_leader(r);
    uint64_t mid = daemon_route_member_id(r);

    /* Security invariant 1: any accepted /v1/dbs/{db}/... route MUST have a valid, traversal-free DB name */
    if (route_requires_db_name(rid)) {
        if (dlen <= 0 || dlen > 64) abort();
        if (!daemon_valid_db_name(db, (uint64_t)dlen)) abort();
        if (strstr((const char *)db, "..") != NULL) abort();
        if (strchr((const char *)db, '/') != NULL) abort();
    }
    /* Security invariant 2: /v1/manifests/{sha} DELETE MUST validate a strict 64-hex SHA-256 */
    if (rid == 19) {
        if (rlen != 64) abort();
        for (int i = 0; i < 64; i++) {
            unsigned char c = ref[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) abort();
        }
    }
    /* Security invariant 3: /v1/ivm/subs/{id}[/poll] MUST have a non-empty traversal-free sub id */
    if (rid == 35 || rid == 36) {
        if (rlen <= 0 || rlen > 128) abort();
        if (strstr((const char *)ref, "..") != NULL) abort();
        if (strchr((const char *)ref, '/') != NULL) abort();
    }
    /* Security invariant 4: /v1/cluster/members/{id} DELETE MUST have member_id > 0 */
    if (rid == 16) {
        if (mid == 0) abort();
    }
    daemon_route_free(r);
}

static void walk_parsed_pipeline(const ParsedPipeline *pp) {
    uint8_t tmp[512];
    if (!daemon_pipeline_ok(pp)) {
        (void)daemon_pipeline_err_copy(pp, tmp, sizeof(tmp));
        return;
    }
    if (daemon_pipeline_has_baton(pp)) {
        (void)daemon_pipeline_baton_copy(pp, tmp, sizeof(tmp));
    }
    if (daemon_pipeline_has_ref(pp)) {
        (void)daemon_pipeline_ref_kind(pp);
        (void)daemon_pipeline_ref_copy(pp, tmp, sizeof(tmp));
    }
    (void)daemon_pipeline_consistency(pp);
    (void)daemon_pipeline_min_raft_index(pp);
    uint64_t nops = daemon_pipeline_op_count(pp);
    for (uint64_t i = 0; i < nops; i++) {
        (void)daemon_pipeline_op_kind(pp, i);
        (void)daemon_pipeline_op_tx_mode(pp, i);
        (void)daemon_pipeline_op_want_rows(pp, i);
        (void)daemon_pipeline_op_sql_copy(pp, i, tmp, sizeof(tmp));
        uint64_t astart = daemon_pipeline_op_arg_start(pp, i);
        uint64_t acount = daemon_pipeline_op_arg_count(pp, i);
        for (uint64_t j = 0; j < acount; j++) {
            uint64_t ai = astart + j;
            (void)daemon_pipeline_arg_kind(pp, ai);
            (void)daemon_pipeline_arg_is_named(pp, ai);
            (void)daemon_pipeline_arg_ival(pp, ai);
            (void)daemon_pipeline_arg_fval(pp, ai);
            (void)daemon_pipeline_arg_name_copy(pp, ai, tmp, sizeof(tmp));
            uint64_t dl = daemon_pipeline_arg_data_len(pp, ai);
            if (dl > 0) {
                uint64_t cap = dl < sizeof(tmp) ? dl : sizeof(tmp);
                (void)daemon_pipeline_arg_data_copy(pp, ai, tmp, cap);
            }
        }
    }
}

static void fuzz_target_pipeline_json(const uint8_t *data, size_t size) {
    ParsedPipeline *p0 = daemon_pipeline_parse(data, (uint64_t)size, 0);
    if (p0) { walk_parsed_pipeline(p0); daemon_pipeline_free(p0); }

    ParsedPipeline *p1 = daemon_pipeline_parse(data, (uint64_t)size, 1);
    if (p1) { walk_parsed_pipeline(p1); daemon_pipeline_free(p1); }
}

static void fuzz_target_admin_json(const uint8_t *data, size_t size) {
    ParsedAdminReq *ar = daemon_admin_parse(data, (uint64_t)size);
    if (!ar) return;
    uint8_t tmp[256];
    if (!daemon_admin_ok(ar)) {
        (void)daemon_admin_err_copy(ar, tmp, sizeof(tmp));
    } else {
        if (daemon_admin_has_name(ar))   (void)daemon_admin_name_copy(ar, tmp, sizeof(tmp));
        if (daemon_admin_has_from(ar))   (void)daemon_admin_from_copy(ar, tmp, sizeof(tmp));
        if (daemon_admin_has_target(ar)) (void)daemon_admin_target_copy(ar, tmp, sizeof(tmp));
        (void)daemon_admin_from_kind(ar);
        (void)daemon_admin_force(ar);
        (void)daemon_admin_has_grace_ms(ar);
        (void)daemon_admin_grace_ms(ar);
    }
    daemon_admin_free(ar);
}

/* RFC 3629: no overlong form, no surrogate, nothing above U+10FFFF. */
static bool is_utf8(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n;) {
        uint8_t c = p[i++];
        if (c < 0x80) continue;
        size_t more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
        if (c < 0xc2 || c > 0xf4 || n - i < more) return false;
        if ((c == 0xe0 && p[i] < 0xa0) || (c == 0xed && p[i] > 0x9f) ||
            (c == 0xf0 && p[i] < 0x90) || (c == 0xf4 && p[i] > 0x8f)) return false;
        for (; more; more--, i++)
            if ((p[i] & 0xc0) != 0x80) return false;
    }
    return true;
}

/* Reads `cell` back as an argument, as a client that returns a value would send it. */
static ParsedPipeline *parse_cell(const char *cell) {
    static char body[4096];
    int n = snprintf(body, sizeof(body), "{\"sql\":\"x\",\"args\":[%s]}", cell);
    if (n < 0 || (size_t)n >= sizeof(body)) abort();
    return daemon_pipeline_parse((const uint8_t *)body, (uint64_t)n, 1);
}

/* Any value is written as valid UTF-8 and JSON, and reads back as the same value. */
static void check_formatted_value(int kind, int64_t iv, double fv, const uint8_t *data, size_t len) {
    enum { NUL, INTEGER, REAL, TEXT, BLOB, BOOLEAN };
    char cell[2048];
    int64_t n = daemon_json_format_val(kind, iv, fv, data, (uint64_t)len, (uint8_t *)cell, sizeof(cell));
    if (n <= 0 || (size_t)n >= sizeof(cell) || !is_utf8((const uint8_t *)cell, (size_t)n)) abort();
    if (kind > BOOLEAN) return;    /* a UUID, JSON or array argument is checked for more than its bytes */

    ParsedPipeline *pp = parse_cell(cell);
    if (!pp || !daemon_pipeline_ok(pp) || daemon_pipeline_arg_kind(pp, 0) != (kind == REAL && fv != fv ? NUL : kind)) abort();
    if (kind == INTEGER && daemon_pipeline_arg_ival(pp, 0) != iv) abort();
    if (kind == BOOLEAN && (daemon_pipeline_arg_ival(pp, 0) != 0) != (iv != 0)) abort();
    if (kind == REAL && fv == fv) {
        double back = daemon_pipeline_arg_fval(pp, 0);
        if (memcmp(&back, &fv, sizeof(back)) != 0) abort();
        /* libc reads the same number in it. */
        const char *digits = strstr(cell, "\"value\":") + 8;
        if (*digits != '"' && (back = strtod(digits, NULL), memcmp(&back, &fv, sizeof(back)) != 0)) abort();
    }
    if (kind == TEXT || kind == BLOB) {
        uint8_t back[256];
        if (daemon_pipeline_arg_data_len(pp, 0) != len) abort();
        if (len > 0 && ((size_t)daemon_pipeline_arg_data_copy(pp, 0, back, sizeof(back)) != len
                        || memcmp(back, data, len) != 0)) abort();
    }
    daemon_pipeline_free(pp);
}

static void fuzz_target_member_json(const uint8_t *data, size_t size) {
    ParsedMemberReq *mr = daemon_member_parse(data, (uint64_t)size);
    if (!mr) return;
    uint8_t tmp[256];
    if (!daemon_member_ok(mr)) {
        (void)daemon_member_err_copy(mr, tmp, sizeof(tmp));
    } else {
        (void)daemon_member_role(mr);
        uint64_t nid = daemon_member_node_id(mr);
        if (nid == 0) abort();
        (void)daemon_member_raft_addr_copy(mr, tmp, sizeof(tmp));
        (void)daemon_member_http_url_copy(mr, tmp, sizeof(tmp));
        (void)daemon_member_tls_pin_copy(mr, tmp, sizeof(tmp));
    }
    daemon_member_free(mr);
}

static void fuzz_target_crypto_and_format(const uint8_t *data, size_t size) {
    static const char secret_str[] = "fuzz-daemon-hmac-secret-key-0123";
    const uint8_t *secret = (const uint8_t *)secret_str;
    const uint64_t secret_len = sizeof(secret_str) - 1;
    uint8_t dec[1024], enc[2048], qbuf[2048];

    /* Arbitrary base64 & base64url decode + round-trip check on valid inputs */
    int64_t dlen = daemon_b64_decode(data, (uint64_t)size, dec, sizeof(dec));
    if (dlen >= 0 && (size_t)dlen <= sizeof(dec)) {
        int64_t elen = daemon_b64_encode(dec, (uint64_t)dlen, enc, sizeof(enc));
        if (elen < 0) abort();
        if ((size_t)elen < sizeof(enc)) {
            uint8_t dec2[1024];
            int64_t dlen2 = daemon_b64_decode(enc, (uint64_t)elen, dec2, sizeof(dec2));
            if (dlen2 != dlen) abort();
            if (dlen > 0 && memcmp(dec, dec2, (size_t)dlen) != 0) abort();
        }
    }
    (void)daemon_b64url_decode(data, (uint64_t)size, dec, sizeof(dec));
    (void)daemon_hmac_sha256_verify(secret, secret_len, data, (uint64_t)size, data, (uint64_t)size);

    /* Arbitrary baton verify */
    BatonInfo bi;
    memset(&bi, 0, sizeof(bi));
    (void)daemon_baton_verify(secret, secret_len, data, (uint64_t)size, &bi);

    /* Sign -> verify exact round-trip + tamper rejection (both legacy & node-pinned batons) */
    if (size >= 28) {
        uint16_t wid = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        uint8_t flags = data[2];
        uint32_t sid = ((uint32_t)data[3] << 24) | ((uint32_t)data[4] << 16) |
                       ((uint32_t)data[5] << 8) | data[6];
        uint64_t gen = 0, seq = 0;
        memcpy(&gen, data + 7, 8);
        memcpy(&seq, data + 15, 8);
        uint32_t nid = ((uint32_t)data[24] << 24) | ((uint32_t)data[25] << 16) |
                       ((uint32_t)data[26] << 8) | data[27];
        uint32_t dh = daemon_target_hash(data, size > 32 ? 32 : size,
                                         data[23] & 1, data, size > 16 ? 16 : size);
        uint8_t tok[80];
        int use_v2 = (data[23] & 2) != 0;
        int64_t tlen = use_v2
            ? daemon_baton_sign_node(secret, secret_len, wid, flags, sid, gen, seq, dh, nid, tok, sizeof(tok))
            : daemon_baton_sign(secret, secret_len, wid, flags, sid, gen, seq, dh, tok, sizeof(tok));
        uint32_t exp_nid = use_v2 ? nid : 0u;
        int64_t exp_tlen = (exp_nid != 0u) ? 64 : 59;
        if (tlen != exp_tlen) abort();
        BatonInfo out;
        if (!daemon_baton_verify(secret, secret_len, tok, (uint64_t)tlen, &out)) abort();
        if (out.worker_id != wid || out.flags != flags || out.slot_id != sid ||
            out.generation != gen || out.seq != seq || out.db_hash != dh ||
            out.node_id != exp_nid) abort();

        /* Flip one character in token and verify HMAC rejects it */
        size_t pos = data[0] % (size_t)tlen;
        tok[pos] = (tok[pos] == 'A') ? 'B' : 'A';
        if (daemon_baton_verify(secret, secret_len, tok, (uint64_t)tlen, &out)) abort();
    }

    /* JSON quote & tagged value formatting on arbitrary bytes */
    size_t slen = size > 256 ? 256 : size;
    int64_t qlen = daemon_json_quote(data, (uint64_t)slen, qbuf, sizeof(qbuf));
    if (qlen < 2 || (size_t)qlen >= sizeof(qbuf) || !is_utf8(qbuf, (size_t)qlen)) abort();
    int64_t iv = 0;
    double fv = 0.0;
    if (size >= 8) { memcpy(&iv, data, 8); memcpy(&fv, data, 8); }
    for (int kind = 0; kind < 9; kind++) check_formatted_value(kind, iv, fv, data, slen);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) return 0;
    if (size > 16384) size = 16384;

    uint8_t selector = data[0] % 6;
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    switch (selector) {
        case 0: fuzz_target_http(payload, plen); break;
        case 1: fuzz_target_route(payload, plen); break;
        case 2: fuzz_target_pipeline_json(payload, plen); break;
        case 3: fuzz_target_admin_json(payload, plen); break;
        case 4: fuzz_target_crypto_and_format(payload, plen); break;
        default: fuzz_target_member_json(payload, plen); break;
    }
    return 0;
}

#ifdef FUZZ_STANDALONE

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;

static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

typedef struct SeedLit {
    const char *data;
    size_t      len;
} SeedLit;

#define SEED_LIT(s) { (s), sizeof(s) - 1 }

static const SeedLit kSeeds[] = {
    /* HTTP seeds (selector 0 + stride byte) */
    SEED_LIT("\x00\x00POST /v1/dbs/app/pipeline?branch=feat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nX-MVCC-Consistency: strong\r\nX-MVCC-Routing: reject\r\nX-MVCC-Hop: 1\r\nX-MVCC-Min-Raft-Index: 42\r\nContent-Length: 15\r\n\r\n{\"requests\":[]}"),
    SEED_LIT("\x00\x02POST /v1/dbs/app/execute HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nTrailer: v\r\n\r\n"),
    SEED_LIT("\x00\x01POST /v1/dbs/a/execute HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    SEED_LIT("\x00\x03GET /healthz HTTP/1.1\r\nHost: x\r\n\r\nGET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"),
    SEED_LIT("\x00\x04GET /v1/ivm/events?after=10&wait_ms=250 HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer tok\r\n\r\n"),
    SEED_LIT("\x00\x05POST /v1/dbs/app/exec HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n{}"),
    /* Route seeds (selector 1 + method byte: 1=GET, 2=POST, 4=DELETE) */
    SEED_LIT("\x01\x02/v1/dbs/mydb/pipeline?branch=feat-1&include_add_drop_rows=true"),
    SEED_LIT("\x01\x01/v1/dbs/mydb/diff?from=v1&from_kind=snapshot&to=main&to_kind=branch"),
    SEED_LIT("\x01\x02/v1/dbs/%2e%2e/branches/foo/promote"),
    SEED_LIT("\x01\x04/v1/dbs/prod_1/snapshots/snap-2?grace_ms=-1"),
    SEED_LIT("\x01\x01/readyz?role=leader"),
    SEED_LIT("\x01\x01/v1/cluster"),
    SEED_LIT("\x01\x02/v1/cluster/members"),
    SEED_LIT("\x01\x04/v1/cluster/members/2"),
    SEED_LIT("\x01\x01/v1/manifests"),
    SEED_LIT("\x01\x02/v1/manifests"),
    SEED_LIT("\x01\x04/v1/manifests/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
    SEED_LIT("\x01\x02/v1/dbs/app/exec"),
    SEED_LIT("\x01\x02/v1/dbs/app/ivm/step"),
    SEED_LIT("\x01\x02/v1/dbs/app/ivm/subs"),
    SEED_LIT("\x01\x01/v1/ivm/events?after=5&wait_ms=100"),
    SEED_LIT("\x01\x01/v1/ivm/subs/sub-1/poll?wait_ms=50"),
    SEED_LIT("\x01\x04/v1/ivm/subs/sub-1"),
    /* Pipeline / Execute JSON seeds (selector 2) */
    SEED_LIT("\x02{\"baton\":\"abc\",\"branch\":\"feat\",\"consistency\":\"session\",\"min_raft_index\":99,\"requests\":[{\"type\":\"begin\",\"mode\":\"read_write\"},{\"type\":\"execute\",\"stmt\":{\"sql\":\"SELECT ?1\",\"args\":[{\"type\":\"integer\",\"value\":\"-9223372036854775808\"},{\"type\":\"blob\",\"base64\":\"AAEC/w==\"},{\"type\":\"float\",\"value\":1.5e2},{\"type\":\"text\",\"value\":\"\\u0041\\ud83d\\ude00\"},{\"type\":\"text\",\"base64\":\"/w==\"},{\"type\":\"float\",\"value\":\"-Infinity\"},{\"type\":\"null\"}],\"named_args\":[{\"name\":\":x\",\"value\":{\"type\":\"text\",\"value\":\"v\"}}]}},{\"type\":\"commit\"},{\"type\":\"rollback\"},{\"type\":\"close\"}]}"),
    SEED_LIT("\x02{\"sql\":\"SELECT 1\",\"consistency\":\"strong\",\"begin\":\"read_only\",\"commit\":false,\"rollback\":true,\"close\":true,\"want_rows\":false}"),
    /* Admin JSON seeds (selector 3) */
    SEED_LIT("\x03{\"name\":\"feat\",\"from\":\"main\",\"target\":\"main\",\"force\":true,\"grace_ms\":0}"),
    SEED_LIT("\x03{\"name\":\"v1\",\"from_snapshot\":\"snap0\",\"from_kind\":\"snapshot\"}"),
    /* Crypto & format seeds (selector 4) */
    SEED_LIT("\x04\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e"),
    SEED_LIT("\x04SGVsbG8gd29ybGQhAAEC/w=="),
    SEED_LIT("\x04\xff\xff\xff\xff\xff\xff\xef\x7f"),          /* the largest double */
    SEED_LIT("\x04\x00\x00\x00\x00\x00\x00\xf0\xff"),          /* -Infinity */
    SEED_LIT("\x04[\"\xc3\xa9 \xf0\x9f\x98\x80\",\"\xed\xa0\x80\"]"),  /* JSON with a surrogate in it */
    /* Cluster member JSON seeds (selector 5) */
    SEED_LIT("\x05{\"node_id\":2,\"role\":\"voter\",\"raft_addr\":\"127.0.0.1:9102\",\"http_url\":\"http://127.0.0.1:8102\",\"tls_pin\":\"abcdef0123456789\"}"),
    SEED_LIT("\x05{\"node_id\":3,\"role\":\"learner\",\"raft_addr\":\"[::1]:9103\",\"http_url\":\"https://n3.internal:8443\"}"),
};

int main(int argc, char **argv) {
    uint64_t iters = 15000;
    const char *export_dir = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            g_rng = strtoull(argv[++i], NULL, 0) | 1ULL;
        } else if (strcmp(argv[i], "--export-corpus") == 0 && i + 1 < argc) {
            export_dir = argv[++i];
        }
    }

    size_t nseeds = sizeof(kSeeds) / sizeof(kSeeds[0]);
    if (export_dir) {
        (void)mkdir(export_dir, 0755);
        for (size_t i = 0; i < nseeds; i++) {
            char path[512];
            snprintf(path, sizeof(path), "%s/daemon_seed_%03zu.bin", export_dir, i);
            FILE *fp = fopen(path, "wb");
            if (fp) {
                fwrite(kSeeds[i].data, 1, kSeeds[i].len, fp);
                fclose(fp);
            }
        }
        printf("fuzz_daemon_proto: exported %zu structured seeds to %s\n", nseeds, export_dir);
        return 0;
    }

    for (size_t i = 0; i < nseeds; i++) {
        LLVMFuzzerTestOneInput((const uint8_t *)kSeeds[i].data, kSeeds[i].len);
    }

    uint8_t buf[2048];
    for (uint64_t it = 0; it < iters; it++) {
        size_t len = 0;
        if ((xorshift64() % 4) == 0) {
            /* Pure random bytes */
            len = (size_t)(xorshift64() % 512) + 1;
            for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(xorshift64() & 0xFFu);
        } else {
            /* Mutate a structured seed */
            const SeedLit *s = &kSeeds[xorshift64() % nseeds];
            len = s->len;
            if (len > sizeof(buf) - 64) len = sizeof(buf) - 64;
            memcpy(buf, s->data, len);
            int nmut = (int)(xorshift64() % 8) + 1;
            for (int m = 0; m < nmut; m++) {
                uint64_t op = xorshift64() % 5;
                if (op == 0 && len > 1) {
                    /* Bit/byte flip */
                    size_t pos = 1 + (size_t)(xorshift64() % (len - 1));
                    buf[pos] ^= (uint8_t)(1u << (xorshift64() % 8));
                } else if (op == 1 && len > 1) {
                    /* Interesting byte splice */
                    static const uint8_t special[] = { 0, '\r', '\n', ':', ' ', '%', '.', '/', '\\', '"', '{', '}', '[', ']', ',', '-', '9', '=' };
                    size_t pos = 1 + (size_t)(xorshift64() % (len - 1));
                    buf[pos] = special[xorshift64() % sizeof(special)];
                } else if (op == 2 && len > 2) {
                    /* Truncate */
                    len = 1 + (size_t)(xorshift64() % (len - 1));
                } else if (op == 3 && len + 16 < sizeof(buf)) {
                    /* Duplicate slice */
                    size_t src = (size_t)(xorshift64() % len);
                    size_t cnt = (size_t)(xorshift64() % 16) + 1;
                    if (src + cnt > len) cnt = len - src;
                    memcpy(buf + len, buf + src, cnt);
                    len += cnt;
                } else if (op == 4 && len > 2) {
                    /* Delete slice */
                    size_t pos = 1 + (size_t)(xorshift64() % (len - 1));
                    size_t cnt = (size_t)(xorshift64() % 8) + 1;
                    if (pos + cnt > len) cnt = len - pos;
                    memmove(buf + pos, buf + pos + cnt, len - pos - cnt);
                    len -= cnt;
                }
            }
        }
        LLVMFuzzerTestOneInput(buf, len);
    }

    printf("Daemon protocol fuzzer PASSED (%" PRIu64 " iterations across 6 targets, 0 crashes/invariant violations)\n",
           iters);
    return 0;
}

#endif /* FUZZ_STANDALONE */
