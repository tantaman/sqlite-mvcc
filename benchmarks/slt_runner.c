/*
 * slt_runner.c — Standalone C runner for SQLite sqllogictest (.test) files.
 *
 * Supports compiling against either:
 *   - Official system SQLite (-DSLT_USE_SYSTEM_SQLITE -lsqlite3 -lm)
 *   - Bedrock MVCC SQLite    (-Iinclude build/libsqlite_mvcc.a -lpthread -lm)
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef SLT_USE_SYSTEM_SQLITE
#include <sqlite3.h>
#else
#include "mvcc_sqlite.h"
#endif

/* =========================================================================
 * Self-Contained RFC 1321 MD5 Implementation
 * ========================================================================= */

typedef struct {
    uint32_t state[4];
    uint64_t bit_count;
    uint8_t buffer[64];
} Md5Ctx;

static const uint32_t MD5_K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
    0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
    0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
    0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
    0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};

static const uint32_t MD5_S[64] = {
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
};

static inline uint32_t md5_rotl(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t md5_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void md5_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void md5_transform(uint32_t state[4], const uint8_t block[64]) {
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = md5_load_le32(block + i * 4);
    }
    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];

    for (uint32_t i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | ((~d) & c);
            g = (5u * i + 1u) & 15u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3u * i + 5u) & 15u;
        } else {
            f = c ^ (b | (~d));
            g = (7u * i) & 15u;
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + md5_rotl(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = tmp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

static void md5_init(Md5Ctx *ctx) {
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu;
    ctx->state[3] = 0x10325476u;
    ctx->bit_count = 0;
}

static void md5_update(Md5Ctx *ctx, const void *data, size_t len) {
    const uint8_t *in = (const uint8_t *)data;
    size_t idx = (size_t)((ctx->bit_count >> 3) & 63u);
    ctx->bit_count += (uint64_t)len << 3;

    size_t part_len = 64u - idx;
    size_t i = 0;
    if (len >= part_len) {
        memcpy(ctx->buffer + idx, in, part_len);
        md5_transform(ctx->state, ctx->buffer);
        for (i = part_len; i + 64u <= len; i += 64u) {
            md5_transform(ctx->state, in + i);
        }
        idx = 0;
    }
    if (i < len) {
        memcpy(ctx->buffer + idx, in + i, len - i);
    }
}

static void md5_final_hex(Md5Ctx *ctx, char out_hex[33]) {
    static const char HEX[] = "0123456789abcdef";
    uint8_t bits[8];
    md5_store_le32(bits, (uint32_t)(ctx->bit_count & 0xffffffffu));
    md5_store_le32(bits + 4, (uint32_t)(ctx->bit_count >> 32));

    size_t idx = (size_t)((ctx->bit_count >> 3) & 63u);
    size_t pad_len = (idx < 56u) ? (56u - idx) : (120u - idx);
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;
    md5_update(ctx, pad, pad_len);
    md5_update(ctx, bits, 8);

    uint8_t digest[16];
    for (int i = 0; i < 4; i++) {
        md5_store_le32(digest + i * 4, ctx->state[i]);
    }
    for (int i = 0; i < 16; i++) {
        out_hex[i * 2]     = HEX[(digest[i] >> 4) & 0xfu];
        out_hex[i * 2 + 1] = HEX[digest[i] & 0xfu];
    }
    out_hex[32] = '\0';
}

/* =========================================================================
 * Timing & Small Memory Helpers
 * ========================================================================= */

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "slt_runner: out of memory (%zu bytes)\n", n);
        exit(2);
    }
    return p;
}

static void *xrealloc(void *ptr, size_t n) {
    void *p = realloc(ptr, n ? n : 1);
    if (!p) {
        fprintf(stderr, "slt_runner: out of memory (%zu bytes)\n", n);
        exit(2);
    }
    return p;
}

static char *xstrdup_len(const char *s, size_t len) {
    char *p = (char *)xmalloc(len + 1);
    if (len > 0) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

static char *xstrdup_str(const char *s) {
    return xstrdup_len(s ? s : "", s ? strlen(s) : 0);
}

/* =========================================================================
 * Per-Query Bump Arena (avoids millions of tiny malloc/free calls)
 * ========================================================================= */

typedef struct ArenaBlock {
    struct ArenaBlock *next;
    size_t used;
    size_t cap;
    char data[];
} ArenaBlock;

typedef struct {
    ArenaBlock *head;
    ArenaBlock *cur;
} Arena;

static void arena_init(Arena *a) {
    a->head = NULL;
    a->cur = NULL;
}

static void arena_reset(Arena *a) {
    for (ArenaBlock *b = a->head; b; b = b->next) {
        b->used = 0;
    }
    a->cur = a->head;
}

static void arena_destroy(Arena *a) {
    ArenaBlock *b = a->head;
    while (b) {
        ArenaBlock *next = b->next;
        free(b);
        b = next;
    }
    a->head = NULL;
    a->cur = NULL;
}

static char *arena_alloc(Arena *a, size_t n) {
    size_t align_n = (n + 7u) & ~(size_t)7u;
    if (a->cur && a->cur->used + align_n <= a->cur->cap) {
        char *p = a->cur->data + a->cur->used;
        a->cur->used += align_n;
        return p;
    }
    /* Try walking to an already-allocated next block if arena was reset */
    while (a->cur && a->cur->next) {
        a->cur = a->cur->next;
        a->cur->used = 0;
        if (align_n <= a->cur->cap) {
            char *p = a->cur->data;
            a->cur->used = align_n;
            return p;
        }
    }
    size_t cap = align_n > 65536u ? align_n : 65536u;
    ArenaBlock *blk = (ArenaBlock *)xmalloc(sizeof(ArenaBlock) + cap);
    blk->next = NULL;
    blk->used = align_n;
    blk->cap = cap;
    if (!a->head) {
        a->head = blk;
    } else if (a->cur) {
        a->cur->next = blk;
    }
    a->cur = blk;
    return blk->data;
}

static char *arena_strdup_len(Arena *a, const char *s, size_t len) {
    char *p = arena_alloc(a, len + 1);
    if (len > 0) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

/* =========================================================================
 * Dynamic String Builder & Line Array
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_clear(StrBuf *sb) {
    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

static void sb_free(StrBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_append_len(StrBuf *sb, const char *s, size_t n) {
    if (sb->len + n + 1 > sb->cap) {
        size_t ncap = sb->cap ? sb->cap * 2 : 256;
        while (ncap < sb->len + n + 1) ncap *= 2;
        sb->data = (char *)xrealloc(sb->data, ncap);
        sb->cap = ncap;
    }
    if (n > 0) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

typedef struct {
    const char *ptr;
    size_t len;
    int lineno;
} LineView;

typedef struct {
    char *buf;
    size_t buf_len;
    LineView *lines;
    size_t nlines;
} FileLines;

static bool read_file_lines(const char *path, FileLines *out) {
    memset(out, 0, sizeof(*out));
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "slt_runner: cannot open '%s': %s\n", path, strerror(errno));
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long fsz = ftell(fp);
    if (fsz < 0) {
        fclose(fp);
        return false;
    }
    rewind(fp);

    size_t sz = (size_t)fsz;
    char *buf = (char *)xmalloc(sz + 1);
    size_t nread = sz > 0 ? fread(buf, 1, sz, fp) : 0;
    fclose(fp);
    buf[nread] = '\0';

    size_t cap = 1024;
    LineView *lines = (LineView *)xmalloc(cap * sizeof(LineView));
    size_t nlines = 0;
    size_t pos = 0;
    int lineno = 1;
    while (pos < nread) {
        size_t start = pos;
        while (pos < nread && buf[pos] != '\n') pos++;
        size_t end = pos;
        if (end > start && buf[end - 1] == '\r') end--;
        if (pos < nread && buf[pos] == '\n') pos++;
        buf[end] = '\0'; /* Safe NUL-termination in-place for each line! */

        if (nlines == cap) {
            cap *= 2;
            lines = (LineView *)xrealloc(lines, cap * sizeof(LineView));
        }
        lines[nlines].ptr = buf + start;
        lines[nlines].len = end - start;
        lines[nlines].lineno = lineno++;
        nlines++;
    }

    out->buf = buf;
    out->buf_len = nread;
    out->lines = lines;
    out->nlines = nlines;
    return true;
}

static void free_file_lines(FileLines *fl) {
    free(fl->lines);
    free(fl->buf);
    memset(fl, 0, sizeof(*fl));
}

/* =========================================================================
 * Value Formatting & Sorting (Official sqllogictest Semantics)
 * ========================================================================= */

typedef enum {
    SORT_NOSORT = 0,
    SORT_ROWSORT = 1,
    SORT_VALUESORT = 2
} SortMode;

/*
 * Format REAL values identically to SQLite's sqlite3_snprintf("%.3f", v):
 *   - Normalize -0.0 to +0.0 (produces "0.000", matching sqlite3_snprintf)
 *   - For |v| >= 1e13, cap at 16 significant digits (matching sqlite3_snprintf's
 *     16-sig-fig internal double formatter, e.g. -9223372036854776000.000)
 */
static void slt_format_real(double v, char *buf, size_t sz) {
    if (isnan(v)) {
        snprintf(buf, sz, "NaN");
        return;
    }
    if (isinf(v)) {
        snprintf(buf, sz, v < 0 ? "-Inf" : "Inf");
        return;
    }
    if (v == 0.0) v = 0.0; /* eliminate -0.0 */
    if (fabs(v) >= 1e13) {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "%.15e", fabs(v));
        char *ep = strchr(tmp, 'e');
        if (ep) {
            int exp10 = atoi(ep + 1);
            char digits[32];
            int nd = 0;
            for (char *p = tmp; p < ep && nd < 30; p++) {
                if (*p >= '0' && *p <= '9') digits[nd++] = *p;
            }
            digits[nd] = '\0';
            size_t pos = 0;
            if (v < 0.0 && pos + 1 < sz) buf[pos++] = '-';
            int int_digits = exp10 + 1;
            for (int i = 0; i < int_digits && pos + 1 < sz; i++) {
                buf[pos++] = (i < nd) ? digits[i] : '0';
            }
            if (pos + 1 < sz) buf[pos++] = '.';
            for (int i = 0; i < 3 && pos + 1 < sz; i++) {
                int idx = int_digits + i;
                buf[pos++] = (idx < nd) ? digits[idx] : '0';
            }
            buf[pos] = '\0';
            return;
        }
    }
    snprintf(buf, sz, "%.3f", v);
}

static char *slt_format_col(Arena *arena, sqlite3_stmt *stmt, int col, char type_ch) {
    int ctype = sqlite3_column_type(stmt, col);
    if (ctype == SQLITE_NULL) {
        return arena_strdup_len(arena, "NULL", 4);
    }
    if (type_ch == 'I') {
        char buf[64];
        int n = snprintf(buf, sizeof(buf), "%lld", (long long)sqlite3_column_int64(stmt, col));
        return arena_strdup_len(arena, buf, n > 0 ? (size_t)n : 0);
    }
    if (type_ch == 'R') {
        char buf[128];
        slt_format_real(sqlite3_column_double(stmt, col), buf, sizeof(buf));
        return arena_strdup_len(arena, buf, strlen(buf));
    }
    /* Default / 'T': text formatting */
    const unsigned char *txt = sqlite3_column_text(stmt, col);
    if (!txt) {
        return arena_strdup_len(arena, "NULL", 4);
    }
    int nbytes = sqlite3_column_bytes(stmt, col);
    if (nbytes <= 0) {
        return arena_strdup_len(arena, "(empty)", 7);
    }
    char *out = arena_alloc(arena, (size_t)nbytes + 1);
    for (int i = 0; i < nbytes; i++) {
        unsigned char ch = txt[i];
        out[i] = (ch < 0x20u || ch >= 0x7fu) ? '@' : (char)ch;
    }
    out[nbytes] = '\0';
    return out;
}

static int g_sort_ncols = 1;

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int cmp_row_ptrs(const void *a, const void *b) {
    const char *const *ra = (const char *const *)a;
    const char *const *rb = (const char *const *)b;
    for (int i = 0; i < g_sort_ncols; i++) {
        int c = strcmp(ra[i], rb[i]);
        if (c != 0) return c;
    }
    return 0;
}

/* =========================================================================
 * Error Histogram & Statistics
 * ========================================================================= */

typedef enum {
    CAT_STMT_OK_FAILED = 0,
    CAT_STMT_ERR_UNEXPECTED_OK = 1,
    CAT_QUERY_EXEC_ERROR = 2,
    CAT_QUERY_RESULT_MISMATCH = 3
} FailCategory;

static const char *fail_cat_name(FailCategory c) {
    switch (c) {
        case CAT_STMT_OK_FAILED:         return "stmt_ok_failed";
        case CAT_STMT_ERR_UNEXPECTED_OK: return "stmt_err_unexpected_ok";
        case CAT_QUERY_EXEC_ERROR:       return "query_exec_error";
        case CAT_QUERY_RESULT_MISMATCH:  return "query_result_mismatch";
    }
    return "unknown";
}

typedef struct {
    FailCategory cat;
    char *key;
    size_t count;
    char *sample_loc;
    char *sample_sql;
    char *sample_detail;
} ErrEntry;

typedef struct {
    ErrEntry *items;
    size_t len;
    size_t cap;
} ErrHist;

static void hist_init(ErrHist *h) {
    h->items = NULL;
    h->len = 0;
    h->cap = 0;
}

static void hist_free(ErrHist *h) {
    for (size_t i = 0; i < h->len; i++) {
        free(h->items[i].key);
        free(h->items[i].sample_loc);
        free(h->items[i].sample_sql);
        free(h->items[i].sample_detail);
    }
    free(h->items);
    h->items = NULL;
    h->len = 0;
    h->cap = 0;
}

static char *compact_sql_snippet(const char *sql, size_t max_len) {
    size_t cap = max_len + 8;
    char *out = (char *)xmalloc(cap);
    size_t j = 0;
    bool prev_sp = false;
    for (size_t i = 0; sql[i] != '\0' && j < max_len; i++) {
        unsigned char ch = (unsigned char)sql[i];
        if (ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ') {
            if (!prev_sp && j > 0) {
                out[j++] = ' ';
                prev_sp = true;
            }
        } else {
            out[j++] = (char)ch;
            prev_sp = false;
        }
    }
    while (j > 0 && out[j - 1] == ' ') j--;
    if (sql[0] && j >= max_len) {
        out[j++] = '.';
        out[j++] = '.';
        out[j++] = '.';
    }
    out[j] = '\0';
    return out;
}

static void hist_add(ErrHist *h, FailCategory cat, const char *key,
                     const char *file, int lineno, const char *sql,
                     const char *detail) {
    for (size_t i = 0; i < h->len; i++) {
        if (h->items[i].cat == cat && strcmp(h->items[i].key, key) == 0) {
            h->items[i].count++;
            return;
        }
    }
    if (h->len == h->cap) {
        h->cap = h->cap ? h->cap * 2 : 32;
        h->items = (ErrEntry *)xrealloc(h->items, h->cap * sizeof(ErrEntry));
    }
    ErrEntry *e = &h->items[h->len++];
    e->cat = cat;
    e->key = xstrdup_str(key);
    e->count = 1;
    char locbuf[512];
    const char *base = strrchr(file, '/');
    base = base ? base + 1 : file;
    snprintf(locbuf, sizeof(locbuf), "%s:%d", base, lineno);
    e->sample_loc = xstrdup_str(locbuf);
    e->sample_sql = compact_sql_snippet(sql ? sql : "", 180);
    e->sample_detail = xstrdup_str(detail ? detail : "");
}

static int cmp_err_entry_desc(const void *a, const void *b) {
    const ErrEntry *ea = (const ErrEntry *)a;
    const ErrEntry *eb = (const ErrEntry *)b;
    if (ea->count != eb->count) return (eb->count > ea->count) ? 1 : -1;
    if (ea->cat != eb->cat) return (int)ea->cat - (int)eb->cat;
    return strcmp(ea->key, eb->key);
}

static void hist_print(ErrHist *h, const char *heading, size_t max_entries) {
    if (h->len == 0) return;
    qsort(h->items, h->len, sizeof(ErrEntry), cmp_err_entry_desc);
    printf("\n%s (%zu distinct):\n", heading, h->len);
    size_t limit = h->len < max_entries ? h->len : max_entries;
    for (size_t i = 0; i < limit; i++) {
        const ErrEntry *e = &h->items[i];
        printf("  %6zu x [%-22s] %s\n", e->count, fail_cat_name(e->cat), e->key);
        printf("           ex @ %s: %s\n", e->sample_loc, e->sample_sql);
        if (e->sample_detail && e->sample_detail[0]) {
            printf("           detail: %s\n", e->sample_detail);
        }
    }
    if (h->len > limit) {
        printf("  ... (%zu more distinct error types)\n", h->len - limit);
    }
}

typedef struct {
    const char *path;
    size_t stmts_passed;
    size_t queries_passed;
    size_t stmt_ok_failed;
    size_t stmt_err_unexpected_ok;
    size_t query_exec_error;
    size_t query_result_mismatch;
    size_t skipped_stmts;
    size_t skipped_queries;
    bool halted;
    bool capped;
    bool timed_out;
    double elapsed_sec;
} FileStats;

static size_t stats_total_passed(const FileStats *s) {
    return s->stmts_passed + s->queries_passed;
}

static size_t stats_total_failed(const FileStats *s) {
    return s->stmt_ok_failed + s->stmt_err_unexpected_ok +
           s->query_exec_error + s->query_result_mismatch;
}

typedef struct {
    const char *engine;
    size_t max_fail_print;
    size_t max_queries;
    double timeout_sec;
    bool quiet;
} RunnerOpts;

/* =========================================================================
 * Parsing Helpers
 * ========================================================================= */

static bool is_blank_line(const char *s) {
    while (*s) {
        if (!isspace((unsigned char)*s)) return false;
        s++;
    }
    return true;
}

static const char *skip_ws(const char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    return s;
}

/* Extract whitespace-delimited tokens, stopping at '#' comment or NUL. */
static int split_directive_tokens(const char *line, char toks[][128], int max_toks) {
    int nt = 0;
    const char *p = line;
    while (nt < max_toks) {
        p = skip_ws(p);
        if (*p == '\0' || *p == '#') break;
        int len = 0;
        while (*p && !isspace((unsigned char)*p) && *p != '#') {
            if (len < 127) toks[nt][len++] = *p;
            p++;
        }
        toks[nt][len] = '\0';
        nt++;
    }
    return nt;
}

static bool is_dashes_line(const char *s) {
    s = skip_ws(s);
    if (strncmp(s, "----", 4) != 0) return false;
    s += 4;
    return is_blank_line(s);
}

/* Check if line matches "<K> values hashing to <32-hex>" */
static bool parse_hash_expected(const char *line, size_t *out_count, char out_hex[33]) {
    const char *p = skip_ws(line);
    if (!isdigit((unsigned char)*p)) return false;
    char *endp = NULL;
    unsigned long long cnt = strtoull(p, &endp, 10);
    if (endp == p) return false;
    static const char MARKER[] = " values hashing to ";
    size_t mlen = sizeof(MARKER) - 1;
    if (strncmp(endp, MARKER, mlen) != 0) return false;
    const char *hp = endp + mlen;
    for (int i = 0; i < 32; i++) {
        if (!isxdigit((unsigned char)hp[i])) return false;
        out_hex[i] = (char)tolower((unsigned char)hp[i]);
    }
    out_hex[32] = '\0';
    if (!is_blank_line(hp + 32)) return false;
    *out_count = (size_t)cnt;
    return true;
}

/* =========================================================================
 * Core Test File Execution
 * ========================================================================= */

static bool run_test_file(const char *path, const RunnerOpts *opts,
                          FileStats *stats, ErrHist *global_hist) {
    memset(stats, 0, sizeof(*stats));
    stats->path = path;

    FileLines fl;
    if (!read_file_lines(path, &fl)) {
        return false;
    }

    sqlite3 *db = NULL;
    int open_rc = sqlite3_open(":memory:", &db);
    if (open_rc != SQLITE_OK || !db) {
        fprintf(stderr, "slt_runner: sqlite3_open(':memory:') failed for '%s': %s\n",
                path, db ? sqlite3_errmsg(db) : "OOM");
        if (db) sqlite3_close(db);
        free_file_lines(&fl);
        return false;
    }

    ErrHist file_hist;
    hist_init(&file_hist);

    Arena arena;
    arena_init(&arena);

    StrBuf sql_buf;
    sb_init(&sql_buf);

    size_t vals_cap = 256;
    char **vals = (char **)xmalloc(vals_cap * sizeof(char *));

    size_t exp_cap = 64;
    const char **exp_lines = (const char **)xmalloc(exp_cap * sizeof(const char *));

    int hash_threshold = 0;
    (void)hash_threshold;
    bool skip_next = false;
    size_t fail_printed = 0;
    size_t queries_run = 0;

    const char *base_name = strrchr(path, '/');
    base_name = base_name ? base_name + 1 : path;

    double t0 = now_sec();
    size_t i = 0;
    while (i < fl.nlines) {
        const char *line = fl.lines[i].ptr;
        int lineno = fl.lines[i].lineno;

        if (is_blank_line(line)) {
            skip_next = false;
            i++;
            continue;
        }
        const char *trimmed = skip_ws(line);
        if (*trimmed == '#') {
            i++;
            continue;
        }

        char toks[8][128];
        int nt = split_directive_tokens(trimmed, toks, 8);
        if (nt == 0) {
            i++;
            continue;
        }

        if (strcmp(toks[0], "hash-threshold") == 0) {
            if (nt >= 2) hash_threshold = atoi(toks[1]);
            skip_next = false;
            i++;
            continue;
        }

        if (strcmp(toks[0], "onlyif") == 0) {
            if (nt >= 2 && strcmp(toks[1], opts->engine) != 0) {
                skip_next = true;
            }
            i++;
            continue;
        }

        if (strcmp(toks[0], "skipif") == 0) {
            if (nt >= 2 && strcmp(toks[1], opts->engine) == 0) {
                skip_next = true;
            }
            i++;
            continue;
        }

        if (strcmp(toks[0], "halt") == 0) {
            bool do_skip = skip_next;
            skip_next = false;
            i++;
            if (!do_skip) {
                stats->halted = true;
                break;
            }
            continue;
        }

        if (strcmp(toks[0], "statement") == 0) {
            bool expect_ok = (nt >= 2 && strcmp(toks[1], "ok") == 0);
            bool expect_err = (nt >= 2 && strcmp(toks[1], "error") == 0);
            bool do_skip = skip_next;
            skip_next = false;
            i++;

            sb_clear(&sql_buf);
            while (i < fl.nlines && !is_blank_line(fl.lines[i].ptr)) {
                if (sql_buf.len > 0) sb_append_len(&sql_buf, "\n", 1);
                sb_append_len(&sql_buf, fl.lines[i].ptr, fl.lines[i].len);
                i++;
            }

            if (do_skip) {
                stats->skipped_stmts++;
                continue;
            }
            if (!expect_ok && !expect_err) {
                continue;
            }
            if (sql_buf.len == 0) {
                continue;
            }

            char *errmsg = NULL;
            int rc = sqlite3_exec(db, sql_buf.data, NULL, NULL, &errmsg);
            const char *err_txt = errmsg ? errmsg : sqlite3_errmsg(db);
            if (!err_txt || !err_txt[0]) err_txt = "(no error message)";

            if (expect_ok) {
                if (rc == SQLITE_OK) {
                    stats->stmts_passed++;
                } else {
                    stats->stmt_ok_failed++;
                    hist_add(&file_hist, CAT_STMT_OK_FAILED, err_txt, path, lineno, sql_buf.data, "");
                    hist_add(global_hist, CAT_STMT_OK_FAILED, err_txt, path, lineno, sql_buf.data, "");
                    if (!opts->quiet && fail_printed < opts->max_fail_print) {
                        char *snip = compact_sql_snippet(sql_buf.data, 200);
                        printf("  FAIL [stmt_ok_failed] %s:%d: rc=%d err=\"%s\"\n       SQL: %s\n",
                               base_name, lineno, rc, err_txt, snip);
                        free(snip);
                        fail_printed++;
                    }
                }
            } else {
                if (rc != SQLITE_OK) {
                    stats->stmts_passed++;
                } else {
                    stats->stmt_err_unexpected_ok++;
                    const char *msg = "expected error, got SQLITE_OK";
                    hist_add(&file_hist, CAT_STMT_ERR_UNEXPECTED_OK, msg, path, lineno, sql_buf.data, "");
                    hist_add(global_hist, CAT_STMT_ERR_UNEXPECTED_OK, msg, path, lineno, sql_buf.data, "");
                    if (!opts->quiet && fail_printed < opts->max_fail_print) {
                        char *snip = compact_sql_snippet(sql_buf.data, 200);
                        printf("  FAIL [stmt_err_unexpected_ok] %s:%d: %s\n       SQL: %s\n",
                               base_name, lineno, msg, snip);
                        free(snip);
                        fail_printed++;
                    }
                }
            }
            if (errmsg) sqlite3_free(errmsg);
            continue;
        }

        if (strcmp(toks[0], "query") == 0) {
            const char *types = (nt >= 2) ? toks[1] : "";
            int ncols = (int)strlen(types);
            SortMode sort_mode = SORT_NOSORT;
            if (nt >= 3) {
                if (strcmp(toks[2], "rowsort") == 0) sort_mode = SORT_ROWSORT;
                else if (strcmp(toks[2], "valuesort") == 0) sort_mode = SORT_VALUESORT;
                else sort_mode = SORT_NOSORT;
            }
            const char *label = (nt >= 4) ? toks[3] : "";
            bool do_skip = skip_next;
            skip_next = false;
            i++;

            sb_clear(&sql_buf);
            while (i < fl.nlines && !is_blank_line(fl.lines[i].ptr) && !is_dashes_line(fl.lines[i].ptr)) {
                if (sql_buf.len > 0) sb_append_len(&sql_buf, "\n", 1);
                sb_append_len(&sql_buf, fl.lines[i].ptr, fl.lines[i].len);
                i++;
            }

            size_t n_exp = 0;
            if (i < fl.nlines && is_dashes_line(fl.lines[i].ptr)) {
                i++;
                while (i < fl.nlines && !is_blank_line(fl.lines[i].ptr)) {
                    if (n_exp == exp_cap) {
                        exp_cap *= 2;
                        exp_lines = (const char **)xrealloc(exp_lines, exp_cap * sizeof(const char *));
                    }
                    exp_lines[n_exp++] = fl.lines[i].ptr;
                    i++;
                }
            }

            if (do_skip) {
                stats->skipped_queries++;
                continue;
            }

            if (opts->max_queries > 0 && queries_run >= opts->max_queries) {
                stats->capped = true;
                break;
            }
            if (opts->timeout_sec > 0.0 && (queries_run & 15u) == 0) {
                if (now_sec() - t0 >= opts->timeout_sec) {
                    stats->timed_out = true;
                    break;
                }
            }
            queries_run++;

            sqlite3_stmt *stmt = NULL;
            int rc = sqlite3_prepare_v2(db, sql_buf.data, -1, &stmt, NULL);
            if (rc != SQLITE_OK || !stmt) {
                const char *err_txt = sqlite3_errmsg(db);
                if (!err_txt || !err_txt[0]) err_txt = "(prepare failed)";
                stats->query_exec_error++;
                hist_add(&file_hist, CAT_QUERY_EXEC_ERROR, err_txt, path, lineno, sql_buf.data, "");
                hist_add(global_hist, CAT_QUERY_EXEC_ERROR, err_txt, path, lineno, sql_buf.data, "");
                if (!opts->quiet && fail_printed < opts->max_fail_print) {
                    char *snip = compact_sql_snippet(sql_buf.data, 200);
                    printf("  FAIL [query_exec_error] %s:%d%s%s%s: prepare rc=%d err=\"%s\"\n       SQL: %s\n",
                           base_name, lineno, label[0] ? " (" : "", label[0] ? label : "",
                           label[0] ? ")" : "", rc, err_txt, snip);
                    free(snip);
                    fail_printed++;
                }
                if (stmt) sqlite3_finalize(stmt);
                continue;
            }

            arena_reset(&arena);
            size_t nvals = 0;
            size_t nrows = 0;
            bool col_count_mismatch = false;
            int actual_ncols_seen = ncols;

            int step_rc;
            while ((step_rc = sqlite3_step(stmt)) == SQLITE_ROW) {
                int got_cols = sqlite3_column_count(stmt);
                if (got_cols != ncols) {
                    col_count_mismatch = true;
                    actual_ncols_seen = got_cols;
                    break;
                }
                if (nvals + (size_t)ncols > vals_cap) {
                    while (nvals + (size_t)ncols > vals_cap) vals_cap *= 2;
                    vals = (char **)xrealloc(vals, vals_cap * sizeof(char *));
                }
                for (int c = 0; c < ncols; c++) {
                    vals[nvals++] = slt_format_col(&arena, stmt, c, types[c]);
                }
                nrows++;
            }

            char step_err_buf[256];
            step_err_buf[0] = '\0';
            if (!col_count_mismatch && step_rc != SQLITE_DONE) {
                const char *e = sqlite3_errmsg(db);
                snprintf(step_err_buf, sizeof(step_err_buf), "%s",
                         (e && e[0]) ? e : "(step failed)");
            }
            sqlite3_finalize(stmt);

            /*
             * Official sqllogictest (slt_sqlite.c) ignores step errors on
             * `SELECT sum(x) FROM t1` integer overflow in slt_lang_aggfunc.test
             * where the recorded expected result is empty (0 lines).
             * Allow ONLY that documented integer-overflow-with-empty-expected case
             * while catching all real execution errors cleanly!
             */
            bool is_expected_overflow =
                (!col_count_mismatch &&
                 step_rc == SQLITE_ERROR &&
                 n_exp == 0 &&
                 nrows == 0 &&
                 strstr(step_err_buf, "integer overflow") != NULL);

            if (!col_count_mismatch && step_rc != SQLITE_DONE && !is_expected_overflow) {
                stats->query_exec_error++;
                hist_add(&file_hist, CAT_QUERY_EXEC_ERROR, step_err_buf, path, lineno, sql_buf.data, "");
                hist_add(global_hist, CAT_QUERY_EXEC_ERROR, step_err_buf, path, lineno, sql_buf.data, "");
                if (!opts->quiet && fail_printed < opts->max_fail_print) {
                    char *snip = compact_sql_snippet(sql_buf.data, 200);
                    printf("  FAIL [query_exec_error] %s:%d%s%s%s: step rc=%d err=\"%s\"\n       SQL: %s\n",
                           base_name, lineno, label[0] ? " (" : "", label[0] ? label : "",
                           label[0] ? ")" : "", step_rc, step_err_buf, snip);
                    free(snip);
                    fail_printed++;
                }
                continue;
            }

            if (col_count_mismatch) {
                char msg[128];
                snprintf(msg, sizeof(msg), "column count mismatch (expected %d, got %d)",
                         ncols, actual_ncols_seen);
                stats->query_result_mismatch++;
                hist_add(&file_hist, CAT_QUERY_RESULT_MISMATCH, msg, path, lineno, sql_buf.data, "");
                hist_add(global_hist, CAT_QUERY_RESULT_MISMATCH, msg, path, lineno, sql_buf.data, "");
                if (!opts->quiet && fail_printed < opts->max_fail_print) {
                    char *snip = compact_sql_snippet(sql_buf.data, 200);
                    printf("  FAIL [query_result_mismatch] %s:%d: %s\n       SQL: %s\n",
                           base_name, lineno, msg, snip);
                    free(snip);
                    fail_printed++;
                }
                continue;
            }

            /* Apply requested sorting */
            if (sort_mode == SORT_ROWSORT && nrows > 1 && ncols > 0) {
                g_sort_ncols = ncols;
                qsort(vals, nrows, sizeof(char *) * (size_t)ncols, cmp_row_ptrs);
            } else if (sort_mode == SORT_VALUESORT && nvals > 1) {
                qsort(vals, nvals, sizeof(char *), cmp_str_ptr);
            }

            /* Verify against expected result (either MD5 hash or literal values) */
            size_t exp_hash_count = 0;
            char exp_hash_hex[33];
            bool is_hash = (n_exp == 1 && parse_hash_expected(exp_lines[0], &exp_hash_count, exp_hash_hex));

            if (is_hash) {
                Md5Ctx md5;
                md5_init(&md5);
                for (size_t k = 0; k < nvals; k++) {
                    md5_update(&md5, vals[k], strlen(vals[k]));
                    md5_update(&md5, "\n", 1);
                }
                char actual_hex[33];
                md5_final_hex(&md5, actual_hex);

                if (nvals == exp_hash_count && strcmp(actual_hex, exp_hash_hex) == 0) {
                    stats->queries_passed++;
                } else {
                    stats->query_result_mismatch++;
                    const char *bucket;
                    if (nvals == 0 && exp_hash_count > 0) {
                        bucket = "hash mismatch: returned 0 values (expected >0)";
                    } else if (nvals != exp_hash_count) {
                        bucket = "hash mismatch: value count differs";
                    } else {
                        bucket = "hash mismatch: same count, values differ";
                    }
                    char detail[256];
                    snprintf(detail, sizeof(detail),
                             "expected %zu values (%s), got %zu values (%s)%s%s",
                             exp_hash_count, exp_hash_hex, nvals, actual_hex,
                             nvals > 0 ? " first=" : "", nvals > 0 ? vals[0] : "");
                    hist_add(&file_hist, CAT_QUERY_RESULT_MISMATCH, bucket, path, lineno, sql_buf.data, detail);
                    hist_add(global_hist, CAT_QUERY_RESULT_MISMATCH, bucket, path, lineno, sql_buf.data, detail);
                    if (!opts->quiet && fail_printed < opts->max_fail_print) {
                        char *snip = compact_sql_snippet(sql_buf.data, 200);
                        printf("  FAIL [query_result_mismatch] %s:%d%s%s%s: %s\n       SQL: %s\n",
                               base_name, lineno, label[0] ? " (" : "", label[0] ? label : "",
                               label[0] ? ")" : "", detail, snip);
                        if (nvals > 0) {
                            printf("       actual[0..%zu]:", nvals < 6 ? nvals - 1 : 5);
                            for (size_t k = 0; k < nvals && k < 6; k++) printf(" %s", vals[k]);
                            printf("\n");
                        }
                        free(snip);
                        fail_printed++;
                    }
                }
            } else {
                bool ok = (nvals == n_exp);
                size_t first_diff = 0;
                if (ok) {
                    for (size_t k = 0; k < nvals; k++) {
                        if (strcmp(vals[k], exp_lines[k]) != 0) {
                            ok = false;
                            first_diff = k;
                            break;
                        }
                    }
                } else {
                    size_t m = nvals < n_exp ? nvals : n_exp;
                    first_diff = m;
                    for (size_t k = 0; k < m; k++) {
                        if (strcmp(vals[k], exp_lines[k]) != 0) {
                            first_diff = k;
                            break;
                        }
                    }
                }

                if (ok) {
                    stats->queries_passed++;
                } else {
                    stats->query_result_mismatch++;
                    const char *bucket;
                    if (nvals == 0 && n_exp > 0) {
                        bucket = "result mismatch: returned 0 values (expected >0)";
                    } else if (nvals > 0 && n_exp == 0) {
                        bucket = "result mismatch: returned >0 values (expected 0)";
                    } else if (nvals != n_exp) {
                        bucket = "result mismatch: value count differs";
                    } else {
                        bucket = "result mismatch: value differs at same count";
                    }
                    char detail[256];
                    snprintf(detail, sizeof(detail),
                             "expected %zu vals, got %zu vals; diff@%zu: exp=\"%s\" got=\"%s\"",
                             n_exp, nvals, first_diff,
                             first_diff < n_exp ? exp_lines[first_diff] : "<EOF>",
                             first_diff < nvals ? vals[first_diff] : "<EOF>");
                    hist_add(&file_hist, CAT_QUERY_RESULT_MISMATCH, bucket, path, lineno, sql_buf.data, detail);
                    hist_add(global_hist, CAT_QUERY_RESULT_MISMATCH, bucket, path, lineno, sql_buf.data, detail);
                    if (!opts->quiet && fail_printed < opts->max_fail_print) {
                        char *snip = compact_sql_snippet(sql_buf.data, 200);
                        printf("  FAIL [query_result_mismatch] %s:%d%s%s%s: %s\n       SQL: %s\n",
                               base_name, lineno, label[0] ? " (" : "", label[0] ? label : "",
                               label[0] ? ")" : "", detail, snip);
                        free(snip);
                        fail_printed++;
                    }
                }
            }
            continue;
        }

        /* Unknown directive line: skip cleanly */
        skip_next = false;
        i++;
    }

    stats->elapsed_sec = now_sec() - t0;

    size_t passed = stats_total_passed(stats);
    size_t failed = stats_total_failed(stats);
    size_t total = passed + failed;
    double pct = total > 0 ? (100.0 * (double)passed / (double)total) : 100.0;

    printf("%-28s  pass=%6zu/%-6zu (%6.2f%%)  fail=%-6zu  [stmt_ok_fail=%zu stmt_err_ok=%zu q_err=%zu q_mis=%zu]  skip=%zu  %.3fs%s%s\n",
           base_name,
           passed, total, pct, failed,
           stats->stmt_ok_failed, stats->stmt_err_unexpected_ok,
           stats->query_exec_error, stats->query_result_mismatch,
           stats->skipped_stmts + stats->skipped_queries,
           stats->elapsed_sec,
           stats->capped ? " [CAPPED]" : "",
           stats->timed_out ? " [TIMEOUT]" : "");

    if (failed > 0 && !opts->quiet) {
        hist_print(&file_hist, "  Top failure causes in file", 10);
        printf("\n");
    }

    sqlite3_close(db);
    free(exp_lines);
    free(vals);
    sb_free(&sql_buf);
    arena_destroy(&arena);
    hist_free(&file_hist);
    free_file_lines(&fl);
    return true;
}

/* =========================================================================
 * CLI Entry Point
 * ========================================================================= */

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options] <file1.test> [file2.test ...]\n"
            "Options:\n"
            "  --max-fail-print <N>  Print details of first N failures per file (default: 15)\n"
            "  --max-queries <N>     Stop each file after running N queries (default: 0 = unlimited)\n"
            "  --timeout-sec <S>     Stop each file after S seconds (default: 0 = unlimited)\n"
            "  --engine <name>       Database engine name for onlyif/skipif (default: sqlite)\n"
            "  --quiet, -q           Suppress per-failure detail lines (keep summary & totals)\n"
            "  --help, -h            Show this help\n",
            prog);
}

int main(int argc, char **argv) {
    RunnerOpts opts;
    opts.engine = "sqlite";
    opts.max_fail_print = 15;
    opts.max_queries = 0;
    opts.timeout_sec = 0.0;
    opts.quiet = false;

    const char **files = (const char **)xmalloc((size_t)(argc + 1) * sizeof(const char *));
    int nfiles = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--max-fail-print") == 0 && i + 1 < argc) {
            opts.max_fail_print = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-queries") == 0 && i + 1 < argc) {
            opts.max_queries = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--timeout-sec") == 0 && i + 1 < argc) {
            opts.timeout_sec = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--engine") == 0 && i + 1 < argc) {
            opts.engine = argv[++i];
        } else if (strcmp(argv[i], "--quiet") == 0 || strcmp(argv[i], "-q") == 0) {
            opts.quiet = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            free(files);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "slt_runner: unknown option '%s'\n", argv[i]);
            print_usage(argv[0]);
            free(files);
            return 2;
        } else {
            files[nfiles++] = argv[i];
        }
    }

    if (nfiles == 0) {
        print_usage(argv[0]);
        free(files);
        return 2;
    }

#ifdef SLT_USE_SYSTEM_SQLITE
    const char *impl_name = "System SQLite";
#else
    const char *impl_name = "MVCC-Bedrock SQLite";
#endif
    printf("=== sqllogictest runner: %s (%s) ===\n", impl_name, sqlite3_libversion());
    if (opts.max_queries > 0 || opts.timeout_sec > 0.0) {
        printf("Limits: max_queries=%zu, timeout_sec=%.1f\n", opts.max_queries, opts.timeout_sec);
    }
    printf("\n");

    ErrHist global_hist;
    hist_init(&global_hist);

    FileStats totals;
    memset(&totals, 0, sizeof(totals));
    int open_errors = 0;

    for (int f = 0; f < nfiles; f++) {
        FileStats fs;
        if (!run_test_file(files[f], &opts, &fs, &global_hist)) {
            open_errors++;
            continue;
        }
        totals.stmts_passed += fs.stmts_passed;
        totals.queries_passed += fs.queries_passed;
        totals.stmt_ok_failed += fs.stmt_ok_failed;
        totals.stmt_err_unexpected_ok += fs.stmt_err_unexpected_ok;
        totals.query_exec_error += fs.query_exec_error;
        totals.query_result_mismatch += fs.query_result_mismatch;
        totals.skipped_stmts += fs.skipped_stmts;
        totals.skipped_queries += fs.skipped_queries;
        totals.elapsed_sec += fs.elapsed_sec;
    }

    size_t g_passed = stats_total_passed(&totals);
    size_t g_failed = stats_total_failed(&totals);
    size_t g_total = g_passed + g_failed;
    double g_pct = g_total > 0 ? (100.0 * (double)g_passed / (double)g_total) : 100.0;

    printf("---------------------------------------------------------------------------------------------------------------------\n");
    printf("%-28s  pass=%6zu/%-6zu (%6.2f%%)  fail=%-6zu  [stmt_ok_fail=%zu stmt_err_ok=%zu q_err=%zu q_mis=%zu]  skip=%zu  %.3fs\n",
           "TOTAL",
           g_passed, g_total, g_pct, g_failed,
           totals.stmt_ok_failed, totals.stmt_err_unexpected_ok,
           totals.query_exec_error, totals.query_result_mismatch,
           totals.skipped_stmts + totals.skipped_queries,
           totals.elapsed_sec);

    if (g_failed > 0) {
        hist_print(&global_hist, "=== Top Distinct Failure Causes Across All Files ===", 25);
    }

    hist_free(&global_hist);
    free(files);
    return (g_failed == 0 && open_errors == 0) ? 0 : 1;
}
