/*
 * sqlite/wasm/wasm_platform.c — Freestanding wasm32 platform, libc subset,
 * single-instance SHM, and JS-host VFS bridge for Lang-maker MVCC SQLite.
 *
 * Compile with:
 *   clang --target=wasm32-unknown-unknown -O2 -mbulk-memory -msimd128 \
 *         -nostdlib -fno-builtin -c sqlite/wasm/wasm_platform.c -o wasm_platform.o
 *
 * Every libc symbol imported by `sqlite/engine/platform.brk` uses `uint64_t`
 * sizes (`i64` in LLVM IR), matching Bedrock's target-independent C-ABI types
 * without colliding with a 32-bit `size_t` libc.
 */

#include "wasm_platform.h"

/* =========================================================================
 * 1. Allocator (direct pass-through to Bedrock's segregated coalescing wasm heap)
 * ========================================================================= */

extern void *bedrock_alloc(uint64_t size, uint64_t align);
extern void *bedrock_alloc_uninit(uint64_t size, uint64_t align);
extern void *bedrock_realloc(void *ptr, uint64_t old_size, uint64_t new_size, uint64_t align);
extern void  bedrock_free(void *ptr);

#define WASM_ALLOC_MAX 0x70000000ULL

void *malloc(uint64_t size) {
    if (size > WASM_ALLOC_MAX) return NULL;
    return bedrock_alloc_uninit(size == 0ULL ? 1ULL : size, 16ULL);
}

void *calloc(uint64_t nmemb, uint64_t size) {
    if (nmemb != 0ULL && size > WASM_ALLOC_MAX / nmemb) return NULL;
    uint64_t total = nmemb * size;
    return bedrock_alloc(total == 0ULL ? 1ULL : total, 16ULL);
}

void free(void *ptr) {
    if (!ptr) return;
    bedrock_free(ptr);
}

void *realloc(void *ptr, uint64_t size) {
    if (!ptr) return malloc(size);
    if (size == 0ULL) {
        bedrock_free(ptr);
        return NULL;
    }
    if (size > WASM_ALLOC_MAX) return NULL;
    /* Pass UINT64_MAX so bedrock_realloc copies up to the chunk's usable capacity. */
    return bedrock_realloc(ptr, UINT64_MAX, size, 16ULL);
}

int32_t posix_memalign(void **memptr, uint64_t alignment, uint64_t size) {
    if (!memptr) return 22; /* EINVAL */
    if (alignment < 4ULL || (alignment & (alignment - 1ULL)) != 0ULL) return 22;
    if (size > WASM_ALLOC_MAX || alignment > 0x10000000ULL) return 12; /* ENOMEM */
    uint64_t al = (alignment < 16ULL) ? 16ULL : alignment;
    void *p = bedrock_alloc_uninit(size == 0ULL ? 1ULL : size, al);
    if (!p) return 12; /* ENOMEM */
    *memptr = p;
    return 0;
}

void abort(void) {
    __builtin_trap();
}

/* Compiler-rt 128-bit multiply helper required by LLVM on wasm32 (`i128` mul / overflow). */
unsigned __int128 __multi3(unsigned __int128 a, unsigned __int128 b) {
    uint64_t a0 = (uint64_t)a;
    uint64_t a1 = (uint64_t)(a >> 64);
    uint64_t b0 = (uint64_t)b;
    uint64_t b1 = (uint64_t)(b >> 64);
    uint32_t al = (uint32_t)a0, ah = (uint32_t)(a0 >> 32);
    uint32_t bl = (uint32_t)b0, bh = (uint32_t)(b0 >> 32);
    uint64_t p0 = (uint64_t)al * bl;
    uint64_t p1 = (uint64_t)al * bh;
    uint64_t p2 = (uint64_t)ah * bl;
    uint64_t p3 = (uint64_t)ah * bh;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    uint64_t lo = (p0 & 0xffffffffULL) | (mid << 32);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32) + a0 * b1 + a1 * b0;
    return ((unsigned __int128)hi << 64) | lo;
}

/* JS-friendly 32-bit allocation exports */
__attribute__((export_name("wasm_alloc")))
void *wasm_alloc(uint32_t size) {
    return malloc((uint64_t)size);
}

__attribute__((export_name("wasm_free")))
void wasm_free(void *ptr) {
    free(ptr);
}

/* =========================================================================
 * 2. Memory, String, Ctype & Number Parsing Helpers
 * ========================================================================= */

void *memcpy(void *dst, const void *src, uint64_t n) {
    if (n > 0ULL) __builtin_memcpy(dst, src, (size_t)n);
    return dst;
}

void *memmove(void *dst, const void *src, uint64_t n) {
    if (n > 0ULL) __builtin_memmove(dst, src, (size_t)n);
    return dst;
}

void *memset(void *dst, int32_t c, uint64_t n) {
    if (n > 0ULL) __builtin_memset(dst, (int)c, (size_t)n);
    return dst;
}

int32_t memcmp(const void *s1, const void *s2, uint64_t n) {
    const uint8_t *a = (const uint8_t *)s1;
    const uint8_t *b = (const uint8_t *)s2;
    uint64_t i = 0ULL;
    while (i + 8ULL <= n) {
        uint64_t wa, wb;
        __builtin_memcpy(&wa, a + i, 8u);
        __builtin_memcpy(&wb, b + i, 8u);
        if (wa != wb) break;
        i += 8ULL;
    }
    for (; i < n; i++) {
        if (a[i] != b[i]) return (int32_t)a[i] - (int32_t)b[i];
    }
    return 0;
}

void *memchr(const void *s, int32_t c, uint64_t n) {
    const uint8_t *p = (const uint8_t *)s;
    uint8_t target = (uint8_t)c;
    for (uint64_t i = 0ULL; i < n; i++) {
        if (p[i] == target) return (void *)(p + i);
    }
    return NULL;
}

int32_t isdigit(int32_t c) { return (c >= '0' && c <= '9') ? 1 : 0; }
int32_t isalpha(int32_t c) { return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) ? 1 : 0; }
int32_t isalnum(int32_t c) { return (isalpha(c) || isdigit(c)) ? 1 : 0; }
int32_t isspace(int32_t c) {
    return (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') ? 1 : 0;
}
int32_t isxdigit(int32_t c) {
    return (isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) ? 1 : 0;
}
int32_t tolower(int32_t c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
int32_t toupper(int32_t c) { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }

uint64_t strlen(const char *s) {
    if (!s) return 0ULL;
    const char *p = s;
    while (*p) p++;
    return (uint64_t)(uintptr_t)(p - s);
}

uint64_t strnlen(const char *s, uint64_t maxlen) {
    if (!s) return 0ULL;
    uint64_t i = 0ULL;
    while (i < maxlen && s[i]) i++;
    return i;
}

char *strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != '\0') {}
    return dst;
}

int32_t strcmp(const char *a, const char *b) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (*pa && *pa == *pb) { pa++; pb++; }
    return (int32_t)*pa - (int32_t)*pb;
}

int32_t strncmp(const char *a, const char *b, uint64_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (uint64_t i = 0ULL; i < n; i++) {
        if (pa[i] != pb[i] || pa[i] == 0u) return (int32_t)pa[i] - (int32_t)pb[i];
    }
    return 0;
}

int32_t strcasecmp(const char *a, const char *b) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (*pa && *pb) {
        int32_t ca = tolower(*pa);
        int32_t cb = tolower(*pb);
        if (ca != cb) return ca - cb;
        pa++;
        pb++;
    }
    return tolower(*pa) - tolower(*pb);
}

int32_t strncasecmp(const char *a, const char *b, uint64_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (uint64_t i = 0ULL; i < n; i++) {
        int32_t ca = tolower(pa[i]);
        int32_t cb = tolower(pb[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

char *strchr(const char *s, int32_t c) {
    if (!s) return NULL;
    char ch = (char)c;
    while (*s) {
        if (*s == ch) return (char *)s;
        s++;
    }
    return (ch == '\0') ? (char *)s : NULL;
}

char *strrchr(const char *s, int32_t c) {
    if (!s) return NULL;
    char ch = (char)c;
    const char *last = NULL;
    while (*s) {
        if (*s == ch) last = s;
        s++;
    }
    if (ch == '\0') return (char *)s;
    return (char *)last;
}

char *strstr(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    if (!*needle) return (char *)haystack;
    uint64_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        if (*p == *needle && strncmp(p, needle, nlen) == 0) return (char *)p;
    }
    return NULL;
}

char *wasm_strdup(const char *s) {
    if (!s) return NULL;
    uint64_t n = strlen(s);
    char *out = (char *)malloc(n + 1ULL);
    if (!out) return NULL;
    memcpy(out, s, n + 1ULL);
    return out;
}

static int32_t digit_val(int32_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    return -1;
}

static int32_t g_wasm_errno = 0;

int64_t strtoll(const char *nptr, char **endptr, int32_t base) {
    const char *s = nptr;
    while (isspace((unsigned char)*s)) s++;
    bool neg = false;
    if (*s == '-') { neg = true; s++; }
    else if (*s == '+') { s++; }

    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        base = 16;
    } else if (base == 0) {
        base = (*s == '0') ? 8 : 10;
    }

    uint64_t acc = 0ULL;
    uint64_t cutoff = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    uint64_t cutlim = cutoff % (uint64_t)base;
    cutoff /= (uint64_t)base;
    bool any = false, ovf = false;

    for (; *s; s++) {
        int32_t d = digit_val((unsigned char)*s);
        if (d < 0 || d >= base) break;
        any = true;
        if (ovf || acc > cutoff || (acc == cutoff && (uint64_t)d > cutlim)) {
            ovf = true;
        } else {
            acc = acc * (uint64_t)base + (uint64_t)d;
        }
    }
    if (endptr) *endptr = (char *)(any ? s : nptr);
    if (ovf) {
        g_wasm_errno = 34; /* ERANGE */
        return neg ? INT64_MIN : INT64_MAX;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1ULL) return INT64_MIN;
        return -(int64_t)acc;
    }
    return (int64_t)acc;
}

uint64_t strtoull(const char *nptr, char **endptr, int32_t base) {
    const char *s = nptr;
    while (isspace((unsigned char)*s)) s++;
    bool neg = false;
    if (*s == '-') { neg = true; s++; }
    else if (*s == '+') { s++; }

    if ((base == 0 || base == 16) && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        base = 16;
    } else if (base == 0) {
        base = (*s == '0') ? 8 : 10;
    }

    uint64_t acc = 0ULL;
    uint64_t cutoff = UINT64_MAX / (uint64_t)base;
    uint64_t cutlim = UINT64_MAX % (uint64_t)base;
    bool any = false, ovf = false;

    for (; *s; s++) {
        int32_t d = digit_val((unsigned char)*s);
        if (d < 0 || d >= base) break;
        any = true;
        if (ovf || acc > cutoff || (acc == cutoff && (uint64_t)d > cutlim)) {
            ovf = true;
        } else {
            acc = acc * (uint64_t)base + (uint64_t)d;
        }
    }
    if (endptr) *endptr = (char *)(any ? s : nptr);
    if (ovf) {
        g_wasm_errno = 34; /* ERANGE */
        return UINT64_MAX;
    }
    return neg ? (0ULL - acc) : acc;
}

double strtod(const char *nptr, char **endptr) {
    const char *s = nptr;
    while (isspace((unsigned char)*s)) s++;
    double sign = 1.0;
    if (*s == '-') { sign = -1.0; s++; }
    else if (*s == '+') { s++; }

    double val = 0.0;
    bool any = false;
    while (isdigit((unsigned char)*s)) {
        val = val * 10.0 + (double)(*s - '0');
        s++;
        any = true;
    }
    if (*s == '.') {
        s++;
        double frac = 0.1;
        while (isdigit((unsigned char)*s)) {
            val += (double)(*s - '0') * frac;
            frac *= 0.1;
            s++;
            any = true;
        }
    }
    if (any && (*s == 'e' || *s == 'E')) {
        const char *es = s + 1;
        int32_t esign = 1;
        if (*es == '-') { esign = -1; es++; }
        else if (*es == '+') { es++; }
        if (isdigit((unsigned char)*es)) {
            int32_t exp = 0;
            while (isdigit((unsigned char)*es)) {
                if (exp < 1000) exp = exp * 10 + (*es - '0');
                es++;
            }
            s = es;
            double pow10 = 1.0;
            double base10 = 10.0;
            int32_t e = exp;
            while (e > 0) {
                if (e & 1) pow10 *= base10;
                base10 *= base10;
                e >>= 1;
            }
            val = (esign < 0) ? (val / pow10) : (val * pow10);
        }
    }
    if (endptr) *endptr = (char *)(any ? s : nptr);
    return sign * val;
}

int32_t atoi(const char *s) {
    if (!s) return 0;
    return (int32_t)strtoll(s, NULL, 10);
}

/* =========================================================================
 * 3. Freestanding Printf / Vsnprintf + Varargs Bridges
 * ========================================================================= */

typedef struct {
    char    *buf;
    uint64_t cap;
    uint64_t pos;
} FmtOut;

static void fmt_putc(FmtOut *o, char c) {
    if (o->buf && o->pos + 1ULL < o->cap) {
        o->buf[o->pos] = c;
    }
    o->pos++;
}

static void fmt_puts_n(FmtOut *o, const char *s, uint64_t n) {
    for (uint64_t i = 0ULL; i < n; i++) fmt_putc(o, s[i]);
}

static void fmt_pad(FmtOut *o, char ch, int32_t count) {
    for (int32_t i = 0; i < count; i++) fmt_putc(o, ch);
}

static void fmt_emit_padded(FmtOut *o, const char *prefix, uint64_t plen,
                            const char *body, uint64_t blen,
                            int32_t width, bool left, bool zero_pad) {
    uint64_t total = plen + blen;
    int32_t pad = (width > 0 && (uint64_t)width > total) ? (int32_t)((uint64_t)width - total) : 0;
    if (!left && !zero_pad) fmt_pad(o, ' ', pad);
    fmt_puts_n(o, prefix, plen);
    if (!left && zero_pad) fmt_pad(o, '0', pad);
    fmt_puts_n(o, body, blen);
    if (left) fmt_pad(o, ' ', pad);
}

static void fmt_uint(FmtOut *o, uint64_t v, uint32_t base, bool upper,
                     bool neg, bool plus_flag, bool space_flag, bool alt_flag,
                     int32_t width, int32_t prec, bool left, bool zero_pad) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[64];
    uint64_t n = 0ULL;
    if (v == 0ULL) {
        if (prec != 0) tmp[n++] = '0';
    } else {
        while (v > 0ULL) {
            tmp[n++] = digits[v % base];
            v /= base;
        }
    }
    /* Reverse digits */
    for (uint64_t i = 0ULL; i < n / 2ULL; i++) {
        char t = tmp[i];
        tmp[i] = tmp[n - 1ULL - i];
        tmp[n - 1ULL - i] = t;
    }

    /* Prefix */
    char pfx[4];
    uint64_t plen = 0ULL;
    if (neg) pfx[plen++] = '-';
    else if (plus_flag) pfx[plen++] = '+';
    else if (space_flag) pfx[plen++] = ' ';
    if (alt_flag) {
        if (base == 16u && (n > 0ULL && !(n == 1ULL && tmp[0] == '0'))) {
            pfx[plen++] = '0';
            pfx[plen++] = upper ? 'X' : 'x';
        } else if (base == 8u && (n == 0ULL || tmp[0] != '0')) {
            pfx[plen++] = '0';
        }
    }

    int32_t zprec = (prec > 0 && (uint64_t)prec > n) ? (int32_t)((uint64_t)prec - n) : 0;
    if (prec >= 0) zero_pad = false;
    uint64_t content_len = plen + (uint64_t)zprec + n;
    int32_t pad = (width > 0 && (uint64_t)width > content_len)
                  ? (int32_t)((uint64_t)width - content_len) : 0;

    if (!left && !zero_pad) fmt_pad(o, ' ', pad);
    fmt_puts_n(o, pfx, plen);
    if (!left && zero_pad) fmt_pad(o, '0', pad);
    fmt_pad(o, '0', zprec);
    fmt_puts_n(o, tmp, n);
    if (left) fmt_pad(o, ' ', pad);
}

static void fmt_float(FmtOut *o, double val, char spec,
                      bool plus_flag, bool space_flag, bool alt_flag,
                      int32_t width, int32_t prec, bool left, bool zero_pad) {
    union { double d; uint64_t u; } bits;
    bits.d = val;
    bool neg = (bits.u >> 63) != 0ULL;
    uint64_t exp_bits = (bits.u >> 52) & 0x7FFULL;
    uint64_t frac_bits = bits.u & 0xFFFFFFFFFFFFFULL;
    bool upper = (spec == 'F' || spec == 'E' || spec == 'G');

    char pfx[2];
    uint64_t plen = 0ULL;
    if (neg) pfx[plen++] = '-';
    else if (plus_flag) pfx[plen++] = '+';
    else if (space_flag) pfx[plen++] = ' ';

    if (exp_bits == 0x7FFULL) {
        if (frac_bits != 0ULL) {
            const char *ns = upper ? "NAN" : "nan";
            fmt_emit_padded(o, "", 0ULL, ns, 3ULL, width, left, false);
        } else {
            const char *is = upper ? "INF" : "inf";
            fmt_emit_padded(o, pfx, plen, is, 3ULL, width, left, false);
        }
        return;
    }

    double av = neg ? -val : val;
    int32_t p = (prec < 0) ? 6 : prec;
    if (p > 18) p = 18;

    char eff = (spec == 'F') ? 'f' : (spec == 'E') ? 'e' : (spec == 'G') ? 'g' : spec;
    int32_t exp10 = 0;
    double scaled = av;
    if (av > 0.0) {
        while (scaled >= 10.0) { scaled *= 0.1; exp10++; }
        while (scaled < 1.0 && exp10 > -320) { scaled *= 10.0; exp10--; }
    }

    bool strip_zeros = false;
    if (eff == 'g') {
        if (p == 0) p = 1;
        strip_zeros = !alt_flag;
        if (av != 0.0 && (exp10 < -4 || exp10 >= p)) {
            eff = 'e';
            p = p - 1;
        } else {
            eff = 'f';
            p = p - 1 - (av == 0.0 ? 0 : exp10);
            if (p < 0) p = 0;
        }
    }

    char body[160];
    uint64_t blen = 0ULL;

    if (eff == 'e') {
        double mul = 1.0;
        for (int32_t i = 0; i < p; i++) mul *= 10.0;
        uint64_t digits = (uint64_t)(scaled * mul + 0.5);
        uint64_t lim = (uint64_t)(mul * 10.0 + 0.5);
        if (digits >= lim && av > 0.0) {
            digits /= 10ULL;
            exp10++;
        }
        char dbuf[32];
        uint64_t dn = 0ULL;
        if (digits == 0ULL) {
            dbuf[dn++] = '0';
        } else {
            uint64_t t = digits;
            while (t > 0ULL) { dbuf[dn++] = (char)('0' + (t % 10ULL)); t /= 10ULL; }
            for (uint64_t i = 0ULL; i < dn / 2ULL; i++) {
                char c = dbuf[i]; dbuf[i] = dbuf[dn - 1ULL - i]; dbuf[dn - 1ULL - i] = c;
            }
        }
        while (dn < (uint64_t)(p + 1)) {
            /* Left-pad with zeros if scaled was 0 */
            for (uint64_t i = dn; i > 0ULL; i--) dbuf[i] = dbuf[i - 1ULL];
            dbuf[0] = '0';
            dn++;
        }
        body[blen++] = dbuf[0];
        if (p > 0 || alt_flag) {
            body[blen++] = '.';
            for (int32_t i = 0; i < p; i++) body[blen++] = dbuf[1 + i];
            if (strip_zeros) {
                while (blen > 0ULL && body[blen - 1ULL] == '0') blen--;
                if (blen > 0ULL && body[blen - 1ULL] == '.') blen--;
            }
        }
        body[blen++] = upper ? 'E' : 'e';
        body[blen++] = (exp10 < 0) ? '-' : '+';
        int32_t ae = (exp10 < 0) ? -exp10 : exp10;
        if (ae >= 100) body[blen++] = (char)('0' + (ae / 100) % 10);
        body[blen++] = (char)('0' + (ae / 10) % 10);
        body[blen++] = (char)('0' + (ae % 10));
    } else {
        /* Fixed-point `%f`: fall back to scientific if magnitude exceeds uint64 range */
        if (av >= 1e18) {
            fmt_float(o, val, upper ? 'E' : 'e', plus_flag, space_flag, alt_flag,
                      width, prec, left, zero_pad);
            return;
        }
        double round_add = 0.5;
        for (int32_t i = 0; i < p; i++) round_add *= 0.1;
        double rv = av + round_add;
        uint64_t ipart = (uint64_t)rv;
        double fpart = rv - (double)ipart;

        char ibuf[32];
        uint64_t in = 0ULL;
        if (ipart == 0ULL) {
            ibuf[in++] = '0';
        } else {
            uint64_t t = ipart;
            while (t > 0ULL) { ibuf[in++] = (char)('0' + (t % 10ULL)); t /= 10ULL; }
            for (uint64_t i = 0ULL; i < in / 2ULL; i++) {
                char c = ibuf[i]; ibuf[i] = ibuf[in - 1ULL - i]; ibuf[in - 1ULL - i] = c;
            }
        }
        for (uint64_t i = 0ULL; i < in; i++) body[blen++] = ibuf[i];
        if (p > 0 || alt_flag) {
            body[blen++] = '.';
            for (int32_t i = 0; i < p; i++) {
                fpart *= 10.0;
                int32_t d = (int32_t)fpart;
                if (d < 0) d = 0;
                if (d > 9) d = 9;
                body[blen++] = (char)('0' + d);
                fpart -= (double)d;
            }
            if (strip_zeros) {
                while (blen > 0ULL && body[blen - 1ULL] == '0') blen--;
                if (blen > 0ULL && body[blen - 1ULL] == '.') blen--;
            }
        }
    }

    fmt_emit_padded(o, pfx, plen, body, blen, width, left, zero_pad);
}

int32_t wasm_vsnprintf(char *buf, uint64_t len, const char *fmt, va_list ap) {
    FmtOut o;
    o.buf = buf;
    o.cap = len;
    o.pos = 0ULL;

    if (!fmt) {
        if (buf && len > 0ULL) buf[0] = '\0';
        return 0;
    }

    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            fmt_putc(&o, *p++);
            continue;
        }
        p++;
        if (*p == '%') {
            fmt_putc(&o, '%');
            p++;
            continue;
        }

        bool left = false, plus_flag = false, space_flag = false, alt_flag = false, zero_pad = false;
        for (;;) {
            if (*p == '-') { left = true; p++; }
            else if (*p == '+') { plus_flag = true; p++; }
            else if (*p == ' ') { space_flag = true; p++; }
            else if (*p == '#') { alt_flag = true; p++; }
            else if (*p == '0') { zero_pad = true; p++; }
            else break;
        }

        int32_t width = 0;
        if (*p == '*') {
            width = va_arg(ap, int32_t);
            if (width < 0) { left = true; width = -width; }
            p++;
        } else {
            while (isdigit((unsigned char)*p)) {
                width = width * 10 + (*p - '0');
                p++;
            }
        }

        int32_t prec = -1;
        if (*p == '.') {
            p++;
            prec = 0;
            if (*p == '*') {
                prec = va_arg(ap, int32_t);
                if (prec < 0) prec = -1;
                p++;
            } else {
                while (isdigit((unsigned char)*p)) {
                    prec = prec * 10 + (*p - '0');
                    p++;
                }
            }
        }

        /* Length modifier: on wasm32, Bedrock engine calls pass 64-bit ints
         * for `l`, `ll`, and `z` (matching platform.brk's i64/u64 ABI). */
        bool is_64 = false;
        if (*p == 'l') {
            is_64 = true;
            p++;
            if (*p == 'l') p++;
        } else if (*p == 'z') {
            is_64 = true;
            p++;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        }

        char spec = *p;
        if (!spec) break;
        p++;

        switch (spec) {
        case 'd':
        case 'i': {
            int64_t v = is_64 ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int32_t);
            bool neg = v < 0;
            uint64_t uv = neg ? (0ULL - (uint64_t)v) : (uint64_t)v;
            fmt_uint(&o, uv, 10u, false, neg, plus_flag, space_flag, false, width, prec, left, zero_pad);
            break;
        }
        case 'u': {
            uint64_t v = is_64 ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t);
            fmt_uint(&o, v, 10u, false, false, false, false, false, width, prec, left, zero_pad);
            break;
        }
        case 'o': {
            uint64_t v = is_64 ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t);
            fmt_uint(&o, v, 8u, false, false, false, false, alt_flag, width, prec, left, zero_pad);
            break;
        }
        case 'x':
        case 'X': {
            uint64_t v = is_64 ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, uint32_t);
            fmt_uint(&o, v, 16u, spec == 'X', false, false, false, alt_flag, width, prec, left, zero_pad);
            break;
        }
        case 'p': {
            uintptr_t pv = (uintptr_t)va_arg(ap, void *);
            fmt_uint(&o, (uint64_t)pv, 16u, false, false, false, false, true, width, prec, left, zero_pad);
            break;
        }
        case 'c': {
            char ch = (char)va_arg(ap, int32_t);
            fmt_emit_padded(&o, "", 0ULL, &ch, 1ULL, width, left, false);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            uint64_t slen = (prec >= 0) ? strnlen(s, (uint64_t)prec) : strlen(s);
            fmt_emit_padded(&o, "", 0ULL, s, slen, width, left, false);
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G': {
            double dv = va_arg(ap, double);
            fmt_float(&o, dv, spec, plus_flag, space_flag, alt_flag, width, prec, left, zero_pad);
            break;
        }
        default:
            fmt_putc(&o, '%');
            fmt_putc(&o, spec);
            break;
        }
    }

    if (buf && len > 0ULL) {
        uint64_t nul_pos = (o.pos < len) ? o.pos : (len - 1ULL);
        buf[nul_pos] = '\0';
    }
    return (int32_t)o.pos;
}

int32_t snprintf(char *buf, uint64_t len, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int32_t rc = wasm_vsnprintf(buf, len, fmt, ap);
    va_end(ap);
    return rc;
}

int32_t os_vsnprintf(char *buf, uint64_t len, const char *fmt, void *p) {
    va_list copy;
    va_copy(copy, *(va_list *)p);
    int32_t rc = wasm_vsnprintf(buf, len, fmt, copy);
    va_end(copy);
    return rc;
}

int32_t  os_arg_i32(void *p)   { return va_arg(*(va_list *)p, int32_t); }
uint32_t os_arg_u32(void *p)   { return va_arg(*(va_list *)p, uint32_t); }
int64_t  os_arg_i64(void *p)   { return va_arg(*(va_list *)p, int64_t); }
uint64_t os_arg_u64(void *p)   { return va_arg(*(va_list *)p, uint64_t); }
int64_t  os_arg_long(void *p)  { return va_arg(*(va_list *)p, int64_t); }
uint64_t os_arg_ulong(void *p) { return va_arg(*(va_list *)p, uint64_t); }
double   os_arg_f64(void *p)   { return va_arg(*(va_list *)p, double); }
void    *os_arg_ptr(void *p)   { return va_arg(*(va_list *)p, void *); }

int32_t os_fmt_i32(char *dst, uint64_t cap, const char *fmt, int32_t v) { return snprintf(dst, (size_t)cap, fmt, v); }
int32_t os_fmt_u32(char *dst, uint64_t cap, const char *fmt, uint32_t v) { return snprintf(dst, (size_t)cap, fmt, v); }
int32_t os_fmt_i64(char *dst, uint64_t cap, const char *fmt, int64_t v) { return snprintf(dst, (size_t)cap, fmt, (long long)v); }
int32_t os_fmt_u64(char *dst, uint64_t cap, const char *fmt, uint64_t v) { return snprintf(dst, (size_t)cap, fmt, (unsigned long long)v); }
int32_t os_fmt_f64(char *dst, uint64_t cap, const char *fmt, double v) { return snprintf(dst, (size_t)cap, fmt, v); }
int32_t os_fmt_ptr(char *dst, uint64_t cap, const char *fmt, void *v) { return snprintf(dst, (size_t)cap, fmt, v); }
int32_t os_fmt_str(char *dst, uint64_t cap, const char *fmt, const char *v) { return snprintf(dst, (size_t)cap, fmt, v); }

extern const uint8_t *mvcc_lib_version(void);
extern const uint8_t *mvcc_lib_sourceid(void);
extern const uint8_t *mvcc_lib_compileoption_get(int32_t);
extern int32_t mvcc_lib_compileoption_used(const uint8_t *);
extern int32_t mvcc_lib_stricmp(const uint8_t *, const uint8_t *);
extern int32_t mvcc_lib_strnicmp(const uint8_t *, const uint8_t *, int32_t);
extern int32_t mvcc_lib_complete(const uint8_t *);
extern const uint8_t *mvcc_lib_errstr(int32_t);
extern int32_t mvcc_lib_exec(void *, const uint8_t *, int32_t (*)(void *, int32_t, uint8_t **, uint8_t **), void *, uint8_t **);
extern int32_t mvcc_repl_decode(const uint8_t *, uint64_t, const void *, void *);
extern void mvcc_repl_batch_free(void *);
extern const uint8_t *mvcc_repl_batch_data(const void *, uint64_t *);
extern uint64_t mvcc_repl_batch_first_lsn(const void *);
extern uint64_t mvcc_repl_batch_last_lsn(const void *);
extern uint16_t mvcc_repl_batch_flags(const void *);
extern int32_t mvcc_repl_batch_has_more(const void *);
extern void *mvcc_worker_create(uint32_t);
extern void *mvcc_worker_create_async(uint32_t, uint64_t);
extern void mvcc_worker_set_wake_cb(void *, void (*)(void *), void *);
extern void mvcc_worker_destroy(void *);
extern int32_t mvcc_worker_tick(void *);
extern int32_t mvcc_worker_run(void *, uint32_t);
extern uint64_t mvcc_worker_yield_count(const void *);
extern int32_t mvcc_worker_poll(void *, int32_t);
extern void *mvcc_worker_next_ready(void *);
extern uint64_t mvcc_worker_wait_count(const void *);
extern uint64_t mvcc_worker_ready_count(const void *);
extern uint64_t mvcc_worker_io_wait_count(const void *);
extern int64_t mvcc_worker_run_yield_vdbe(void *, uint64_t, uint64_t *);
extern int32_t mvcc_wstmt_bind_null(void *, int32_t);
extern int32_t mvcc_wstmt_bind_int64(void *, int32_t, int64_t);
extern int32_t mvcc_wstmt_bind_double(void *, int32_t, double);
extern int32_t mvcc_wstmt_bind_text(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_blob(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_bool(void *, int32_t, int32_t);
extern int32_t mvcc_wstmt_bind_uuid(void *, int32_t, const uint8_t *);
extern int32_t mvcc_wstmt_bind_json(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_array_json(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_step(void *);
extern int32_t mvcc_wstmt_step_blocking(void *);
extern int32_t mvcc_wstmt_reset(void *);
extern int32_t mvcc_wstmt_finalize(void *);
extern int32_t mvcc_wstmt_column_count(void *);
extern const uint8_t *mvcc_wstmt_column_name(void *, int32_t);
extern int32_t mvcc_wstmt_column_type(void *, int32_t);
extern uint32_t mvcc_wstmt_column_subtype(void *, int32_t);
extern int32_t mvcc_wstmt_column_bool(void *, int32_t);
extern int32_t mvcc_wstmt_column_uuid(void *, int32_t, uint8_t *);
extern int64_t mvcc_wstmt_column_int64(void *, int32_t);
extern double mvcc_wstmt_column_double(void *, int32_t);
extern const uint8_t *mvcc_wstmt_column_text(void *, int32_t);
extern const uint8_t *mvcc_wstmt_column_blob(void *, int32_t);
extern int32_t mvcc_wstmt_column_bytes(void *, int32_t);
extern int32_t mvcc_wstmt_column_text_span(void *, int32_t, const uint8_t **, uint64_t *);

const char *sqlite3_libversion(void) { return (const char *)mvcc_lib_version(); }
const char *sqlite3_sourceid(void) { return (const char *)mvcc_lib_sourceid(); }
const char *sqlite3_compileoption_get(int32_t n) { return (const char *)mvcc_lib_compileoption_get(n); }
int32_t sqlite3_compileoption_used(const char *zOptName) { return mvcc_lib_compileoption_used((const uint8_t *)zOptName); }
int32_t sqlite3_stricmp(const char *a, const char *b) { return mvcc_lib_stricmp((const uint8_t *)a, (const uint8_t *)b); }
int32_t sqlite3_strnicmp(const char *a, const char *b, int32_t n) { return mvcc_lib_strnicmp((const uint8_t *)a, (const uint8_t *)b, n); }
int32_t sqlite3_complete(const char *sql) { return mvcc_lib_complete((const uint8_t *)sql); }
const char *sqlite3_errstr(int32_t rc) { return (const char *)mvcc_lib_errstr(rc); }
int32_t sqlite3_exec(void *db, const char *sql, int32_t (*callback)(void *, int32_t, char **, char **), void *arg, char **errmsg) {
    return mvcc_lib_exec(db, (const uint8_t *)sql, (int32_t (*)(void *, int32_t, uint8_t **, uint8_t **))(void *)callback, arg, (uint8_t **)errmsg);
}
int32_t db_repl_decode(const uint8_t *data, uint64_t len, const void *cbs, void *user_data) {
    return mvcc_repl_decode(data, len, cbs, user_data);
}
void db_repl_batch_free(void *batch) { if (batch) mvcc_repl_batch_free(batch); }
const uint8_t *db_repl_batch_data(const void *batch, uint64_t *out_len) {
    uint64_t len = 0;
    const uint8_t *p = batch ? mvcc_repl_batch_data(batch, &len) : NULL;
    if (out_len) *out_len = len;
    return p;
}
uint64_t db_repl_batch_first_lsn(const void *batch) { return batch ? mvcc_repl_batch_first_lsn(batch) : 0; }
uint64_t db_repl_batch_last_lsn(const void *batch) { return batch ? mvcc_repl_batch_last_lsn(batch) : 0; }
uint16_t db_repl_batch_flags(const void *batch) { return batch ? mvcc_repl_batch_flags(batch) : 0; }
int32_t db_repl_batch_has_more(const void *batch) { return batch ? mvcc_repl_batch_has_more(batch) : 0; }
db_worker *db_worker_create(uint32_t yield_quantum) { return (db_worker *)mvcc_worker_create(yield_quantum); }
db_worker *db_worker_create_async(uint32_t yield_quantum, uint64_t fiber_stack_bytes) { return (db_worker *)mvcc_worker_create_async(yield_quantum, fiber_stack_bytes); }
void db_worker_set_wake_cb(db_worker *worker, void (*cb)(void *), void *user_data) { mvcc_worker_set_wake_cb(worker, cb, user_data); }
void db_worker_destroy(db_worker *worker) { mvcc_worker_destroy(worker); }
int32_t db_worker_tick(db_worker *worker) { return mvcc_worker_tick(worker); }
int32_t db_worker_run(db_worker *worker, uint32_t max_ticks) { return mvcc_worker_run(worker, max_ticks); }
uint64_t db_worker_yield_count(const db_worker *worker) { return mvcc_worker_yield_count(worker); }
int32_t db_worker_poll(db_worker *worker, int32_t timeout_ms) { return mvcc_worker_poll(worker, timeout_ms); }
db_stmt *db_worker_next_ready(db_worker *worker) { return (db_stmt *)mvcc_worker_next_ready(worker); }
uint64_t db_worker_wait_count(const db_worker *worker) { return mvcc_worker_wait_count(worker); }
uint64_t db_worker_ready_count(const db_worker *worker) { return mvcc_worker_ready_count(worker); }
uint64_t db_worker_io_wait_count(const db_worker *worker) { return mvcc_worker_io_wait_count(worker); }
int64_t db_worker_run_yield_vdbe(db_worker *worker, uint64_t iterations, uint64_t *out_yields) { return mvcc_worker_run_yield_vdbe(worker, iterations, out_yields); }
int32_t db_bind_null(db_stmt *stmt, int32_t idx) { return mvcc_wstmt_bind_null(stmt, idx); }
int32_t db_bind_int64(db_stmt *stmt, int32_t idx, int64_t val) { return mvcc_wstmt_bind_int64(stmt, idx, val); }
int32_t db_bind_double(db_stmt *stmt, int32_t idx, double val) { return mvcc_wstmt_bind_double(stmt, idx, val); }
int32_t db_bind_text(db_stmt *stmt, int32_t idx, const char *val, int32_t n_bytes) { return mvcc_wstmt_bind_text(stmt, idx, (const uint8_t *)val, n_bytes); }
int32_t db_bind_blob(db_stmt *stmt, int32_t idx, const void *val, int32_t n_bytes) { return mvcc_wstmt_bind_blob(stmt, idx, (const uint8_t *)val, n_bytes); }
int32_t db_bind_bool(db_stmt *stmt, int32_t idx, int32_t val) { return mvcc_wstmt_bind_bool(stmt, idx, val); }
int32_t db_bind_uuid(db_stmt *stmt, int32_t idx, const uint8_t *uuid16) { return mvcc_wstmt_bind_uuid(stmt, idx, uuid16); }
int32_t db_bind_json(db_stmt *stmt, int32_t idx, const char *json, int32_t n_bytes) { return mvcc_wstmt_bind_json(stmt, idx, (const uint8_t *)json, n_bytes); }
int32_t db_bind_array_json(db_stmt *stmt, int32_t idx, const char *json, int32_t n_bytes) { return mvcc_wstmt_bind_array_json(stmt, idx, (const uint8_t *)json, n_bytes); }
int32_t db_step(db_stmt *stmt) { return mvcc_wstmt_step(stmt); }
int32_t db_step_blocking(db_stmt *stmt) { return mvcc_wstmt_step_blocking(stmt); }
int32_t db_reset(db_stmt *stmt) { return mvcc_wstmt_reset(stmt); }
int32_t db_finalize(db_stmt *stmt) { return mvcc_wstmt_finalize(stmt); }
int32_t db_column_count(db_stmt *stmt) { return mvcc_wstmt_column_count(stmt); }
const char *db_column_name(db_stmt *stmt, int32_t col) { return (const char *)mvcc_wstmt_column_name(stmt, col); }
int32_t db_column_type(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_type(stmt, col); }
uint32_t db_column_subtype(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_subtype(stmt, col); }
int32_t db_column_bool(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_bool(stmt, col); }
int32_t db_column_uuid(db_stmt *stmt, int32_t col, uint8_t *out16) { return mvcc_wstmt_column_uuid(stmt, col, out16); }
int64_t db_column_int64(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_int64(stmt, col); }
double db_column_double(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_double(stmt, col); }
const char *db_column_text(db_stmt *stmt, int32_t col) { return (const char *)mvcc_wstmt_column_text(stmt, col); }
const void *db_column_blob(db_stmt *stmt, int32_t col) { return (const void *)mvcc_wstmt_column_blob(stmt, col); }
int32_t db_column_bytes(db_stmt *stmt, int32_t col) { return mvcc_wstmt_column_bytes(stmt, col); }
int32_t db_column_text_span(db_stmt *stmt, int32_t col, const char **out_ptr, uint64_t *out_len) {
    return mvcc_wstmt_column_text_span(stmt, col, (const uint8_t **)out_ptr, out_len);
}
void *sqlite3_malloc(int32_t n) { return n <= 0 ? NULL : malloc((size_t)n); }
void *sqlite3_malloc64(uint64_t n) { return n == 0 ? NULL : malloc((size_t)n); }
void *sqlite3_realloc(void *p, int32_t n) { if (n <= 0) { free(p); return NULL; } return realloc(p, (size_t)n); }
void *sqlite3_realloc64(void *p, uint64_t n) { if (n == 0) { free(p); return NULL; } return realloc(p, (size_t)n); }
void sqlite3_free(void *p) { free(p); }

/* Engine variadic entrypoints (matching sqlite/c_api.c) */
typedef struct sqlite3 sqlite3;
extern int32_t mvcc_v_sqlite3_config(int32_t, void *);
extern int32_t mvcc_v_sqlite3_db_config(sqlite3 *, int32_t, void *);
extern char   *mvcc_v_sqlite3_vmprintf(const char *, void *);
extern char   *mvcc_v_sqlite3_vsnprintf(int32_t, char *, const char *, void *, void *);
extern void    mvcc_v_db_set_error(sqlite3 *, int32_t, const char *, void *);
extern void    mvcc_v_exec_set_err(void *, int32_t, const char *, void *);

int32_t sqlite3_config(int32_t op, ...) {
    va_list args;
    va_start(args, op);
    int32_t rc = mvcc_v_sqlite3_config(op, &args);
    va_end(args);
    return rc;
}

int32_t sqlite3_db_config(sqlite3 *db, int32_t op, ...) {
    va_list args;
    va_start(args, op);
    int32_t rc = mvcc_v_sqlite3_db_config(db, op, &args);
    va_end(args);
    return rc;
}

char *sqlite3_vmprintf(const char *fmt, va_list args) {
    va_list copy;
    va_copy(copy, args);
    char *out = mvcc_v_sqlite3_vmprintf(fmt, &copy);
    va_end(copy);
    return out;
}

char *sqlite3_mprintf(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char *out = mvcc_v_sqlite3_vmprintf(fmt, &args);
    va_end(args);
    return out;
}

char *sqlite3_vsnprintf(int32_t n, char *dst, const char *fmt, va_list args) {
    va_list fast, fallback;
    va_copy(fast, args);
    va_copy(fallback, args);
    char *out = mvcc_v_sqlite3_vsnprintf(n, dst, fmt, &fast, &fallback);
    va_end(fallback);
    va_end(fast);
    return out;
}

char *sqlite3_snprintf(int32_t n, char *dst, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char *out = sqlite3_vsnprintf(n, dst, fmt, args);
    va_end(args);
    return out;
}

void mvcc_db_error(sqlite3 *db, int32_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_db_set_error(db, code, fmt, &ap);
    va_end(ap);
}

void mvcc_exec_error(void *exec, int32_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_exec_set_err(exec, code, fmt, &ap);
    va_end(ap);
}

/* Host output helpers for wasm_cli.c */
void wasm_out_bytes(int32_t stream, const char *s, uint32_t len) {
    if (s && len > 0u) host_write(stream, (const uint8_t *)s, len);
}

void wasm_out_str(int32_t stream, const char *s) {
    if (!s) return;
    uint64_t n = strlen(s);
    if (n > 0ULL) host_write(stream, (const uint8_t *)s, (uint32_t)n);
}

void wasm_out_ch(int32_t stream, char c) {
    host_write(stream, (const uint8_t *)&c, 1u);
}

void wasm_printf(int32_t stream, const char *fmt, ...) {
    char stack_buf[512];
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int32_t need = wasm_vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    va_end(ap);
    if (need <= 0) {
        va_end(ap2);
        return;
    }
    if ((uint64_t)need < sizeof(stack_buf)) {
        host_write(stream, (const uint8_t *)stack_buf, (uint32_t)need);
        va_end(ap2);
        return;
    }
    char *heap = (char *)malloc((uint64_t)need + 1ULL);
    if (heap) {
        wasm_vsnprintf(heap, (uint64_t)need + 1ULL, fmt, ap2);
        host_write(stream, (const uint8_t *)heap, (uint32_t)need);
        free(heap);
    }
    va_end(ap2);
}

/* =========================================================================
 * 4. Single-Threaded Pthread & POSIX Adapter Stubs
 * ========================================================================= */

static uint64_t g_registry_mutex_storage[8];

void   *os_registry_mutex(void) { return (void *)g_registry_mutex_storage; }
int32_t os_recursive_mutex_kind(void) { return 1; }
int32_t *os_error_ptr(void) { return &g_wasm_errno; }
int32_t os_nanosleep(const int64_t *req, int64_t *rem) { (void)req; (void)rem; return 0; }

int32_t pthread_mutex_init(void *m, const void *a)    { (void)m; (void)a; return 0; }
int32_t pthread_mutex_destroy(void *m)                { (void)m; return 0; }
int32_t pthread_mutex_lock(void *m)                   { (void)m; return 0; }
int32_t pthread_mutex_unlock(void *m)                 { (void)m; return 0; }
int32_t pthread_mutexattr_init(void *a)               { (void)a; return 0; }
int32_t pthread_mutexattr_destroy(void *a)            { (void)a; return 0; }
int32_t pthread_mutexattr_settype(void *a, int32_t t) { (void)a; (void)t; return 0; }
int32_t pthread_cond_init(void *c, const void *a)     { (void)c; (void)a; return 0; }
int32_t pthread_cond_destroy(void *c)                 { (void)c; return 0; }
int32_t pthread_cond_signal(void *c)                  { (void)c; return 0; }
int32_t pthread_cond_wait(void *c, void *m)           { (void)c; (void)m; return 0; }

char *getenv(const char *name) {
    if (!name) return NULL;
    /* Keep browser page-cache footprint lean (256 sets * 4 ways * 4 KiB = 4 MiB) */
    if (strcmp(name, "MVCC_CACHE_SETS") == 0) return (char *)"256";
    return NULL;
}

int32_t access(const char *path, int32_t mode) {
    (void)mode;
    if (!path || !path[0]) return -1;
    return host_io_exists((const uint8_t *)path, (uint32_t)strlen(path)) ? 0 : -1;
}

char *os_dirname(char *path) {
    if (!path || !path[0]) return (char *)".";
    uint64_t n = strlen(path);
    while (n > 1ULL && path[n - 1ULL] == '/') path[--n] = '\0';
    char *slash = strrchr(path, '/');
    if (!slash) return (char *)".";
    if (slash == path) {
        path[1] = '\0';
        return path;
    }
    *slash = '\0';
    return path;
}

char *os_basename(char *path) {
    if (!path || !path[0]) return (char *)".";
    uint64_t n = strlen(path);
    while (n > 1ULL && path[n - 1ULL] == '/') path[--n] = '\0';
    if (n == 1ULL && path[0] == '/') return path;
    char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

/* Normalize virtual browser paths cleanly: "demo.db" or "./demo.db" -> "/demo.db". */
char *os_realpath(const char *path, char *dest) {
    if (!path || !path[0] || !dest) return NULL;
    const char *p = path;
    while (p[0] == '.' && p[1] == '/') p += 2;
    uint64_t out = 0ULL;
    dest[out++] = '/';
    bool prev_slash = true;
    while (*p && out < 4094ULL) {
        if (*p == '/') {
            if (!prev_slash) {
                dest[out++] = '/';
                prev_slash = true;
            }
        } else {
            dest[out++] = *p;
            prev_slash = false;
        }
        p++;
    }
    while (out > 1ULL && dest[out - 1ULL] == '/') out--;
    dest[out] = '\0';
    return dest;
}

/* =========================================================================
 * 5. Wall-Clock, PRNG & Page Error Latch
 * ========================================================================= */

int64_t sqlite_os_unix_millis(void) {
    return host_unix_millis();
}

int64_t sqlite_os_unixepoch(void) {
    return host_unix_millis() / 1000LL;
}

int64_t sqlite_os_local_offset_seconds(int64_t unix_sec) {
    return host_local_offset_seconds(unix_sec);
}

static uint64_t g_prng_state = 0ULL;
static uint64_t g_prng_seq = 0ULL;

uint64_t sqlite_os_random_state(void) {
    return g_prng_state;
}

void sqlite_os_random_store(uint64_t state) {
    g_prng_state = state;
}

uint64_t sqlite_os_random_sequence(void) {
    if (g_prng_seq == 0ULL) {
        uint64_t seed = (uint64_t)host_unix_millis();
        g_prng_seq = (seed == 0ULL) ? 1ULL : seed;
    }
    return g_prng_seq++;
}

void sqlite_os_backoff(uint64_t spins) { (void)spins; }
uint64_t sqlite_thread_stripe(void) { return 0ULL; }

static int32_t g_last_cow_page_err = 0;
static int64_t g_io_fail_countdown = -1;
static uint32_t g_wasm_obj_miss_count = 0u;
static uint32_t g_wasm_obj_hard_misses = 0u;

void sqlite_io_set_page_err(int32_t code) {
    if (code == 0) g_last_cow_page_err = 0;
    else if (g_last_cow_page_err == 0) g_last_cow_page_err = code;
}

int32_t sqlite_io_take_page_err(void) {
    int32_t err = g_last_cow_page_err;
    g_last_cow_page_err = 0;
    if (err == 0 && g_wasm_obj_hard_misses > 0u) return 2;
    return err;
}

int32_t sqlite_io_peek_page_err(void) {
    if (g_last_cow_page_err != 0) return g_last_cow_page_err;
    return g_wasm_obj_hard_misses > 0u ? 2 : 0;
}
void sqlite_io_restore_page_err(int32_t code) { g_last_cow_page_err = code; }
void sqlite_io_inject_fail_after(int64_t n) { g_io_fail_countdown = n; }
int32_t sqlite_io_sim_crashed(void) { return 0; }

static int32_t consume_io_fault(void) {
    if (g_io_fail_countdown < 0) return 0;
    if (g_io_fail_countdown == 0) return 1;
    g_io_fail_countdown--;
    return 0;
}

/* =========================================================================
 * 6. Disk I/O Bridge -> JS Host (OPFS SyncAccessHandle / IndexedDB / Node FS)
 * ========================================================================= */

int32_t sqlite_io_open(const uint8_t *path, uint64_t path_len) {
    if (!path || path_len == 0ULL) return -1;
    return host_io_open(path, (uint32_t)path_len, 0);
}

int32_t sqlite_io_open_ro(const uint8_t *path, uint64_t path_len) {
    if (!path || path_len == 0ULL) return -1;
    return host_io_open(path, (uint32_t)path_len, 1);
}

int32_t sqlite_io_close(int32_t fd) {
    if (fd < 0) return 0;
    return host_io_close(fd);
}

int64_t sqlite_io_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t off) {
    if (fd < 0) return -1;
    return host_io_pread(fd, buf, (uint32_t)len, (int64_t)off);
}

int64_t sqlite_io_pwrite(int32_t fd, const uint8_t *buf, uint64_t len, uint64_t off) {
    if (fd < 0) return -1;
    if (consume_io_fault()) {
        g_wasm_errno = 28; /* ENOSPC */
        return -28;
    }
    return host_io_pwrite(fd, buf, (uint32_t)len, (int64_t)off);
}

int32_t sqlite_io_fsync(int32_t fd) {
    if (fd < 0) return -1;
    if (consume_io_fault()) {
        g_wasm_errno = 28;
        return -28;
    }
    return host_io_sync(fd);
}

int32_t sqlite_io_sync(int32_t fd, int32_t mode) {
    if (mode <= 0) return 0;
    return sqlite_io_fsync(fd);
}

int32_t sqlite_io_dir_sync(const uint8_t *path, uint64_t plen) {
    (void)path; (void)plen;
    return 0;
}

int64_t sqlite_io_size(int32_t fd) {
    if (fd < 0) return -1;
    return host_io_size(fd);
}

int64_t sqlite_io_file_size(int32_t fd) {
    return sqlite_io_size(fd);
}

int32_t sqlite_io_truncate(int32_t fd, uint64_t size) {
    if (fd < 0) return -1;
    if (consume_io_fault()) {
        g_wasm_errno = 28;
        return -28;
    }
    return host_io_truncate(fd, (int64_t)size);
}

int32_t sqlite_io_is_sqlite_file(const uint8_t *path, uint64_t path_len) {
    if (!path || path_len == 0ULL) return 0;
    if (!host_io_exists(path, (uint32_t)path_len)) return 0;
    int32_t fd = host_io_open(path, (uint32_t)path_len, 1);
    if (fd < 0) return 0;
    uint8_t hdr[48];
    int64_t r = host_io_pread(fd, hdr, sizeof(hdr), 0LL);
    host_io_close(fd);
    if (r >= 16 && memcmp(hdr, "SQLite format 3\0", 16ULL) == 0) return 1;
    if (r >= 48 && memcmp(hdr, "** This file contains an SQLite 2.1 database **\0", 48ULL) == 0) return 1;
    return 0;
}

/* =========================================================================
 * 7. In-Memory Single-Instance SHM Coordination (for `sqlite/cow-pager.rkt`)
 * ========================================================================= */

#define WASM_SHM_SLOTS    254
#define WASM_SHM_META_LEN 4096

typedef struct {
    uint32_t active;
    uint64_t snap_ver;
} WasmShmReader;

typedef struct WasmShmEntry {
    char *path;
    uint64_t refcount;
    uint64_t commit_seq;
    uint64_t meta_slot;
    uint64_t next_rowid;
    uint64_t next_table_epoch;
    uint64_t next_index_epoch;
    uint64_t durable_txid;
    uint32_t has_meta;
    uint8_t  meta_bytes[WASM_SHM_META_LEN];
    WasmShmReader readers[WASM_SHM_SLOTS];
    struct WasmShmEntry *next;
} WasmShmEntry;

static WasmShmEntry *g_shm_head = NULL;

static int64_t wasm_shm_open_impl(const uint8_t *db_path, uint64_t path_len) {
    if (!db_path || path_len == 0ULL) return 0;
    for (WasmShmEntry *it = g_shm_head; it; it = it->next) {
        if (strlen(it->path) == path_len && memcmp(it->path, db_path, path_len) == 0) {
            it->refcount++;
            return (int64_t)(uintptr_t)it;
        }
    }
    WasmShmEntry *e = (WasmShmEntry *)calloc(1ULL, sizeof(WasmShmEntry));
    if (!e) return 0;
    e->path = (char *)malloc(path_len + 1ULL);
    if (!e->path) { free(e); return 0; }
    memcpy(e->path, db_path, path_len);
    e->path[path_len] = '\0';
    e->refcount = 1ULL;
    e->next_rowid = 1ULL;
    e->next_table_epoch = 1ULL;
    e->next_index_epoch = 1ULL;
    for (int32_t i = 0; i < WASM_SHM_SLOTS; i++) {
        e->readers[i].active = 0u;
        e->readers[i].snap_ver = UINT64_MAX;
    }
    e->next = g_shm_head;
    g_shm_head = e;
    return (int64_t)(uintptr_t)e;
}

int64_t sqlite_shm_open(const uint8_t *db_path, uint64_t path_len) {
    return wasm_shm_open_impl(db_path, path_len);
}

int64_t sqlite_shm_open_ro(const uint8_t *db_path, uint64_t path_len) {
    return wasm_shm_open_impl(db_path, path_len);
}

void sqlite_shm_close(int64_t handle) {
    if (handle == 0) return;
    WasmShmEntry *target = (WasmShmEntry *)(uintptr_t)handle;
    WasmShmEntry **pp = &g_shm_head;
    while (*pp && *pp != target) pp = &(*pp)->next;
    if (!*pp) return;
    if (target->refcount > 1ULL) {
        target->refcount--;
        return;
    }
    *pp = target->next;
    free(target->path);
    free(target);
}

int32_t sqlite_shm_lock_writer(int64_t handle)   { return handle ? 0 : -1; }
int32_t sqlite_shm_unlock_writer(int64_t handle) { return handle ? 0 : -1; }

uint64_t sqlite_shm_commit_seq(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->commit_seq : 0ULL;
}
uint64_t sqlite_shm_meta_slot(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->meta_slot : 0ULL;
}
uint64_t sqlite_shm_next_rowid(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->next_rowid : 1ULL;
}
uint64_t sqlite_shm_next_table_epoch(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->next_table_epoch : 1ULL;
}
uint64_t sqlite_shm_next_index_epoch(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->next_index_epoch : 1ULL;
}

void sqlite_shm_publish(int64_t handle, uint64_t new_commit_seq, uint64_t new_meta_slot,
                        uint64_t next_rowid, uint64_t next_tbl_ep, uint64_t next_idx_ep) {
    if (!handle) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    e->meta_slot = new_meta_slot;
    e->next_rowid = next_rowid;
    e->next_table_epoch = next_tbl_ep;
    e->next_index_epoch = next_idx_ep;
    e->commit_seq = new_commit_seq;
}

void sqlite_shm_sync_from_meta(int64_t handle, uint64_t disk_commit_seq, uint64_t disk_meta_slot,
                               uint64_t next_rowid, uint64_t next_tbl_ep, uint64_t next_idx_ep) {
    if (!handle) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    if (disk_commit_seq > e->commit_seq) {
        e->meta_slot = disk_meta_slot;
        e->next_rowid = next_rowid;
        e->next_table_epoch = next_tbl_ep;
        e->next_index_epoch = next_idx_ep;
        e->commit_seq = disk_commit_seq;
    } else if (disk_commit_seq < e->commit_seq && e->refcount == 1ULL) {
        bool has_reader = false;
        for (int32_t i = 0; i < WASM_SHM_SLOTS; i++) {
            if (e->readers[i].active) { has_reader = true; break; }
        }
        if (!has_reader) {
            if (e->durable_txid > disk_commit_seq) e->durable_txid = disk_commit_seq;
            e->has_meta = 0u;
            e->meta_slot = disk_meta_slot;
            e->next_rowid = next_rowid;
            e->next_table_epoch = next_tbl_ep;
            e->next_index_epoch = next_idx_ep;
            e->commit_seq = disk_commit_seq;
        }
    }
}

void sqlite_shm_publish_meta(int64_t handle, const uint8_t *meta, uint64_t len) {
    if (!handle || !meta || len != WASM_SHM_META_LEN) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    memcpy(e->meta_bytes, meta, WASM_SHM_META_LEN);
    e->has_meta = 1u;
}

void sqlite_shm_forget_meta(int64_t handle) {
    if (!handle) return;
    ((WasmShmEntry *)(uintptr_t)handle)->has_meta = 0u;
}

int32_t sqlite_shm_read_meta(int64_t handle, uint8_t *out, uint64_t len) {
    if (!handle || !out || len != WASM_SHM_META_LEN) return -1;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    if (!e->has_meta) return -1;
    memcpy(out, e->meta_bytes, WASM_SHM_META_LEN);
    return 0;
}

uint64_t sqlite_shm_durable_txid(int64_t handle) {
    return handle ? ((WasmShmEntry *)(uintptr_t)handle)->durable_txid : 0ULL;
}

void sqlite_shm_note_durable(int64_t handle, uint64_t txid) {
    if (!handle) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    if (txid > e->durable_txid) e->durable_txid = txid;
}

int32_t sqlite_shm_pin_reader(int64_t handle, uint64_t snap_ver) {
    if (!handle) return -1;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    for (int32_t i = 0; i < WASM_SHM_SLOTS; i++) {
        if (!e->readers[i].active) {
            e->readers[i].active = 1u;
            e->readers[i].snap_ver = snap_ver;
            return i;
        }
    }
    sqlite_io_set_page_err(3);
    return -1;
}

void sqlite_shm_update_reader(int64_t handle, int32_t slot, uint64_t snap_ver) {
    if (!handle || slot < 0 || slot >= WASM_SHM_SLOTS) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    e->readers[slot].snap_ver = snap_ver;
    e->readers[slot].active = (snap_ver != UINT64_MAX) ? 1u : 0u;
}

void sqlite_shm_unpin_reader(int64_t handle, int32_t slot) {
    if (!handle || slot < 0 || slot >= WASM_SHM_SLOTS) return;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    e->readers[slot].active = 0u;
    e->readers[slot].snap_ver = UINT64_MAX;
}

int32_t sqlite_shm_fast_pin(int64_t handle, uint64_t snap_ver) {
    return sqlite_shm_pin_reader(handle, snap_ver);
}

int32_t sqlite_shm_fast_pin_current(int64_t handle, uint64_t expected_ver) {
    int32_t slot = sqlite_shm_pin_reader(handle, expected_ver);
    if (slot < 0) return -1;
    if (sqlite_shm_commit_seq(handle) != expected_ver) {
        sqlite_shm_unpin_reader(handle, slot);
        return -3;
    }
    return slot;
}

void sqlite_shm_fast_unpin(int64_t handle, int32_t token) {
    sqlite_shm_unpin_reader(handle, token);
}

void sqlite_shm_begin_vacuum(int64_t handle) { (void)handle; }
void sqlite_shm_end_vacuum(int64_t handle) { (void)handle; }
int32_t sqlite_shm_is_vacuum_active(int64_t handle) { (void)handle; return 0; }

uint64_t sqlite_shm_min_reader_snap(int64_t handle, uint64_t fallback_ver) {
    if (!handle) return fallback_ver;
    WasmShmEntry *e = (WasmShmEntry *)(uintptr_t)handle;
    uint64_t min_v = fallback_ver;
    for (int32_t i = 0; i < WASM_SHM_SLOTS; i++) {
        if (e->readers[i].active && e->readers[i].snap_ver < min_v) {
            min_v = e->readers[i].snap_ver;
        }
    }
    return min_v;
}

int32_t sqlite_shm_check_alive(int64_t handle) {
    return handle ? 1 : 0;
}

/* =========================================================================
 * 8. Object-Storage Bridge -> JS Host (Cloudflare R2 / S3 over HTTP)
 * ========================================================================= */

#define WASM_OBJ_REQ_SLOTS 16

typedef struct {
    int32_t  host_handle;
    int32_t  ref_kind;       /* 0 = branch (or default main), 1 = snapshot */
    uint32_t ref_len;
    uint8_t  ref_name[129];  /* NUL-terminated branch/snapshot name */
    uint64_t gets;
    uint64_t puts;
    uint64_t cas_puts;
    uint64_t cas_conflicts;
    uint64_t deletes;
    uint64_t bytes_read;
    uint64_t bytes_written;
} WasmObjStore;

typedef struct {
    uint8_t  in_use;
    int64_t  status;
    uint32_t etag_len;
    uint32_t data_len;
    uint32_t dyn_cap;
    uint8_t *dyn_data;
    uint8_t  etag[256];
    uint8_t  data[4096];
} WasmObjReq;

static WasmObjReq g_obj_reqs[WASM_OBJ_REQ_SLOTS];

static uint64_t wasm_obj_alloc_req(WasmObjReq **out_slot) {
    for (uint32_t i = 0u; i < WASM_OBJ_REQ_SLOTS; i++) {
        if (!g_obj_reqs[i].in_use) {
            memset(&g_obj_reqs[i], 0, sizeof(g_obj_reqs[i]));
            g_obj_reqs[i].in_use = 1u;
            *out_slot = &g_obj_reqs[i];
            return (uint64_t)(i + 1u);
        }
    }
    *out_slot = NULL;
    return 0ULL;
}

static WasmObjReq *wasm_obj_get_req(uint64_t req_id) {
    if (req_id == 0ULL || req_id > WASM_OBJ_REQ_SLOTS) return NULL;
    WasmObjReq *r = &g_obj_reqs[req_id - 1ULL];
    return r->in_use ? r : NULL;
}

static void wasm_obj_free_req(uint64_t req_id) {
    if (req_id == 0ULL || req_id > WASM_OBJ_REQ_SLOTS) return;
    WasmObjReq *r = &g_obj_reqs[req_id - 1ULL];
    if (r->dyn_data) {
        free(r->dyn_data);
        r->dyn_data = NULL;
    }
    r->dyn_cap = 0u;
    r->data_len = 0u;
    r->in_use = 0u;
}

static int32_t wasm_hex_nibble(uint8_t c) {
    if (c >= '0' && c <= '9') return (int32_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (int32_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int32_t)(c - 'A' + 10);
    return -1;
}

static bool wasm_valid_ref_name(const uint8_t *s, uint32_t n) {
    if (n == 0u || n > 128u) return false;
    if (n == 1u && s[0] == '.') return false;
    if (n == 2u && s[0] == '.' && s[1] == '.') return false;
    for (uint32_t i = 0u; i < n; i++) {
        uint8_t c = s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static uint32_t wasm_url_decode_into(const uint8_t *src, uint64_t len,
                                     uint8_t *dst, uint32_t dst_cap, bool *overflow) {
    uint32_t out = 0u;
    *overflow = false;
    for (uint64_t i = 0ULL; i < len; ) {
        uint8_t b = src[i];
        if (b == '%' && i + 2ULL < len) {
            int32_t hi = wasm_hex_nibble(src[i + 1ULL]);
            int32_t lo = wasm_hex_nibble(src[i + 2ULL]);
            if (hi >= 0 && lo >= 0) {
                b = (uint8_t)((hi << 4) | lo);
                i += 3ULL;
            } else {
                i += 1ULL;
            }
        } else {
            i += 1ULL;
        }
        if (out >= dst_cap) {
            *overflow = true;
            return out;
        }
        dst[out++] = b;
    }
    return out;
}

/* Parse optional `branch=` / `snapshot=` query params from `uri`.
 * Returns 0 on success (with *out_len == 0 if omitted), -1 on invalid/conflicting ref. */
static int32_t wasm_obj_parse_uri_ref(const uint8_t *uri, uint64_t uri_len,
                                      int32_t *out_ref_kind,
                                      uint8_t *out_name, uint32_t *out_len) {
    *out_ref_kind = 0;
    *out_len = 0u;
    out_name[0] = 0u;

    uint64_t qpos = uri_len;
    for (uint64_t i = 0ULL; i < uri_len; i++) {
        if (uri[i] == '?') { qpos = i; break; }
    }
    if (qpos >= uri_len) return 0;

    uint8_t branch_buf[129];
    uint32_t branch_len = 0u;
    bool has_branch = false;
    bool branch_ovf = false;
    uint8_t snap_buf[129];
    uint32_t snap_len = 0u;
    bool has_snap = false;
    bool snap_ovf = false;

    uint64_t p = qpos + 1ULL;
    while (p < uri_len) {
        uint64_t amp = p;
        while (amp < uri_len && uri[amp] != '&') amp++;
        uint64_t eq = p;
        while (eq < amp && uri[eq] != '=') eq++;
        if (eq < amp) {
            uint64_t klen = eq - p;
            const uint8_t *kp = uri + p;
            const uint8_t *vp = uri + eq + 1ULL;
            uint64_t vlen = amp - (eq + 1ULL);
            if (klen == 6ULL && memcmp(kp, "branch", 6ULL) == 0) {
                has_branch = true;
                branch_len = wasm_url_decode_into(vp, vlen, branch_buf, 128u, &branch_ovf);
            } else if (klen == 8ULL && memcmp(kp, "snapshot", 8ULL) == 0) {
                has_snap = true;
                snap_len = wasm_url_decode_into(vp, vlen, snap_buf, 128u, &snap_ovf);
            }
        }
        p = (amp < uri_len) ? (amp + 1ULL) : uri_len;
    }

    if (branch_ovf || snap_ovf) return -1;
    if (has_branch && has_snap) return -1;
    if (has_snap) {
        if (!wasm_valid_ref_name(snap_buf, snap_len)) return -1;
        *out_ref_kind = 1;
        memcpy(out_name, snap_buf, (uint64_t)snap_len);
        out_name[snap_len] = 0u;
        *out_len = snap_len;
    } else if (has_branch) {
        if (!wasm_valid_ref_name(branch_buf, branch_len)) return -1;
        *out_ref_kind = 0;
        memcpy(out_name, branch_buf, (uint64_t)branch_len);
        out_name[branch_len] = 0u;
        *out_len = branch_len;
    }
    return 0;
}

int64_t sqlite_obj_open_uri(const uint8_t *uri, uint64_t uri_len) {
    if (!uri || uri_len == 0ULL) return 0;
    int32_t ref_kind = 0;
    uint8_t ref_name[129];
    uint32_t ref_len = 0u;
    if (wasm_obj_parse_uri_ref(uri, uri_len, &ref_kind, ref_name, &ref_len) != 0) {
        return 0;
    }
    int32_t h = host_obj_open(uri, (uint32_t)uri_len);
    if (h <= 0) return 0;
    WasmObjStore *st = (WasmObjStore *)calloc(1ULL, sizeof(WasmObjStore));
    if (!st) {
        host_obj_close(h);
        return 0;
    }
    st->host_handle = h;
    st->ref_kind = ref_kind;
    st->ref_len = ref_len;
    if (ref_len > 0u) memcpy(st->ref_name, ref_name, (uint64_t)ref_len);
    st->ref_name[ref_len] = 0u;
    return (int64_t)(uintptr_t)st;
}

int64_t sqlite_obj_open_custom(const uint8_t *prefix, uint64_t prefix_len,
                               const void *ops, void *ops_ctx, int32_t take_ownership,
                               const uint8_t *cache_dir, uint64_t cache_dir_len,
                               uint64_t cache_mb, uint64_t chunk_pages) {
    (void)prefix; (void)prefix_len; (void)ops; (void)ops_ctx; (void)take_ownership;
    (void)cache_dir; (void)cache_dir_len; (void)cache_mb; (void)chunk_pages;
    return 0;
}

void sqlite_obj_close(int64_t handle) {
    if (!handle) return;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    host_obj_close(st->host_handle);
    free(st);
}

#define WASM_OBJ_MISS_CAP 512

typedef struct WasmObjMiss {
    int32_t  host_handle;
    int32_t  kind;       /* 0 = HEAD, 1 = PAGE */
    uint64_t seg_id;
    uint64_t page_idx;
} WasmObjMiss;

static WasmObjMiss g_wasm_obj_misses[WASM_OBJ_MISS_CAP];

static void wasm_record_obj_miss_ex(int32_t host_handle, int32_t kind,
                                    uint64_t seg_id, uint64_t page_idx, int32_t is_prefetch) {
    if (!is_prefetch) {
        g_wasm_obj_hard_misses++;
    } else if (g_wasm_obj_miss_count >= 48u) {
        return;
    }
    for (uint32_t i = 0u; i < g_wasm_obj_miss_count; i++) {
        if (g_wasm_obj_misses[i].host_handle == host_handle &&
            g_wasm_obj_misses[i].kind == kind &&
            g_wasm_obj_misses[i].seg_id == seg_id &&
            g_wasm_obj_misses[i].page_idx == page_idx) {
            return;
        }
    }
    if (g_wasm_obj_miss_count < WASM_OBJ_MISS_CAP) {
        uint32_t idx = g_wasm_obj_miss_count++;
        g_wasm_obj_misses[idx].host_handle = host_handle;
        g_wasm_obj_misses[idx].kind = kind;
        g_wasm_obj_misses[idx].seg_id = seg_id;
        g_wasm_obj_misses[idx].page_idx = page_idx;
    }
}

static void wasm_record_obj_miss(int32_t host_handle, int32_t kind,
                                 uint64_t seg_id, uint64_t page_idx) {
    wasm_record_obj_miss_ex(host_handle, kind, seg_id, page_idx, 0);
}

__attribute__((export_name("wasm_obj_miss_count")))
uint32_t wasm_obj_miss_count(void) {
    return g_wasm_obj_hard_misses > 0u ? g_wasm_obj_miss_count : 0u;
}

__attribute__((export_name("wasm_obj_miss_handle")))
int32_t wasm_obj_miss_handle(uint32_t idx) {
    return idx < g_wasm_obj_miss_count ? g_wasm_obj_misses[idx].host_handle : 0;
}

__attribute__((export_name("wasm_obj_miss_kind")))
int32_t wasm_obj_miss_kind(uint32_t idx) {
    return idx < g_wasm_obj_miss_count ? g_wasm_obj_misses[idx].kind : -1;
}

__attribute__((export_name("wasm_obj_miss_seg")))
uint64_t wasm_obj_miss_seg(uint32_t idx) {
    return idx < g_wasm_obj_miss_count ? g_wasm_obj_misses[idx].seg_id : 0ULL;
}

__attribute__((export_name("wasm_obj_miss_page")))
uint64_t wasm_obj_miss_page(uint32_t idx) {
    return idx < g_wasm_obj_miss_count ? g_wasm_obj_misses[idx].page_idx : 0ULL;
}

__attribute__((export_name("wasm_obj_clear_misses")))
void wasm_obj_clear_misses(void) {
    g_wasm_obj_miss_count = 0u;
    g_wasm_obj_hard_misses = 0u;
    g_last_cow_page_err = 0;
}

int32_t sqlite_obj_has_misses(void) {
    return g_wasm_obj_hard_misses > 0u ? 1 : 0;
}

void sqlite_obj_clear_misses(void) {
    wasm_obj_clear_misses();
}

int64_t sqlite_obj_begin_read_page(int64_t handle, uint64_t seg_id, uint64_t page_idx,
                                   uint8_t *out_buf, uint64_t out_cap, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !out_buf || out_cap == 0ULL) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    int32_t rc = host_obj_read_page(st->host_handle, seg_id, page_idx, out_buf, (uint32_t)out_cap);
    if (rc == DB_OBJ_MISS) {
        wasm_record_obj_miss(st->host_handle, WASM_MISS_KIND_PAGE, seg_id, page_idx);
        return (int64_t)DB_OBJ_MISS;
    }
    st->gets++;
    if (rc > 0) st->bytes_read += (uint64_t)rc;
    return (int64_t)rc;
}

int64_t sqlite_obj_finish_read_page(int64_t handle, uint64_t req_id, uint64_t page_idx,
                                    uint8_t *out_buf, uint64_t out_cap) {
    (void)handle; (void)req_id; (void)page_idx; (void)out_buf; (void)out_cap;
    return -1;
}

int64_t sqlite_obj_copy_window_from_req(int64_t handle, uint64_t req_id,
                                        uint64_t start_page, uint64_t max_pages,
                                        uint8_t *out_buf, uint64_t out_cap) {
    (void)handle; (void)req_id; (void)start_page; (void)max_pages; (void)out_buf; (void)out_cap;
    return -1;
}

void sqlite_obj_prefetch_page(int64_t handle, uint64_t seg_id, uint64_t page_idx) {
    if (!handle || g_wasm_obj_miss_count >= 48u) return;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    uint8_t dummy = 0u;
    int32_t rc = host_obj_read_page(st->host_handle, seg_id, page_idx, &dummy, 0u);
    if (rc == DB_OBJ_MISS) {
        wasm_record_obj_miss_ex(st->host_handle, WASM_MISS_KIND_PAGE, seg_id, page_idx, 1);
    }
}

int64_t sqlite_obj_begin_put_seg(int64_t handle, uint64_t seg_id,
                                 const uint8_t *data, uint64_t len, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !data) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    int32_t rc = host_obj_put_seg(st->host_handle, seg_id, data, (uint32_t)len);
    if (rc == 0) {
        st->puts++;
        st->bytes_written += len;
    }
    r->status = (int64_t)rc;
    if (out_req_id) *out_req_id = rid;
    return 0;
}

int32_t sqlite_obj_finish_op(int64_t handle, uint64_t req_id) {
    (void)handle;
    WasmObjReq *r = wasm_obj_get_req(req_id);
    if (!r) return -1;
    int32_t st = (int32_t)r->status;
    wasm_obj_free_req(req_id);
    return st;
}

int64_t sqlite_obj_begin_get_head_cond(int64_t handle, const uint8_t *etag,
                                       uint64_t etag_len, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    uint32_t out_elen = 0u;
    int32_t rc = host_obj_get_head(st->host_handle,
                                   etag, (uint32_t)etag_len,
                                   r->data, (uint32_t)sizeof(r->data),
                                   r->etag, (uint32_t)sizeof(r->etag),
                                   &out_elen);
    if (rc == DB_OBJ_MISS) {
        wasm_record_obj_miss(st->host_handle, WASM_MISS_KIND_HEAD, 0ULL, 0ULL);
    } else {
        st->gets++;
        if (rc > 0) st->bytes_read += (uint64_t)rc;
    }
    r->status = (int64_t)rc;
    r->data_len = (rc > 0) ? (uint32_t)rc : 0u;
    r->etag_len = out_elen <= sizeof(r->etag) ? out_elen : (uint32_t)sizeof(r->etag);
    if (out_req_id) *out_req_id = rid;
    return 0;
}

int64_t sqlite_obj_begin_get_head(int64_t handle, uint64_t *out_req_id) {
    return sqlite_obj_begin_get_head_cond(handle, NULL, 0ULL, out_req_id);
}

int64_t sqlite_obj_finish_get_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_data, uint64_t dcap,
                                   uint8_t *out_etag, uint64_t ecap,
                                   uint64_t *out_etag_len) {
    (void)handle;
    if (out_etag_len) *out_etag_len = 0ULL;
    WasmObjReq *r = wasm_obj_get_req(req_id);
    if (!r) return -1;
    int64_t st = r->status;
    if (st > 0) {
        uint64_t n = (uint64_t)st;
        if (n > dcap) n = dcap;
        if (out_data && n > 0ULL) memcpy(out_data, r->data, n);
        uint64_t en = (uint64_t)r->etag_len;
        if (en > ecap) en = ecap;
        if (out_etag && en > 0ULL) memcpy(out_etag, r->etag, en);
        if (out_etag_len) *out_etag_len = en;
    }
    wasm_obj_free_req(req_id);
    return st;
}

int64_t sqlite_obj_begin_cas_head(int64_t handle, const uint8_t *expected_etag,
                                  uint64_t expected_etag_len, const uint8_t *data,
                                  uint64_t len, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !data) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    int32_t rc = host_obj_cas_head(st->host_handle,
                                   expected_etag, (uint32_t)expected_etag_len,
                                   data, (uint32_t)len,
                                   r->etag, (uint32_t)sizeof(r->etag));
    if (rc >= 0) {
        st->cas_puts++;
        st->bytes_written += len;
        r->etag_len = (uint32_t)rc;
    } else if (rc == -2) {
        st->cas_conflicts++;
    }
    r->status = (int64_t)rc;
    if (out_req_id) *out_req_id = rid;
    return 0;
}

int64_t sqlite_obj_finish_cas_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_etag, uint64_t ecap) {
    (void)handle;
    WasmObjReq *r = wasm_obj_get_req(req_id);
    if (!r) return -1;
    int64_t st = r->status;
    if (st >= 0) {
        uint64_t en = (uint64_t)st;
        if (en > ecap) en = ecap;
        if (out_etag && ecap > 0ULL) {
            if (en > 0ULL) memcpy(out_etag, r->etag, en);
            if (en < ecap) out_etag[en] = 0u;
        }
        st = (int64_t)en;
    }
    wasm_obj_free_req(req_id);
    return st;
}

int64_t sqlite_obj_begin_delete_seg(int64_t handle, uint64_t seg_id, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    int32_t rc = host_obj_delete_seg(st->host_handle, seg_id);
    if (rc == 0) st->deletes++;
    r->status = (int64_t)rc;
    if (out_req_id) *out_req_id = rid;
    return 0;
}

/* Per-handle branch/snapshot ref metadata & dynamic head relative key routing */
int32_t sqlite_obj_set_ref_info(int64_t handle, int32_t ref_kind,
                                const uint8_t *ref_name, uint64_t ref_len) {
    if (!handle) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    st->ref_kind = ref_kind ? 1 : 0;
    uint32_t n = 0u;
    if (ref_name && ref_len > 0ULL) {
        n = (ref_len > 128ULL) ? 128u : (uint32_t)ref_len;
        memcpy(st->ref_name, ref_name, (uint64_t)n);
    }
    st->ref_name[n] = 0u;
    st->ref_len = n;
    return 0;
}

int32_t sqlite_obj_get_ref_info(int64_t handle, int32_t *out_ref_kind,
                                uint8_t *out_name, uint64_t cap, uint64_t *out_len) {
    if (out_ref_kind) *out_ref_kind = 0;
    if (out_len) *out_len = 0ULL;
    if (out_name && cap > 0ULL) out_name[0] = 0u;
    if (!handle) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    if (out_ref_kind) *out_ref_kind = st->ref_kind;
    uint64_t nlen = (uint64_t)st->ref_len;
    if (out_len) *out_len = nlen;
    if (out_name && cap > 0ULL) {
        uint64_t cp = (nlen < cap) ? nlen : cap;
        if (cp > 0ULL) memcpy(out_name, st->ref_name, cp);
        if (cp < cap) out_name[cp] = 0u;
    }
    return 0;
}

int32_t sqlite_obj_set_head_rel_key(int64_t handle,
                                    const uint8_t *rel_key, uint64_t rel_len) {
    if (!handle || !rel_key || rel_len == 0ULL || rel_len >= 256ULL) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    return host_obj_set_head_rel_key(st->host_handle, rel_key, (uint32_t)rel_len);
}

/* Generic <prefix>/<rel_key> meta object operations (meta/registry, meta/heads/<uid>, meta/snaps/<uid>) */
int64_t sqlite_obj_begin_get_meta(int64_t handle,
                                  const uint8_t *rel_key, uint64_t rel_len,
                                  uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !rel_key || rel_len == 0ULL || rel_len >= 256ULL) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;

    uint32_t cap = 65536u;
    uint8_t *buf = (uint8_t *)malloc((uint64_t)cap);
    if (!buf) {
        wasm_obj_free_req(rid);
        return -1;
    }
    uint32_t out_elen = 0u;
    int32_t rc = -1;
    for (uint32_t attempt = 0u; attempt < 3u; attempt++) {
        out_elen = 0u;
        rc = host_obj_get_meta(st->host_handle,
                               rel_key, (uint32_t)rel_len,
                               buf, cap,
                               r->etag, (uint32_t)sizeof(r->etag),
                               &out_elen);
        if (rc <= (int32_t)cap) break;
        uint32_t need = (uint32_t)rc;
        if (need > 16u * 1024u * 1024u || attempt == 2u) {
            rc = -1;
            break;
        }
        free(buf);
        buf = (uint8_t *)malloc((uint64_t)need);
        if (!buf) {
            wasm_obj_free_req(rid);
            return -1;
        }
        cap = need;
    }

    if (rc >= 0) {
        r->dyn_data = buf;
        r->dyn_cap = cap;
        r->data_len = (uint32_t)rc;
        r->status = (int64_t)rc;
        r->etag_len = out_elen <= sizeof(r->etag) ? out_elen : (uint32_t)sizeof(r->etag);
        st->gets++;
        if (rc > 0) st->bytes_read += (uint64_t)rc;
    } else {
        free(buf);
        r->dyn_data = NULL;
        r->dyn_cap = 0u;
        r->data_len = 0u;
        r->status = (int64_t)rc;
        r->etag_len = 0u;
        if (rc == DB_OBJ_MISS) {
            wasm_record_obj_miss(st->host_handle, WASM_MISS_KIND_HEAD, 0ULL, 0ULL);
        } else {
            st->gets++;
        }
    }
    if (out_req_id) *out_req_id = rid;
    return 0;
}

int64_t sqlite_obj_peek_req_len(int64_t handle, uint64_t req_id) {
    (void)handle;
    WasmObjReq *r = wasm_obj_get_req(req_id);
    if (!r) return -1;
    if (r->status < 0) return r->status;
    return (int64_t)r->data_len;
}

int64_t sqlite_obj_finish_get_meta(int64_t handle, uint64_t req_id,
                                   uint8_t *out_data, uint64_t dcap,
                                   uint8_t *out_etag, uint64_t ecap,
                                   uint64_t *out_etag_len) {
    (void)handle;
    if (out_etag_len) *out_etag_len = 0ULL;
    WasmObjReq *r = wasm_obj_get_req(req_id);
    if (!r) return -1;
    int64_t ret = r->status;
    if (ret >= 0) {
        uint64_t n = (uint64_t)r->data_len;
        if (n > dcap) {
            ret = -1;
        } else {
            const uint8_t *src = r->dyn_data ? r->dyn_data : r->data;
            if (out_data && n > 0ULL) memcpy(out_data, src, n);
            uint64_t en = (uint64_t)r->etag_len;
            if (en > ecap) en = ecap;
            if (out_etag && ecap > 0ULL) {
                if (en > 0ULL) memcpy(out_etag, r->etag, en);
                if (en < ecap) out_etag[en] = 0u;
            }
            if (out_etag_len) *out_etag_len = en;
            ret = (int64_t)n;
        }
    }
    wasm_obj_free_req(req_id);
    return ret;
}

int64_t sqlite_obj_begin_cas_meta(int64_t handle,
                                  const uint8_t *rel_key, uint64_t rel_len,
                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                  const uint8_t *data, uint64_t len,
                                  uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !rel_key || rel_len == 0ULL || rel_len >= 256ULL || (len > 0ULL && !data)) {
        return -1;
    }
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    int32_t rc = host_obj_cas_meta(st->host_handle,
                                   rel_key, (uint32_t)rel_len,
                                   expected_etag, (uint32_t)expected_etag_len,
                                   data, (uint32_t)len,
                                   r->etag, (uint32_t)sizeof(r->etag));
    if (rc >= 0) {
        if ((uint32_t)rc > (uint32_t)sizeof(r->etag)) rc = (int32_t)sizeof(r->etag);
        st->cas_puts++;
        st->bytes_written += len;
        r->etag_len = (uint32_t)rc;
    } else if (rc == -2) {
        st->cas_conflicts++;
    }
    r->status = (int64_t)rc;
    if (out_req_id) *out_req_id = rid;
    return 0;
}

int64_t sqlite_obj_begin_delete_meta(int64_t handle,
                                     const uint8_t *rel_key, uint64_t rel_len,
                                     uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0ULL;
    if (!handle || !rel_key || rel_len == 0ULL || rel_len >= 256ULL) return -1;
    WasmObjStore *st = (WasmObjStore *)(uintptr_t)handle;
    WasmObjReq *r = NULL;
    uint64_t rid = wasm_obj_alloc_req(&r);
    if (!rid) return -1;
    int32_t rc = host_obj_delete_meta(st->host_handle, rel_key, (uint32_t)rel_len);
    if (rc == 0) st->deletes++;
    r->status = (int64_t)rc;
    if (out_req_id) *out_req_id = rid;
    return 0;
}

void sqlite_obj_defer_gc_seg(int64_t handle, uint64_t seg_id, uint64_t retired_at) {
    (void)handle; (void)seg_id; (void)retired_at;
}
uint64_t sqlite_obj_deferred_gc_count(int64_t handle) { (void)handle; return 0ULL; }
uint64_t sqlite_obj_take_deferred_gc_seg(int64_t handle, uint64_t max_retired_at) {
    (void)handle; (void)max_retired_at; return 0ULL;
}
uint64_t sqlite_obj_peek_deferred_gc_seg(int64_t handle, uint64_t idx, uint64_t *out_retired_at) {
    (void)handle; (void)idx;
    if (out_retired_at) *out_retired_at = 0ULL;
    return 0ULL;
}
uint64_t sqlite_obj_seg_salt(int64_t handle) {
    static uint64_t g_wasm_salt_seq = 1ULL;
    uint64_t x = ((uint64_t)(uintptr_t)handle * 0x9E3779B97F4A7C15ULL) ^
                 (g_wasm_salt_seq++ * 0xBF58476D1CE4E5B9ULL) ^
                 (((uint64_t)host_unix_millis()) << 20);
    return x ? x : 1ULL;
}
void sqlite_obj_evict_page_cache(int64_t handle, uint64_t seg_id, uint64_t page_idx) {
    (void)handle; (void)seg_id; (void)page_idx;
}

void sqlite_obj_get_stats_raw(int64_t handle,
                              uint64_t *gets, uint64_t *puts,
                              uint64_t *cas_puts, uint64_t *cas_conflicts,
                              uint64_t *deletes, uint64_t *disk_hits,
                              uint64_t *ring_hits, uint64_t *coalesced,
                              uint64_t *prefetches, uint64_t *bytes_read,
                              uint64_t *bytes_written, uint64_t *peak_in_flight) {
    WasmObjStore *st = handle ? (WasmObjStore *)(uintptr_t)handle : NULL;
    if (gets) *gets = st ? st->gets : 0ULL;
    if (puts) *puts = st ? st->puts : 0ULL;
    if (cas_puts) *cas_puts = st ? st->cas_puts : 0ULL;
    if (cas_conflicts) *cas_conflicts = st ? st->cas_conflicts : 0ULL;
    if (deletes) *deletes = st ? st->deletes : 0ULL;
    if (disk_hits) *disk_hits = 0ULL;
    if (ring_hits) *ring_hits = 0ULL;
    if (coalesced) *coalesced = 0ULL;
    if (prefetches) *prefetches = 0ULL;
    if (bytes_read) *bytes_read = st ? st->bytes_read : 0ULL;
    if (bytes_written) *bytes_written = st ? st->bytes_written : 0ULL;
    if (peak_in_flight) *peak_in_flight = 0ULL;
}
static uint64_t g_barrier_seq = 1ULL;

void sqlite_obj_register_waiter(uint64_t req_id, void (*wake_cb)(void *, uint64_t, int64_t), void *ctx) {
    if (wake_cb) wake_cb(ctx, req_id, 0LL);
}
int64_t sqlite_obj_wait_blocking(uint64_t req_id) { (void)req_id; return 0LL; }
uint64_t sqlite_obj_barrier_create(void) { return g_barrier_seq++; }
void sqlite_obj_barrier_complete(uint64_t req_id, int64_t status) { (void)req_id; (void)status; }
void sqlite_obj_barrier_release(uint64_t req_id) { (void)req_id; }
uint64_t sqlite_obj_timer_create(uint64_t delay_ms) { (void)delay_ms; return 0ULL; }
void *sqlite_obj_flusher_start(void (*fn)(void *), void *ctx, uint32_t interval_ms) {
    (void)fn; (void)ctx; (void)interval_ms; return NULL;
}
void sqlite_obj_flusher_set_interval(void *flusher, uint32_t interval_ms) {
    (void)flusher; (void)interval_ms;
}
void sqlite_obj_flusher_wake(void *flusher) { (void)flusher; }
void sqlite_obj_flusher_stop(void *flusher) { (void)flusher; }
uint64_t sqlite_obj_mono_ms(void) { return (uint64_t)host_unix_millis(); }
uint64_t sqlite_obj_wall_ms(void) {
    int64_t ms = sqlite_os_unix_millis();
    return ms > 0LL ? (uint64_t)ms : 0ULL;
}
uint64_t sqlite_obj_rand_u64(void) {
    static uint64_t g_obj_rand_state = 0ULL;
    if (g_obj_rand_state == 0ULL) {
        uint64_t seed = ((uint64_t)host_unix_millis() << 20) ^
                        (sqlite_os_random_sequence() * 0x9E3779B97F4A7C15ULL) ^
                        0xD1B54A32D192ED03ULL;
        g_obj_rand_state = seed ? seed : 0x9E3779B97F4A7C15ULL;
    }
    g_obj_rand_state += 0x9E3779B97F4A7C15ULL;
    uint64_t z = g_obj_rand_state ^ sqlite_os_random_sequence();
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    return z == 0ULL ? 1ULL : z;
}
void sqlite_obj_parse_uri_policy(const uint8_t *uri, uint64_t uri_len,
                                 uint32_t *out_linger_ms, uint32_t *out_flush_ms,
                                 uint32_t *out_flush_max_commits) {
    (void)uri; (void)uri_len;
    if (out_linger_ms) *out_linger_ms = 0u;
    if (out_flush_ms) *out_flush_ms = 0u;
    if (out_flush_max_commits) *out_flush_max_commits = 0u;
}
void sqlite_obj_parse_uri_sync_policy(const uint8_t *uri, uint64_t uri_len,
                                      uint32_t *out_sync_ms, uint32_t *out_max_stale_ms) {
    (void)uri; (void)uri_len;
    if (out_sync_ms) *out_sync_ms = 0u;
    if (out_max_stale_ms) *out_max_stale_ms = 0xFFFFFFFFu;
}
