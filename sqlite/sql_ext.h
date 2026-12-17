#ifndef SQL_EXT_H
#define SQL_EXT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    EXT_NULL = 0,
    EXT_INT  = 1,
    EXT_REAL = 2,
    EXT_TEXT = 3,
    EXT_BLOB = 4
} ExtValType;

#define EXT_SUBTYPE_NONE 0
#define EXT_SUBTYPE_JSON 'J'

typedef struct {
    ExtValType type;
    int64_t    i;
    double     r;
    char      *s;     /* heap-allocated (NUL-terminated for TEXT); owned when returned in *out */
    size_t     len;
    uint8_t    subtype; /* 0 = plain value, 'J' (0x4A) = JSON subtype */
} ExtVal;

/* Release any heap memory owned by `v` and reset `v` to EXT_NULL. */
void ext_val_free(ExtVal *v);

/* Convert mantissa * 10^exponent if the nearest binary64 is unambiguous.
 * Returns 0 to request a full-precision conversion by the caller. */
int sql_ext_decimal_to_double(uint64_t mantissa, int exponent, double *out);

/* Returns 1 if `name` is a known extension scalar function (case-insensitive), else 0. */
int sql_ext_is_func(const char *name);

/* Execute extension scalar function `name` on `args[0..n_args-1]`.
 * Returns 0 on success (result stored in *out; caller calls ext_val_free(out)).
 * Returns -1 on error (writes human-readable error into errbuf[errcap]). */
int sql_ext_call(const char *name, const ExtVal *args, int n_args,
                 ExtVal *out, char *errbuf, size_t errcap);

/* Look up extension function `name` once: returns a handle for sql_ext_call_found, or NULL. */
const void *sql_ext_find(const char *name);

/* For numeric consumers only. Returns 1 with the same integer or real as
 * converting a single floating printf/format result back to a number.
 * Returns 0 if the full text formatter and numeric parser are needed. */
int sql_ext_printf_numeric(const void *fn, const char *fmt, size_t len, double input, ExtVal *out);

/* sql_ext_call for a handle returned by sql_ext_find (no name lookup). */
int sql_ext_call_found(const void *fn, const ExtVal *args, int n_args,
                       ExtVal *out, char *errbuf, size_t errcap);

/* Same output as snprintf(buf, cap, alt ? "%#.*<spec>" : "%.*<spec>", prec, d) for spec in
 * e, E, f, g, G and finite d > 0, without libc's arbitrary-precision dtoa. Returns the
 * length, or -1 when the caller must use snprintf (rare: near-ties, zero, |exponent| > 290,
 * more than 17 significant digits, or a result longer than cap - 1). */
int sql_ext_fmt_double(char *buf, size_t cap, char spec, int alt, int prec, double d);

/* snprintf(buf, cap, "%.15g", d) for any double (fast for finite non-zero d). */
int sql_ext_fmt_g15(char *buf, size_t cap, double d);

/* Direct operators for SQLite JSON `->` (unquote == 0, returns JSON text)
 * and `->>` (unquote != 0, returns SQL value). */
int sql_ext_json_arrow(const ExtVal *lhs, const ExtVal *rhs, int unquote,
                       ExtVal *out, char *errbuf, size_t errcap);

#ifdef __cplusplus
}
#endif

#endif /* SQL_EXT_H */
