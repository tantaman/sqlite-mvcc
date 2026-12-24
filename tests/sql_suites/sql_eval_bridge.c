/*
 * tests/sql_suites/sql_eval_bridge.c
 *
 * Fast, crash-isolated line-oriented protocol bridge for executing SQL test
 * suites (Turso .sqltest, SQLite TCL tests, JSONTestSuite, TPC-H) against
 * either sqlite-mvcc or stock libsqlite3 through the exact same C API.
 *
 * Line protocol (tab-escaped / length-framed simple text protocol):
 *   Input commands (on stdin):
 *     RESET <path>\n              -> closes current db, opens <path> (:memory: or file)
 *     EXEC <mode> <byte_len>\n    -> followed by <byte_len> raw SQL bytes
 *       modes:
 *         pipe   : rows formatted as SQLite CLI .mode list (col1|col2\n)
 *         tcl    : flat list of cell strings (1 cell per line, tab/newline escaped)
 *         typed  : rows with type prefix (N, I:<v>, R:<v>, T:<v>, B:<hex>)
 *     QUIT\n
 *
 *   Output response (on stdout):
 *     OK <nrows>\n
 *     <row_0>\n ... <row_{n-1}>\n   (each row hex/backslash-escaped so newlines are safe)
 *     or
 *     ERR <rc> <escaped_msg>\n
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef BRIDGE_USE_SYSTEM_SQLITE
#include <sqlite3.h>
#else
#include "mvcc_sqlite.h"
#endif

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->cap = 256;
    sb->len = 0;
    sb->data = (char *)malloc(sb->cap);
    if (!sb->data) abort();
    sb->data[0] = '\0';
}

static void sb_reserve(StrBuf *sb, size_t extra) {
    if (sb->len + extra + 1 <= sb->cap) return;
    while (sb->len + extra + 1 > sb->cap) sb->cap *= 2;
    sb->data = (char *)realloc(sb->data, sb->cap);
    if (!sb->data) abort();
}

static void sb_append_mem(StrBuf *sb, const char *s, size_t n) {
    sb_reserve(sb, n);
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_str(StrBuf *sb, const char *s) {
    sb_append_mem(sb, s, strlen(s));
}

static void sb_append_ch(StrBuf *sb, char c) {
    sb_reserve(sb, 1);
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
}

static void sb_append_escaped(StrBuf *sb, const unsigned char *s, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = s[i];
        if (c == '\\') {
            sb_append_mem(sb, "\\\\", 2);
        } else if (c == '\n') {
            sb_append_mem(sb, "\\n", 2);
        } else if (c == '\r') {
            sb_append_mem(sb, "\\r", 2);
        } else if (c == '\t') {
            sb_append_mem(sb, "\\t", 2);
        } else if (c == '\0') {
            sb_append_mem(sb, "\\0", 2);
        } else if (c < 0x20 || c == 0x7f) {
            char esc[4] = { '\\', 'x', HEX[(c >> 4) & 0xf], HEX[c & 0xf] };
            sb_append_mem(sb, esc, 4);
        } else {
            sb_append_ch(sb, (char)c);
        }
    }
}

static void sb_append_hex(StrBuf *sb, const unsigned char *s, size_t n) {
    static const char HEX[] = "0123456789ABCDEF";
    sb_reserve(sb, n * 2);
    for (size_t i = 0; i < n; i++) {
        sb->data[sb->len++] = HEX[(s[i] >> 4) & 0xf];
        sb->data[sb->len++] = HEX[s[i] & 0xf];
    }
    sb->data[sb->len] = '\0';
}

typedef struct {
    char **items;
    size_t len;
    size_t cap;
} RowList;

static void rl_init(RowList *rl) {
    rl->items = NULL;
    rl->len = 0;
    rl->cap = 0;
}

static void rl_push(RowList *rl, const char *s, size_t n) {
    if (rl->len == rl->cap) {
        rl->cap = rl->cap ? rl->cap * 2 : 32;
        rl->items = (char **)realloc(rl->items, rl->cap * sizeof(char *));
        if (!rl->items) abort();
    }
    char *copy = (char *)malloc(n + 1);
    if (!copy) abort();
    memcpy(copy, s, n);
    copy[n] = '\0';
    rl->items[rl->len++] = copy;
}

static void rl_clear(RowList *rl) {
    for (size_t i = 0; i < rl->len; i++) free(rl->items[i]);
    rl->len = 0;
}

static void rl_free(RowList *rl) {
    rl_clear(rl);
    free(rl->items);
}

static void print_escaped_err(int rc, const char *msg) {
    StrBuf sb;
    sb_init(&sb);
    const char *m = (msg && msg[0]) ? msg : "unknown error";
    sb_append_escaped(&sb, (const unsigned char *)m, strlen(m));
    printf("ERR %d %s\n", rc, sb.data);
    fflush(stdout);
    free(sb.data);
}

static void format_float_sqlite(double d, char *buf, size_t bufsz) {
    /* Match SQLite CLI formatting: %.15g, adding .0 if looks like integer */
    snprintf(buf, bufsz, "%.15g", d);
    bool has_dot_or_e = false;
    for (const char *p = buf; *p; p++) {
        if (*p == '.' || *p == 'e' || *p == 'E' || *p == 'n' || *p == 'N' || *p == 'i' || *p == 'I') {
            has_dot_or_e = true;
            break;
        }
    }
    if (!has_dot_or_e) {
        size_t l = strlen(buf);
        if (l + 2 < bufsz) {
            buf[l] = '.';
            buf[l + 1] = '0';
            buf[l + 2] = '\0';
        }
    }
}

static bool is_only_whitespace_or_comments(const char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (isspace(c)) {
            i++;
        } else if (c == '-' && i + 1 < n && s[i + 1] == '-') {
            i += 2;
            while (i < n && s[i] != '\n') i++;
        } else if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) i++;
            i += (i + 1 < n) ? 2 : (n - i);
        } else {
            return false;
        }
    }
    return true;
}

static void exec_script(sqlite3 *db, const char *mode, const char *sql, size_t sql_len) {
    enum { MODE_PIPE = 0, MODE_TCL = 1, MODE_TYPED = 2 } m = MODE_PIPE;
    if (strcmp(mode, "tcl") == 0) m = MODE_TCL;
    else if (strcmp(mode, "typed") == 0) m = MODE_TYPED;

    RowList rows;
    rl_init(&rows);
    StrBuf rowbuf;
    sb_init(&rowbuf);

    const char *p = sql;
    const char *end = sql + sql_len;
    int final_rc = SQLITE_OK;
    char err_copy[512] = "";

    while (p < end) {
        if (is_only_whitespace_or_comments(p, (size_t)(end - p))) break;

        sqlite3_stmt *stmt = NULL;
        const char *tail = NULL;
        int rc = sqlite3_prepare_v2(db, p, (int)(end - p), &stmt, &tail);
        if (rc != SQLITE_OK) {
            final_rc = rc;
            const char *e = sqlite3_errmsg(db);
            snprintf(err_copy, sizeof(err_copy), "%s", e ? e : "prepare error");
            if (stmt) sqlite3_finalize(stmt);
            break;
        }
        if (!stmt) {
            if (!tail || tail <= p) break;
            p = tail;
            continue;
        }

        int ncols = sqlite3_column_count(stmt);
        int step_rc;
        while ((step_rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (m == MODE_PIPE) {
                rowbuf.len = 0;
                rowbuf.data[0] = '\0';
                for (int c = 0; c < ncols; c++) {
                    if (c > 0) sb_append_ch(&rowbuf, '|');
                    int t = sqlite3_column_type(stmt, c);
                    if (t == SQLITE_NULL) {
                        /* empty in list mode */
                    } else if (t == SQLITE_INTEGER) {
                        char num[64];
                        snprintf(num, sizeof(num), "%" PRId64, (int64_t)sqlite3_column_int64(stmt, c));
                        sb_append_str(&rowbuf, num);
                    } else if (t == SQLITE_FLOAT) {
                        const unsigned char *txt = sqlite3_column_text(stmt, c);
                        if (txt) {
                            sb_append_escaped(&rowbuf, txt, (size_t)sqlite3_column_bytes(stmt, c));
                        } else {
                            char num[64];
                            format_float_sqlite(sqlite3_column_double(stmt, c), num, sizeof(num));
                            sb_append_str(&rowbuf, num);
                        }
                    } else if (t == SQLITE_BLOB) {
                        const unsigned char *b = (const unsigned char *)sqlite3_column_blob(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (b && nb > 0) sb_append_escaped(&rowbuf, b, (size_t)nb);
                    } else {
                        const unsigned char *txt = sqlite3_column_text(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (txt && nb > 0) sb_append_escaped(&rowbuf, txt, (size_t)nb);
                    }
                }
                rl_push(&rows, rowbuf.data, rowbuf.len);
            } else if (m == MODE_TCL) {
                for (int c = 0; c < ncols; c++) {
                    rowbuf.len = 0;
                    rowbuf.data[0] = '\0';
                    int t = sqlite3_column_type(stmt, c);
                    if (t == SQLITE_NULL) {
                        /* empty string (SQLite tcl default nullvalue "") */
                    } else if (t == SQLITE_INTEGER) {
                        char num[64];
                        snprintf(num, sizeof(num), "%" PRId64, (int64_t)sqlite3_column_int64(stmt, c));
                        sb_append_str(&rowbuf, num);
                    } else if (t == SQLITE_FLOAT) {
                        const unsigned char *txt = sqlite3_column_text(stmt, c);
                        if (txt) sb_append_escaped(&rowbuf, txt, (size_t)sqlite3_column_bytes(stmt, c));
                    } else if (t == SQLITE_BLOB) {
                        const unsigned char *b = (const unsigned char *)sqlite3_column_blob(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (b && nb > 0) sb_append_escaped(&rowbuf, b, (size_t)nb);
                    } else {
                        const unsigned char *txt = sqlite3_column_text(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (txt && nb > 0) sb_append_escaped(&rowbuf, txt, (size_t)nb);
                    }
                    rl_push(&rows, rowbuf.data, rowbuf.len);
                }
            } else { /* MODE_TYPED */
                rowbuf.len = 0;
                rowbuf.data[0] = '\0';
                for (int c = 0; c < ncols; c++) {
                    if (c > 0) sb_append_ch(&rowbuf, '\t');
                    int t = sqlite3_column_type(stmt, c);
                    if (t == SQLITE_NULL) {
                        sb_append_ch(&rowbuf, 'N');
                    } else if (t == SQLITE_INTEGER) {
                        char num[64];
                        snprintf(num, sizeof(num), "I:%" PRId64, (int64_t)sqlite3_column_int64(stmt, c));
                        sb_append_str(&rowbuf, num);
                    } else if (t == SQLITE_FLOAT) {
                        char num[64];
                        snprintf(num, sizeof(num), "R:%.17g", sqlite3_column_double(stmt, c));
                        sb_append_str(&rowbuf, num);
                    } else if (t == SQLITE_BLOB) {
                        sb_append_mem(&rowbuf, "B:", 2);
                        const unsigned char *b = (const unsigned char *)sqlite3_column_blob(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (b && nb > 0) sb_append_hex(&rowbuf, b, (size_t)nb);
                    } else {
                        sb_append_mem(&rowbuf, "T:", 2);
                        const unsigned char *txt = sqlite3_column_text(stmt, c);
                        int nb = sqlite3_column_bytes(stmt, c);
                        if (txt && nb > 0) sb_append_escaped(&rowbuf, txt, (size_t)nb);
                    }
                }
                rl_push(&rows, rowbuf.data, rowbuf.len);
            }
        }

        if (step_rc != SQLITE_DONE) {
            final_rc = step_rc;
            const char *e = sqlite3_errmsg(db);
            snprintf(err_copy, sizeof(err_copy), "%s", e ? e : "step error");
            sqlite3_finalize(stmt);
            break;
        }
        int fin_rc = sqlite3_finalize(stmt);
        if (fin_rc != SQLITE_OK) {
            final_rc = fin_rc;
            const char *e = sqlite3_errmsg(db);
            snprintf(err_copy, sizeof(err_copy), "%s", e ? e : "finalize error");
            break;
        }

        if (!tail || tail <= p) break;
        p = tail;
    }

    if (final_rc != SQLITE_OK) {
        print_escaped_err(final_rc, err_copy);
    } else {
        printf("OK %zu\n", rows.len);
        for (size_t i = 0; i < rows.len; i++) {
            printf("%s\n", rows.items[i]);
        }
        fflush(stdout);
    }

    free(rowbuf.data);
    rl_free(&rows);
}

int main(void) {
    sqlite3 *db = NULL;
    char line[4096];

    while (fgets(line, sizeof(line), stdin)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;

        if (strcmp(line, "QUIT") == 0) {
            break;
        } else if (strncmp(line, "RESET ", 6) == 0) {
            const char *path = line + 6;
            if (db) {
                sqlite3_close(db);
                db = NULL;
            }
            int rc = sqlite3_open(path, &db);
            if (rc != SQLITE_OK || !db) {
                print_escaped_err(rc, db ? sqlite3_errmsg(db) : "open failed");
                if (db) { sqlite3_close(db); db = NULL; }
            } else {
                printf("OK 0\n");
                fflush(stdout);
            }
        } else if (strncmp(line, "EXEC ", 5) == 0) {
            char mode[32] = "";
            size_t nbytes = 0;
            if (sscanf(line + 5, "%31s %zu", mode, &nbytes) != 2) {
                print_escaped_err(SQLITE_MISUSE, "malformed EXEC header");
                continue;
            }
            char *buf = (char *)malloc(nbytes + 1);
            if (!buf) abort();
            size_t got = 0;
            while (got < nbytes) {
                size_t r = fread(buf + got, 1, nbytes - got, stdin);
                if (r == 0) break;
                got += r;
            }
            buf[got] = '\0';
            if (!db) {
                int rc = sqlite3_open(":memory:", &db);
                if (rc != SQLITE_OK) {
                    print_escaped_err(rc, "auto-open failed");
                    free(buf);
                    continue;
                }
            }
            exec_script(db, mode, buf, got);
            free(buf);
        } else {
            print_escaped_err(SQLITE_MISUSE, "unknown command");
        }
    }

    if (db) sqlite3_close(db);
    return 0;
}
