/*
 * sqlite/wasm/wasm_cli.c — Freestanding wasm32 interactive & batch SQL CLI
 * for Lang-maker MVCC SQLite in the browser (and Node).
 *
 * Mirrors `sqlite/cli.c` (.tables, .schema, .headers, .mode list|csv|box,
 * .stats, .checkpoint, .open, .help, .quit/.exit, and multi-line SQL input),
 * streaming stdout (stream 1) and stderr (stream 2) to the JS host via
 * `host_write`.
 */

#include "wasm_platform.h"

#define OUT_STDOUT 1
#define OUT_STDERR 2

typedef enum {
    MODE_LIST = 0,
    MODE_CSV  = 1,
    MODE_BOX  = 2
} OutMode;

typedef struct EngineEntry {
    char *path;
    db_engine *eng;
    uint32_t refcount;
    bool shared;
    struct EngineEntry *next;
} EngineEntry;

typedef struct WasmCli {
    int32_t      id;
    EngineEntry *eng_entry;
    db_engine   *eng;
    db_conn     *conn;
    char        *db_path;
    OutMode      mode;
    bool         headers;
    char        *sql_buf;
    uint64_t     sql_len;
    uint64_t     sql_cap;
    uint64_t     max_rows;
    uint64_t     max_col_width;
    int32_t      last_truncated;
    struct WasmCli *next;
} WasmCli;

static EngineEntry *g_engines = NULL;
static WasmCli g_default_cli = { 0, NULL, NULL, NULL, NULL, MODE_LIST, false, NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0, NULL };
static WasmCli *g_sessions = NULL;
static WasmCli *g_active = &g_default_cli;
static int32_t g_next_sid = 1;

static int32_t engine_acquire(const char *path, EngineEntry **out_entry) {
    /* Share a single db_engine across tabs for local OPFS files, but keep
     * :memory: and remote s3:// / mem:// object stores independent per session
     * so each tab acts as its own distributed node racing R2 ETag CAS. */
    bool is_shared = (strcmp(path, ":memory:") != 0 &&
                      strncasecmp(path, "s3://", 5ULL) != 0 &&
                      strncasecmp(path, "gs://", 5ULL) != 0 &&
                      strncasecmp(path, "mem://", 6ULL) != 0);
    if (is_shared) {
        for (EngineEntry *it = g_engines; it; it = it->next) {
            if (strcmp(it->path, path) == 0) {
                it->refcount++;
                *out_entry = it;
                return DB_OK;
            }
        }
    }
    db_engine *eng = NULL;
    int32_t rc = db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng);
    if (rc != DB_OK || !eng) {
        if (rc == DB_NOTADB) {
            wasm_printf(OUT_STDERR,
                        "Error: \"%s\" is a standard SQLite database file; "
                        "sqlite-mvcc uses its own CoW format.\n", path);
        } else {
            wasm_printf(OUT_STDERR,
                        "Error: unable to open database \"%s\": %s (code %d)\n",
                        path, sqlite3_errstr(rc), rc);
        }
        return rc ? rc : DB_ERROR;
    }
    EngineEntry *entry = (EngineEntry *)calloc(1ULL, sizeof(EngineEntry));
    if (!entry) {
        db_engine_close(eng);
        return DB_ERROR;
    }
    entry->path = wasm_strdup(path);
    entry->eng = eng;
    entry->refcount = 1u;
    entry->shared = is_shared;
    if (is_shared) {
        entry->next = g_engines;
        g_engines = entry;
    }
    *out_entry = entry;
    return DB_OK;
}

static void engine_release(EngineEntry *entry) {
    if (!entry) return;
    if (entry->refcount > 1u) {
        entry->refcount--;
        return;
    }
    if (entry->shared) {
        EngineEntry **pp = &g_engines;
        while (*pp && *pp != entry) pp = &(*pp)->next;
        if (*pp) *pp = entry->next;
    }
    if (entry->eng) {
        db_engine_close(entry->eng);
    }
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    free(entry->path);
    free(entry);
}

static uint64_t utf8_codepoints(const char *s) {
    if (!s) return 0ULL;
    uint64_t count = 0ULL;
    for (const uint8_t *p = (const uint8_t *)s; *p; p++) {
        if ((*p & 0xC0u) != 0x80u) count++;
    }
    return count;
}

static void print_csv_field(const char *s) {
    if (!s) return;
    int32_t need_q = 0;
    for (const char *p = s; *p; p++) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') { need_q = 1; break; }
    }
    if (!need_q) {
        wasm_out_str(OUT_STDOUT, s);
        return;
    }
    wasm_out_ch(OUT_STDOUT, '"');
    for (const char *p = s; *p; p++) {
        if (*p == '"') wasm_out_ch(OUT_STDOUT, '"');
        wasm_out_ch(OUT_STDOUT, *p);
    }
    wasm_out_ch(OUT_STDOUT, '"');
}

typedef struct {
    int32_t   ncols;
    char    **col_names;
    char   ***rows;
    uint64_t  nrows;
    uint64_t  cap_rows;
} BoxBuf;

static void box_print_sep(const uint64_t *w, int32_t ncols,
                          const char *l, const char *m, const char *r) {
    wasm_out_str(OUT_STDOUT, l);
    for (int32_t c = 0; c < ncols; c++) {
        for (uint64_t k = 0ULL; k < w[c] + 2ULL; k++) wasm_out_str(OUT_STDOUT, "\xE2\x94\x80");
        wasm_out_str(OUT_STDOUT, (c + 1 < ncols) ? m : r);
    }
    wasm_out_ch(OUT_STDOUT, '\n');
}

static void box_print_cell(const char *s, uint64_t width) {
    const char *txt = s ? s : "";
    uint64_t cp = utf8_codepoints(txt);
    wasm_out_str(OUT_STDOUT, "\xE2\x94\x82 ");
    wasm_out_str(OUT_STDOUT, txt);
    for (uint64_t k = cp; k < width; k++) wasm_out_ch(OUT_STDOUT, ' ');
    wasm_out_ch(OUT_STDOUT, ' ');
}

static void box_render(const BoxBuf *bb) {
    if (bb->ncols <= 0) return;
    uint64_t *w = (uint64_t *)calloc((uint64_t)bb->ncols, sizeof(uint64_t));
    if (!w) return;
    for (int32_t c = 0; c < bb->ncols; c++) {
        w[c] = utf8_codepoints(bb->col_names[c]);
    }
    for (uint64_t r = 0ULL; r < bb->nrows; r++) {
        for (int32_t c = 0; c < bb->ncols; c++) {
            uint64_t len = utf8_codepoints(bb->rows[r][c]);
            if (len > w[c]) w[c] = len;
        }
    }
    box_print_sep(w, bb->ncols, "\xE2\x94\x8C", "\xE2\x94\xAC", "\xE2\x94\x90");
    for (int32_t c = 0; c < bb->ncols; c++) {
        box_print_cell(bb->col_names[c], w[c]);
    }
    wasm_out_str(OUT_STDOUT, "\xE2\x94\x82\n");
    box_print_sep(w, bb->ncols, "\xE2\x94\x9C", "\xE2\x94\xBC", "\xE2\x94\xA4");
    for (uint64_t r = 0ULL; r < bb->nrows; r++) {
        for (int32_t c = 0; c < bb->ncols; c++) {
            box_print_cell(bb->rows[r][c], w[c]);
        }
        wasm_out_str(OUT_STDOUT, "\xE2\x94\x82\n");
    }
    box_print_sep(w, bb->ncols, "\xE2\x94\x94", "\xE2\x94\xB4", "\xE2\x94\x98");
    free(w);
}

static void box_free(BoxBuf *bb) {
    for (int32_t c = 0; c < bb->ncols; c++) free(bb->col_names[c]);
    free(bb->col_names);
    for (uint64_t r = 0ULL; r < bb->nrows; r++) {
        for (int32_t c = 0; c < bb->ncols; c++) free(bb->rows[r][c]);
        free(bb->rows[r]);
    }
    free(bb->rows);
    memset(bb, 0, sizeof(*bb));
}

/* Format a cell string for box mode: when max_cp > 0, collapse newlines/tabs
 * to single spaces (so multi-line issue bodies never break box borders) and
 * truncate cleanly on a UTF-8 codepoint boundary with an ellipsis. */
static char *box_format_cell(const char *src, uint64_t max_cp) {
    if (!src) return wasm_strdup("");
    if (max_cp == 0ULL) return wasm_strdup(src);
    uint64_t slen = strlen(src);
    uint64_t cap = slen + 4ULL;
    char *out = (char *)malloc(cap);
    if (!out) return wasm_strdup("");
    uint64_t oi = 0ULL;
    uint64_t cp = 0ULL;
    uint64_t limit = max_cp > 1ULL ? max_cp - 1ULL : 1ULL;
    bool truncated = false;
    bool prev_ws = false;
    const uint8_t *p = (const uint8_t *)src;
    while (*p) {
        uint8_t b = *p;
        if (b == '\r' || b == '\n' || b == '\t') {
            if (!prev_ws) {
                if (cp >= limit) { truncated = true; break; }
                out[oi++] = ' ';
                cp++;
                prev_ws = true;
            }
            p++;
            continue;
        }
        if (b < 0x20u) {
            p++;
            continue;
        }
        prev_ws = (b == ' ');
        /* Decode full UTF-8 codepoint length (1..4 bytes) */
        uint64_t clen = 1ULL;
        if ((b & 0xE0u) == 0xC0u) clen = 2ULL;
        else if ((b & 0xF0u) == 0xE0u) clen = 3ULL;
        else if ((b & 0xF8u) == 0xF0u) clen = 4ULL;
        for (uint64_t k = 1ULL; k < clen; k++) {
            if (!p[k]) { clen = k; break; }
        }
        if (cp >= limit) {
            /* Check if this is the final codepoint that fits exactly in max_cp */
            const uint8_t *nxt = p + clen;
            while (*nxt && (*nxt < 0x20u && *nxt != '\r' && *nxt != '\n' && *nxt != '\t')) nxt++;
            if (*nxt == 0u && cp < max_cp) {
                for (uint64_t k = 0ULL; k < clen; k++) out[oi++] = (char)p[k];
                cp++;
                p += clen;
                break;
            }
            truncated = true;
            break;
        }
        for (uint64_t k = 0ULL; k < clen; k++) out[oi++] = (char)p[k];
        cp++;
        p += clen;
    }
    if (truncated) {
        /* UTF-8 horizontal ellipsis U+2026 */
        out[oi++] = (char)0xE2;
        out[oi++] = (char)0x80;
        out[oi++] = (char)0xA6;
    }
    out[oi] = '\0';
    return out;
}

static int32_t run_sql_script(const char *sql) {
    if (!g_active->conn) {
        wasm_out_str(OUT_STDERR, "Error: no database open\n");
        return DB_ERROR;
    }
    g_active->last_truncated = 0;
    const char *p = sql;
    int32_t last_rc = DB_OK;
    while (p && *p) {
        db_stmt *stmt = NULL;
        const char *tail = NULL;
        int32_t rc = db_prepare(g_active->conn, p, -1, &stmt, &tail);
        if (rc != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: %s\n", db_errmsg(g_active->conn));
            return rc;
        }
        if (!stmt) break;

        BoxBuf bb;
        memset(&bb, 0, sizeof(bb));
        bool printed_header = false;
        uint64_t stmt_rows = 0ULL;

        while ((rc = db_step_blocking(stmt)) == DB_ROW) {
            if (g_active->max_rows > 0ULL && stmt_rows >= g_active->max_rows) {
                g_active->last_truncated = 1;
                rc = DB_DONE;
                break;
            }
            stmt_rows++;
            int32_t ncols = db_column_count(stmt);
            if (g_active->mode == MODE_BOX) {
                if (bb.ncols == 0) {
                    bb.ncols = ncols;
                    bb.col_names = (char **)calloc((uint64_t)(ncols > 0 ? ncols : 1), sizeof(char *));
                    for (int32_t c = 0; c < ncols; c++) {
                        const char *cn = db_column_name(stmt, c);
                        bb.col_names[c] = wasm_strdup(cn ? cn : "");
                    }
                }
                if (bb.nrows >= bb.cap_rows) {
                    bb.cap_rows = bb.cap_rows ? bb.cap_rows * 2ULL : 16ULL;
                    bb.rows = (char ***)realloc(bb.rows, bb.cap_rows * sizeof(char **));
                }
                char **row = (char **)calloc((uint64_t)(ncols > 0 ? ncols : 1), sizeof(char *));
                for (int32_t c = 0; c < ncols; c++) {
                    if (db_column_type(stmt, c) == SQLITE_NULL) {
                        row[c] = wasm_strdup("");
                    } else {
                        const char *txt = db_column_text(stmt, c);
                        row[c] = box_format_cell(txt ? txt : "", g_active->max_col_width);
                    }
                }
                bb.rows[bb.nrows++] = row;
                continue;
            }

            if (g_active->headers && !printed_header) {
                for (int32_t c = 0; c < ncols; c++) {
                    if (c > 0) wasm_out_ch(OUT_STDOUT, g_active->mode == MODE_CSV ? ',' : '|');
                    const char *cn = db_column_name(stmt, c);
                    if (g_active->mode == MODE_CSV) print_csv_field(cn ? cn : "");
                    else wasm_out_str(OUT_STDOUT, cn ? cn : "");
                }
                wasm_out_ch(OUT_STDOUT, '\n');
                printed_header = true;
            }

            for (int32_t c = 0; c < ncols; c++) {
                if (c > 0) wasm_out_ch(OUT_STDOUT, g_active->mode == MODE_CSV ? ',' : '|');
                if (db_column_type(stmt, c) == SQLITE_NULL) continue;
                const char *txt = db_column_text(stmt, c);
                if (g_active->mode == MODE_CSV) print_csv_field(txt ? txt : "");
                else wasm_out_str(OUT_STDOUT, txt ? txt : "");
            }
            wasm_out_ch(OUT_STDOUT, '\n');
        }

        if (g_active->mode == MODE_BOX && bb.ncols > 0) {
            box_render(&bb);
        }
        box_free(&bb);

        db_finalize(stmt);
        if (rc != DB_DONE) {
            wasm_printf(OUT_STDERR, "Error: %s\n", db_errmsg(g_active->conn));
            return rc;
        }
        if (!tail || tail == p) break;
        p = tail;
    }
    return last_rc;
}

static void cli_close_session(WasmCli *cli) {
    if (!cli) return;
    if (cli->conn) {
        db_conn_close(cli->conn);
        cli->conn = NULL;
    }
    if (cli->eng_entry) {
        engine_release(cli->eng_entry);
        cli->eng_entry = NULL;
    }
    cli->eng = NULL;
    free(cli->db_path);
    cli->db_path = NULL;
    cli->sql_len = 0ULL;
    if (cli->sql_buf) cli->sql_buf[0] = '\0';
}

__attribute__((export_name("wasm_cli_session_create")))
int32_t wasm_cli_session_create(void) {
    WasmCli *s = (WasmCli *)calloc(1ULL, sizeof(WasmCli));
    if (!s) return -1;
    s->id = g_next_sid++;
    s->mode = MODE_LIST;
    s->headers = false;
    s->next = g_sessions;
    g_sessions = s;
    return s->id;
}

__attribute__((export_name("wasm_cli_session_select")))
int32_t wasm_cli_session_select(int32_t sid) {
    if (sid == 0) {
        g_active = &g_default_cli;
        return 0;
    }
    for (WasmCli *it = g_sessions; it; it = it->next) {
        if (it->id == sid) {
            g_active = it;
            return 0;
        }
    }
    return -1;
}

__attribute__((export_name("wasm_cli_session_destroy")))
void wasm_cli_session_destroy(int32_t sid) {
    if (sid <= 0) return;
    WasmCli **pp = &g_sessions;
    while (*pp && (*pp)->id != sid) pp = &(*pp)->next;
    WasmCli *target = *pp;
    if (!target) return;
    *pp = target->next;
    if (g_active == target) g_active = &g_default_cli;
    cli_close_session(target);
    free(target->sql_buf);
    free(target);
}

__attribute__((export_name("wasm_cli_open")))
int32_t wasm_cli_open(const char *db_path) {
    cli_close_session(g_active);
    const char *path = (db_path && db_path[0]) ? db_path : ":memory:";
    EngineEntry *entry = NULL;
    int32_t rc = engine_acquire(path, &entry);
    if (rc != DB_OK || !entry) {
        return rc ? rc : DB_ERROR;
    }
    db_conn *conn = NULL;
    rc = db_conn_open(entry->eng, NULL, &conn);
    if (rc != DB_OK || !conn) {
        wasm_printf(OUT_STDERR, "Error: unable to open connection (code %d)\n", rc);
        engine_release(entry);
        return rc ? rc : DB_ERROR;
    }
    g_active->eng_entry = entry;
    g_active->eng = entry->eng;
    g_active->conn = conn;
    g_active->db_path = wasm_strdup(path);
    return DB_OK;
}

__attribute__((export_name("wasm_cli_close")))
void wasm_cli_close(void) {
    cli_close_session(g_active);
}

static int32_t cli_branch_list_cb(void *ud, const db_branch_info *info) {
    (void)ud;
    if (info->parent && info->parent[0]) {
        wasm_printf(OUT_STDOUT, "%s\t(from %s%s @ txid=%llu)\n",
                    info->name ? info->name : "",
                    info->parent_is_snapshot ? "@" : "",
                    info->parent,
                    (unsigned long long)info->fork_txid);
    } else {
        wasm_printf(OUT_STDOUT, "%s\n", info->name ? info->name : "");
    }
    return 0;
}

static int32_t cli_snapshot_list_cb(void *ud, const db_snapshot_info *info) {
    (void)ud;
    wasm_printf(OUT_STDOUT, "%s\t(branch=%s txid=%llu)\n",
                info->name ? info->name : "",
                info->source_branch ? info->source_branch : "",
                (unsigned long long)info->txid);
    return 0;
}

static const char *cli_diff_kind_name(int32_t kind) {
    switch (kind) {
        case DB_DIFF_TABLE_ADD:    return "TABLE_ADD";
        case DB_DIFF_TABLE_DROP:   return "TABLE_DROP";
        case DB_DIFF_TABLE_SCHEMA: return "TABLE_SCHEMA";
        case DB_DIFF_INDEX_ADD:    return "INDEX_ADD";
        case DB_DIFF_INDEX_DROP:   return "INDEX_DROP";
        case DB_DIFF_ROW_INSERT:   return "ROW_INSERT";
        case DB_DIFF_ROW_DELETE:   return "ROW_DELETE";
        case DB_DIFF_ROW_UPDATE:   return "ROW_UPDATE";
        default:                   return "UNKNOWN";
    }
}

static int32_t cli_diff_cb(void *ud, const db_diff_entry *e) {
    (void)ud;
    if (e->kind == DB_DIFF_ROW_INSERT ||
        e->kind == DB_DIFF_ROW_DELETE ||
        e->kind == DB_DIFF_ROW_UPDATE) {
        wasm_printf(OUT_STDOUT, "%s\t%s\trowid=%lld\told=%lluB\tnew=%lluB\n",
                    cli_diff_kind_name(e->kind), e->name ? e->name : "",
                    (long long)e->rowid,
                    (unsigned long long)e->old_len,
                    (unsigned long long)e->new_len);
    } else {
        wasm_printf(OUT_STDOUT, "%s\t%s\n",
                    cli_diff_kind_name(e->kind), e->name ? e->name : "");
    }
    return 0;
}

static void cli_parse_ref_spec(const char *spec, int32_t *out_kind, const char **out_name) {
    if (!spec || !spec[0]) {
        *out_kind = DB_REF_BRANCH;
        *out_name = NULL;
    } else if (spec[0] == '@') {
        *out_kind = DB_REF_SNAPSHOT;
        *out_name = spec + 1;
    } else {
        *out_kind = DB_REF_BRANCH;
        *out_name = spec;
    }
}

static int32_t handle_dot_command(char *line) {
    uint64_t n = strlen(line);
    while (n > 0ULL && isspace((unsigned char)line[n - 1ULL])) line[--n] = '\0';

    char *cmd = line;
    char *arg = NULL;
    char *sp = line;
    while (*sp && !isspace((unsigned char)*sp)) sp++;
    if (*sp) {
        *sp++ = '\0';
        while (*sp && isspace((unsigned char)*sp)) sp++;
        if (*sp) arg = sp;
    }

    if (strcasecmp(cmd, ".quit") == 0 || strcasecmp(cmd, ".exit") == 0) {
        return 2;
    }
    if (strcasecmp(cmd, ".help") == 0) {
        wasm_out_str(OUT_STDOUT,
            ".tables            List names of tables\n"
            ".schema [TABLE]    Show CREATE statements\n"
            ".headers on|off    Turn display of column headers on or off\n"
            ".mode list|csv|box Set output mode (default: list)\n"
            ".stats             Show MVCC commits, conflicts, fsyncs, checkpoints & epoch stats\n"
            ".checkpoint        Compact and truncate the CoW store to live snapshot state\n"
            ".sync              Pull latest remote head from R2/S3 object storage\n"
            ".branches          List object-storage branches\n"
            ".branch create <name> [from|@snap] | delete <name> | reset <tgt> <src|@snap> | promote <src> [tgt] [--force]\n"
            ".snapshots         List object-storage immutable snapshots\n"
            ".snapshot create <name> [branch] | delete <name>\n"
            ".diff <ref_a> <ref_b>  Structural diff (prefix snapshots with @)\n"
            ".gc [compact]      Compact/retire unreachable object segments (compact=0|1)\n"
            ".sweep [grace_ms]  Sweep unreachable retired segments & heads\n"
            ".open [PATH]       Close current DB and open PATH (default: :memory:)\n"
            ".quit / .exit      Close session\n"
            ".help              Show this help\n");
        return 0;
    }
    if (strcasecmp(cmd, ".headers") == 0) {
        if (arg && (strcasecmp(arg, "on") == 0 || strcmp(arg, "1") == 0)) g_active->headers = true;
        else if (arg && (strcasecmp(arg, "off") == 0 || strcmp(arg, "0") == 0)) g_active->headers = false;
        else wasm_out_str(OUT_STDERR, "Usage: .headers on|off\n");
        return 0;
    }
    if (strcasecmp(cmd, ".mode") == 0) {
        if (arg && strcasecmp(arg, "list") == 0) g_active->mode = MODE_LIST;
        else if (arg && strcasecmp(arg, "csv") == 0) g_active->mode = MODE_CSV;
        else if (arg && strcasecmp(arg, "box") == 0) g_active->mode = MODE_BOX;
        else wasm_out_str(OUT_STDERR, "Usage: .mode list|csv|box\n");
        return 0;
    }
    if (strcasecmp(cmd, ".open") == 0) {
        const char *target = (arg && arg[0]) ? arg : ":memory:";
        int32_t rc = wasm_cli_open(target);
        if (rc == DB_OK) {
            wasm_printf(OUT_STDOUT, "opened %s\n", g_active->db_path ? g_active->db_path : target);
        }
        return 0;
    }
    if (!g_active->eng || !g_active->conn) {
        wasm_out_str(OUT_STDERR, "Error: no database open\n");
        return 0;
    }
    if (strcasecmp(cmd, ".stats") == 0) {
        db_stats ds;
        memset(&ds, 0, sizeof(ds));
        db_engine_stats(g_active->eng, &ds);
        wasm_printf(OUT_STDOUT,
            "commits=%llu group_commits=%llu conflicts=%llu commit_seq=%llu active_snapshots=%llu "
            "fsyncs=%llu checkpoints=%llu wal_bytes=%llu epoch_retired=%llu epoch_reclaimed=%llu\n",
            (unsigned long long)ds.commits,
            (unsigned long long)ds.group_commits,
            (unsigned long long)ds.conflicts,
            (unsigned long long)ds.commit_seq,
            (unsigned long long)ds.active_snapshots,
            (unsigned long long)ds.fsyncs,
            (unsigned long long)ds.checkpoints,
            (unsigned long long)ds.wal_bytes,
            (unsigned long long)ds.epoch_retired,
            (unsigned long long)ds.epoch_reclaimed);
        return 0;
    }
    if (strcasecmp(cmd, ".sync") == 0) {
        int32_t updated = 0;
        int32_t src = db_engine_sync_remote(g_active->eng, &updated);
        if (src != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: sync failed (code %d)\n", src);
        } else {
            db_stats ds;
            memset(&ds, 0, sizeof(ds));
            db_engine_stats(g_active->eng, &ds);
            wasm_printf(OUT_STDOUT, "sync ok: updated=%d commit_seq=%llu\n",
                        updated, (unsigned long long)ds.commit_seq);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".checkpoint") == 0) {
        uint64_t frames = 0ULL;
        int32_t crc = db_engine_checkpoint(g_active->eng, &frames);
        if (crc != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: checkpoint failed (code %d)\n", crc);
        } else {
            db_stats ds;
            memset(&ds, 0, sizeof(ds));
            db_engine_stats(g_active->eng, &ds);
            wasm_printf(OUT_STDOUT, "checkpoint ok: frames=%llu wal_bytes=%llu checkpoints=%llu\n",
                        (unsigned long long)frames,
                        (unsigned long long)ds.wal_bytes,
                        (unsigned long long)ds.checkpoints);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".tables") == 0) {
        db_stmt *stmt = NULL;
        if (db_prepare(g_active->conn,
                       "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
                       -1, &stmt, NULL) == DB_OK && stmt) {
            int32_t first = 1;
            while (db_step_blocking(stmt) == DB_ROW) {
                const char *nm = db_column_text(stmt, 0);
                if (nm) {
                    if (!first) wasm_out_str(OUT_STDOUT, "  ");
                    wasm_out_str(OUT_STDOUT, nm);
                    first = 0;
                }
            }
            if (!first) wasm_out_ch(OUT_STDOUT, '\n');
            db_finalize(stmt);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".schema") == 0) {
        db_stmt *stmt = NULL;
        const char *q = arg
            ? "SELECT sql FROM sqlite_master WHERE tbl_name=? ORDER BY type DESC, name"
            : "SELECT sql FROM sqlite_master ORDER BY type DESC, name";
        if (db_prepare(g_active->conn, q, -1, &stmt, NULL) == DB_OK && stmt) {
            if (arg) db_bind_text(stmt, 1, arg, -1);
            while (db_step_blocking(stmt) == DB_ROW) {
                const char *s = db_column_text(stmt, 0);
                if (s) wasm_printf(OUT_STDOUT, "%s;\n", s);
            }
            db_finalize(stmt);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".branches") == 0) {
        int32_t brc = db_engine_branch_list(g_active->eng, cli_branch_list_cb, NULL);
        if (brc != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: branch list failed (code %d)\n", brc);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".branch") == 0) {
        if (!arg) {
            wasm_out_str(OUT_STDERR, "Usage: .branch create|delete|reset|promote ...\n");
            return 0;
        }
        char *toks[5] = { NULL, NULL, NULL, NULL, NULL };
        int32_t ntok = 0;
        char *p = arg;
        while (*p && ntok < 5) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            toks[ntok++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (*p) *p++ = '\0';
        }
        if (ntok >= 2 && strcasecmp(toks[0], "create") == 0) {
            int32_t sk = DB_REF_BRANCH;
            const char *sn = NULL;
            if (ntok >= 3) cli_parse_ref_spec(toks[2], &sk, &sn);
            int32_t brc = db_engine_branch_create(g_active->eng, toks[1], sk, sn);
            if (brc != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: branch create failed (code %d)\n", brc);
            } else {
                wasm_printf(OUT_STDOUT, "created branch %s\n", toks[1]);
            }
        } else if (ntok >= 2 && strcasecmp(toks[0], "delete") == 0) {
            int32_t brc = db_engine_branch_delete(g_active->eng, toks[1]);
            if (brc != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: branch delete failed (code %d)\n", brc);
            } else {
                wasm_printf(OUT_STDOUT, "deleted branch %s\n", toks[1]);
            }
        } else if (ntok >= 3 && strcasecmp(toks[0], "reset") == 0) {
            int32_t sk = DB_REF_BRANCH;
            const char *sn = NULL;
            cli_parse_ref_spec(toks[2], &sk, &sn);
            int32_t brc = db_engine_branch_reset(g_active->eng, toks[1], sk, sn);
            if (brc != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: branch reset failed (code %d)\n", brc);
            } else {
                wasm_printf(OUT_STDOUT, "reset branch %s\n", toks[1]);
            }
        } else if (ntok >= 2 && strcasecmp(toks[0], "promote") == 0) {
            const char *tgt = "main";
            int32_t flags = DB_PROMOTE_FAST_FORWARD;
            for (int32_t i = 2; i < ntok; i++) {
                if (strcmp(toks[i], "--force") == 0 || strcmp(toks[i], "-f") == 0) {
                    flags = DB_PROMOTE_FORCE;
                } else {
                    tgt = toks[i];
                }
            }
            int32_t brc = db_engine_branch_promote(g_active->eng, toks[1], tgt, flags);
            if (brc != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: branch promote failed (code %d)\n", brc);
            } else {
                wasm_printf(OUT_STDOUT, "promoted %s -> %s\n", toks[1], tgt);
            }
        } else {
            wasm_out_str(OUT_STDERR,
                "Usage: .branch create <name> [from|@snap] | delete <name> | "
                "reset <tgt> <src|@snap> | promote <src> [tgt] [--force]\n");
        }
        return 0;
    }
    if (strcasecmp(cmd, ".snapshots") == 0) {
        int32_t src = db_engine_snapshot_list(g_active->eng, cli_snapshot_list_cb, NULL);
        if (src != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: snapshot list failed (code %d)\n", src);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".snapshot") == 0) {
        if (!arg) {
            wasm_out_str(OUT_STDERR, "Usage: .snapshot create <name> [branch] | delete <name>\n");
            return 0;
        }
        char *toks[4] = { NULL, NULL, NULL, NULL };
        int32_t ntok = 0;
        char *p = arg;
        while (*p && ntok < 4) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            toks[ntok++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (*p) *p++ = '\0';
        }
        if (ntok >= 2 && strcasecmp(toks[0], "create") == 0) {
            const char *sb = (ntok >= 3) ? toks[2] : NULL;
            int32_t src = db_engine_snapshot_create(g_active->eng, toks[1], sb);
            if (src != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: snapshot create failed (code %d)\n", src);
            } else {
                wasm_printf(OUT_STDOUT, "created snapshot %s\n", toks[1]);
            }
        } else if (ntok >= 2 && strcasecmp(toks[0], "delete") == 0) {
            int32_t src = db_engine_snapshot_delete(g_active->eng, toks[1]);
            if (src != DB_OK) {
                wasm_printf(OUT_STDERR, "Error: snapshot delete failed (code %d)\n", src);
            } else {
                wasm_printf(OUT_STDOUT, "deleted snapshot %s\n", toks[1]);
            }
        } else {
            wasm_out_str(OUT_STDERR, "Usage: .snapshot create <name> [branch] | delete <name>\n");
        }
        return 0;
    }
    if (strcasecmp(cmd, ".diff") == 0) {
        char *toks[3] = { NULL, NULL, NULL };
        int32_t ntok = 0;
        char *p = arg;
        while (p && *p && ntok < 3) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            toks[ntok++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (*p) *p++ = '\0';
        }
        if (ntok < 2) {
            wasm_out_str(OUT_STDERR, "Usage: .diff <ref_a|@snap_a> <ref_b|@snap_b>\n");
            return 0;
        }
        int32_t ak = DB_REF_BRANCH, bk = DB_REF_BRANCH;
        const char *an = NULL, *bn = NULL;
        cli_parse_ref_spec(toks[0], &ak, &an);
        cli_parse_ref_spec(toks[1], &bk, &bn);
        db_diff_stats ds;
        memset(&ds, 0, sizeof(ds));
        int32_t drc = db_engine_diff(g_active->eng, ak, an, bk, bn, DB_DIFF_DEFAULT,
                                     cli_diff_cb, NULL, &ds);
        if (drc != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: diff failed (code %d)\n", drc);
        } else {
            wasm_printf(OUT_STDOUT, "diff ok: entries=%llu subtrees_pruned=%llu pages_loaded=%llu\n",
                        (unsigned long long)ds.entry_count,
                        (unsigned long long)ds.subtrees_pruned,
                        (unsigned long long)ds.pages_loaded);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".gc") == 0) {
        int32_t compact = 0;
        if (arg && arg[0]) {
            if (strcasecmp(arg, "compact") == 0 ||
                strcasecmp(arg, "on") == 0 ||
                strcasecmp(arg, "true") == 0) {
                compact = 1;
            } else {
                compact = (atoi(arg) != 0) ? 1 : 0;
            }
        }
        int64_t deleted = db_engine_gc_objects(g_active->eng, compact, 0ULL);
        if (deleted < 0) {
            wasm_printf(OUT_STDERR, "Error: gc failed (code %lld)\n", (long long)deleted);
        } else {
            wasm_printf(OUT_STDOUT, "gc ok: deleted=%lld compact=%d\n",
                        (long long)deleted, compact);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".sweep") == 0) {
        int64_t grace = -1LL;
        if (arg && arg[0]) grace = strtoll(arg, NULL, 10);
        db_sweep_stats ss;
        memset(&ss, 0, sizeof(ss));
        int32_t wrc = db_engine_sweep_objects(g_active->eng, grace, &ss);
        if (wrc != DB_OK) {
            wasm_printf(OUT_STDERR, "Error: sweep failed (code %d)\n", wrc);
        } else {
            wasm_printf(OUT_STDOUT,
                        "sweep ok: branches=%llu snapshots=%llu live_segs=%llu "
                        "segs_deleted=%llu heads_deleted=%llu kept_grace=%llu\n",
                        (unsigned long long)ss.branches_scanned,
                        (unsigned long long)ss.snapshots_scanned,
                        (unsigned long long)ss.live_segs,
                        (unsigned long long)ss.segs_deleted,
                        (unsigned long long)ss.heads_deleted,
                        (unsigned long long)ss.segs_kept_grace);
        }
        return 0;
    }
    wasm_printf(OUT_STDERR, "Error: unknown command \"%s\". Enter \".help\" for help\n", cmd);
    return 0;
}

static int32_t sql_buffer_complete(const char *buf) {
    int32_t in_sq = 0, in_dq = 0, in_line_comment = 0, in_block_comment = 0;
    int32_t last_nonws_is_semi = 0;
    for (uint64_t i = 0ULL; buf[i]; i++) {
        char c = buf[i];
        char n = buf[i + 1ULL];
        if (in_line_comment) {
            if (c == '\n') in_line_comment = 0;
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && n == '/') { in_block_comment = 0; i++; }
            continue;
        }
        if (in_sq) {
            if (c == '\'' && n == '\'') { i++; continue; }
            if (c == '\'') in_sq = 0;
            continue;
        }
        if (in_dq) {
            if (c == '"' && n == '"') { i++; continue; }
            if (c == '"') in_dq = 0;
            continue;
        }
        if (c == '-' && n == '-') { in_line_comment = 1; i++; continue; }
        if (c == '/' && n == '*') { in_block_comment = 1; i++; continue; }
        if (c == '\'') { in_sq = 1; last_nonws_is_semi = 0; continue; }
        if (c == '"') { in_dq = 1; last_nonws_is_semi = 0; continue; }
        if (!isspace((unsigned char)c)) last_nonws_is_semi = (c == ';');
    }
    return (!in_sq && !in_dq && !in_block_comment && last_nonws_is_semi);
}

/* Interactive line evaluation:
 *   returns 0: ready for main prompt (`sqlite-mvcc> `)
 *   returns 1: waiting for continuation (`        ...> `)
 *   returns 2: user entered `.quit` / `.exit`
 */
__attribute__((export_name("wasm_cli_eval_line")))
int32_t wasm_cli_eval_line(const char *line) {
    if (!line) return g_active->sql_len > 0ULL ? 1 : 0;

    if (g_active->sql_len == 0ULL) {
        const char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') return 0;
        if (*p == '.') {
            char *dup = wasm_strdup(p);
            if (!dup) return 0;
            int32_t rc = handle_dot_command(dup);
            free(dup);
            return rc;
        }
    }

    uint64_t nread = strlen(line);
    bool need_nl = (nread == 0ULL || line[nread - 1ULL] != '\n');
    uint64_t add_len = nread + (need_nl ? 1ULL : 0ULL);
    if (g_active->sql_len + add_len + 2ULL > g_active->sql_cap) {
        uint64_t ncap = g_active->sql_cap ? g_active->sql_cap * 2ULL : 1024ULL;
        while (ncap < g_active->sql_len + add_len + 2ULL) ncap *= 2ULL;
        char *nbuf = (char *)realloc(g_active->sql_buf, ncap);
        if (!nbuf) {
            wasm_out_str(OUT_STDERR, "Error: out of memory\n");
            g_active->sql_len = 0ULL;
            return 0;
        }
        g_active->sql_buf = nbuf;
        g_active->sql_cap = ncap;
    }
    memcpy(g_active->sql_buf + g_active->sql_len, line, nread);
    g_active->sql_len += nread;
    if (need_nl) g_active->sql_buf[g_active->sql_len++] = '\n';
    g_active->sql_buf[g_active->sql_len] = '\0';

    if (sql_buffer_complete(g_active->sql_buf)) {
        run_sql_script(g_active->sql_buf);
        g_active->sql_len = 0ULL;
        g_active->sql_buf[0] = '\0';
        return 0;
    }
    return 1;
}

/* One-shot execution of a dot-command or complete SQL script. */
__attribute__((export_name("wasm_cli_exec")))
int32_t wasm_cli_exec(const char *input) {
    if (!input) return DB_OK;
    const char *p = input;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p == '\0') return DB_OK;
    if (*p == '.') {
        char *dup = wasm_strdup(p);
        if (!dup) return DB_ERROR;
        handle_dot_command(dup);
        free(dup);
        return DB_OK;
    }
    return run_sql_script(input);
}

__attribute__((export_name("wasm_cli_reset_buffer")))
void wasm_cli_reset_buffer(void) {
    g_active->sql_len = 0ULL;
    if (g_active->sql_buf) g_active->sql_buf[0] = '\0';
}

__attribute__((export_name("wasm_cli_in_continuation")))
int32_t wasm_cli_in_continuation(void) {
    return g_active->sql_len > 0ULL ? 1 : 0;
}

__attribute__((export_name("wasm_cli_version")))
const char *wasm_cli_version(void) {
    return sqlite3_libversion();
}

__attribute__((export_name("wasm_cli_db_path")))
const char *wasm_cli_db_path(void) {
    return g_active->db_path ? g_active->db_path : "";
}

__attribute__((export_name("wasm_cli_set_max_rows")))
void wasm_cli_set_max_rows(uint32_t max_rows) {
    g_active->max_rows = (uint64_t)max_rows;
}

__attribute__((export_name("wasm_cli_set_max_col_width")))
void wasm_cli_set_max_col_width(uint32_t max_width) {
    g_active->max_col_width = (uint64_t)max_width;
}

__attribute__((export_name("wasm_cli_last_truncated")))
int32_t wasm_cli_last_truncated(void) {
    return g_active->last_truncated;
}

__attribute__((export_name("wasm_cli_get_stats")))
int32_t wasm_cli_get_stats(uint64_t *out11) {
    if (!g_active->eng || !out11) return DB_ERROR;
    db_stats ds;
    memset(&ds, 0, sizeof(ds));
    int32_t rc = db_engine_stats(g_active->eng, &ds);
    if (rc != DB_OK) return rc;
    out11[0]  = ds.commits;
    out11[1]  = ds.group_commits;
    out11[2]  = ds.conflicts;
    out11[3]  = ds.commit_seq;
    out11[4]  = ds.active_snapshots;
    out11[5]  = ds.fsyncs;
    out11[6]  = ds.checkpoints;
    out11[7]  = ds.wal_bytes;
    out11[8]  = ds.epoch_retired;
    out11[9]  = ds.epoch_reclaimed;
    out11[10] = ds.max_snapshot_lag;
    return DB_OK;
}
