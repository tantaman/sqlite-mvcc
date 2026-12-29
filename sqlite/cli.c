/*
 * sqlite/cli.c — SQLite-compatible interactive & batch CLI for Lang-maker MVCC SQLite.
 *
 * Usage:
 *   sqlite-mvcc [dbfile] [sql]
 *
 * Dot commands:
 *   .tables           List names of tables
 *   .schema [TABLE]   Show CREATE statements
 *   .headers on|off   Turn display of column headers on or off
 *   .mode list|csv|box Set output mode (default: list with '|' separator)
 *   .stats            Show MVCC commits, group commits, SSI conflicts, fsyncs, checkpoints, WAL & epoch stats
 *   .checkpoint       Compact and truncate the WAL to live snapshot state
 *   .sync             Pull latest remote meta/head on object-storage databases
 *   .quit / .exit     Exit this program
 *   .help             Show help message
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>

#include "../include/mvcc_sqlite.h"

typedef enum {
    MODE_LIST = 0,
    MODE_CSV,
    MODE_BOX
} OutMode;

typedef struct {
    OutMode mode;
    bool headers;
} CliState;

static void print_csv_field(const char *s) {
    if (!s) return;
    int need_q = 0;
    for (const char *p = s; *p; p++) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') { need_q = 1; break; }
    }
    if (!need_q) {
        fputs(s, stdout);
        return;
    }
    putchar('"');
    for (const char *p = s; *p; p++) {
        if (*p == '"') putchar('"');
        putchar(*p);
    }
    putchar('"');
}

typedef struct {
    int ncols;
    char **col_names;
    char ***rows;
    size_t nrows;
    size_t cap_rows;
} BoxBuf;

static void box_print_sep(const size_t *w, int ncols, const char *l, const char *m, const char *r) {
    fputs(l, stdout);
    for (int c = 0; c < ncols; c++) {
        for (size_t k = 0; k < w[c] + 2; k++) fputs("─", stdout);
        fputs((c + 1 < ncols) ? m : r, stdout);
    }
    putchar('\n');
}

static void box_render(const BoxBuf *bb) {
    if (bb->ncols <= 0) return;
    size_t *w = (size_t *)calloc((size_t)bb->ncols, sizeof(size_t));
    for (int c = 0; c < bb->ncols; c++) {
        w[c] = bb->col_names[c] ? strlen(bb->col_names[c]) : 0;
    }
    for (size_t r = 0; r < bb->nrows; r++) {
        for (int c = 0; c < bb->ncols; c++) {
            size_t len = bb->rows[r][c] ? strlen(bb->rows[r][c]) : 0;
            if (len > w[c]) w[c] = len;
        }
    }
    box_print_sep(w, bb->ncols, "┌", "┬", "┐");
    for (int c = 0; c < bb->ncols; c++) {
        printf("│ %-*s ", (int)w[c], bb->col_names[c] ? bb->col_names[c] : "");
    }
    fputs("│\n", stdout);
    box_print_sep(w, bb->ncols, "├", "┼", "┤");
    for (size_t r = 0; r < bb->nrows; r++) {
        for (int c = 0; c < bb->ncols; c++) {
            printf("│ %-*s ", (int)w[c], bb->rows[r][c] ? bb->rows[r][c] : "");
        }
        fputs("│\n", stdout);
    }
    box_print_sep(w, bb->ncols, "└", "┴", "┘");
    free(w);
}

static void box_free(BoxBuf *bb) {
    for (int c = 0; c < bb->ncols; c++) free(bb->col_names[c]);
    free(bb->col_names);
    for (size_t r = 0; r < bb->nrows; r++) {
        for (int c = 0; c < bb->ncols; c++) free(bb->rows[r][c]);
        free(bb->rows[r]);
    }
    free(bb->rows);
    memset(bb, 0, sizeof(*bb));
}

static int run_sql_script(db_conn *conn, const char *sql, const CliState *st) {
    const char *p = sql;
    int last_rc = DB_OK;
    while (p && *p) {
        db_stmt *stmt = NULL;
        const char *tail = NULL;
        int rc = db_prepare(conn, p, -1, &stmt, &tail);
        if (rc != DB_OK) {
            fprintf(stderr, "Error: %s\n", db_errmsg(conn));
            return rc;
        }
        if (!stmt) break;

        BoxBuf bb;
        memset(&bb, 0, sizeof(bb));
        bool printed_header = false;

        while ((rc = db_step_blocking(stmt)) == DB_ROW) {
            int ncols = db_column_count(stmt);
            if (st->mode == MODE_BOX) {
                if (bb.ncols == 0) {
                    bb.ncols = ncols;
                    bb.col_names = (char **)calloc((size_t)(ncols > 0 ? ncols : 1), sizeof(char *));
                    for (int c = 0; c < ncols; c++) {
                        const char *cn = db_column_name(stmt, c);
                        bb.col_names[c] = strdup(cn ? cn : "");
                    }
                }
                if (bb.nrows >= bb.cap_rows) {
                    bb.cap_rows = bb.cap_rows ? bb.cap_rows * 2 : 16;
                    bb.rows = (char ***)realloc(bb.rows, bb.cap_rows * sizeof(char **));
                }
                char **row = (char **)calloc((size_t)(ncols > 0 ? ncols : 1), sizeof(char *));
                for (int c = 0; c < ncols; c++) {
                    if (db_column_type(stmt, c) == SQLITE_NULL) row[c] = strdup("");
                    else {
                        const char *txt = db_column_text(stmt, c);
                        row[c] = strdup(txt ? txt : "");
                    }
                }
                bb.rows[bb.nrows++] = row;
                continue;
            }

            if (st->headers && !printed_header) {
                for (int c = 0; c < ncols; c++) {
                    if (c > 0) putchar(st->mode == MODE_CSV ? ',' : '|');
                    const char *cn = db_column_name(stmt, c);
                    if (st->mode == MODE_CSV) print_csv_field(cn ? cn : "");
                    else fputs(cn ? cn : "", stdout);
                }
                putchar('\n');
                printed_header = true;
            }

            for (int c = 0; c < ncols; c++) {
                if (c > 0) putchar(st->mode == MODE_CSV ? ',' : '|');
                if (db_column_type(stmt, c) == SQLITE_NULL) continue;
                const char *txt = db_column_text(stmt, c);
                if (st->mode == MODE_CSV) print_csv_field(txt ? txt : "");
                else fputs(txt ? txt : "", stdout);
            }
            putchar('\n');
        }

        if (st->mode == MODE_BOX && bb.ncols > 0) {
            box_render(&bb);
        }
        box_free(&bb);

        db_finalize(stmt);
        if (rc != DB_DONE) {
            fprintf(stderr, "Error: %s\n", db_errmsg(conn));
            return rc;
        }
        if (!tail || tail == p) break;
        p = tail;
    }
    return last_rc;
}

static int cli_branch_list_cb(void *ud, const db_branch_info *info) {
    (void)ud;
    if (info->parent && info->parent[0]) {
        printf("%s\t(from %s%s @ txid=%llu)\n",
               info->name,
               info->parent_is_snapshot ? "@" : "",
               info->parent,
               (unsigned long long)info->fork_txid);
    } else {
        printf("%s\n", info->name);
    }
    return 0;
}

static int cli_snapshot_list_cb(void *ud, const db_snapshot_info *info) {
    (void)ud;
    printf("%s\t(branch=%s txid=%llu)\n",
           info->name, info->source_branch ? info->source_branch : "",
           (unsigned long long)info->txid);
    return 0;
}

static const char *cli_diff_kind_name(int kind) {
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

static int cli_diff_cb(void *ud, const db_diff_entry *e) {
    (void)ud;
    if (e->kind == DB_DIFF_ROW_INSERT || e->kind == DB_DIFF_ROW_DELETE || e->kind == DB_DIFF_ROW_UPDATE) {
        printf("%s\t%s\trowid=%lld\told=%zuB\tnew=%zuB\n",
               cli_diff_kind_name(e->kind), e->name ? e->name : "",
               (long long)e->rowid, e->old_len, e->new_len);
    } else {
        printf("%s\t%s\n", cli_diff_kind_name(e->kind), e->name ? e->name : "");
    }
    return 0;
}

static void cli_parse_ref_spec(const char *spec, int *out_kind, const char **out_name) {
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

static int handle_dot_command(db_engine *eng, db_conn *conn, char *line, CliState *st) {
    /* Strip trailing newline/whitespace */
    size_t n = strlen(line);
    while (n > 0 && isspace((unsigned char)line[n - 1])) line[--n] = '\0';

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
        return 1; /* signal exit */
    }
    if (strcasecmp(cmd, ".help") == 0) {
        printf(".tables            List names of tables\n"
               ".schema [TABLE]    Show CREATE statements\n"
               ".headers on|off    Turn display of column headers on or off\n"
               ".mode list|csv|box Set output mode (default: list)\n"
               ".stats             Show MVCC commits, group commits, conflicts, fsyncs, checkpoints, WAL & epoch stats\n"
               ".checkpoint        Compact and truncate the WAL to live snapshot state\n"
               ".sync              Pull latest remote meta/head on object-storage databases\n"
               ".branches          List object-storage branches\n"
               ".branch create <name> [from|@snap] | delete <name> | reset <tgt> <src|@snap> | promote <src> [tgt] [--force]\n"
               ".snapshots         List object-storage immutable snapshots\n"
               ".snapshot create <name> [branch] | delete <name>\n"
               ".diff <ref_a> <ref_b>  Structural diff (prefix snapshots with @)\n"
               ".sweep [grace_ms]  Sweep unreachable retired segments & heads\n"
               ".quit / .exit      Exit this program\n"
               ".help              Show this help\n");
        return 0;
    }
    if (strcasecmp(cmd, ".headers") == 0) {
        if (arg && (strcasecmp(arg, "on") == 0 || strcmp(arg, "1") == 0)) st->headers = true;
        else if (arg && (strcasecmp(arg, "off") == 0 || strcmp(arg, "0") == 0)) st->headers = false;
        else fprintf(stderr, "Usage: .headers on|off\n");
        return 0;
    }
    if (strcasecmp(cmd, ".mode") == 0) {
        if (arg && strcasecmp(arg, "list") == 0) st->mode = MODE_LIST;
        else if (arg && strcasecmp(arg, "csv") == 0) st->mode = MODE_CSV;
        else if (arg && strcasecmp(arg, "box") == 0) st->mode = MODE_BOX;
        else fprintf(stderr, "Usage: .mode list|csv|box\n");
        return 0;
    }
    if (strcasecmp(cmd, ".stats") == 0) {
        db_stats ds;
        memset(&ds, 0, sizeof(ds));
        db_engine_stats(eng, &ds);
        printf("commits=%llu group_commits=%llu conflicts=%llu commit_seq=%llu active_snapshots=%llu "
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
    if (strcasecmp(cmd, ".checkpoint") == 0) {
        uint64_t frames = 0;
        int crc = db_engine_checkpoint(eng, &frames);
        if (crc != DB_OK) {
            fprintf(stderr, "Error: checkpoint failed (code %d)\n", crc);
        } else {
            db_stats ds;
            memset(&ds, 0, sizeof(ds));
            db_engine_stats(eng, &ds);
            printf("checkpoint ok: frames=%llu wal_bytes=%llu checkpoints=%llu\n",
                   (unsigned long long)frames,
                   (unsigned long long)ds.wal_bytes,
                   (unsigned long long)ds.checkpoints);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".sync") == 0) {
        int updated = 0;
        int src = db_engine_sync_remote(eng, &updated);
        if (src != DB_OK) {
            fprintf(stderr, "Error: remote sync failed (code %d)\n", src);
        } else {
            db_stats ds;
            memset(&ds, 0, sizeof(ds));
            db_engine_stats(eng, &ds);
            printf("sync ok: updated=%d commit_seq=%llu\n",
                   updated, (unsigned long long)ds.commit_seq);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".tables") == 0) {
        db_stmt *stmt = NULL;
        if (db_prepare(conn, "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name", -1, &stmt, NULL) == DB_OK && stmt) {
            int first = 1;
            while (db_step_blocking(stmt) == DB_ROW) {
                const char *nm = db_column_text(stmt, 0);
                if (nm) {
                    if (!first) fputs("  ", stdout);
                    fputs(nm, stdout);
                    first = 0;
                }
            }
            if (!first) putchar('\n');
            db_finalize(stmt);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".schema") == 0) {
        db_stmt *stmt = NULL;
        const char *q = arg
            ? "SELECT sql FROM sqlite_master WHERE tbl_name=? ORDER BY type DESC, name"
            : "SELECT sql FROM sqlite_master ORDER BY type DESC, name";
        if (db_prepare(conn, q, -1, &stmt, NULL) == DB_OK && stmt) {
            if (arg) db_bind_text(stmt, 1, arg, -1);
            while (db_step_blocking(stmt) == DB_ROW) {
                const char *s = db_column_text(stmt, 0);
                if (s) printf("%s;\n", s);
            }
            db_finalize(stmt);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".branches") == 0) {
        int brc = db_engine_branch_list(eng, cli_branch_list_cb, NULL);
        if (brc != DB_OK) fprintf(stderr, "Error: branch list failed (code %d)\n", brc);
        return 0;
    }
    if (strcasecmp(cmd, ".branch") == 0) {
        if (!arg) {
            fprintf(stderr, "Usage: .branch create|delete|reset|promote ...\n");
            return 0;
        }
        char *toks[5] = {0};
        int ntok = 0;
        char *p = arg;
        while (*p && ntok < 5) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            toks[ntok++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (*p) *p++ = '\0';
        }
        if (ntok >= 2 && strcasecmp(toks[0], "create") == 0) {
            int sk = DB_REF_BRANCH;
            const char *sn = NULL;
            if (ntok >= 3) cli_parse_ref_spec(toks[2], &sk, &sn);
            int brc = db_engine_branch_create(eng, toks[1], sk, sn);
            if (brc != DB_OK) fprintf(stderr, "Error: branch create failed (code %d)\n", brc);
            else printf("created branch %s\n", toks[1]);
        } else if (ntok >= 2 && strcasecmp(toks[0], "delete") == 0) {
            int brc = db_engine_branch_delete(eng, toks[1]);
            if (brc != DB_OK) fprintf(stderr, "Error: branch delete failed (code %d)\n", brc);
            else printf("deleted branch %s\n", toks[1]);
        } else if (ntok >= 3 && strcasecmp(toks[0], "reset") == 0) {
            int sk = DB_REF_BRANCH;
            const char *sn = NULL;
            cli_parse_ref_spec(toks[2], &sk, &sn);
            int brc = db_engine_branch_reset(eng, toks[1], sk, sn);
            if (brc != DB_OK) fprintf(stderr, "Error: branch reset failed (code %d)\n", brc);
            else printf("reset branch %s\n", toks[1]);
        } else if (ntok >= 2 && strcasecmp(toks[0], "promote") == 0) {
            const char *tgt = "main";
            int flags = DB_PROMOTE_FAST_FORWARD;
            for (int i = 2; i < ntok; i++) {
                if (strcmp(toks[i], "--force") == 0 || strcmp(toks[i], "-f") == 0) {
                    flags = DB_PROMOTE_FORCE;
                } else {
                    tgt = toks[i];
                }
            }
            int brc = db_engine_branch_promote(eng, toks[1], tgt, flags);
            if (brc != DB_OK) fprintf(stderr, "Error: branch promote failed (code %d)\n", brc);
            else printf("promoted %s -> %s\n", toks[1], tgt);
        } else {
            fprintf(stderr, "Usage: .branch create <name> [from|@snap] | delete <name> | reset <tgt> <src|@snap> | promote <src> [tgt] [--force]\n");
        }
        return 0;
    }
    if (strcasecmp(cmd, ".snapshots") == 0) {
        int src = db_engine_snapshot_list(eng, cli_snapshot_list_cb, NULL);
        if (src != DB_OK) fprintf(stderr, "Error: snapshot list failed (code %d)\n", src);
        return 0;
    }
    if (strcasecmp(cmd, ".snapshot") == 0) {
        if (!arg) {
            fprintf(stderr, "Usage: .snapshot create <name> [branch] | delete <name>\n");
            return 0;
        }
        char *toks[4] = {0};
        int ntok = 0;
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
            int src = db_engine_snapshot_create(eng, toks[1], sb);
            if (src != DB_OK) fprintf(stderr, "Error: snapshot create failed (code %d)\n", src);
            else printf("created snapshot %s\n", toks[1]);
        } else if (ntok >= 2 && strcasecmp(toks[0], "delete") == 0) {
            int src = db_engine_snapshot_delete(eng, toks[1]);
            if (src != DB_OK) fprintf(stderr, "Error: snapshot delete failed (code %d)\n", src);
            else printf("deleted snapshot %s\n", toks[1]);
        } else {
            fprintf(stderr, "Usage: .snapshot create <name> [branch] | delete <name>\n");
        }
        return 0;
    }
    if (strcasecmp(cmd, ".diff") == 0) {
        char *toks[3] = {0};
        int ntok = 0;
        char *p = arg;
        while (p && *p && ntok < 3) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            toks[ntok++] = p;
            while (*p && !isspace((unsigned char)*p)) p++;
            if (*p) *p++ = '\0';
        }
        if (ntok < 2) {
            fprintf(stderr, "Usage: .diff <ref_a|@snap_a> <ref_b|@snap_b>\n");
            return 0;
        }
        int ak = DB_REF_BRANCH, bk = DB_REF_BRANCH;
        const char *an = NULL, *bn = NULL;
        cli_parse_ref_spec(toks[0], &ak, &an);
        cli_parse_ref_spec(toks[1], &bk, &bn);
        db_diff_stats ds;
        int drc = db_engine_diff(eng, ak, an, bk, bn, DB_DIFF_DEFAULT, cli_diff_cb, NULL, &ds);
        if (drc != DB_OK) {
            fprintf(stderr, "Error: diff failed (code %d)\n", drc);
        } else {
            printf("diff ok: entries=%llu subtrees_pruned=%llu pages_loaded=%llu\n",
                   (unsigned long long)ds.entry_count,
                   (unsigned long long)ds.subtrees_pruned,
                   (unsigned long long)ds.pages_loaded);
        }
        return 0;
    }
    if (strcasecmp(cmd, ".sweep") == 0) {
        int64_t grace = -1;
        if (arg && arg[0]) grace = strtoll(arg, NULL, 10);
        db_sweep_stats ss;
        int wrc = db_engine_sweep_objects(eng, grace, &ss);
        if (wrc != DB_OK) {
            fprintf(stderr, "Error: sweep failed (code %d)\n", wrc);
        } else {
            printf("sweep ok: branches=%llu snapshots=%llu live_segs=%llu segs_deleted=%llu heads_deleted=%llu kept_grace=%llu\n",
                   (unsigned long long)ss.branches_scanned,
                   (unsigned long long)ss.snapshots_scanned,
                   (unsigned long long)ss.live_segs,
                   (unsigned long long)ss.segs_deleted,
                   (unsigned long long)ss.heads_deleted,
                   (unsigned long long)ss.segs_kept_grace);
        }
        return 0;
    }
    fprintf(stderr, "Error: unknown command \"%s\". Enter \".help\" for help\n", cmd);
    return 0;
}

static int sql_buffer_complete(const char *buf) {
    int in_sq = 0, in_dq = 0, in_line_comment = 0, in_block_comment = 0;
    int last_nonws_is_semi = 0;
    for (size_t i = 0; buf[i]; i++) {
        char c = buf[i];
        char n = buf[i + 1];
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

static bool is_object_storage_uri(const char *path) {
    if (!path) return false;
    return (strncasecmp(path, "s3://", 5) == 0 ||
            strncasecmp(path, "mem://", 6) == 0 ||
            strncasecmp(path, "gs://", 5) == 0);
}

static bool uri_has_query_param(const char *uri, const char *key) {
    if (!uri || !key) return false;
    const char *q = strchr(uri, '?');
    if (!q) return false;
    size_t klen = strlen(key);
    const char *p = q + 1;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > klen && p[klen] == '=' && memcmp(p, key, klen) == 0) {
            return true;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

static uint32_t parse_cli_u32(const char *s, uint32_t max_val) {
    if (!s || !isdigit((unsigned char)s[0])) return 0;
    unsigned long long v = strtoull(s, NULL, 10);
    return (v > (unsigned long long)max_val) ? max_val : (uint32_t)v;
}

int main(int argc, char **argv) {
    const char *db_path = ":memory:";
    const char *sql_arg = NULL;
    CliState st = { MODE_LIST, false };
    bool has_sync_ms = false;
    bool has_max_stale_ms = false;
    uint32_t cli_sync_ms = 0;
    uint32_t cli_max_stale_ms = DB_SYNC_STALE_DISABLED;
    const char *cli_branch = NULL;
    const char *cli_snapshot = NULL;
    char *uri_buf = NULL;

    int argi = 1;
    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "-header") == 0 || strcmp(argv[argi], "--header") == 0) {
            st.headers = true; argi++;
        } else if (strcmp(argv[argi], "-noheader") == 0) {
            st.headers = false; argi++;
        } else if (strcmp(argv[argi], "-csv") == 0) {
            st.mode = MODE_CSV; argi++;
        } else if (strcmp(argv[argi], "-box") == 0) {
            st.mode = MODE_BOX; argi++;
        } else if (strcmp(argv[argi], "-list") == 0) {
            st.mode = MODE_LIST; argi++;
        } else if ((strcmp(argv[argi], "-sync-ms") == 0 || strcmp(argv[argi], "--sync-ms") == 0) &&
                   argi + 1 < argc) {
            has_sync_ms = true;
            cli_sync_ms = parse_cli_u32(argv[argi + 1], 3600000U);
            argi += 2;
        } else if ((strcmp(argv[argi], "-max-stale-ms") == 0 || strcmp(argv[argi], "--max-stale-ms") == 0) &&
                   argi + 1 < argc) {
            has_max_stale_ms = true;
            const char *val = argv[argi + 1];
            if (strcasecmp(val, "off") == 0 || strcasecmp(val, "none") == 0 ||
                strcasecmp(val, "disabled") == 0 || val[0] == '-') {
                cli_max_stale_ms = DB_SYNC_STALE_DISABLED;
            } else {
                cli_max_stale_ms = parse_cli_u32(val, 3600000U);
            }
            argi += 2;
        } else if ((strcmp(argv[argi], "-branch") == 0 || strcmp(argv[argi], "--branch") == 0) &&
                   argi + 1 < argc) {
            cli_branch = argv[argi + 1];
            argi += 2;
        } else if ((strcmp(argv[argi], "-snapshot") == 0 || strcmp(argv[argi], "--snapshot") == 0) &&
                   argi + 1 < argc) {
            cli_snapshot = argv[argi + 1];
            argi += 2;
        } else if (strcmp(argv[argi], "-version") == 0 || strcmp(argv[argi], "--version") == 0) {
            printf("%s\n", sqlite3_libversion());
            return 0;
        } else if (strcmp(argv[argi], "-h") == 0 || strcmp(argv[argi], "--help") == 0) {
            printf("Usage: sqlite-mvcc [OPTIONS] [FILENAME [SQL]]\n"
                   "Options: -header -noheader -list -csv -box -branch NAME -snapshot NAME -sync-ms N -max-stale-ms N|off -version\n");
            return 0;
        } else {
            break;
        }
    }
    if (argi < argc) db_path = argv[argi++];
    if (argi < argc) sql_arg = argv[argi++];

    if (cli_branch && cli_snapshot) {
        fprintf(stderr, "Error: --branch and --snapshot are mutually exclusive\n");
        return 1;
    }
    if ((cli_branch || cli_snapshot) && is_object_storage_uri(db_path)) {
        const char *k = cli_snapshot ? "snapshot" : "branch";
        const char *v = cli_snapshot ? cli_snapshot : cli_branch;
        size_t need = strlen(db_path) + strlen(k) + strlen(v) + 4;
        uri_buf = (char *)malloc(need);
        if (uri_buf) {
            snprintf(uri_buf, need, "%s%c%s=%s", db_path, strchr(db_path, '?') ? '&' : '?', k, v);
            db_path = uri_buf;
        }
    }

    db_engine *eng = NULL;
    int rc = db_engine_open(db_path, cli_snapshot ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE), &eng);
    if (rc != DB_OK || !eng) {
        if (rc == DB_NOTADB) {
            fprintf(stderr,
                    "Error: \"%s\" is a standard SQLite database file; "
                    "sqlite-mvcc provides SQLite API compatibility, but does not support the SQLite file format.\n"
                    "To migrate, dump and re-import the SQL:\n"
                    "  sqlite3 \"%s\" .dump | sqlite-mvcc <new.db>\n",
                    db_path, db_path);
        } else {
            fprintf(stderr, "Error: unable to open database \"%s\": %s (code %d)\n",
                    db_path, sqlite3_errstr(rc), rc);
        }
        free(uri_buf);
        return 1;
    }

    if (is_object_storage_uri(db_path)) {
        if (has_sync_ms || has_max_stale_ms) {
            uint32_t eff_stale = has_max_stale_ms ? cli_max_stale_ms : DB_SYNC_STALE_DISABLED;
            uint32_t eff_sync = has_sync_ms ? cli_sync_ms : 0U;
            (void)db_engine_set_sync_policy(eng, eff_sync, eff_stale);
        } else if (!uri_has_query_param(db_path, "max_stale_ms") &&
                   !uri_has_query_param(db_path, "sync_ms")) {
            /* Default CLI on object storage to sync-on-begin/query (max_stale_ms=0). */
            (void)db_engine_set_sync_policy(eng, 0U, 0U);
        }
    }
    db_conn *conn = NULL;
    rc = db_conn_open(eng, NULL, &conn);
    if (rc != DB_OK || !conn) {
        fprintf(stderr, "Error: unable to open connection (code %d)\n", rc);
        db_engine_close(eng);
        free(uri_buf);
        return 1;
    }

    if (sql_arg) {
        int erc = 0;
        if (sql_arg[0] == '.') {
            char *dup = strdup(sql_arg);
            handle_dot_command(eng, conn, dup, &st);
            free(dup);
        } else {
            erc = (run_sql_script(conn, sql_arg, &st) != DB_OK) ? 1 : 0;
        }
        db_conn_close(conn);
        db_engine_close(eng);
        free(uri_buf);
        return erc;
    }

    int interactive = isatty(STDIN_FILENO);
    if (interactive) {
        printf("Lang-maker MVCC SQLite %s\n", sqlite3_libversion());
        printf("Enter \".help\" for usage hints.\n");
    }

    char *sql_buf = NULL;
    size_t sql_len = 0, sql_cap = 0;
    char *line = NULL;
    size_t line_cap = 0;
    int exit_code = 0;

    for (;;) {
        if (interactive) {
            fputs(sql_len == 0 ? "sqlite-mvcc> " : "        ...> ", stdout);
            fflush(stdout);
        }
        ssize_t nread = getline(&line, &line_cap, stdin);
        if (nread < 0) break;

        /* Skip leading spaces when buffer is empty to detect dot commands */
        if (sql_len == 0) {
            char *p = line;
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p == '\0') continue;
            if (*p == '.') {
                if (handle_dot_command(eng, conn, p, &st)) break;
                continue;
            }
        }

        if (sql_len + (size_t)nread + 2 > sql_cap) {
            sql_cap = sql_cap ? sql_cap * 2 : 1024;
            while (sql_cap < sql_len + (size_t)nread + 2) sql_cap *= 2;
            sql_buf = (char *)realloc(sql_buf, sql_cap);
        }
        memcpy(sql_buf + sql_len, line, (size_t)nread);
        sql_len += (size_t)nread;
        sql_buf[sql_len] = '\0';

        if (sql_buffer_complete(sql_buf)) {
            if (run_sql_script(conn, sql_buf, &st) != DB_OK && !interactive) {
                exit_code = 1;
            }
            sql_len = 0;
            sql_buf[0] = '\0';
        }
    }

    if (sql_len > 0) {
        if (run_sql_script(conn, sql_buf, &st) != DB_OK && !interactive) exit_code = 1;
    }

    free(line);
    free(sql_buf);
    db_conn_close(conn);
    db_engine_close(eng);
    free(uri_buf);
    return exit_code;
}
