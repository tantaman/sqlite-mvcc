/*
 * Seeded schemas, data and queries whose size is a parameter.
 *
 * The same seed gives the same schema and the same query at every scale:
 * constants are stored as fractions of a column's range and turned into values
 * when the SQL is written out. That is what makes growth measurable.
 *
 * All three tables have the same columns, chosen for how they scale:
 *   id  1..rows              k  a permutation of 1..rows, so unique
 *   g   20 values            h  rows/20 values, so 20 rows each
 *   r   an id in another table (t0.r -> t2, t1.r -> t0, t2.r -> t2, a tree)
 *   s   text, rows/4 values  v  real, exact in binary    n  half NULL
 */

#include "pf.h"

enum { SRC_TABLE, SRC_CTE, SRC_SUB };
enum { JOIN_NONE, JOIN_INNER, JOIN_LEFT };
enum { A_NONE, A_COUNT, A_SUM, A_MIN, A_MAX, A_ROWNUM, A_ROWNUM_PART, A_SUM_PART };
enum { SET_NONE, SET_UNION, SET_UNION_ALL, SET_EXCEPT, SET_INTERSECT };
enum {
    P_EQ, P_NEAR, P_BELOW, P_IN, P_OR, P_EXPR, P_LIKE, P_NULL, P_NOT_NULL,
    P_EXISTS, P_NOT_EXISTS, P_IN_SUB, P_NOT_IN_SUB, P_COUNT_SUB, P_SCALAR, P_KEYSET, P_ROWVALUE,
    P_KINDS
};
/* What an output column holds, beyond the table columns C_*. */
enum { D_COUNT = NCOLS, D_SUM, D_ROWNUM };

static const char *const COL[NCOLS] = { "id", "k", "g", "h", "r", "s", "v", "n" };
static const int REF_TABLE[NTABLES] = { 2, 0, 2 };
enum { GROUPS = 20 };

int64_t pf_rows(int table, int64_t scale) {
    int64_t n = table == 0 ? scale : table == 1 ? scale * 2 : scale / 10;
    return n < 10 ? 10 : n;
}

/* ---- Schema and data ---------------------------------------------------- */

void pf_gen_schema(Rng *r, Schema *sc) {
    static const struct { int n, col[3]; } PICK[] = {
        { 1, { C_K } }, { 1, { C_G } }, { 1, { C_H } }, { 1, { C_R } }, { 1, { C_S } },
        { 1, { C_V } }, { 1, { C_N } }, { 2, { C_G, C_K } }, { 2, { C_H, C_K } },
        { 2, { C_R, C_K } }, { 3, { C_G, C_H, C_K } }, { 2, { C_S, C_ID } },
    };
    memset(sc, 0, sizeof *sc);
    for (int t = 0; t < NTABLES; t++) sc->without_rowid[t] = rng_prob(r, 1, 4);
    for (int t = 0; t < NTABLES; t++) {
        int want = rng_int(r, 1, 4);
        for (int i = 0; i < want; i++) {
            size_t p = rng_u64(r, sizeof PICK / sizeof *PICK);
            sc->index[sc->nindexes].table = t;
            sc->index[sc->nindexes].ncols = PICK[p].n;
            for (int c = 0; c < PICK[p].n; c++) {
                sc->index[sc->nindexes].col[c] = PICK[p].col[c];
                sc->index[sc->nindexes].desc[c] = rng_prob(r, 1, 6);
            }
            sc->nindexes++;
        }
    }
    sc->skewed = rng_prob(r, 1, 3);
    sc->index_first = rng_prob(r, 1, 3);
    sc->analyze = rng_prob(r, 1, 2);
}

static void index_sql(const Schema *sc, StrBuf *sb) {
    for (int i = 0; i < sc->nindexes; i++) {
        sb_printf(sb, "CREATE INDEX i%d ON t%d(", i, sc->index[i].table);
        for (int c = 0; c < sc->index[i].ncols; c++)
            sb_printf(sb, "%s%s%s", c ? "," : "", COL[sc->index[i].col[c]],
                      sc->index[i].desc[c] ? " DESC" : "");
        sb_append(sb, ");\n");
    }
}

static void table_sql(const Schema *sc, StrBuf *sb) {
    for (int t = 0; t < NTABLES; t++)
        sb_printf(sb, "CREATE TABLE t%d(id INTEGER PRIMARY KEY, k INT, g INT, h INT, r INT, "
                      "s TEXT, v REAL, n INT)%s;\n", t, sc->without_rowid[t] ? " WITHOUT ROWID" : "");
}

void pf_schema_sql(const Schema *sc, StrBuf *sb) {
    table_sql(sc, sb);
    index_sql(sc, sb);
}

static uint64_t hash2(uint64_t a, uint64_t b) {
    uint64_t z = a * 0x9E3779B97F4A7C15ULL + b * 0xBF58476D1CE4E5B9ULL + 1;
    z = (z ^ (z >> 30)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 29);
}

static int64_t atleast1(int64_t v) { return v < 1 ? 1 : v; }

void pf_load(const Api *api, sqlite3 *db, const Schema *sc, int64_t scale) {
    StrBuf sb;
    sb_init(&sb);
    table_sql(sc, &sb);
    if (sc->index_first) index_sql(sc, &sb);
    sb_append(&sb, "BEGIN;");
    pf_must(api, db, sb.data);
    for (int t = 0; t < NTABLES; t++) {
        char ins[96];
        snprintf(ins, sizeof ins, "INSERT INTO t%d VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", t);
        sqlite3_stmt *st = NULL;
        if (api->prepare(db, ins, -1, &st, NULL) != SQLITE_OK) pf_must(api, db, ins);
        int64_t n = pf_rows(t, scale), nref = pf_rows(REF_TABLE[t], scale);
        for (int64_t i = 1; i <= n; i++) {
            uint64_t h = hash2((uint64_t)i, (uint64_t)t);
            char s[24];
            snprintf(s, sizeof s, "s%06d", (int)(hash2(h, 4) % (uint64_t)atleast1(n / 4)));
            /* 1000003 is prime and larger than any scale's factor, so i -> k is one to one. */
            api->bind_int64(st, 1, i);
            api->bind_int64(st, 2, 1 + (i * 1000003 + 17) % n);
            api->bind_int64(st, 3, sc->skewed && h % 5 ? 0 : (int64_t)(hash2(h, 1) % GROUPS));
            api->bind_int64(st, 4, (int64_t)(hash2(h, 2) % (uint64_t)atleast1(n / 20)));
            if (t == 2 && i == 1) api->bind_null(st, 5);
            else if (t == 2) api->bind_int64(st, 5, 1 + (int64_t)(hash2(h, 3) % (uint64_t)(i - 1)));
            else api->bind_int64(st, 5, 1 + (int64_t)(hash2(h, 3) % (uint64_t)nref));
            api->bind_text(st, 6, s, -1, SQLITE_TRANSIENT);
            api->bind_double(st, 7, (double)(hash2(h, 5) % (uint64_t)(4 * n)) * 0.5);
            if (h & 1024) api->bind_null(st, 8);
            else api->bind_int64(st, 8, (int64_t)(hash2(h, 6) % 100));
            if (api->step(st) != SQLITE_DONE) {
                fprintf(stderr, "%s: loading t%d: %s\n", api->name, t, api->errmsg(db));
                exit(2);
            }
            api->reset(st);
        }
        api->finalize(st);
    }
    sb_reset(&sb);
    sb_append(&sb, "COMMIT;");
    if (!sc->index_first) index_sql(sc, &sb);
    if (sc->analyze) sb_append(&sb, "ANALYZE;");
    pf_must(api, db, sb.data);
    sb_free(&sb);
}

/* ---- What columns mean -------------------------------------------------- */

typedef struct { int domain, table; } Meaning;

static Meaning src_meaning(const Query *q, const Sel *s, int src, int col);

static Meaning out_meaning(const Query *q, const Sel *s, int o) {
    const Out *x = &s->out[o];
    switch (x->agg) {
    case A_COUNT: return (Meaning){ D_COUNT, 0 };
    case A_SUM: case A_SUM_PART: return (Meaning){ D_SUM, 0 };
    case A_ROWNUM: case A_ROWNUM_PART: return (Meaning){ D_ROWNUM, 0 };
    default: return src_meaning(q, s, x->src, x->col);
    }
}

static Meaning src_meaning(const Query *q, const Sel *s, int src, int col) {
    const Src *x = &s->src[src];
    if (x->kind == SRC_TABLE) return (Meaning){ col, x->ref };
    return out_meaning(q, &q->sel[x->ref], col);
}

static int src_width(const Query *q, const Src *x) {
    return x->kind == SRC_TABLE ? NCOLS : q->sel[x->ref].nout;
}

/* A column of source `src` whose meaning is one of `want` (a bit set), or -1. */
static int find_col(Rng *r, const Query *q, const Sel *s, int src, unsigned want) {
    int w = src_width(q, &s->src[src]), start = rng_int(r, 0, w - 1);
    for (int i = 0; i < w; i++) {
        int c = (start + i) % w;
        if (want >> src_meaning(q, s, src, c).domain & 1) return c;
    }
    return -1;
}

#define BIT(c) (1u << (c))

/* True if no two rows of `s` share a value in output `o`. */
static bool out_unique(const Query *q, const Sel *s, int o) {
    if (s->out[o].agg == A_ROWNUM) return s->nsrc == 1;
    if (s->nsrc != 1 || s->grouped || s->out[o].agg || s->setop == SET_UNION_ALL ||
        s->setop == SET_UNION) return false;
    const Src *x = &s->src[0];
    if (x->kind == SRC_TABLE) return s->out[o].col == C_ID || s->out[o].col == C_K;
    return out_unique(q, &q->sel[x->ref], s->out[o].col);
}

/* ---- Generating queries ------------------------------------------------- */

static int gen_sel(Rng *r, Query *q, int depth, bool root);

static void gen_src(Rng *r, Query *q, Sel *s, int depth) {
    Src *x = &s->src[s->nsrc];
    memset(x, 0, sizeof *x);
    if (depth < 2 && q->nsel < MAX_SELS && rng_prob(r, s->nsrc ? 1 : 2, 5)) {
        x->kind = rng_prob(r, 2, 3) ? SRC_CTE : SRC_SUB;
        x->ref = (int8_t)gen_sel(r, q, depth + 1, false);
    } else {
        x->ref = (int8_t)rng_int(r, 0, NTABLES - 1);
    }
}

static bool gen_join(Rng *r, Query *q, Sel *s, int depth) {
    int j = s->nsrc;
    if (j && s->src[0].kind == SRC_CTE && rng_prob(r, 1, 3)) {
        s->src[j] = (Src){ .kind = SRC_CTE, .ref = s->src[0].ref }; /* the same CTE again */
    } else {
        gen_src(r, q, s, depth);
    }
    Src *x = &s->src[j];
    x->join = rng_prob(r, 1, 4) ? JOIN_LEFT : JOIN_INNER;
    s->nsrc++;
    for (int tries = 0; tries < 6; tries++) {
        int l = rng_int(r, 0, j - 1);
        /* One side unique, so the result stays in proportion to the tables. */
        int lc = find_col(r, q, s, l, BIT(C_ID) | BIT(C_K) | BIT(C_R));
        if (lc < 0) continue;
        int ld = src_meaning(q, s, l, lc).domain;
        int rc = find_col(r, q, s, j, ld == C_R ? BIT(C_ID) | BIT(C_K)
                                                : BIT(C_R) | BIT(C_K) | BIT(C_ID));
        if (rc < 0) continue;
        x->left_src = (int8_t)l; x->left_col = (int8_t)lc; x->right_col = (int8_t)rc;
        return true;
    }
    s->nsrc--;
    return false;
}

static double gen_frac(Rng *r) { return (double)rng_u64(r, 10000) / 10000.0; }

static void gen_pred(Rng *r, const Query *q, Sel *s) {
    Pred *p = &s->pred[s->npred];
    memset(p, 0, sizeof *p);
    p->src = (int8_t)rng_int(r, 0, s->nsrc - 1);
    p->table = (int8_t)rng_int(r, 0, NTABLES - 1);
    p->frac = gen_frac(r);
    p->frac2 = gen_frac(r);
    static const uint8_t WEIGHTED[] = {
        P_EQ, P_EQ, P_EQ, P_NEAR, P_NEAR, P_NEAR, P_BELOW, P_BELOW, P_IN, P_IN, P_OR, P_OR,
        P_EXPR, P_LIKE, P_NULL, P_NOT_NULL, P_EXISTS, P_EXISTS, P_NOT_EXISTS, P_IN_SUB, P_IN_SUB,
        P_NOT_IN_SUB, P_COUNT_SUB, P_SCALAR, P_KEYSET, P_KEYSET, P_ROWVALUE,
    };
    p->kind = WEIGHTED[rng_u64(r, sizeof WEIGHTED)];
    unsigned any = BIT(D_ROWNUM + 1) - 1, numeric = any & ~BIT(C_S);
    unsigned key = BIT(C_ID) | BIT(C_K) | BIT(C_R);
    int c2 = 0;
    switch (p->kind) {
    case P_EQ: case P_IN: p->col = (int8_t)find_col(r, q, s, p->src, any); break;
    case P_NEAR: p->col = (int8_t)find_col(r, q, s, p->src, key | BIT(C_H) | BIT(C_V)); break;
    case P_BELOW: p->col = (int8_t)find_col(r, q, s, p->src, any); break;
    case P_OR:
        p->col = (int8_t)find_col(r, q, s, p->src, any);
        c2 = find_col(r, q, s, p->src, any);
        break;
    case P_EXPR: p->col = (int8_t)find_col(r, q, s, p->src, numeric & ~BIT(C_V)); break;
    case P_LIKE: p->col = (int8_t)find_col(r, q, s, p->src, BIT(C_S)); break;
    case P_NULL: case P_NOT_NULL: p->col = (int8_t)find_col(r, q, s, p->src, BIT(C_N)); break;
    case P_KEYSET: case P_ROWVALUE:
        p->col = (int8_t)find_col(r, q, s, p->src, BIT(C_G) | BIT(C_H));
        c2 = find_col(r, q, s, p->src, BIT(C_ID) | BIT(C_K));
        break;
    default: p->col = (int8_t)find_col(r, q, s, p->src, key); break;
    }
    p->col2 = (int8_t)c2;
    if (p->col >= 0 && c2 >= 0) s->npred++;
}

static int gen_sel(Rng *r, Query *q, int depth, bool root) {
    int idx = q->nsel++;
    Sel *s = &q->sel[idx];
    memset(s, 0, sizeof *s);
    gen_src(r, q, s, depth);
    s->nsrc = 1;
    while (s->nsrc < (depth ? 2 : MAX_SRC) && rng_prob(r, depth ? 1 : 2, 5))
        if (!gen_join(r, q, s, depth)) break;
    for (int want = rng_int(r, 0, depth ? 1 : 2); want > 0 && s->npred < MAX_PRED; want--)
        gen_pred(r, q, s);

    s->grouped = rng_prob(r, 1, 5);
    if (s->grouped) {
        int src = rng_int(r, 0, s->nsrc - 1);
        int c = find_col(r, q, s, src, BIT(C_G) | BIT(C_H) | BIT(C_R) | BIT(C_S) | BIT(C_N));
        if (c < 0) c = find_col(r, q, s, src, ~0u);
        s->out[s->nout++] = (Out){ (int8_t)src, (int8_t)c, A_NONE };
        s->out[s->nout++] = (Out){ 0, 0, A_COUNT };
        src = rng_int(r, 0, s->nsrc - 1);
        c = find_col(r, q, s, src, BIT(C_ID) | BIT(C_K) | BIT(C_H));
        if (c >= 0) s->out[s->nout++] = (Out){ (int8_t)src, (int8_t)c, (uint8_t)rng_int(r, A_SUM, A_MAX) };
    } else {
        /* Keep a key among the outputs, so an outer query has something to join and seek on. */
        int key = find_col(r, q, s, 0, BIT(C_ID) | BIT(C_K));
        if (key >= 0) s->out[s->nout++] = (Out){ 0, (int8_t)key, A_NONE };
        for (int want = rng_int(r, 1, 3); want > 0; want--) {
            int src = rng_int(r, 0, s->nsrc - 1);
            s->out[s->nout++] = (Out){ (int8_t)src, (int8_t)find_col(r, q, s, src, ~0u), A_NONE };
        }
        if (s->nsrc == 1 && s->src[0].kind == SRC_TABLE && rng_prob(r, 1, 8))
            s->out[s->nout++] = (Out){ 0, C_K, (uint8_t)rng_int(r, A_ROWNUM, A_SUM_PART) };
        s->distinct = rng_prob(r, 1, 10);
        if (rng_prob(r, 1, 10)) s->setop = (uint8_t)rng_int(r, SET_UNION, SET_INTERSECT);
    }
    if (rng_prob(r, root ? 3 : 1, 5)) {
        s->order[s->norder].out = (int8_t)rng_int(r, 0, s->nout - 1);
        s->order[s->norder++].desc = rng_prob(r, 1, 3);
        if (rng_prob(r, 1, 4)) {
            s->order[s->norder].out = (int8_t)rng_int(r, 0, s->nout - 1);
            s->order[s->norder++].desc = rng_prob(r, 1, 3);
        }
    }
    /* An inner LIMIT without an order would make the whole answer arbitrary. */
    if ((s->norder || root) && rng_prob(r, 1, 2)) {
        s->limit = rng_int(r, 1, 50);
        if (s->norder && rng_prob(r, 1, 5)) s->offset = rng_int(r, 1, 400);
    }
    s->hint = rng_prob(r, 1, 8) ? (uint8_t)rng_int(r, 1, 2) : 0;
    return idx;
}

void pf_gen_query(Rng *r, const Schema *sc, Query *q) {
    (void)sc;
    memset(q, 0, sizeof *q);
    q->frac = gen_frac(r);
    q->bind = rng_prob(r, 1, 3);
    int form = rng_int(r, 0, 19);
    if (form == 0) {
        q->form = FORM_RECURSIVE;
        q->variant = (uint8_t)rng_int(r, 0, 6);
    } else if (form <= 4) {
        q->form = FORM_WRITE;
        q->variant = (uint8_t)rng_int(r, 0, 6);
        q->nsel = 1;
        q->sel[0].nsrc = 1;
        q->sel[0].src[0] = (Src){ .kind = SRC_TABLE, .ref = (int8_t)rng_int(r, 0, NTABLES - 1) };
        while (q->sel[0].npred == 0) gen_pred(r, q, &q->sel[0]);
        if (rng_prob(r, 1, 3)) gen_pred(r, q, &q->sel[0]);
    } else {
        q->root = gen_sel(r, q, 0, true);
    }
}

int pf_write_table(const Query *q) { return q->sel[0].src[0].ref; }

int pf_check_level(const Query *q) {
    if (q->form != FORM_SELECT) return CHECK_SET;
    const Sel *s = &q->sel[q->root];
    if (s->limit) return s->norder ? CHECK_SEQUENCE : CHECK_COUNT;
    for (int i = 0; i < s->norder; i++)
        if (out_unique(q, s, s->order[i].out)) return CHECK_SEQUENCE;
    return CHECK_SET;
}

/* ---- Writing SQL -------------------------------------------------------- */

typedef struct {
    const Query *q;
    int64_t scale;
    StrBuf *sb;
    Param *params;
    int nparams;
    double shift;          /* added to constants on the right side of a UNION */
} Writer;

static void emit_param(Writer *w, Param p) {
    if (w->q->bind && w->nparams < MAX_PARAMS) {
        w->params[w->nparams++] = p;
        sb_printf(w->sb, "?%d", w->nparams);
    } else if (p.type == SQLITE_INTEGER) {
        sb_printf(w->sb, "%lld", (long long)p.i);
    } else if (p.type == SQLITE_FLOAT) {
        sb_printf(w->sb, "%.1f", p.d);
    } else {
        sb_printf(w->sb, "'%s'", p.s);
    }
}

static void emit_value(Writer *w, Meaning m, double frac, int64_t plus) {
    frac += w->shift;
    if (frac >= 1) frac -= 1;
    int64_t n = pf_rows(m.table, w->scale);
    Param p = { .type = SQLITE_INTEGER };
    switch (m.domain) {
    case C_ID: case C_K: p.i = 1 + (int64_t)(frac * (double)(n - 1)); break;
    case C_G: p.i = (int64_t)(frac * GROUPS); break;
    case C_H: p.i = (int64_t)(frac * (double)atleast1(n / 20)); break;
    case C_R: p.i = 1 + (int64_t)(frac * (double)(pf_rows(REF_TABLE[m.table], w->scale) - 1)); break;
    case C_S:
        p.type = SQLITE_TEXT;
        snprintf(p.s, sizeof p.s, "s%06d", (int)(frac * (double)atleast1(n / 4)));
        break;
    case C_V: p.type = SQLITE_FLOAT; p.d = (double)(int64_t)(frac * 4 * (double)n) * 0.5 + (double)plus; break;
    case C_N: p.i = (int64_t)(frac * 100); break;
    case D_COUNT: p.i = 1 + (int64_t)(frac * 40); break;
    case D_SUM: p.i = (int64_t)(frac * (double)w->scale * 20); break;
    default: p.i = 1 + (int64_t)(frac * (double)w->scale); break;
    }
    if (p.type == SQLITE_INTEGER) p.i += plus;
    emit_param(w, p);
}

static void emit_col(Writer *w, int sel, int src, int col) {
    const Src *x = &w->q->sel[sel].src[src];
    if (w->q->form == FORM_WRITE) sb_printf(w->sb, "t%d.%s", x->ref, COL[col]);
    else if (x->kind == SRC_TABLE) sb_printf(w->sb, "a%d_%d.%s", sel, src, COL[col]);
    else sb_printf(w->sb, "a%d_%d.o%d", sel, src, col);
}

static void emit_pred(Writer *w, int sel, const Pred *p) {
    const Sel *s = &w->q->sel[sel];
    Meaning m = src_meaning(w->q, s, p->src, p->col);
    StrBuf *sb = w->sb;
#define COLUMN() emit_col(w, sel, p->src, p->col)
#define VALUE(f, plus) emit_value(w, m, f, plus)
    /* The column of the subquery's table that matches this one. */
    const char *match = m.domain == C_ID ? "r" : m.domain == C_R ? "id" : "k";
    switch (p->kind) {
    case P_EQ: COLUMN(); sb_append(sb, " = "); VALUE(p->frac, 0); break;
    case P_NEAR:
        COLUMN(); sb_append(sb, " BETWEEN "); VALUE(p->frac, 0);
        sb_append(sb, " AND "); VALUE(p->frac, 20);
        break;
    case P_BELOW: COLUMN(); sb_append(sb, " < "); VALUE(p->frac, 0); break;
    case P_IN:
        COLUMN(); sb_append(sb, " IN ("); VALUE(p->frac, 0); sb_append(sb, ", ");
        VALUE(p->frac2, 0); sb_append(sb, ", "); VALUE(p->frac / 2, 0); sb_append(sb, ")");
        break;
    case P_OR: {
        Meaning m2 = src_meaning(w->q, s, p->src, p->col2);
        sb_append(sb, "("); COLUMN(); sb_append(sb, " = "); VALUE(p->frac, 0);
        sb_append(sb, " OR "); emit_col(w, sel, p->src, p->col2); sb_append(sb, " = ");
        emit_value(w, m2, p->frac2, 0); sb_append(sb, ")");
        break;
    }
    case P_EXPR: COLUMN(); sb_append(sb, " % 7 = 3"); break;
    case P_LIKE:
        COLUMN();
        sb_printf(sb, " LIKE 's%05d%%'",
                  (int)(p->frac * (double)atleast1(pf_rows(m.table, w->scale) / 40)));
        break;
    case P_NULL: COLUMN(); sb_append(sb, " IS NULL"); break;
    case P_NOT_NULL: COLUMN(); sb_append(sb, " IS NOT NULL"); break;
    case P_EXISTS: case P_NOT_EXISTS:
        sb_printf(sb, "%sEXISTS (SELECT 1 FROM t%d z WHERE z.%s = ",
                  p->kind == P_EXISTS ? "" : "NOT ", p->table, match);
        COLUMN();
        sb_printf(sb, " AND z.g < %d)", 1 + (int)(p->frac * GROUPS));
        break;
    case P_IN_SUB: case P_NOT_IN_SUB:
        COLUMN();
        sb_printf(sb, " %sIN (SELECT z.%s FROM t%d z WHERE z.g < %d)",
                  p->kind == P_IN_SUB ? "" : "NOT ", match, p->table, 1 + (int)(p->frac * GROUPS));
        break;
    case P_COUNT_SUB:
        sb_printf(sb, "(SELECT count(*) FROM t%d z WHERE z.%s = ", p->table, match);
        COLUMN(); sb_append(sb, ") > 1");
        break;
    case P_SCALAR:
        COLUMN(); sb_printf(sb, " < (SELECT max(z.k) / 2 FROM t%d z)", p->table);
        break;
    case P_KEYSET: case P_ROWVALUE: {
        Meaning m2 = src_meaning(w->q, s, p->src, p->col2);
        if (p->kind == P_ROWVALUE) {
            sb_append(sb, "("); COLUMN(); sb_append(sb, ", "); emit_col(w, sel, p->src, p->col2);
            sb_append(sb, ") > ("); VALUE(p->frac, 0); sb_append(sb, ", ");
            emit_value(w, m2, p->frac2, 0); sb_append(sb, ")");
        } else {
            sb_append(sb, "("); COLUMN(); sb_append(sb, " > "); VALUE(p->frac, 0);
            sb_append(sb, " OR ("); COLUMN(); sb_append(sb, " = "); VALUE(p->frac, 0);
            sb_append(sb, " AND "); emit_col(w, sel, p->src, p->col2); sb_append(sb, " > ");
            emit_value(w, m2, p->frac2, 0); sb_append(sb, "))");
        }
        break;
    }
    default: break;
    }
#undef COLUMN
#undef VALUE
}

static void emit_where(Writer *w, int sel) {
    const Sel *s = &w->q->sel[sel];
    for (int i = 0; i < s->npred; i++) {
        sb_append(w->sb, i ? " AND " : " WHERE ");
        emit_pred(w, sel, &s->pred[i]);
    }
}

static void emit_sel(Writer *w, int sel);

static void emit_core(Writer *w, int sel) {
    const Sel *s = &w->q->sel[sel];
    StrBuf *sb = w->sb;
    sb_append(sb, s->distinct ? "SELECT DISTINCT " : "SELECT ");
    for (int i = 0; i < s->nout; i++) {
        const Out *o = &s->out[i];
        static const char *const FN[] = { "", "", "sum(", "min(", "max(" };
        if (i) sb_append(sb, ", ");
        switch (o->agg) {
        case A_COUNT: sb_append(sb, "count(*)"); break;
        case A_ROWNUM: sb_append(sb, "row_number() OVER (ORDER BY "); emit_col(w, sel, 0, C_K); sb_append(sb, ")"); break;
        case A_ROWNUM_PART: case A_SUM_PART:
            if (o->agg == A_SUM_PART) { sb_append(sb, "sum("); emit_col(w, sel, 0, C_K); sb_append(sb, ")"); }
            else sb_append(sb, "row_number()");
            sb_append(sb, " OVER (PARTITION BY "); emit_col(w, sel, 0, C_G);
            sb_append(sb, " ORDER BY "); emit_col(w, sel, 0, C_K); sb_append(sb, ")");
            break;
        default:
            sb_append(sb, FN[o->agg]); emit_col(w, sel, o->src, o->col);
            if (o->agg) sb_append(sb, ")");
        }
        sb_printf(sb, " AS o%d", i);
    }
    for (int i = 0; i < s->nsrc; i++) {
        const Src *x = &s->src[i];
        sb_append(sb, i == 0 ? " FROM " : x->join == JOIN_LEFT ? " LEFT JOIN " : " JOIN ");
        if (x->kind == SRC_TABLE) sb_printf(sb, "t%d", x->ref);
        else if (x->kind == SRC_CTE) sb_printf(sb, "c%d", x->ref);
        else { sb_append(sb, "("); emit_sel(w, x->ref); sb_append(sb, ")"); }
        sb_printf(sb, " a%d_%d", sel, i);
        if (i) {
            sb_append(sb, " ON "); emit_col(w, sel, i, x->right_col);
            sb_append(sb, " = "); emit_col(w, sel, x->left_src, x->left_col);
        }
    }
    emit_where(w, sel);
    if (s->grouped) {
        for (int i = 0, n = 0; i < s->nout; i++)
            if (s->out[i].agg == A_NONE) {
                sb_append(sb, n++ ? ", " : " GROUP BY ");
                emit_col(w, sel, s->out[i].src, s->out[i].col);
            }
    }
}

static void emit_sel(Writer *w, int sel) {
    const Sel *s = &w->q->sel[sel];
    StrBuf *sb = w->sb;
    emit_core(w, sel);
    if (s->setop) {
        static const char *const OP[] = { "", " UNION ", " UNION ALL ", " EXCEPT ", " INTERSECT " };
        double keep = w->shift;
        sb_append(sb, OP[s->setop]);
        w->shift += 0.37;
        emit_core(w, sel);
        w->shift = keep;
    }
    bool total = false;
    for (int i = 0; i < s->norder; i++) {
        sb_printf(sb, "%so%d%s", i ? ", " : " ORDER BY ", s->order[i].out,
                  s->order[i].desc ? " DESC" : "");
        total |= out_unique(w->q, s, s->order[i].out);
    }
    if (s->limit) {
        /* With a LIMIT, ties decide which rows come back, so break them. */
        if (s->norder && !total) {
            int uniq = -1;
            for (int i = 0; i < s->nout && uniq < 0; i++) if (out_unique(w->q, s, i)) uniq = i;
            for (int i = 0; i < s->nout; i++) {
                bool used = uniq >= 0 && i != uniq;
                for (int j = 0; j < s->norder; j++) used |= s->order[j].out == i;
                if (!used) sb_printf(sb, ", o%d", i);
            }
        }
        sb_printf(sb, " LIMIT %d", s->limit);
        if (s->offset) sb_printf(sb, " OFFSET %d", s->offset);
    }
}

/* Marks the queries `sel` can reach. Bit 1: used at all. Bit 2: as a CTE. */
static void reach(const Query *q, int sel, uint8_t *seen) {
    seen[sel] |= 1;
    for (int i = 0; i < q->sel[sel].nsrc; i++) {
        const Src *x = &q->sel[sel].src[i];
        if (x->kind == SRC_TABLE) continue;
        if (x->kind == SRC_CTE) seen[x->ref] |= 2;
        reach(q, x->ref, seen);
    }
}

static void emit_select(Writer *w) {
    uint8_t seen[MAX_SELS] = { 0 };
    reach(w->q, w->q->root, seen);
    bool any = false;
    /* Inner queries are created after the ones that use them. */
    for (int i = w->q->nsel - 1; i >= 0; i--) {
        if (!(seen[i] & 2)) continue;
        static const char *const HINT[] = { "", "MATERIALIZED ", "NOT MATERIALIZED " };
        sb_printf(w->sb, "%sc%d AS %s(", any ? ", " : "WITH ", i, HINT[w->q->sel[i].hint]);
        emit_sel(w, i);
        sb_append(w->sb, ")");
        any = true;
    }
    if (any) sb_append(w->sb, " ");
    emit_sel(w, w->q->root);
}

static void emit_recursive(Writer *w) {
    StrBuf *sb = w->sb;
    double f = w->q->frac;
    switch (w->q->variant) {
    case 0:
        sb_printf(sb, "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < %lld) "
                      "SELECT count(*), sum(i) FROM c", (long long)w->scale);
        break;
    case 1: /* from one node up to the root of the tree */
        sb_append(sb, "WITH RECURSIVE c(id, d) AS (SELECT id, 0 FROM t2 WHERE id = ");
        emit_value(w, (Meaning){ C_ID, 2 }, f, 0);
        sb_append(sb, " UNION ALL SELECT t2.r, d+1 FROM c JOIN t2 ON t2.id = c.id WHERE t2.r IS NOT NULL) "
                      "SELECT id, d FROM c");
        break;
    case 2: /* the whole tree from its root */
        sb_append(sb, "WITH RECURSIVE c(id, d) AS (SELECT 1, 0 UNION ALL "
                      "SELECT t2.id, d+1 FROM c JOIN t2 ON t2.r = c.id) SELECT d, count(*) FROM c GROUP BY d");
        break;
    case 3: /* the same, removing duplicates */
        sb_append(sb, "WITH RECURSIVE c(id) AS (SELECT 1 UNION SELECT t2.id FROM c JOIN t2 ON t2.r = c.id) "
                      "SELECT count(*), sum(id) FROM c");
        break;
    case 4: /* only 100 rows are needed */
        sb_printf(sb, "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < %lld) "
                      "SELECT i FROM c LIMIT 100", (long long)w->scale);
        break;
    case 5: /* drives lookups in a table */
        sb_printf(sb, "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 200) "
                      "SELECT c.i, t0.k FROM c JOIN t0 ON t0.id = c.i");
        break;
    default: /* one node's subtree, through a CTE that is used twice */
        sb_append(sb, "WITH RECURSIVE c(id) AS (SELECT ");
        emit_value(w, (Meaning){ C_ID, 2 }, f, 0);
        sb_append(sb, " UNION ALL SELECT t2.id FROM c JOIN t2 ON t2.r = c.id) "
                      "SELECT count(*), (SELECT max(id) FROM c) FROM c");
        break;
    }
}

static void emit_write(Writer *w) {
    StrBuf *sb = w->sb;
    int t = pf_write_table(w->q);
    long long n = (long long)pf_rows(t, w->scale);
    switch (w->q->variant) {
    case 0: sb_printf(sb, "UPDATE t%d SET v = v + 1", t); break;
    case 1: sb_printf(sb, "UPDATE t%d SET g = (g + 1) %% 20", t); break;
    case 2: sb_printf(sb, "UPDATE t%d SET k = k + %lld", t, n); break;
    case 3: sb_printf(sb, "DELETE FROM t%d", t); break;
    case 4: sb_printf(sb, "INSERT INTO t%d SELECT id + %lld, k + %lld, g, h, r, s, v, n FROM t%d", t, n, n, t); break;
    case 5: sb_printf(sb, "INSERT INTO t%d SELECT id, k, g, h, r, s, v + 1, n FROM t%d", t, t); break;
    default:
        sb_printf(sb, "UPDATE t%d SET v = (SELECT count(*) FROM t%d y WHERE y.r = t%d.id)", t, (t + 1) % NTABLES, t);
    }
    emit_where(w, 0);
    if (w->q->variant == 5) sb_append(sb, " ON CONFLICT(id) DO UPDATE SET v = excluded.v");
}

int pf_render(const Query *q, int64_t scale, StrBuf *sb, Param *params) {
    Writer w = { .q = q, .scale = scale, .sb = sb, .params = params };
    sb_reset(sb);
    if (q->form == FORM_SELECT) emit_select(&w);
    else if (q->form == FORM_RECURSIVE) emit_recursive(&w);
    else emit_write(&w);
    return w.nparams;
}

void pf_vary(Rng *r, Query *q) {
    for (int i = 0; i < q->nsel; i++)
        for (int j = 0; j < q->sel[i].npred; j++) {
            Pred *p = &q->sel[i].pred[j];
            if (p->kind <= P_OR || p->kind == P_KEYSET || p->kind == P_ROWVALUE) {
                p->frac = gen_frac(r);
                p->frac2 = gen_frac(r);
            }
        }
}

/* ---- Shapes ------------------------------------------------------------- */

static bool has_index(const Schema *sc, Meaning m) {
    if (m.domain == C_ID) return true;
    for (int i = 0; i < sc->nindexes; i++)
        if (sc->index[i].table == m.table && sc->index[i].col[0] == m.domain) return true;
    return false;
}

static void shape_col(const Query *q, const Schema *sc, const Sel *s, int src, int col, StrBuf *sb) {
    Meaning m = src_meaning(q, s, src, col);
    static const char *const EXTRA[] = { "count", "sum", "rownum" };
    sb_append(sb, m.domain < NCOLS ? COL[m.domain] : EXTRA[m.domain - NCOLS]);
    if (m.domain < NCOLS && has_index(sc, m)) sb_append(sb, "*");
}

static void shape_sel(const Query *q, const Schema *sc, int sel, StrBuf *sb) {
    static const char *const PRED[P_KINDS] = {
        "eq", "near", "below", "in", "or", "expr", "like", "null", "notnull", "exists", "notexists",
        "in-sub", "notin-sub", "count-sub", "scalar", "keyset", "rowvalue"
    };
    static const char *const SET[] = { "", " union", " union-all", " except", " intersect" };
    static const char *const SRC[] = { "table", "cte", "subquery" };
    const Sel *s = &q->sel[sel];
    for (int i = 0; i < s->nsrc; i++) {
        if (i) sb_append(sb, s->src[i].join == JOIN_LEFT ? " left-join " : " join ");
        if (s->src[i].kind != SRC_TABLE && s->src[i].kind != SRC_CTE) sb_append(sb, SRC[SRC_SUB]);
        else sb_append(sb, SRC[s->src[i].kind]);
        if (i) {
            sb_append(sb, "(");
            shape_col(q, sc, s, i, s->src[i].right_col, sb);
            sb_append(sb, ")");
        }
    }
    for (int i = 0; i < s->npred; i++) {
        sb_printf(sb, " %s:", PRED[s->pred[i].kind]);
        shape_col(q, sc, s, s->pred[i].src, s->pred[i].col, sb);
    }
    for (int i = 0; i < s->nout; i++) if (s->out[i].agg >= A_ROWNUM) { sb_append(sb, " window"); break; }
    if (s->grouped) sb_append(sb, " group");
    if (s->distinct) sb_append(sb, " distinct");
    sb_append(sb, SET[s->setop]);
    if (s->norder) {
        Meaning m = out_meaning(q, s, s->order[0].out);
        sb_printf(sb, " order%s", m.domain < NCOLS && has_index(sc, m) ? "*" : "");
    }
    if (s->limit) sb_append(sb, " limit");
    if (s->offset) sb_append(sb, " offset");
    if (s->hint == 1) sb_append(sb, " materialized");
    uint8_t done = 0;
    for (int i = 0; i < s->nsrc; i++) {
        const Src *x = &s->src[i];
        if (x->kind == SRC_TABLE || (done >> x->ref & 1)) continue;
        done |= (uint8_t)(1u << x->ref);
        sb_append(sb, " <- ("); shape_sel(q, sc, x->ref, sb); sb_append(sb, ")");
    }
}

void pf_shape(const Query *q, const Schema *sc, char *out, size_t cap) {
    static const char *const REC[] = { "count to N", "path to root", "whole tree", "whole tree, union",
                                       "first 100 of N", "drives lookups", "subtree, used twice" };
    static const char *const WRITE[] = { "update v", "update g", "update k", "delete", "insert-select",
                                         "upsert", "update from count-sub" };
    StrBuf sb;
    sb_init(&sb);
    if (q->form == FORM_RECURSIVE) sb_printf(&sb, "recursive: %s", REC[q->variant]);
    else {
        if (q->form == FORM_WRITE) sb_printf(&sb, "%s of ", WRITE[q->variant]);
        shape_sel(q, sc, q->root, &sb);
    }
    snprintf(out, cap, "%s", sb.data);
    sb_free(&sb);
}

static void add_clause(StrBuf *sb, const char *name) {
    if (sb->data && strstr(sb->data, name)) return;
    sb_printf(sb, "%s%s", sb->len ? ", " : "", name);
}

static void clauses(const Query *q, int sel, StrBuf *sb) {
    const Sel *s = &q->sel[sel];
    for (int i = 0; i < s->nsrc; i++) {
        if (s->src[i].kind == SRC_TABLE) continue;
        add_clause(sb, s->nsrc > 1 ? "join to a CTE or subquery" : "CTE or subquery");
        clauses(q, s->src[i].ref, sb);
    }
    if (s->nsrc > 1) add_clause(sb, "join");
    for (int i = 0; i < s->npred; i++) {
        int k = s->pred[i].kind;
        if (k == P_EXISTS || k == P_NOT_EXISTS || k == P_COUNT_SUB) add_clause(sb, "correlated subquery");
        else if (k == P_IN_SUB || k == P_NOT_IN_SUB) add_clause(sb, "IN (SELECT)");
        else if (k == P_SCALAR) add_clause(sb, "scalar subquery");
        else if (k == P_ROWVALUE) add_clause(sb, "row value");
    }
    for (int i = 0; i < s->nout; i++) if (s->out[i].agg >= A_ROWNUM) add_clause(sb, "window");
    if (s->grouped) add_clause(sb, "group by");
    if (s->distinct) add_clause(sb, "distinct");
    if (s->setop) add_clause(sb, "set operation");
    if (s->norder) add_clause(sb, "order by");
    if (s->limit) add_clause(sb, "limit");
}

void pf_clauses(const Query *q, char *out, size_t cap) {
    StrBuf sb;
    sb_init(&sb);
    if (q->form == FORM_RECURSIVE) add_clause(&sb, "recursive CTE");
    if (q->form == FORM_WRITE) add_clause(&sb, "write");
    if (q->form != FORM_RECURSIVE) clauses(q, q->root, &sb);
    snprintf(out, cap, "%s", sb.len ? sb.data : "filter");
    sb_free(&sb);
}

/* ---- Making a failing query smaller ------------------------------------- */

static bool out_in_use(const Query *q, int sel, int o) {
    const Sel *s = &q->sel[sel];
    for (int i = 0; i < s->norder; i++) if (s->order[i].out == o) return true;
    for (int p = 0; p < q->nsel; p++) {
        const Sel *u = &q->sel[p];
        for (int j = 0; j < u->nsrc; j++) {
            if (u->src[j].kind == SRC_TABLE || u->src[j].ref != sel) continue;
            for (int i = 0; i < u->nout; i++) if (u->out[i].src == j && u->out[i].col == o) return true;
            for (int i = 0; i < u->npred; i++)
                if (u->pred[i].src == j && (u->pred[i].col == o || u->pred[i].col2 == o)) return true;
            for (int i = 1; i < u->nsrc; i++)
                if ((i == j && u->src[i].right_col == o) ||
                    (u->src[i].left_src == j && u->src[i].left_col == o)) return true;
        }
    }
    return false;
}

static bool src_in_use(const Sel *s, int src) {
    for (int i = 0; i < s->nout; i++) if (s->out[i].src == src && s->out[i].agg != A_COUNT) return true;
    for (int i = 0; i < s->npred; i++) if (s->pred[i].src == src) return true;
    return false;
}

bool pf_simplify(const Query *q, int i, Query *out, bool *changed) {
    enum { OPS = 16 };
    int sel = i / OPS;
    *changed = false;
    *out = *q;
    if (q->form == FORM_RECURSIVE || sel >= q->nsel) return false;
    Sel *s = &out->sel[sel];
    switch (i % OPS) {
    case 0: /* keep only the query this one reads from */
        if (sel == q->root && q->form == FORM_SELECT && s->src[0].kind != SRC_TABLE &&
            (!q->sel[s->src[0].ref].limit || q->sel[s->src[0].ref].norder)) {
            out->root = s->src[0].ref;
            *changed = true;
        }
        break;
    case 1: case 2: case 3: case 4: { /* drop a condition */
        int p = i % OPS - 1;
        if (p < s->npred && !(q->form == FORM_WRITE && s->npred == 1)) {
            for (int j = p; j + 1 < s->npred; j++) s->pred[j] = s->pred[j + 1];
            s->npred--;
            *changed = true;
        }
        break;
    }
    case 5: case 6: case 7: /* drop the last joined table */
        if (s->nsrc > 1 && !src_in_use(s, s->nsrc - 1)) { s->nsrc--; *changed = true; }
        break;
    case 8: if (s->setop) { s->setop = SET_NONE; *changed = true; } break;
    case 9: if (s->distinct) { s->distinct = false; *changed = true; } break;
    case 10: if (s->offset) { s->offset = 0; *changed = true; } break;
    case 11: if (s->norder > 1) { s->norder = 1; *changed = true; } break;
    case 12: if (s->limit) { s->limit = 0; *changed = true; } break;
    case 13: if (s->norder && !s->limit) { s->norder = 0; *changed = true; } break;
    case 14: /* drop the last output */
        if (s->nout > 1 && !out_in_use(q, sel, s->nout - 1) &&
            !(s->grouped && s->nout == 2)) { s->nout--; *changed = true; }
        break;
    case 15:
        if (s->hint) { s->hint = 0; *changed = true; }
        else if (q->bind && sel == q->root) { out->bind = false; *changed = true; }
        break;
    }
    return true;
}
