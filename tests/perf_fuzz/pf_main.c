/* Options, records and findings. */

#include "pf.h"

#include <sys/stat.h>

Options g_opt = {
    .seed = 1, .cases = 300, .only_case = -1, .scale = { 1000, 4000, 16000 },
    .max_threads = 0, .slice_sec = 0.25, .nstorage = 1, .latency_ms = 5,
};

/* ---- JSON lines --------------------------------------------------------- */

void json_quote(StrBuf *sb, const char *v) {
    sb_append_ch(sb, '"');
    for (const unsigned char *p = (const unsigned char *)v; *p; p++) {
        if (*p == '"' || *p == '\\') { sb_append_ch(sb, '\\'); sb_append_ch(sb, (char)*p); }
        else if (*p < 32) sb_printf(sb, "\\u%04x", *p);
        else sb_append_ch(sb, (char)*p);
    }
    sb_append_ch(sb, '"');
}

static void json_key(Json *j, const char *key) {
    sb_printf(&j->sb, "%s\"%s\":", j->first ? "" : ",", key);
    j->first = false;
}

void json_begin(Json *j, const char *type) {
    sb_init(&j->sb);
    sb_append(&j->sb, "{");
    j->first = true;
    json_str(j, "type", type);
    if (strcmp(type, "meta")) json_str(j, "storage", pf_storage_name());
}
void json_str(Json *j, const char *key, const char *v) { json_key(j, key); json_quote(&j->sb, v); }
void json_int(Json *j, const char *key, int64_t v) { json_key(j, key); sb_printf(&j->sb, "%lld", (long long)v); }
void json_num(Json *j, const char *key, double v) {
    json_key(j, key);
    sb_printf(&j->sb, isfinite(v) ? "%.4g" : "null", v);
}
void json_raw(Json *j, const char *key, const char *v) { json_key(j, key); sb_append(&j->sb, v); }
void json_end(Json *j) {
    if (g_opt.out) { fprintf(g_opt.out, "%s}\n", j->sb.data); fflush(g_opt.out); }
    sb_free(&j->sb);
}

/* ---- Findings ----------------------------------------------------------- */

static struct { char *key; int count; } g_seen[2000];
static int g_nseen, g_nfindings, g_nwrong;

uint64_t pf_seed(int stream, int n) {
    return g_opt.seed * 0x9E3779B97F4A7C15ULL + (uint64_t)stream * 1000003u + (uint64_t)n * 2654435761u;
}

static int *g_pick_slot;       /* the try that the first storage picked for the current case */

void pf_seed_try(Rng *r, int stream, int id, int n) { rng_seed(r, pf_seed(stream, id) + (uint64_t)n * 7907); }

bool pf_pick(int n, bool fast) {
    if (!g_pick_slot) return fast;
    if (*g_pick_slot >= 0) return n == *g_pick_slot;
    if (fast) *g_pick_slot = n;
    return fast;
}

int pf_run_cases(int cases, int per_group, void (*open)(int group), bool (*run)(int id), void (*close)(void)) {
    double start = pf_wall_us();
    int done = 0, only = g_opt.only_case;
    int *picked = malloc((size_t)per_group * sizeof *picked);
    if (!picked) { fprintf(stderr, "out of memory\n"); exit(2); }
    for (int group = 0; group * per_group < cases; group++) {
        if (only >= 0 && group != only / per_group) continue;
        for (int i = 0; i < per_group; i++) picked[i] = -1;
        for (int s = 0; s < g_opt.nstorage; s++) {
            if (g_opt.max_seconds > 0 && pf_wall_us() - start > g_opt.max_seconds * 1e6) {
                g_pick_slot = NULL;
                free(picked);
                return done;
            }
            pf_storage_begin(g_opt.storage[s]);
            open(group);
            for (int id = group * per_group; id < (group + 1) * per_group && id < cases; id++)
                if (only < 0 || id == only) {
                    g_pick_slot = &picked[id - group * per_group];
                    done += run(id);
                }
            g_pick_slot = NULL;
            if (close) close();
            pf_storage_end();
        }
    }
    free(picked);
    return done;
}

void pf_finding(const Finding *f) {
    Json j;
    json_begin(&j, "finding");
    json_str(&j, "ring", f->ring);
    json_int(&j, "case", f->id);
    json_str(&j, "kind", f->kind);
    json_str(&j, "cause", f->cause);
    json_num(&j, "score", f->score);
    json_int(&j, "wrong", f->wrong);
    json_str(&j, "shape", f->shape);
    json_str(&j, "sql", f->sql);
    json_str(&j, "detail", f->detail);
    json_end(&j);
    g_nfindings++;
    g_nwrong += f->wrong;

    char key[600];
    snprintf(key, sizeof key, "%s|%s|%s|%s", f->ring, pf_storage_name(), f->kind, f->cause);
    for (int i = 0; i < g_nseen; i++)
        if (!strcmp(g_seen[i].key, key)) { g_seen[i].count++; return; }
    if (g_nseen < (int)(sizeof g_seen / sizeof *g_seen)) {
        g_seen[g_nseen].key = strdup(key);
        g_seen[g_nseen++].count = 1;
    }
    printf("[%s #%d, %s] %s x%.1f, %s\n    %s\n    %s\n    %s\n", f->ring, f->id, pf_storage_name(), f->kind,
           f->score, f->cause, f->shape, f->detail, f->sql);
    fflush(stdout);
}

/* ---- Entry point -------------------------------------------------------- */

static void usage(void) {
    printf("Usage: perf_fuzz [store] [threads] [daemon] [options]\n\n"
           "Runs the rings named, or all three. Exits 1 if an answer was wrong.\n\n"
           "  --seed <n>          what to generate (default 1)\n"
           "  --cases <n>         cases per ring (default 300, threads and daemon run a tenth)\n"
           "  --case <n>          only this case\n"
           "  --seconds <s>       stop each ring after this long\n"
           "  --scales <a,b,c>    rows in the main table (default 1000,4000,16000)\n"
           "  --threads <n>       most threads or clients (default: number of CPUs)\n"
           "  --slice <s>         length of one timed run with several threads (default 0.25)\n"
           "  --storage <list>    file, memory, object or all. With several, every case runs on\n"
           "                      each of them (default file)\n"
           "  --dir <path>        directory for file storage (default $TMPDIR or /tmp)\n"
           "  --latency-ms <ms>   delay of every request to object storage (default 5)\n"
           "  --object <uri>      object storage to use instead of the server started here, as\n"
           "                      s3://bucket/prefix?endpoint=... Keys come from AWS_* variables\n"
           "  --out <file>        write one JSON record per line\n"
           "  --reference <lib>   stock SQLite to compare with (default: the system's)\n"
           "  -v                  print every case\n");
}

static void write_meta(void) {
    Json j;
    json_begin(&j, "meta");
    json_int(&j, "seed", (int64_t)g_opt.seed);
    json_int(&j, "cases", g_opt.cases);
    json_int(&j, "cpus", sysconf(_SC_NPROCESSORS_ONLN));
    json_int(&j, "heap_tracking", pf_heap_supported());
    json_int(&j, "scale", g_opt.scale[2]);
    const char *rev = getenv("PERF_FUZZ_REV");
    json_str(&j, "rev", rev ? rev : "");
    pf_storage_init(&j);
    json_end(&j);
}

int main(int argc, char **argv) {
    bool store = false, threads = false, daemon = false;
    const char *out = NULL;
    g_opt.max_threads = (int)sysconf(_SC_NPROCESSORS_ONLN);
    g_opt.dir = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "store")) { store = true; continue; }
        if (!strcmp(a, "threads")) { threads = true; continue; }
        if (!strcmp(a, "daemon")) { daemon = true; continue; }
        if (!strcmp(a, "-v")) { g_opt.verbose = true; continue; }
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        if (!v) { fprintf(stderr, "%s: unknown option or missing value\n", a); return 2; }
        i++;
        if (!strcmp(a, "--seed")) g_opt.seed = strtoull(v, NULL, 0);
        else if (!strcmp(a, "--cases")) g_opt.cases = atoi(v);
        else if (!strcmp(a, "--case")) { g_opt.only_case = atoi(v); }
        else if (!strcmp(a, "--seconds")) g_opt.max_seconds = atof(v);
        else if (!strcmp(a, "--threads")) g_opt.max_threads = atoi(v);
        else if (!strcmp(a, "--slice")) g_opt.slice_sec = atof(v);
        else if (!strcmp(a, "--out")) out = v;
        else if (!strcmp(a, "--reference")) g_opt.reference = v;
        else if (!strcmp(a, "--dir")) g_opt.dir = v;
        else if (!strcmp(a, "--latency-ms")) g_opt.latency_ms = atof(v);
        else if (!strcmp(a, "--storage")) {
            if (!pf_storage_parse(v)) { fprintf(stderr, "--storage takes file, memory, object or all\n"); return 2; }
        } else if (!strcmp(a, "--object")) {
            /* mem:// lives in one process, and the rings use several. */
            if (strncmp(v, "s3://", 5)) { fprintf(stderr, "--object needs an s3:// URI\n"); return 2; }
            g_opt.object = v;
        }
        else if (!strcmp(a, "--scales")) {
            long long s[3];
            if (sscanf(v, "%lld,%lld,%lld", &s[0], &s[1], &s[2]) != 3 || s[0] < 100 ||
                s[1] <= s[0] || s[2] <= s[1]) {
                fprintf(stderr, "--scales needs three growing numbers from 100 up\n");
                return 2;
            }
            for (int k = 0; k < 3; k++) g_opt.scale[k] = s[k];
        } else { fprintf(stderr, "unknown option %s\n", a); return 2; }
    }
    if (g_opt.only_case >= g_opt.cases) g_opt.cases = g_opt.only_case + 1;
    if (out && !(g_opt.out = fopen(out, "w"))) { perror(out); return 2; }
    if (!store && !threads && !daemon) store = threads = daemon = true;

    pf_engines_init();
    write_meta();
    if (store) ring_store();
    if (threads) ring_threads();
    if (daemon) ring_daemon();
    printf("%d findings in %d groups, %d of them wrong answers. Seed %llu.\n",
           g_nfindings, g_nseen, g_nwrong, (unsigned long long)g_opt.seed);
    if (g_opt.out) fclose(g_opt.out);
    return g_nwrong ? 1 : 0;
}
