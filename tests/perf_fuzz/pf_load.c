/* Closed-loop load: every client starts its next operation when the last one
 * finishes. Shared by the threads and daemon rings. */

#include "pf.h"
#include "pf_stack.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>

enum { LAT_SAMPLES = 2048 };

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int left;
} Barrier;

static void barrier_init(Barrier *b, int count) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->left = count;
}

static void barrier_wait(Barrier *b) {
    pthread_mutex_lock(&b->mu);
    if (--b->left == 0) pthread_cond_broadcast(&b->cv);
    else while (b->left > 0) pthread_cond_wait(&b->cv, &b->mu);
    pthread_mutex_unlock(&b->mu);
}

static void barrier_destroy(Barrier *b) {
    pthread_cond_destroy(&b->cv);
    pthread_mutex_destroy(&b->mu);
}

typedef struct {
    Client client;
    const Load *load;
    Barrier *start;
    atomic_int *stop;
    int64_t ops, retries;
    double cpu_us;
    double lat[LAT_SAMPLES];
    int nlat;
} Thread;

static void *client_main(void *arg) {
    Thread *t = arg;
    Client *c = &t->client;
    const Load *l = t->load;
    pf_stack_init_thread();
    bool open = l->open(c);
    if (!open && !c->err[0]) snprintf(c->err, sizeof c->err, "a client could not start");
    barrier_wait(t->start);
    double cpu0 = pf_thread_cpu_us();
    for (int64_t n = 0; open && !c->err[0] && !atomic_load_explicit(t->stop, memory_order_relaxed); n++) {
        bool timed = n % 8 == 0 || l->every_latency;
        double t0 = timed ? pf_wall_us() : 0;
        int got;
        while ((got = l->op(c, n)) == OP_RETRY) {
            t->retries++;
            if (atomic_load_explicit(t->stop, memory_order_relaxed)) break;
        }
        if (got == OP_OK) t->ops++;
        if (timed) {
            double us = pf_wall_us() - t0;
            if (t->nlat < LAT_SAMPLES) t->lat[t->nlat++] = us;
            else t->lat[(uint64_t)n * 2654435761u % LAT_SAMPLES] = us;
        }
    }
    t->cpu_us = pf_thread_cpu_us() - cpu0;
    if (open) l->close(c);
    return NULL;
}

static int by_value(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

/* The latency at which a client spent half of its time. Unlike the median it
 * notices a client that was fast for a moment and then stuck. */
static double time_median(const double *sorted, int n) {
    double total = 0, seen = 0;
    for (int i = 0; i < n; i++) total += sorted[i];
    for (int i = 0; i < n; i++)
        if ((seen += sorted[i]) * 2 >= total) return sorted[i];
    return 0;
}

Run pf_run_load(const Load *l) {
    Thread *ts = calloc((size_t)l->threads, sizeof *ts);
    double *lat = malloc((size_t)l->threads * LAT_SAMPLES * sizeof *lat);
    pthread_t *th = calloc((size_t)l->threads, sizeof *th);
    Barrier start;
    atomic_int stop = 0;
    Run r = { .threads = l->threads - l->background };
    barrier_init(&start, l->threads + 1);
    for (int i = 0; i < l->threads; i++) {
        ts[i].client = (Client){ .index = i, .threads = l->threads, .background = i < l->background,
                                 .work = l->work, .layout = l->layout };
        ts[i].load = l;
        ts[i].start = &start;
        ts[i].stop = &stop;
        pthread_create(&th[i], NULL, client_main, &ts[i]);
    }
    barrier_wait(&start);
    int64_t waits = pf_voluntary_switches();
    double t0 = pf_wall_us();
    double sec = l->seconds > 0 ? l->seconds : 0;
    time_t whole = (time_t)sec;
    long nsec = (long)((sec - (double)whole) * 1e9);
    if (nsec >= 1000000000L) { whole++; nsec -= 1000000000L; }
    struct timespec ts_sleep = { whole, nsec };
    while (nanosleep(&ts_sleep, &ts_sleep) != 0 && errno == EINTR) {}
    atomic_store(&stop, 1);
    double wall = pf_wall_us() - t0, cpu = 0;
    waits = pf_voluntary_switches() - waits;
    int nlat = 0;
    for (int i = 0; i < l->threads; i++) pthread_join(th[i], NULL);
    for (int i = 0; i < l->threads; i++) {
        Thread *t = &ts[i];
        if (t->client.background) r.background_ops += t->ops; else r.ops += t->ops;
        r.retries += t->retries;
        r.wrong += t->client.wrong;
        cpu += t->cpu_us;
        if (t->client.err[0] && !r.err[0]) snprintf(r.err, sizeof r.err, "%s", t->client.err);
        if (t->client.background || !t->nlat) continue;
        qsort(t->lat, (size_t)t->nlat, sizeof *lat, by_value);
        memcpy(lat + nlat, t->lat, (size_t)t->nlat * sizeof *lat);
        nlat += t->nlat;
    }
    if (nlat) {
        qsort(lat, (size_t)nlat, sizeof *lat, by_value);
        r.p50 = lat[nlat / 2];
        r.p99 = lat[(int64_t)nlat * 99 / 100];
        r.max = lat[nlat - 1];
    }
    double all = fmax((double)(r.ops + r.background_ops), 1);
    r.rate = (double)r.ops / wall * 1e6;
    r.background_rate = (double)r.background_ops / wall * 1e6;
    r.cpu_per_op = cpu / all;
    r.busy = cpu / (wall * l->threads);
    r.waits_per_op = (double)waits / all;
    r.seconds = wall / 1e6;
    for (int i = l->background; i < l->threads; i++)
        r.slowest_client_us = fmax(r.slowest_client_us, ts[i].nlat ? time_median(ts[i].lat, ts[i].nlat) : wall);
    barrier_destroy(&start);
    free(ts); free(lat); free(th);
    return r;
}

double pf_slice(bool writes) {
    return writes && pf_storage() == ST_OBJECT ? fmax(g_opt.slice_sec, 1) : g_opt.slice_sec;
}

bool pf_commit_stalled(const Run *r) { return r->max > 100000 && r->max > 10 * r->p50; }

void pf_describe_stall(const Run *r, StrBuf *out) {
    sb_printf(out, "One commit took %.0f ms while half of them took less than %.1f ms. ", r->max / 1000, r->p50 / 1000);
}

void pf_put_run(Json *j, const char *key, const Run *r) {
    char b[500];
    double ops = fmax((double)(r->ops + r->background_ops), 1);
    snprintf(b, sizeof b, "{\"threads\":%d,\"per_s\":%.0f,\"background_per_s\":%.0f,\"cpu_us_per_op\":%.3f,"
                          "\"busy\":%.2f,\"waits_per_op\":%.4f,\"p50_us\":%.2f,\"p99_us\":%.2f,\"max_us\":%.0f,"
                          "\"slowest_client_us\":%.2f,\"retries\":%lld,\"storage_reads_per_op\":%.3f,"
                          "\"storage_writes_per_op\":%.3f}", r->threads, r->rate,
             r->background_rate, r->cpu_per_op, r->busy, r->waits_per_op, r->p50, r->p99, r->max,
             r->slowest_client_us, (long long)r->retries, (double)r->use.reads / ops, (double)r->use.writes / ops);
    json_raw(j, key, b);
}

/* ---- Naming the culprit ------------------------------------------------- */

typedef struct { const HotSpot *spot; double alone, together; } Growth;

static int by_growth(const void *a, const void *b) {
    const Growth *x = a, *y = b;
    double gx = x->together - x->alone, gy = y->together - y->alone;
    return gx < gy ? 1 : gx > gy ? -1 : 0;
}

void pf_explain_growth(const HotSpot *alone, int nalone, double cpu_alone, const HotSpot *together,
                       int ntogether, double cpu_together, StrBuf *out, char cause[120]) {
    Growth g[PF_SPOTS];
    int ng = 0;
    for (int i = 0; i < ntogether && ng < PF_SPOTS; i++) {
        g[ng] = (Growth){ .spot = &together[i], .together = together[i].share * cpu_together * 1000 };
        for (int j = 0; j < nalone; j++)
            if (!strcmp(alone[j].name, together[i].name)) g[ng].alone = alone[j].share * cpu_alone * 1000;
        ng++;
    }
    qsort(g, (size_t)ng, sizeof *g, by_growth);
    bool grew = false;
    for (int i = 0; i < ng && i < 4; i++) {
        if (g[i].together - g[i].alone < 0.03 * cpu_together * 1000) break;
        grew = true;
        sb_printf(out, "%s %s%s %.0f to %.0f ns", i ? "," : "CPU per operation that grew:", g[i].spot->name,
                  g[i].spot->atomic ? " (atomic)" : "", g[i].alone, g[i].together);
    }
    if (grew) sb_append(out, ". ");
    /* The code that frees a shared value is a symptom of whoever takes the
     * references, so prefer a function near the top that does not. */
    for (int i = 0; i < ng && g[i].together - g[i].alone > 0.4 * (g[0].together - g[0].alone); i++) {
        if (g[i].together - g[i].alone < 0.03 * cpu_together * 1000) break;
        bool drop = strstr(g[i].spot->name, "_drop_") != NULL;
        if (i && drop) continue;
        snprintf(cause, 120, "%s", g[i].spot->name);
        if (!drop) break;
    }
}

void pf_explain_locks(const LockSite *site, int n, double seconds, int threads, int64_t ops, StrBuf *out) {
    bool any = false;
    for (int i = 0; i < n; i++) {
        double share = site[i].wait_us / (seconds * 1e6 * threads);
        double per_op = (double)site[i].acquired / (double)(ops > 0 ? ops : 1);
        if (share < 0.03 || site[i].threads < 2) continue;
        char name[120];
        pf_symbol_name(site[i].caller, name, sizeof name);
        sb_printf(out, "%s %s (%.1f per operation, %.0f%% of the time waiting, %d threads)",
                  any ? "," : "Waits for locks taken in:", name, per_op, share * 100, site[i].threads);
        any = true;
    }
    if (any) sb_append(out, ".");
}
