#include "evalh.h"
#include "api.h"
#include "reference.c"

static const uint64_t MAXU = 0xFFFFFFFFFFFFFFFFull;

/* counter_add on a guarded copy of the keys; checks the input is not modified. */
static uint64_t ADD(Counter *c, const uint64_t *k, uint64_t n) {
    uint64_t *g = eh_guarded_copy(k, n * sizeof *k);
    uint64_t d = counter_add(c, g, n);
    CHECK(n == 0 || memcmp(g, k, n * sizeof *k) == 0, "keys were modified");
    return d;
}

/* Compares a counter with the model on every key of `pool` plus a few absent ones. */
static void same_as_ref(Counter *c, ref_counter *m, const uint64_t *pool, uint64_t k, const char *what) {
    CHECK_EQ_U64(counter_distinct(c), ref_distinct(m), "%s: distinct", what);
    for (uint64_t i = 0; i < k && !eh_failures; i++)
        CHECK_EQ_U64(counter_get(c, pool[i]), ref_get(m, pool[i]), "%s: count of key %llx", what, (unsigned long long)pool[i]);
    uint64_t absent[] = {0x5eed5eed5eed5eedull, 3, 0x7FFFFFFFFFFFFFFFull};
    for (int i = 0; i < 3; i++) {
        int in_pool = 0;
        for (uint64_t j = 0; j < k; j++) in_pool |= pool[j] == absent[i];
        if (!in_pool) CHECK_EQ_U64(counter_get(c, absent[i]), 0, "%s: absent key", what);
    }
}

TEST(spec_example) {
    Counter *c = counter_new(3);
    uint64_t a[] = {7, 7, 0}, b[] = {9, 5, 7, 5};
    CHECK_EQ_U64(counter_distinct(c), 0, "empty");
    CHECK_EQ_U64(counter_get(c, 7), 0, "empty get");
    CHECK_EQ_U64(ADD(c, a, 3), 0, "first add");
    CHECK_EQ_U64(ADD(c, b, 4), 2, "second add drops 5 twice");
    CHECK_EQ_U64(counter_get(c, 7), 3, "7");
    CHECK_EQ_U64(counter_get(c, 0), 1, "0");
    CHECK_EQ_U64(counter_get(c, 9), 1, "9");
    CHECK_EQ_U64(counter_get(c, 5), 0, "5 was dropped");
    CHECK_EQ_U64(counter_distinct(c), 3, "distinct");
    CHECK_EQ_U64(ADD(c, a, 0), 0, "n = 0");
    counter_free(c);
}

TEST(edge_keys) {
    uint64_t e[] = {0, MAXU, 1, 0x8000000000000000ull, 0, MAXU, MAXU};
    Counter *c = counter_new(4);
    CHECK_EQ_U64(ADD(c, e, 7), 0, "edge keys fit");
    CHECK_EQ_U64(counter_get(c, 0), 2, "0");
    CHECK_EQ_U64(counter_get(c, MAXU), 3, "max");
    CHECK_EQ_U64(counter_get(c, 1), 1, "1");
    CHECK_EQ_U64(counter_get(c, 0x8000000000000000ull), 1, "2^63");
    CHECK_EQ_U64(counter_get(c, 2), 0, "2 absent");
    CHECK_EQ_U64(counter_distinct(c), 4, "distinct");
    counter_free(c);

    /* max_keys = 1: the first key wins, whatever it is (0 included) */
    uint64_t z[] = {0, 5, 0, 5, MAXU};
    c = counter_new(1);
    CHECK_EQ_U64(ADD(c, z, 5), 3, "max_keys=1 keeps only 0");
    CHECK_EQ_U64(counter_get(c, 0), 2, "0 counted twice");
    CHECK_EQ_U64(counter_get(c, 5), 0, "5 dropped");
    CHECK_EQ_U64(counter_distinct(c), 1, "one key");
    counter_free(c);
    uint64_t y[] = {MAXU, 0, MAXU};
    c = counter_new(1);
    CHECK_EQ_U64(ADD(c, y, 3), 1, "max_keys=1 keeps only max");
    CHECK_EQ_U64(counter_get(c, 0), 0, "0 dropped");
    CHECK_EQ_U64(counter_get(c, MAXU), 2, "max counted");
    counter_free(c);
}

TEST(fill_exactly) {
    eh_rng r = {3};
    uint64_t sizes[] = {1, 2, 3, 7, 8, 9, 15, 16, 17, 100, 1000, 1023, 1024, 1025, 4096, 65536};
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        uint64_t k = sizes[s], n = k + 50;
        uint64_t *pool = ref_pool(&r, n);
        Counter *c = counter_new(k);
        ref_counter *m = ref_counter_new(k);
        /* one call with everything, then the same keys again one at a time */
        CHECK_EQ_U64(ADD(c, pool, n), ref_add(m, pool, n), "max_keys=%llu: dropped", (unsigned long long)k);
        for (uint64_t i = 0; i < n; i++) {
            CHECK_EQ_U64(ADD(c, &pool[i], 1), ref_add(m, &pool[i], 1), "max_keys=%llu: re-add", (unsigned long long)k);
            if ((i & 1023) == 1023) eh_guard_free_all();
        }
        same_as_ref(c, m, pool, n, "fill");
        counter_free(c);
        ref_counter_free(m);
        free(pool);
        eh_guard_free_all();
    }
}

TEST(random_vs_reference) {
    eh_rng r = {17};
    uint64_t *buf = malloc(5000 * sizeof *buf);
    for (int iter = 0; iter < 400 && !eh_failures; iter++) {
        uint64_t k = 1 + eh_below(&r, 600);
        uint64_t max = 1 + eh_below(&r, iter % 3 == 0 ? k / 2 + 1 : k + 50);
        uint64_t *pool = ref_pool(&r, k);
        Counter *c = counter_new(max);
        ref_counter *m = ref_counter_new(max);
        int calls = 1 + (int)eh_below(&r, 6);
        for (int j = 0; j < calls; j++) {
            uint64_t n = eh_below(&r, 5000);
            ref_draw(&r, buf, n, pool, k);
            CHECK_EQ_U64(ADD(c, buf, n), ref_add(m, buf, n), "iter %d call %d (max=%llu pool=%llu n=%llu)", iter, j,
                         (unsigned long long)max, (unsigned long long)k, (unsigned long long)n);
        }
        same_as_ref(c, m, pool, k, "random");
        counter_free(c);
        ref_counter_free(m);
        free(pool);
        eh_guard_free_all();
    }
    free(buf);
}

TEST(structured_keys) {
    uint64_t n = 200000;
    uint64_t *v = malloc(n * sizeof *v);
    struct { const char *name; int shift; uint64_t mod; } pats[] = {
        {"i << 32", 32, 0}, {"i << 40", 40, 0}, {"(i % 4096) << 52", 52, 4096}, {"i", 0, 0}, {"i << 20", 20, 0},
    };
    for (size_t p = 0; p < sizeof pats / sizeof pats[0] && !eh_failures; p++) {
        for (uint64_t i = 0; i < n; i++) v[i] = (pats[p].mod ? i % pats[p].mod : i) << pats[p].shift;
        Counter *c = counter_new(1u << 18);
        ref_counter *m = ref_counter_new(1u << 18);
        CHECK_EQ_U64(ADD(c, v, n), ref_add(m, v, n), "pattern %s: dropped", pats[p].name);
        CHECK_EQ_U64(ADD(c, v, n / 2), ref_add(m, v, n / 2), "pattern %s: again", pats[p].name);
        same_as_ref(c, m, v, n, pats[p].name);
        counter_free(c);
        ref_counter_free(m);
        eh_guard_free_all();
    }
    free(v);
}

TEST(large_capacity) {
    eh_rng r = {23};
    uint64_t n = 1u << 20;
    uint64_t *v = malloc(n * sizeof *v);
    for (uint64_t i = 0; i < n; i++) v[i] = eh_next(&r);
    Counter *c = counter_new(1u << 22);  /* the largest max_keys allowed */
    CHECK_EQ_U64(ADD(c, v, n), 0, "1M distinct keys fit");
    CHECK_EQ_U64(counter_distinct(c), n, "distinct");
    for (uint64_t i = 0; i < n; i += 997) CHECK_EQ_U64(counter_get(c, v[i]), 1, "key %llu", (unsigned long long)i);
    counter_free(c);
    free(v);
}

TEST(many_counters) {
    eh_rng r = {29};
    enum { M = 64 };
    Counter *c[M];
    ref_counter *m[M];
    uint64_t *pool = ref_pool(&r, 300), buf[200];
    for (int i = 0; i < M; i++) { c[i] = counter_new(1 + (uint64_t)i * 5); m[i] = ref_counter_new(1 + (uint64_t)i * 5); }
    for (int round = 0; round < 20; round++)
        for (int i = 0; i < M; i++) {
            uint64_t n = eh_below(&r, 200);
            ref_draw(&r, buf, n, pool, 300);
            CHECK_EQ_U64(ADD(c[i], buf, n), ref_add(m[i], buf, n), "counter %d round %d", i, round);
        }
    for (int i = 0; i < M; i++) same_as_ref(c[i], m[i], pool, 300, "many");
    for (int i = M - 1; i >= 0; i -= 2) { counter_free(c[i]); ref_counter_free(m[i]); }
    for (int i = 0; i < M; i += 2) { counter_free(c[i]); ref_counter_free(m[i]); }
    free(pool);
    eh_guard_free_all();
}

/* ------------------------------------------------------------------------------------- */
/* Concurrency. Inputs are guarded copies made before the threads start.                  */

typedef struct {
    Counter *c;
    const uint64_t *keys;
    uint64_t n, chunk, seed, dropped;
} add_job;

static void *add_worker(void *p) {
    add_job *j = p;
    eh_rng r = {j->seed};
    uint64_t i = 0;
    while (i < j->n) {
        uint64_t len = j->chunk ? 1 + eh_below(&r, j->chunk) : j->n;
        if (len > j->n - i) len = j->n - i;
        j->dropped += counter_add(j->c, j->keys + i, len);
        i += len;
    }
    return NULL;
}

/* Splits keys[0..n) into t slices, adds them from t threads, returns the total dropped. */
static uint64_t add_parallel(Counter *c, const uint64_t *keys, uint64_t n, int t, uint64_t chunk, uint64_t seed) {
    add_job jobs[64];
    for (int i = 0; i < t; i++) {
        uint64_t lo = n * (uint64_t)i / (uint64_t)t, hi = n * (uint64_t)(i + 1) / (uint64_t)t;
        jobs[i] = (add_job){c, keys + lo, hi - lo, chunk, seed + (uint64_t)i, 0};
    }
    ref_run_threads(t, add_worker, jobs, sizeof jobs[0]);
    uint64_t d = 0;
    for (int i = 0; i < t; i++) d += jobs[i].dropped;
    return d;
}

TEST(threads_disjoint_slices) {
    eh_rng r = {41};
    uint64_t n = 800000, k = 50000;
    uint64_t *pool = ref_pool(&r, k), *v = malloc(n * sizeof *v);
    ref_draw(&r, v, n, pool, k);
    uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
    ref_counter *m = ref_counter_new(k);
    ref_add(m, v, n);
    Counter *c = counter_new(k);
    CHECK_EQ_U64(add_parallel(c, g, n, 8, 2000, 1), 0, "nothing dropped");
    same_as_ref(c, m, pool, k, "8 threads");
    counter_free(c);
    ref_counter_free(m);
    free(pool); free(v);
}

TEST(threads_hot_keys) {
    /* every thread hammers the same 4 keys: lost updates show up as wrong totals */
    uint64_t keys[] = {0, 42, MAXU, 0x100000000ull};
    uint64_t n = 160000;
    uint64_t *v = malloc(n * sizeof *v);
    for (uint64_t i = 0; i < n; i++) v[i] = keys[i % 4];
    uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
    Counter *c = counter_new(4);
    add_job jobs[8];
    for (int i = 0; i < 8; i++) jobs[i] = (add_job){c, g, n, 64, 100 + (uint64_t)i, 0};
    ref_run_threads(8, add_worker, jobs, sizeof jobs[0]);
    for (int i = 0; i < 8; i++) CHECK_EQ_U64(jobs[i].dropped, 0, "thread %d dropped", i);
    for (int i = 0; i < 4; i++) CHECK_EQ_U64(counter_get(c, keys[i]), 8 * n / 4, "key %d", i);
    CHECK_EQ_U64(counter_distinct(c), 4, "distinct");
    counter_free(c);
    free(v);
}

TEST(threads_same_new_keys) {
    /* all threads insert the same fresh keys at the same time, each in its own order:
       a key must end up present once, with every occurrence counted */
    eh_rng r = {43};
    uint64_t k = 40000;
    for (int round = 0; round < 3 && !eh_failures; round++) {
        uint64_t *pool = ref_pool(&r, k);
        uint64_t *perm[8];
        add_job jobs[8];
        Counter *c = counter_new(k);
        for (int t = 0; t < 8; t++) {
            uint64_t *p = malloc(k * sizeof *p);
            memcpy(p, pool, k * sizeof *p);
            if (t & 1)
                for (uint64_t i = k - 1; i > 0; i--) { uint64_t j = eh_below(&r, i + 1), x = p[i]; p[i] = p[j]; p[j] = x; }
            perm[t] = eh_guarded_copy(p, k * sizeof *p);
            free(p);
            jobs[t] = (add_job){c, perm[t], k, t < 4 ? 1 : 300, 7 + (uint64_t)t, 0};
        }
        ref_run_threads(8, add_worker, jobs, sizeof jobs[0]);
        for (int t = 0; t < 8; t++) CHECK_EQ_U64(jobs[t].dropped, 0, "round %d thread %d dropped", round, t);
        CHECK_EQ_U64(counter_distinct(c), k, "round %d distinct", round);
        for (uint64_t i = 0; i < k && !eh_failures; i++)
            CHECK_EQ_U64(counter_get(c, pool[i]), 8, "round %d key %llu", round, (unsigned long long)i);
        counter_free(c);
        free(pool);
        eh_guard_free_all();
    }
}

TEST(threads_fill_up) {
    /* more distinct keys than fit, from 8 threads: every occurrence is counted or dropped,
       and no more than max_keys keys get in */
    eh_rng r = {47};
    uint64_t sizes[] = {1, 2, 3, 1000, 4096};
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0] && !eh_failures; s++) {
        uint64_t max = sizes[s], k = 4 * max + 3, n = 320000;
        uint64_t *pool = ref_pool(&r, k), *v = malloc(n * sizeof *v);
        pool[0] = 0; pool[1] = MAXU;
        ref_draw(&r, v, n, pool, k);
        uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
        Counter *c = counter_new(max);
        uint64_t dropped = add_parallel(c, g, n, 8, 500, 3);
        uint64_t sum = 0, nonzero = 0;
        for (uint64_t i = 0; i < k; i++) {
            uint64_t x = counter_get(c, pool[i]);
            sum += x;
            nonzero += x != 0;
        }
        uint64_t d = counter_distinct(c);
        CHECK(d <= max, "max_keys=%llu: %llu keys present", (unsigned long long)max, (unsigned long long)d);
        CHECK(d >= 1, "max_keys=%llu: nothing inserted", (unsigned long long)max);
        CHECK_EQ_U64(nonzero, d, "max_keys=%llu: keys with a count vs distinct", (unsigned long long)max);
        CHECK_EQ_U64(sum + dropped, n, "max_keys=%llu: counted + dropped", (unsigned long long)max);
        counter_free(c);
        free(pool); free(v);
        eh_guard_free_all();
    }
}

typedef struct {
    Counter *c;
    const uint64_t *watch;
    int nwatch;
    uint64_t max;
    _Atomic int *stop;
    int bad;
    char why[160];
} read_job;

static void *read_worker(void *p) {
    read_job *j = p;
    uint64_t last[8] = {0}, last_d = 0;
    while (!atomic_load(j->stop) && !j->bad) {
        for (int i = 0; i < j->nwatch; i++) {
            uint64_t x = counter_get(j->c, j->watch[i]);
            if (x < last[i]) { j->bad = 1; snprintf(j->why, sizeof j->why, "count of watched key %d went %llu -> %llu", i, (unsigned long long)last[i], (unsigned long long)x); }
            last[i] = x;
        }
        uint64_t d = counter_distinct(j->c);
        if (d < last_d) { j->bad = 1; snprintf(j->why, sizeof j->why, "distinct went %llu -> %llu", (unsigned long long)last_d, (unsigned long long)d); }
        if (d > j->max) { j->bad = 1; snprintf(j->why, sizeof j->why, "distinct %llu > max_keys", (unsigned long long)d); }
        last_d = d;
    }
    return NULL;
}

typedef struct { int is_reader; add_job add; read_job read; } mixed_job;
static void *mixed_worker(void *p) {
    mixed_job *j = p;
    if (j->is_reader) return read_worker(&j->read);
    return add_worker(&j->add);
}

TEST(threads_readers_and_writers) {
    eh_rng r = {53};
    uint64_t k = 30000, n = 400000, max = 20000;
    uint64_t *pool = ref_pool(&r, k), *v = malloc(n * sizeof *v);
    ref_draw(&r, v, n, pool, k);
    uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
    Counter *c = counter_new(max);
    _Atomic int stop = 0;
    mixed_job jobs[6];
    memset(jobs, 0, sizeof jobs);
    for (int i = 0; i < 4; i++) {
        uint64_t lo = n * (uint64_t)i / 4, hi = n * (uint64_t)(i + 1) / 4;
        jobs[i].add = (add_job){c, g + lo, hi - lo, 100, 60 + (uint64_t)i, 0};
    }
    for (int i = 4; i < 6; i++) {
        jobs[i].is_reader = 1;
        jobs[i].read = (read_job){c, pool + (i - 4) * 8, 8, max, &stop, 0, ""};
    }
    /* readers run until the writers are done: start all six, join the writers by hand */
    pthread_t th[6];
    for (int i = 0; i < 6; i++) pthread_create(&th[i], NULL, mixed_worker, &jobs[i]);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    atomic_store(&stop, 1);
    for (int i = 4; i < 6; i++) pthread_join(th[i], NULL);
    for (int i = 4; i < 6; i++) CHECK(!jobs[i].read.bad, "reader %d: %s", i - 4, jobs[i].read.why);
    uint64_t dropped = 0, sum = 0;
    for (int i = 0; i < 4; i++) dropped += jobs[i].add.dropped;
    for (uint64_t i = 0; i < k; i++) sum += counter_get(c, pool[i]);
    CHECK_EQ_U64(sum + dropped, n, "counted + dropped");
    CHECK(counter_distinct(c) <= max, "distinct within max_keys");
    counter_free(c);
    free(pool); free(v);
}

typedef struct { const uint64_t *keys; uint64_t n, k; const uint64_t *pool; int bad; } own_job;
static void *own_worker(void *p) {
    own_job *j = p;
    for (int round = 0; round < 40 && !j->bad; round++) {
        Counter *c = counter_new(j->k);
        uint64_t d = counter_add(c, j->keys, j->n);
        uint64_t sum = 0;
        for (uint64_t i = 0; i < j->k; i++) sum += counter_get(c, j->pool[i]);
        if (d != 0 || sum != j->n || counter_distinct(c) > j->k) j->bad = 1 + round;
        counter_free(c);
    }
    return NULL;
}

TEST(threads_private_counters) {
    /* each thread creates, uses and frees its own counters: no state may be shared */
    eh_rng r = {59};
    own_job jobs[8];
    uint64_t *pools[8];
    for (int t = 0; t < 8; t++) {
        uint64_t k = 500 + 100 * (uint64_t)t, n = 20000;
        pools[t] = ref_pool(&r, k);
        uint64_t *v = malloc(n * sizeof *v);
        ref_draw(&r, v, n, pools[t], k);
        jobs[t] = (own_job){eh_guarded_copy(v, n * sizeof *v), n, k, pools[t], 0};
        free(v);
    }
    ref_run_threads(8, own_worker, jobs, sizeof jobs[0]);
    for (int t = 0; t < 8; t++) CHECK(!jobs[t].bad, "thread %d: wrong result in round %d", t, jobs[t].bad - 1);
    for (int t = 0; t < 8; t++) free(pools[t]);
}
