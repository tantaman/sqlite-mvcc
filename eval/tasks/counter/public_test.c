#include "evalh.h"
#include "api.h"
#include <pthread.h>

TEST(example) {
    Counter *c = counter_new(3);
    uint64_t a[] = {7, 7, 0}, b[] = {9, 5, 7, 5};
    CHECK_EQ_U64(counter_add(c, a, 3), 0, "first add");
    CHECK_EQ_U64(counter_add(c, b, 4), 2, "5 is dropped twice");
    CHECK_EQ_U64(counter_get(c, 7), 3, "count of 7");
    CHECK_EQ_U64(counter_get(c, 0), 1, "count of 0");
    CHECK_EQ_U64(counter_get(c, 5), 0, "5 is absent");
    CHECK_EQ_U64(counter_distinct(c), 3, "distinct");
    counter_free(c);
}

typedef struct { Counter *c; uint64_t *keys; uint64_t n; } job;
static void *worker(void *p) {
    job *j = p;
    for (uint64_t i = 0; i < j->n; i += 100) counter_add(j->c, j->keys + i, j->n - i < 100 ? j->n - i : 100);
    return NULL;
}

TEST(four_threads) {
    enum { N = 100000, K = 1000 };
    uint64_t *keys = malloc(N * sizeof *keys);
    for (uint64_t i = 0; i < N; i++) keys[i] = (i % K) << 32;  /* every key 100 times */
    Counter *c = counter_new(K);
    pthread_t th[4];
    job jobs[4];
    for (int t = 0; t < 4; t++) {
        jobs[t] = (job){c, keys + t * (N / 4), N / 4};
        pthread_create(&th[t], NULL, worker, &jobs[t]);
    }
    for (int t = 0; t < 4; t++) pthread_join(th[t], NULL);
    CHECK_EQ_U64(counter_distinct(c), K, "distinct");
    for (uint64_t k = 0; k < K; k++) CHECK_EQ_U64(counter_get(c, k << 32), N / K, "key %llu", (unsigned long long)k);
    counter_free(c);
    free(keys);
}
