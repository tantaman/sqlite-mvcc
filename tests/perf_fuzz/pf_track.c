/*
 * Heap and lock tracking without help from the engine.
 *
 * malloc and pthread_mutex_lock are replaced in this executable, so calls from
 * either engine land here first. With tracking off, each costs one thread-local
 * test. Heap tracking needs glibc. Elsewhere those fields are left out.
 */

#include "pf.h"
#include "pf_stack.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

/* ---- Heap --------------------------------------------------------------- */

#if defined(__GLIBC__) && !PF_SANITIZED
#include <malloc.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void *__libc_memalign(size_t, size_t);
extern void __libc_free(void *);

static _Thread_local struct { bool on; int64_t live; HeapUse use; } t_heap;

static void *heap_add(void *p) {
    if (t_heap.on && p) {
        int64_t n = (int64_t)malloc_usable_size(p);
        t_heap.use.allocs++;
        t_heap.use.bytes += n;
        t_heap.live += n;
        if (t_heap.live > t_heap.use.peak) t_heap.use.peak = t_heap.live;
    }
    return p;
}

static void heap_sub(void *p) {
    if (t_heap.on && p) t_heap.live -= (int64_t)malloc_usable_size(p);
}

void *malloc(size_t n) { return heap_add(__libc_malloc(n)); }
void *calloc(size_t n, size_t m) { return heap_add(__libc_calloc(n, m)); }
void *memalign(size_t a, size_t n) { return heap_add(__libc_memalign(a, n)); }
void *aligned_alloc(size_t a, size_t n) { return heap_add(__libc_memalign(a, n)); }
void free(void *p) { heap_sub(p); __libc_free(p); }

int posix_memalign(void **out, size_t a, size_t n) {
    void *p = heap_add(__libc_memalign(a, n));
    if (!p) return ENOMEM;
    *out = p;
    return 0;
}

void *realloc(void *p, size_t n) {
    int64_t before = t_heap.on && p ? (int64_t)malloc_usable_size(p) : 0;
    void *q = __libc_realloc(p, n);
    if (q || n == 0) t_heap.live -= before;
    return heap_add(q);
}

bool pf_heap_supported(void) { return true; }
void pf_heap_begin(void) {
    t_heap.live = 0;
    t_heap.use = (HeapUse){ 0, 0, 0 };
    t_heap.on = true;
}
HeapUse pf_heap_end(void) {
    t_heap.on = false;
    return t_heap.use;
}
#else
bool pf_heap_supported(void) { return false; }
void pf_heap_begin(void) {}
HeapUse pf_heap_end(void) { return (HeapUse){ -1, -1, -1 }; }
#endif

/* ---- Locks -------------------------------------------------------------- */

#define SITES 512

typedef struct { void *lock, *caller; int64_t acquired, contended; double wait_us; } Site;
typedef struct SiteTable {
    struct SiteTable *next;
    atomic_int gen;        /* matches g_lock_gen when populated */
    atomic_int active;     /* 1 while the owning thread is inside site_note */
    atomic_bool exited;    /* set when the owning thread exits */
    Site site[SITES];
} SiteTable;

static atomic_int g_lock_gen;                 /* odd while tracking is on */
static _Atomic(SiteTable *) g_tables;
static _Thread_local int64_t t_locks;

#if !PF_SANITIZED
static _Thread_local SiteTable *t_table;
typedef int (*MutexLockFn)(pthread_mutex_t *);
typedef int (*RwLockFn)(pthread_rwlock_t *);
typedef int (*CondWaitFn)(pthread_cond_t *, pthread_mutex_t *);

static _Atomic(void *) g_real_mutex_lock;
static _Atomic(void *) g_real_rwlock_rdlock;
static _Atomic(void *) g_real_rwlock_wrlock;
static _Atomic(void *) g_real_cond_wait;
static pthread_key_t g_table_key;
static atomic_bool g_key_ready;
static _Thread_local bool t_in_track;

static void *resolve_next(_Atomic(void *) *slot, const char *name) {
    void *p = atomic_load_explicit(slot, memory_order_acquire);
    if (!p) {
        p = dlsym(RTLD_NEXT, name);
        atomic_store_explicit(slot, p, memory_order_release);
    }
    return p;
}

static void table_on_thread_exit(void *arg) {
    SiteTable *t = arg;
    /* Stop tracking on this dying thread before releasing its table. */
    t_in_track = true;
    t_table = NULL;
    atomic_store_explicit(&t->exited, true, memory_order_release);
}

__attribute__((constructor)) static void init_lock_tracking(void) {
    t_in_track = true;
    resolve_next(&g_real_mutex_lock, "pthread_mutex_lock");
    resolve_next(&g_real_rwlock_rdlock, "pthread_rwlock_rdlock");
    resolve_next(&g_real_rwlock_wrlock, "pthread_rwlock_wrlock");
    resolve_next(&g_real_cond_wait, "pthread_cond_wait");
    if (pthread_key_create(&g_table_key, table_on_thread_exit) == 0)
        atomic_store_explicit(&g_key_ready, true, memory_order_release);
    t_in_track = false;
}

static void site_note(void *lock, void *caller, double wait_us) {
    int gen = atomic_load_explicit(&g_lock_gen, memory_order_acquire);
    if (!(gen & 1)) return;
    if (!t_table) {
        t_table = calloc(1, sizeof(SiteTable));
        if (!t_table) return;
        if (atomic_load_explicit(&g_key_ready, memory_order_acquire))
            pthread_setspecific(g_table_key, t_table);
        t_table->next = atomic_load_explicit(&g_tables, memory_order_relaxed);
        while (!atomic_compare_exchange_weak(&g_tables, &t_table->next, t_table)) {}
    }
    atomic_store_explicit(&t_table->active, 1, memory_order_seq_cst);
    gen = atomic_load_explicit(&g_lock_gen, memory_order_seq_cst);
    if (gen & 1) {
        if (atomic_load_explicit(&t_table->gen, memory_order_relaxed) != gen) {
            memset(t_table->site, 0, sizeof t_table->site);
            atomic_store_explicit(&t_table->gen, gen, memory_order_relaxed);
        }
        uint64_t h = ((uintptr_t)lock * 31 + (uintptr_t)caller) * 0x9E3779B97F4A7C15ULL >> 48;
        for (int probe = 0; probe < SITES; probe++) {
            Site *s = &t_table->site[(h + (uint64_t)probe) % SITES];
            if (!s->caller) { s->lock = lock; s->caller = caller; }
            else if (s->lock != lock || s->caller != caller) continue;
            s->acquired++;
            if (wait_us > 0) { s->contended++; s->wait_us += wait_us; }
            break;
        }
    }
    atomic_store_explicit(&t_table->active, 0, memory_order_release);
}

/* The engine's own wrappers around pthread say nothing about who wanted the
 * lock, so name the first caller outside them. */
static void *lock_caller(void) {
    void *pc[4];
    int n = pf_callers(__builtin_frame_address(0), pc, 4);
    for (int i = 0; i < n; i++) {
        char name[120];
        pf_symbol_name(pc[i], name, sizeof name);
        if (!strstr(name, "mutex") && !strstr(name, "cond_") && !strstr(name, "rwlock") &&
            !strstr(name, "pthread")) return pc[i];
    }
    return n ? pc[0] : __builtin_return_address(0);
}

#define TRACKED(slot, fn_type, name, obj, try_call, wait_args) do { \
    fn_type real = NULL; \
    void *sym = resolve_next(&(slot), (name)); \
    memcpy(&real, &sym, sizeof real); \
    if (t_in_track) return real wait_args; \
    t_locks++; \
    if (!(atomic_load_explicit(&g_lock_gen, memory_order_relaxed) & 1)) return real wait_args; \
    t_in_track = true; \
    int rc = try_call; \
    double wait = 0; \
    if (rc == EBUSY) { \
        double t0 = pf_wall_us(); \
        rc = real wait_args; \
        wait = pf_wall_us() - t0; \
    } \
    site_note(obj, lock_caller(), wait); \
    t_in_track = false; \
    return rc; \
} while (0)

int pthread_mutex_lock(pthread_mutex_t *m) {
    TRACKED(g_real_mutex_lock, MutexLockFn, "pthread_mutex_lock", m, pthread_mutex_trylock(m), (m));
}
int pthread_rwlock_rdlock(pthread_rwlock_t *l) {
    TRACKED(g_real_rwlock_rdlock, RwLockFn, "pthread_rwlock_rdlock", l, pthread_rwlock_tryrdlock(l), (l));
}
int pthread_rwlock_wrlock(pthread_rwlock_t *l) {
    TRACKED(g_real_rwlock_wrlock, RwLockFn, "pthread_rwlock_wrlock", l, pthread_rwlock_trywrlock(l), (l));
}
int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
    CondWaitFn real = NULL;
    void *sym = resolve_next(&g_real_cond_wait, "pthread_cond_wait");
    memcpy(&real, &sym, sizeof real);
    if (t_in_track) return real(c, m);
    double t0 = pf_wall_us();
    int rc = real(c, m);
    if (atomic_load_explicit(&g_lock_gen, memory_order_relaxed) & 1) {
        t_in_track = true;
        site_note(c, lock_caller(), pf_wall_us() - t0);
        t_in_track = false;
    }
    return rc;
}

#endif /* !PF_SANITIZED */

bool pf_locks_supported(void) { return !PF_SANITIZED; }
int64_t pf_locks_taken(void) { return t_locks; }

void pf_locks_begin(void) {
    atomic_fetch_add_explicit(&g_lock_gen, 1, memory_order_seq_cst);
}

static int by_wait(const void *a, const void *b) {
    const LockSite *x = a, *y = b;
    if (x->wait_us != y->wait_us) return x->wait_us < y->wait_us ? 1 : -1;
    return x->acquired < y->acquired ? 1 : x->acquired > y->acquired ? -1 : 0;
}

int pf_locks_end(LockSite *out, int cap) {
    int gen = atomic_fetch_add_explicit(&g_lock_gen, 1, memory_order_seq_cst);
    static LockSite all[4 * SITES];
    int n = 0;
    SiteTable *list = atomic_exchange_explicit(&g_tables, NULL, memory_order_acq_rel);
    for (SiteTable *t = list, *next; t; t = next) {
        next = t->next;
        while (atomic_load_explicit(&t->active, memory_order_acquire) != 0) {}
        if (atomic_load_explicit(&t->gen, memory_order_relaxed) == gen) {
            for (int i = 0; i < SITES; i++) {
                Site *s = &t->site[i];
                if (!s->caller) continue;
                int j = 0;
                while (j < n && (all[j].lock != s->lock || all[j].caller != s->caller)) j++;
                if (j == n) {
                    if (n == 4 * SITES) continue;
                    all[n++] = (LockSite){ .lock = s->lock, .caller = s->caller };
                }
                all[j].acquired += s->acquired;
                all[j].contended += s->contended;
                all[j].wait_us += s->wait_us;
                all[j].threads++;
            }
        }
        if (atomic_load_explicit(&t->exited, memory_order_acquire)) {
            free(t);
        } else {
            t->next = atomic_load_explicit(&g_tables, memory_order_relaxed);
            while (!atomic_compare_exchange_weak(&g_tables, &t->next, t)) {}
        }
    }
    qsort(all, (size_t)n, sizeof *all, by_wait);
    if (n > cap) n = cap;
    memcpy(out, all, (size_t)n * sizeof *all);
    return n;
}
