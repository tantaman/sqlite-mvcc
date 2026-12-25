/* Sampling profiler: which functions use the CPU, and which of them spend it
 * waiting for a cache line another core holds. */

#include "pf.h"
#include "pf_stack.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/time.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#endif

/* ---- This executable's code and symbols --------------------------------- */

typedef struct { uintptr_t addr; char *name; } Sym;
static Sym *g_sym;
static int g_nsym;
static uintptr_t g_text_lo, g_text_hi, g_slide;
static size_t g_page_size = 4096;
static _Thread_local uintptr_t t_stack_lo, t_stack_hi;

void pf_stack_init_thread(void) {
#ifdef __APPLE__
    void *hi = pthread_get_stackaddr_np(pthread_self());
    size_t sz = pthread_get_stacksize_np(pthread_self());
    t_stack_hi = (uintptr_t)hi;
    t_stack_lo = t_stack_hi > sz ? t_stack_hi - sz : 0;
#elif defined(__linux__)
    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        void *lo = NULL;
        size_t sz = 0;
        if (pthread_attr_getstack(&attr, &lo, &sz) == 0) {
            t_stack_lo = (uintptr_t)lo;
            t_stack_hi = t_stack_lo + sz;
        }
        pthread_attr_destroy(&attr);
    }
#endif
}

static int by_addr(const void *a, const void *b) {
    const Sym *x = a, *y = b;
    return x->addr < y->addr ? -1 : x->addr > y->addr;
}

__attribute__((constructor)) static void load_symbols(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) g_page_size = (size_t)ps;
    pf_stack_init_thread();
    char exe[1024];
#ifdef __APPLE__
    uint32_t cap = sizeof exe;
    if (_NSGetExecutablePath(exe, &cap) != 0) return;
    unsigned long size = 0;
    g_text_lo = (uintptr_t)getsectiondata(&_mh_execute_header, "__TEXT", "__text", &size);
    g_text_hi = g_text_lo + size;
    g_slide = (uintptr_t)_dyld_get_image_vmaddr_slide(0);
#else
    extern char __executable_start, etext;
    snprintf(exe, sizeof exe, "/proc/%d/exe", (int)getpid());
    g_text_lo = (uintptr_t)&__executable_start;
    g_text_hi = (uintptr_t)&etext;
#endif
    char cmd[1100], line[1024];
    snprintf(cmd, sizeof cmd, "nm '%s' 2>/dev/null", exe);
    FILE *p = popen(cmd, "r");
    if (!p) return;
    int cap_syms = 0;
    uintptr_t main_nm = 0;
    while (fgets(line, sizeof line, p)) {
        unsigned long long addr;
        char type, name[600];
        if (sscanf(line, "%llx %c %599s", &addr, &type, name) != 3) continue;
        if (type != 't' && type != 'T' && type != 'W' && type != 'w') continue;
        if (g_nsym == cap_syms) {
            cap_syms = cap_syms ? cap_syms * 2 : 4096;
            Sym *grown = realloc(g_sym, (size_t)cap_syms * sizeof *g_sym);
            if (!grown) break;
            g_sym = grown;
        }
        const char *clean = name;
#ifdef __APPLE__
        if (*clean == '_') clean++;
#endif
        if (!strcmp(clean, "pf_symbol_name")) main_nm = (uintptr_t)addr;
        g_sym[g_nsym++] = (Sym){ (uintptr_t)addr, strdup(clean) };
    }
    pclose(p);
    /* A position-independent executable is loaded away from its nm addresses. */
    if (main_nm) g_slide = (uintptr_t)&pf_symbol_name - main_nm;
    qsort(g_sym, (size_t)g_nsym, sizeof *g_sym, by_addr);
}

bool pf_in_text(const void *pc) {
    return (uintptr_t)pc >= g_text_lo && (uintptr_t)pc < g_text_hi;
}

void pf_symbol_name(void *addr, char *out, size_t cap) {
    if (!pf_in_text(addr)) {
        Dl_info di;
        if (dladdr(addr, &di) && di.dli_sname) snprintf(out, cap, "%s", di.dli_sname);
        else snprintf(out, cap, "?");
        return;
    }
    uintptr_t a = (uintptr_t)addr - g_slide;
    int lo = 0, hi = g_nsym;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (g_sym[mid].addr <= a) lo = mid + 1; else hi = mid;
    }
    if (!lo) { snprintf(out, cap, "?"); return; }
    /* Compiled Bedrock names end in a hash of their module: name__h0123abcd. */
    const char *n = g_sym[lo - 1].name;
    const char *hash = strstr(n, "__h");
    size_t len = hash && strlen(hash) >= 11 ? (size_t)(hash - n) : strlen(n);
    snprintf(out, cap, "%.*s", (int)(len < cap ? len : cap - 1), n);
}

static bool after_call(const uint8_t *pc) {
#if defined(__x86_64__)
    if (pc[-5] == 0xE8) return true;                               /* call rel32 */
    for (int n = 2; n <= 7; n++)                                   /* call r/m */
        if (pc[-n] == 0xFF && (pc[-n + 1] & 0x38) == 0x10) return true;
    return false;
#elif defined(__aarch64__)
    if ((uintptr_t)pc & 3) return false;
    uint32_t insn;
    memcpy(&insn, pc - 4, 4);
    return (insn & 0xFC000000u) == 0x94000000u || (insn & 0xFFFFFC1Fu) == 0xD63F0000u;
#else
    return false;
#endif
}

/* Reads whatever is on the stack, which the sanitizers would object to.
 * Stays within this thread's stack, or within the current page on a fiber stack. */
__attribute__((no_sanitize("address", "thread")))
int pf_callers(const void *sp, void **out, int cap) {
    uintptr_t start = (uintptr_t)sp & ~(uintptr_t)7;
    if (!start) return 0;
    uintptr_t end = start + 160 * sizeof(uintptr_t);
    if (t_stack_lo && start >= t_stack_lo && start < t_stack_hi) {
        if (end > t_stack_hi) end = t_stack_hi;
    } else {
        uintptr_t page_end = (start & ~(uintptr_t)(g_page_size - 1)) + g_page_size;
        if (end > page_end) end = page_end;
    }
    const uintptr_t *w = (const uintptr_t *)start;
    size_t words = end > start ? (end - start) / sizeof(uintptr_t) : 0;
    int n = 0;
    for (size_t i = 0; i < words && n < cap; i++) {
        void *pc = (void *)w[i];
        if (pf_in_text(pc) && (uintptr_t)pc > g_text_lo + 8 && after_call(pc)) out[n++] = pc;
    }
    return n;
}

/* True if the instruction that ends at `pc` is an atomic read-modify-write.
 * A core stalled on one is sampled at the next instruction. */
static bool after_atomic(const uint8_t *pc) {
    if (!pf_in_text(pc) || (uintptr_t)pc < g_text_lo + 16) return false;
#if defined(__x86_64__)
    for (int back = 3; back <= 15; back++) {
        const uint8_t *p = pc - back;
        bool lock = false;
        if (*p == 0xF0) { lock = true; p++; }
        while (*p == 0x66 || *p == 0xF2 || *p == 0xF3) p++;
        if ((*p & 0xF0) == 0x40) p++;
        int imm = 0;
        if (*p == 0x0F && lock) {
            p++;
            if (*p != 0xB0 && *p != 0xB1 && *p != 0xC0 && *p != 0xC1 && *p != 0xC7) continue;
        } else if (*p == 0x86 || *p == 0x87) {
            /* xchg with memory locks without a prefix */
        } else if (lock && (*p == 0x80 || *p == 0x83)) imm = 1;
        else if (lock && *p == 0x81) imm = 4;
        else if (!lock || !(*p == 0xFE || *p == 0xFF || (*p & 0xC6) == 0x00)) continue;
        p++;
        uint8_t modrm = *p++;
        int mod = modrm >> 6, rm = modrm & 7;
        if (mod == 3) continue;
        int disp = mod == 1 ? 1 : mod == 2 ? 4 : 0;
        if (rm == 4) { if (mod == 0 && (*p & 7) == 5) disp = 4; p++; }
        else if (mod == 0 && rm == 5) disp = 4;
        if (p + disp + imm == pc) return true;
    }
    return false;
#elif defined(__aarch64__)
    uint32_t i;
    memcpy(&i, pc - 4, 4);
    return (i & 0x3F200C00u) == 0x38200000u ||  /* ldadd, swp and friends */
           (i & 0x3FA07C00u) == 0x08A07C00u ||  /* cas */
           (i & 0x3FA00000u) == 0x08000000u;    /* ldxr, stxr */
#else
    return false;
#endif
}

/* ---- Sampling ----------------------------------------------------------- */

typedef struct { void *pc, *caller; } Sample;
enum { MAX_SAMPLES = 1 << 16 };
static Sample g_samples[MAX_SAMPLES];
static atomic_int g_nsamples;
static atomic_bool g_profiling;
static atomic_int g_inflight;

static void on_sigprof(int sig, siginfo_t *si, void *ctx) {
    (void)sig; (void)si;
    if (!atomic_load_explicit(&g_profiling, memory_order_relaxed)) return;
    atomic_fetch_add_explicit(&g_inflight, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&g_profiling, memory_order_seq_cst)) {
        ucontext_t *uc = ctx;
        void *pc = NULL, *sp = NULL;
#if defined(__linux__) && defined(__x86_64__)
        pc = (void *)uc->uc_mcontext.gregs[REG_RIP]; sp = (void *)uc->uc_mcontext.gregs[REG_RSP];
#elif defined(__linux__) && defined(__aarch64__)
        pc = (void *)uc->uc_mcontext.pc; sp = (void *)uc->uc_mcontext.sp;
#elif defined(__APPLE__) && defined(__aarch64__)
        pc = (void *)uc->uc_mcontext->__ss.__pc; sp = (void *)uc->uc_mcontext->__ss.__sp;
#elif defined(__APPLE__) && defined(__x86_64__)
        pc = (void *)uc->uc_mcontext->__ss.__rip; sp = (void *)uc->uc_mcontext->__ss.__rsp;
#endif
        if (pc) {
            int i = atomic_fetch_add_explicit(&g_nsamples, 1, memory_order_relaxed);
            if (i < MAX_SAMPLES) {
                g_samples[i].pc = pc;
                g_samples[i].caller = NULL;
                /* Time in libc belongs to whoever called it. */
                if (!pf_in_text(pc)) pf_callers(sp, &g_samples[i].caller, 1);
            }
        }
    }
    atomic_fetch_sub_explicit(&g_inflight, 1, memory_order_release);
}

void pf_profile_begin(void) {
    struct sigaction sa = { .sa_sigaction = on_sigprof, .sa_flags = SA_SIGINFO | SA_RESTART };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGPROF, &sa, NULL);
    atomic_store_explicit(&g_nsamples, 0, memory_order_relaxed);
    atomic_store_explicit(&g_profiling, true, memory_order_seq_cst);
    struct itimerval it = { { 0, 1000 }, { 0, 1000 } };
    setitimer(ITIMER_PROF, &it, NULL);
}

typedef struct { char name[120]; int n, atomic; } Bucket;

static int by_samples(const void *a, const void *b) {
    return ((const Bucket *)b)->n - ((const Bucket *)a)->n;
}

int pf_profile_end(HotSpot *out, int cap, int *nout) {
    struct itimerval off = { { 0, 0 }, { 0, 0 } };
    setitimer(ITIMER_PROF, &off, NULL);
    /* A signal can still be on its way: stop recording and wait for handlers in flight. */
    atomic_store_explicit(&g_profiling, false, memory_order_seq_cst);
    while (atomic_load_explicit(&g_inflight, memory_order_acquire) > 0) {}
    int n = atomic_load_explicit(&g_nsamples, memory_order_acquire);
    if (n > MAX_SAMPLES) n = MAX_SAMPLES;
    static Bucket b[1024];
    int nb = 0;
    for (int i = 0; i < n; i++) {
        char name[120], leaf[60];
        bool atomic = false;
        if (g_samples[i].caller) {
            pf_symbol_name(g_samples[i].caller, name, 80);
            pf_symbol_name(g_samples[i].pc, leaf, sizeof leaf - 4);
            size_t used = strlen(name);
            snprintf(name + used, sizeof name - used, " > %s", leaf);
        } else {
            pf_symbol_name(g_samples[i].pc, name, sizeof name);
            atomic = after_atomic(g_samples[i].pc);
        }
        int j = 0;
        while (j < nb && strcmp(b[j].name, name)) j++;
        if (j == nb) {
            if (nb == 1024) continue;
            snprintf(b[nb].name, sizeof b[nb].name, "%s", name);
            b[nb].n = b[nb].atomic = 0;
            nb++;
        }
        b[j].n++;
        b[j].atomic += atomic;
    }
    qsort(b, (size_t)nb, sizeof *b, by_samples);
    *nout = nb < cap ? nb : cap;
    for (int i = 0; i < *nout; i++) {
        snprintf(out[i].name, sizeof out[i].name, "%s", b[i].name);
        out[i].share = n ? (double)b[i].n / n : 0;
        out[i].atomic = b[i].atomic * 2 > b[i].n;
    }
    return n;
}
