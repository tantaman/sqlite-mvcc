/*
 * Audited C runtime shims for lang-maker MVCC SQLite:
 *   1. POSIX file I/O helpers (used by sqlite/cow-pager.rkt & sqlite/page-cache.rkt)
 *   2. Wall-clock, thread-local state and seed allocation (sqlite/os-runtime.rkt)
 *   3. POSIX shared memory, file locks and process supervision
 *
 * Bedrock checks the byte ranges it lends to these functions. Keep the
 * OS-specific lifetimes of descriptors, mappings and locks together here.
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <signal.h>
#include <setjmp.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <stdatomic.h>

/* =========================================================================
 * 1. POSIX File I/O primitives (for sqlite/cow-pager.rkt & sqlite/page-cache.rkt)
 * ========================================================================= */

/* Deterministic I/O & ENOSPC fault injection countdown:
 *   -1  = disabled (1 relaxed atomic load fast path, ~0.3 ns)
 *    0  = fail next pwrite / fsync / sync / truncate with -28 (ENOSPC)
 *   >0  = decrement on each write/sync/truncate and fail once it reaches 0. */
static _Atomic int64_t g_io_fail_countdown = -1;

/* Thread-local dense counter stripe index in [0 .. 15] for cache-line-isolated
 * sharded statistics (e.g. PageCache hit stripes). */
static _Atomic uint64_t g_thread_stripe_next = 0;
static _Thread_local uint64_t g_thread_stripe_id = 0;

uint64_t sqlite_thread_stripe(void) {
  uint64_t id = g_thread_stripe_id;
  if (__builtin_expect(id == 0, 0)) {
    id = (atomic_fetch_add_explicit(&g_thread_stripe_next, 1, memory_order_relaxed) & 15ULL) + 1ULL;
    g_thread_stripe_id = id;
  }
  return id - 1ULL;
}

/* Progressive contention backoff for internal leaf spinlocks (e.g. CowPager.sync_lock). */
void sqlite_os_backoff(uint64_t spins) {
  if (spins < 64ULL) {
#if defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#endif
  } else if (spins < 256ULL) {
    sched_yield();
  } else {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = (spins < 1024ULL) ? 50000L : 200000L; /* 50 us -> 200 us */
    nanosleep(&ts, NULL);
  }
}

/* Thread-local CoW page error latch (0 = OK, 1 = Corrupt, 2 = DiskIO, 3 = Busy/SHM full).
 * Preserves the first non-zero error until explicitly cleared or taken. */
static _Thread_local int32_t g_last_cow_page_err = 0;

void sqlite_io_set_page_err(int32_t code) {
  if (code == 0) {
    g_last_cow_page_err = 0;
  } else if (g_last_cow_page_err == 0) {
    g_last_cow_page_err = code;
  }
}

int32_t sqlite_io_take_page_err(void) {
  int32_t err = g_last_cow_page_err;
  g_last_cow_page_err = 0;
  return err;
}

int32_t sqlite_io_peek_page_err(void) {
  return g_last_cow_page_err;
}

void sqlite_io_restore_page_err(int32_t code) {
  g_last_cow_page_err = code;
}

void sqlite_io_inject_fail_after(int64_t n) {
  atomic_store_explicit(&g_io_fail_countdown, n, memory_order_release);
}

static inline int sqlite_io_consume_fault(void) {
  int64_t cur = atomic_load_explicit(&g_io_fail_countdown, memory_order_relaxed);
  if (cur < 0) return 0;
  while (cur >= 0) {
    if (cur == 0) return 1;
    if (atomic_compare_exchange_weak_explicit(&g_io_fail_countdown, &cur, cur - 1,
                                              memory_order_acq_rel, memory_order_relaxed)) {
      return 0;
    }
  }
  return 0;
}

/* Power-loss simulation, for tests only (off by default; one relaxed load per write/sync).
 * While enabled, sqlite_io_pwrite first saves the bytes it is about to overwrite, and a real
 * sync of that fd (sqlite_io_fsync, or sqlite_io_sync with mode > 0) forgets that fd's saved
 * entries: they are durable. sqlite_io_sim_power_loss(seed, drop_pct) then plays the part of a
 * power failure: newest first, each unsynced write is undone with probability drop_pct% (some
 * only partly, a torn write), as if it never reached the disk; any subset can survive, which
 * is what a disk may do with unsynced writes. The caller must then abandon every open handle
 * on the file (close it without using it) and reopen. */
typedef struct {
  int32_t  fd;
  uint64_t off;
  uint64_t len;
  uint8_t *old;
} SimUndoRec;

static _Atomic int32_t g_sim_on = 0;
static _Atomic int32_t g_sim_crashed = 0; /* set by a simulated power loss until the next enable */
static pthread_mutex_t g_sim_mu = PTHREAD_MUTEX_INITIALIZER;
static SimUndoRec *g_sim_log = NULL;
static size_t g_sim_n = 0, g_sim_cap = 0;

static void sim_forget_fd_locked(int32_t fd) {
  size_t w = 0;
  for (size_t i = 0; i < g_sim_n; i++) {
    if (fd < 0 || g_sim_log[i].fd == fd) {
      free(g_sim_log[i].old);
    } else {
      g_sim_log[w++] = g_sim_log[i];
    }
  }
  g_sim_n = w;
}

void sqlite_io_sim_enable(int32_t on) {
  pthread_mutex_lock(&g_sim_mu);
  sim_forget_fd_locked(-1);
  atomic_store_explicit(&g_sim_on, on ? 1 : 0, memory_order_release);
  atomic_store_explicit(&g_sim_crashed, 0, memory_order_release);
  pthread_mutex_unlock(&g_sim_mu);
}

/* Non-zero between a simulated power loss and the next sqlite_io_sim_enable: the handles open
 * at the "crash" are being abandoned, so close must not run its meta finalization (a machine
 * that lost power runs no close code). */
int32_t sqlite_io_sim_crashed(void) {
  return atomic_load_explicit(&g_sim_crashed, memory_order_acquire);
}

/* Number of unsynced writes currently recorded. */
int64_t sqlite_io_sim_pending(void) {
  pthread_mutex_lock(&g_sim_mu);
  int64_t n = (int64_t)g_sim_n;
  pthread_mutex_unlock(&g_sim_mu);
  return n;
}

static void sim_record_write(int32_t fd, uint64_t len, uint64_t off) {
  if (!atomic_load_explicit(&g_sim_on, memory_order_relaxed) || len == 0) return;
  uint8_t *old = (uint8_t *)calloc(1, (size_t)len);
  if (!old) return;
  uint64_t done = 0;
  while (done < len) {
    ssize_t r = pread(fd, old + done, (size_t)(len - done), (off_t)(off + done));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break; /* past EOF: the old bytes are zeros (calloc) */
    done += (uint64_t)r;
  }
  pthread_mutex_lock(&g_sim_mu);
  if (g_sim_n == g_sim_cap) {
    size_t nc = g_sim_cap ? g_sim_cap * 2 : 256;
    SimUndoRec *nl = (SimUndoRec *)realloc(g_sim_log, nc * sizeof(SimUndoRec));
    if (!nl) { pthread_mutex_unlock(&g_sim_mu); free(old); return; }
    g_sim_log = nl;
    g_sim_cap = nc;
  }
  g_sim_log[g_sim_n++] = (SimUndoRec){ fd, off, len, old };
  pthread_mutex_unlock(&g_sim_mu);
}

static void sim_synced(int32_t fd) {
  if (!atomic_load_explicit(&g_sim_on, memory_order_relaxed)) return;
  pthread_mutex_lock(&g_sim_mu);
  sim_forget_fd_locked(fd);
  pthread_mutex_unlock(&g_sim_mu);
}

/* Returns the number of writes undone (wholly or partly). Clears the log. */
int64_t sqlite_io_sim_power_loss(uint64_t seed, uint32_t drop_pct) {
  uint64_t x = seed ? seed : 0x9E3779B97F4A7C15ULL;
  int64_t dropped = 0;
  pthread_mutex_lock(&g_sim_mu);
  for (size_t k = g_sim_n; k > 0; k--) {
    SimUndoRec *r = &g_sim_log[k - 1];
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    if ((x % 100) >= drop_pct) continue;
    uint64_t n = r->len;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    if ((x & 3) == 0 && n > 1) n = 1 + (x >> 8) % (n - 1); /* torn: only a prefix is lost */
    uint64_t done = 0;
    while (done < n) {
      ssize_t w = pwrite(r->fd, r->old + done, (size_t)(n - done), (off_t)(r->off + done));
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) break;
      done += (uint64_t)w;
    }
    dropped++;
  }
  sim_forget_fd_locked(-1);
  atomic_store_explicit(&g_sim_crashed, 1, memory_order_release);
  pthread_mutex_unlock(&g_sim_mu);
  return dropped;
}

int32_t sqlite_io_open(const uint8_t *path, uint64_t path_len) {
  char buf[4096];
  uint64_t n = path_len < 4095 ? path_len : 4095;
  if (n > 0 && path) memcpy(buf, path, (size_t)n);
  buf[n] = '\0';
  int fd;
  do {
    fd = open(buf, O_RDWR | O_CREAT, 0644);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

int32_t sqlite_io_open_ro(const uint8_t *path, uint64_t path_len) {
  if (!path || path_len == 0) return -1;
  char buf[4096];
  uint64_t n = path_len < 4095 ? path_len : 4095;
  memcpy(buf, path, (size_t)n);
  buf[n] = '\0';
  int fd;
  do {
    fd = open(buf, O_RDONLY);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }
  return fd;
}

int32_t sqlite_io_close(int32_t fd) {
  if (fd < 0) return 0;
  return close(fd);
}

int64_t sqlite_io_pread(int32_t fd, uint8_t *buf, uint64_t len, uint64_t off) {
  if (fd < 0) return -1;
  uint64_t done = 0;
  while (done < len) {
    ssize_t r = pread(fd, buf + done, (size_t)(len - done), (off_t)(off + done));
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) break;
    done += (uint64_t)r;
  }
  return (int64_t)done;
}

/* Read-only magic check for standard SQLite 3 / 2.1 database files.
 * Never creates, modifies, or opens a `-shm` sidecar, and works on read-only files. */
int32_t sqlite_io_is_sqlite_file(const uint8_t *path, uint64_t path_len) {
  if (!path || path_len == 0) return 0;
  char buf[4096];
  uint64_t n = path_len < 4095 ? path_len : 4095;
  memcpy(buf, path, (size_t)n);
  buf[n] = '\0';
  int fd;
  do {
    fd = open(buf, O_RDONLY | O_NONBLOCK);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return 0;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return 0;
  }
  uint8_t hdr[48];
  int64_t r = sqlite_io_pread(fd, hdr, sizeof(hdr), 0);
  close(fd);
  if (r >= 16 && memcmp(hdr, "SQLite format 3\0", 16) == 0) return 1;
  if (r >= 48 && memcmp(hdr, "** This file contains an SQLite 2.1 database **\0", 48) == 0) return 1;
  return 0;
}

int64_t sqlite_io_pwrite(int32_t fd, const uint8_t *buf, uint64_t len, uint64_t off) {
  if (fd < 0) return -1;
  if (sqlite_io_consume_fault()) {
    errno = ENOSPC;
    return -28;
  }
  sim_record_write(fd, len, off);
  uint64_t done = 0;
  while (done < len) {
    ssize_t w = pwrite(fd, buf + done, (size_t)(len - done), (off_t)(off + done));
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (w == 0) {
      errno = EIO;
      return -1;
    }
    done += (uint64_t)w;
  }
  return (int64_t)done;
}

int32_t sqlite_io_fsync(int32_t fd) {
  if (fd < 0) return -1;
  if (sqlite_io_consume_fault()) {
    errno = ENOSPC;
    return -28;
  }
  int rc;
  do {
    rc = fsync(fd);
  } while (rc < 0 && errno == EINTR);
  if (rc == 0) sim_synced(fd);
  return rc;
}

/* Configurable durability sync mode:
 *   0 = OFF             : no-op (skip sync)
 *   1 = NORMAL          : Linux fdatasync(fd) (data + size metadata, skips mtime/atime);
 *                         macOS/other POSIX fsync(fd)
 *   2 = FULL            : Linux fsync(fd) (full data + inode metadata durability on
 *                         ext4/xfs/btrfs because CoW commits append/truncate pages);
 *                         macOS fsync(fd) (matches SQLite macOS PRAGMA fullfsync=OFF default)
 *   3 = EXTRA/FULLFSYNC : macOS fcntl(fd, F_FULLFSYNC) (with fsync fallback);
 *                         Linux fsync(fd) (full data + metadata durability; directory
 *                         entry creation is also synced via sqlite_io_dir_sync on open). */
int32_t sqlite_io_sync(int32_t fd, int32_t mode) {
  if (mode <= 0) return 0;
  if (fd < 0) return -1;
  if (sqlite_io_consume_fault()) {
    errno = ENOSPC;
    return -28;
  }
  int rc;
#if defined(__APPLE__) && defined(F_FULLFSYNC)
  if (mode >= 3) {
    do {
      rc = fcntl(fd, F_FULLFSYNC);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) { sim_synced(fd); return 0; }
    /* Fallback to fsync if the filesystem does not support F_FULLFSYNC */
  }
#elif defined(__linux__)
  if (mode == 1) {
    do {
      rc = fdatasync(fd);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) sim_synced(fd);
    return rc;
  }
#endif
  do {
    rc = fsync(fd);
  } while (rc < 0 && errno == EINTR);
  if (rc == 0) sim_synced(fd);
  return rc;
}

int32_t sqlite_io_dir_sync(const uint8_t *path, uint64_t plen) {
  char dirbuf[4096];
  if (!path || plen == 0) {
    dirbuf[0] = '.';
    dirbuf[1] = '\0';
  } else {
    uint64_t n = plen < 4095 ? plen : 4095;
    memcpy(dirbuf, path, (size_t)n);
    dirbuf[n] = '\0';
    char *slash = strrchr(dirbuf, '/');
    if (!slash) {
      dirbuf[0] = '.';
      dirbuf[1] = '\0';
    } else if (slash == dirbuf) {
      dirbuf[1] = '\0';
    } else {
      *slash = '\0';
    }
  }
  int flags = O_RDONLY;
#ifdef O_DIRECTORY
  flags |= O_DIRECTORY;
#endif
  int dirfd;
  do {
    dirfd = open(dirbuf, flags);
  } while (dirfd < 0 && errno == EINTR);
  if (dirfd < 0) return 0;
  int rc;
  do {
    rc = fsync(dirfd);
  } while (rc < 0 && errno == EINTR);
  int saved_errno = errno;
  close(dirfd);
  if (rc < 0 && saved_errno != EINVAL && saved_errno != EROFS
#ifdef ENOTSUP
      && saved_errno != ENOTSUP
#endif
#if defined(EOPNOTSUPP) && (!defined(ENOTSUP) || EOPNOTSUPP != ENOTSUP)
      && saved_errno != EOPNOTSUPP
#endif
  ) {
    return -1;
  }
  return 0;
}

int64_t sqlite_io_size(int32_t fd) {
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0) return -1;
  return (int64_t)st.st_size;
}

int64_t sqlite_io_file_size(int32_t fd) {
  return sqlite_io_size(fd);
}

int32_t sqlite_io_truncate(int32_t fd, uint64_t size) {
  if (fd < 0) return -1;
  if (sqlite_io_consume_fault()) {
    errno = ENOSPC;
    return -28;
  }
  int rc;
  do {
    rc = ftruncate(fd, (off_t)size);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

/* =========================================================================
 * 2. Wall-clock and thread-local storage for the Clock and Random effects
 * ========================================================================= */

int64_t sqlite_os_unixepoch(void) {
  return (int64_t)time(NULL);
}

int64_t sqlite_os_unix_millis(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return (int64_t)time(NULL) * 1000;
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t sqlite_os_local_offset_seconds(int64_t unix_sec) {
  time_t t = (time_t)unix_sec;
  struct tm local;
  return localtime_r(&t, &local) ? (int64_t)local.tm_gmtoff : 0;
}

static _Atomic uint64_t g_prng_seed_seq = 1;
static _Thread_local uint64_t g_prng_state = 0;

/* The SQL Random effect owns the generator. Keep the thread-local state
 * here and allocate one distinct initial sequence number per thread. */
uint64_t sqlite_os_random_state(void) {
  return g_prng_state;
}

void sqlite_os_random_store(uint64_t state) {
  g_prng_state = state;
}

uint64_t sqlite_os_random_sequence(void) {
  return atomic_fetch_add_explicit(&g_prng_seed_seq, 1, memory_order_relaxed);
}

/* =========================================================================
 * 3. Cross-Process POSIX `.shm` Snapshot Table & `fcntl` Writer Lock
 * ========================================================================= */

#define MVCC_SHM_MAGIC   0x4D56434353484D33ULL /* "MVCCSHM3" */
#define MVCC_SHM_SLOTS   254
#define MVCC_SHM_SIZE    24576 /* 8320 + 254 * 64 */
#define MVCC_SHM_META_LEN 4096 /* publish the entire checksummed meta, including deltas */

typedef struct {
  _Atomic uint32_t pid;      /* 0 = free; >0 = owning OS PID */
  _Atomic uint32_t active;   /* 1 = pinned, 0 = idle */
  _Atomic uint64_t snap_ver; /* UINT64_MAX if no active snapshot; else pinned commit_seq */
  uint64_t pad[6];           /* 64-byte cache-line aligned */
} MvccShmReaderSlot;

typedef struct {
  _Atomic uint64_t magic;            /* MVCC_SHM_MAGIC */
  _Atomic uint64_t commit_seq;       /* latest durable committed txid */
  _Atomic uint64_t meta_slot;        /* 0 or 1 (latest valid dual-meta page) */
  _Atomic uint64_t next_rowid;       /* synced monotonic rowid */
  _Atomic uint64_t next_table_epoch; /* synced monotonic table epoch */
  _Atomic uint64_t next_index_epoch; /* synced monotonic index epoch */
  _Atomic uint64_t total_commits;    /* cross-process durable commits */
  _Atomic uint64_t init_done;        /* 1 once initialized */
  /* Newest published txid known durable with its pages (an fsync followed its writes). Only
   * raised to a txid already published in commit_seq, so a writer that dies before publishing
   * leaves it unchanged; the next writer then picks the same meta slot it did. */
  _Atomic uint64_t durable_txid;
  /* The published meta, double-buffered: a writer fills the buffer `meta_idx` does not name
   * (its `seq` odd while it does), then flips `meta_idx`. Readers in other processes load the
   * newest published meta from here, never a meta slot a writer may be rewriting, or one a
   * writer that died before publishing left behind. seq 0 = never published. */
  _Atomic uint64_t meta_idx;
  struct {
    _Atomic uint64_t seq;
    uint8_t bytes[MVCC_SHM_META_LEN];
  } meta_buf[2];
  _Atomic uint64_t vacuum_pid;       /* 0 = idle; >0 = PID executing VACUUM (offset 8288) */
  uint64_t hdr_pad[3];
  MvccShmReaderSlot readers[MVCC_SHM_SLOTS];
} MvccShmRegion;

_Static_assert(sizeof(MvccShmReaderSlot) == 64, "MvccShmReaderSlot must be 64 bytes");
_Static_assert(sizeof(MvccShmRegion) == MVCC_SHM_SIZE, "unexpected MvccShmRegion size");

/*
 * Process-local refcounted inode entry keyed by (st_dev, st_ino).
 *
 * POSIX fcntl locks are per-process (not per-thread), AND closing ANY fd
 * referencing an inode immediately releases ALL fcntl locks held by the
 * current process on that inode. Sharing one refcounted fd + pthread_mutex_t
 * per (dev, ino) inside a process guarantees both multi-thread and
 * multi-process mutual exclusion with zero fcntl close hazards.
 */
#define MVCC_SHM_STICKY_MAX        64
#define MVCC_SHM_PER_PROC_SOFT_CAP 64u
#define MVCC_SHM_OVF_MAX           (1u << 20)
#define SHM_STICKY_COUNT_MASK      0x3FFFFFFFu
#define SHM_STICKY_DETACHED        0x40000000u
#define SHM_STICKY_BUSY            0x80000000u

typedef struct {
  _Atomic uint32_t state; /* bits 0..29: refcount; bit 30: DETACHED; bit 31: BUSY */
  uint8_t pad[124];       /* isolate each sticky slot to its own 128B cache-line pair */
} ShmStickyState;

typedef struct {
  uint64_t snap_ver; /* UINT64_MAX if no active snapshot; else pinned commit_seq */
  int32_t  next_free;
  uint32_t active;   /* 1 = pinned entry, 0 = on free-list */
} ShmOvfEntry;

typedef struct MvccShmInode {
  dev_t dev;
  ino_t ino;
  uint64_t gen;
  int fd;
  _Atomic int use_ofd; /* 1 = Linux/macOS F_OFD_SETLK(W) active; 0 = POSIX F_SETLK(W) */
  MvccShmRegion *region;
  _Atomic uint64_t refcount;
  _Atomic uint32_t dead;
  pthread_mutex_t writer_mu;
  pthread_mutex_t slot_mu;
  uint64_t owned_slots[4]; /* 256-bit mask of reader slots locked by this process */
  uint32_t owned_slot_count;
  int32_t  overflow_slot;  /* -1 if inactive; else OS .shm anchor slot [0..253] publishing ovf_min_ver */
  ShmOvfEntry *ovf_entries;
  uint32_t ovf_cap;
  uint32_t ovf_active;
  int32_t  ovf_free_head;
  uint64_t ovf_min_ver;
  char *shm_path;          /* saved path for reopening a fresh OFD in forked children */
  int inherited_ofd;       /* 1 if post-fork OFD reopen failed (fall back to kill check) */
  struct MvccShmInode *next;
  ShmStickyState sticky[MVCC_SHM_STICKY_MAX]; /* indexed by even slot >> 1 (slots 0,2,...,126) */
} MvccShmInode;

/* Guard every dereference of mmap'd `inode->region` against SIGBUS when `-shm`
 * is externally truncated below `MVCC_SHM_SIZE` while open.
 *
 * Two-tier zero-TOCTOU design:
 *   1. Scoped chained SIGBUS fault guard (`sigsetjmp(buf, 0)` — pure userspace
 *      register save, 0 syscalls, 0 kernel lock contention) catches any SIGBUS
 *      whose `si_addr` falls inside `[inode->region, inode->region + MVCC_SHM_SIZE)`,
 *      marks `inode->dead = 1`, latches `sqlite_io_set_page_err(2)`, and returns
 *      a safe sentinel. Any unrelated SIGBUS chains cleanly to the prior handler.
 *   2. Writer lock acquisition, lifecycle and health paths additionally
 *      check the size with fstat. Publication under that lock can use
 *      the same scoped guard as readers without repeating the syscall. */
typedef struct {
  sigjmp_buf jmp;
  uintptr_t  region_lo;
  uintptr_t  region_hi;
  volatile sig_atomic_t active;
} ShmFaultGuard;

static _Thread_local ShmFaultGuard g_shm_fault_guard;
static pthread_once_t g_shm_sigbus_once = PTHREAD_ONCE_INIT;
static struct sigaction g_prev_sigbus;

static void shm_sigbus_handler(int sig, siginfo_t *info, void *ucontext) {
  ShmFaultGuard *fg = &g_shm_fault_guard;
  if (fg->active) {
    uintptr_t addr = info ? (uintptr_t)info->si_addr : 0;
    if (addr >= fg->region_lo && addr < fg->region_hi) {
      fg->active = 0;
      siglongjmp(fg->jmp, 1);
    }
  }
  if ((g_prev_sigbus.sa_flags & SA_SIGINFO) && g_prev_sigbus.sa_sigaction) {
    g_prev_sigbus.sa_sigaction(sig, info, ucontext);
    return;
  }
  if (!(g_prev_sigbus.sa_flags & SA_SIGINFO) &&
      g_prev_sigbus.sa_handler != SIG_DFL &&
      g_prev_sigbus.sa_handler != SIG_IGN &&
      g_prev_sigbus.sa_handler != NULL) {
    g_prev_sigbus.sa_handler(sig);
    return;
  }
  struct sigaction dfl;
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  sigaction(sig, &dfl, NULL);
  raise(sig);
}

static void shm_sigbus_install(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = shm_sigbus_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigaction(SIGBUS, &sa, &g_prev_sigbus);
}

#define SHM_GUARD_BEGIN(inode_ptr)                                            \
  do {                                                                        \
    ShmFaultGuard *_sfg = &g_shm_fault_guard;                                 \
    ShmFaultGuard _prev_sfg = *_sfg;                                          \
    _sfg->region_lo = (uintptr_t)(inode_ptr)->region;                         \
    _sfg->region_hi = _sfg->region_lo + MVCC_SHM_SIZE;                        \
    _sfg->active = 1;                                                         \
    atomic_signal_fence(memory_order_seq_cst);                                \
    if (sigsetjmp(_sfg->jmp, 0) != 0) {                                       \
      *_sfg = _prev_sfg;                                                      \
      atomic_store_explicit(&(inode_ptr)->dead, 1u, memory_order_release);    \
      sqlite_io_set_page_err(2);

#define SHM_GUARD_BODY                                                        \
    } else {

#define SHM_GUARD_END()                                                       \
      atomic_signal_fence(memory_order_seq_cst);                              \
      *_sfg = _prev_sfg;                                                      \
    }                                                                         \
  } while (0)

static inline int shm_inode_fast_alive(MvccShmInode *inode) {
  if (!inode || !inode->region || inode->fd < 0) {
    sqlite_io_set_page_err(2);
    return 0;
  }
  if (atomic_load_explicit(&inode->dead, memory_order_acquire)) {
    sqlite_io_set_page_err(2);
    return 0;
  }
  return 1;
}

static inline int shm_inode_alive(MvccShmInode *inode) {
  if (!shm_inode_fast_alive(inode)) return 0;
  struct stat st;
  if (fstat(inode->fd, &st) != 0 || st.st_size < MVCC_SHM_SIZE) {
    atomic_store_explicit(&inode->dead, 1u, memory_order_release);
    sqlite_io_set_page_err(2);
    return 0;
  }
  return 1;
}

static pthread_mutex_t g_shm_table_mu = PTHREAD_MUTEX_INITIALIZER;
static MvccShmInode *g_shm_table = NULL;
static uint64_t g_shm_inode_gen = 1;

#define MVCC_SHM_TLS_MAX        4
#define MVCC_SHM_TLS_POOL_SIZE  256
#define MVCC_SHM_NONSTICKY_FLAG 0x40000000
#define MVCC_SHM_OVERFLOW_FLAG  0x20000000
#define MVCC_SHM_OVF_IDX_MASK   (~(MVCC_SHM_NONSTICKY_FLAG | MVCC_SHM_OVERFLOW_FLAG))

typedef struct {
  dev_t dev;
  ino_t ino;
  int32_t slot;        /* -1 if unused */
  uint32_t owner_pid;  /* cached pid when claimed */
  uint32_t depth;      /* reentrancy depth on this thread */
  uint64_t inode_gen;  /* MvccShmInode generation */
} ShmTlsEntry;

typedef struct {
  _Atomic uint32_t in_use; /* 1 if owned by a live thread, 0 if free (pool entries) */
  uint8_t is_heap;         /* 0 = static pool, 1 = calloc overflow */
  ShmTlsEntry entries[MVCC_SHM_TLS_MAX];
} __attribute__((aligned(128))) ShmTlsState;

static ShmTlsState g_shm_tls_pool[MVCC_SHM_TLS_POOL_SIZE];
static pthread_once_t g_shm_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_shm_tls_key;
static _Atomic uint32_t g_shm_cached_pid = 0;
static _Thread_local ShmTlsState *g_shm_tls = NULL;

/* glibc does not cache getpid(), so each call is a system call. Once shm_tls_init has
 * run, g_shm_cached_pid holds the pid and its atfork handler refreshes it in a child. */
static inline uint32_t shm_my_pid(void) {
  uint32_t pid = atomic_load_explicit(&g_shm_cached_pid, memory_order_relaxed);
  return pid ? pid : (uint32_t)getpid();
}

/*
 * Lock or unlock byte 0 of the `-shm` file.
 * On Linux >= 3.15 (_GNU_SOURCE), prefer Open File Description locks
 * (F_OFD_SETLKW / F_OFD_SETLK), which are bound to the open file description
 * rather than the process and are immune to accidental unlock when closing an
 * unrelated fd to the same inode. Falls back transparently to POSIX F_SETLK(W)
 * if the kernel/filesystem returns EINVAL, tracking the active mode in `*use_ofd`
 * so lock and unlock always use the matching fcntl command.
 */
static int shm_fcntl_lock_byte(int fd, off_t off, short lock_type, int blocking, _Atomic int *use_ofd) {
  struct flock fl;
  memset(&fl, 0, sizeof(fl));
  fl.l_type   = lock_type;
  fl.l_whence = SEEK_SET;
  fl.l_start  = off;
  fl.l_len    = 1;
  fl.l_pid    = 0; /* required to be 0 for Linux F_OFD_* locks */

  int r;
#if defined(F_OFD_SETLKW) && defined(F_OFD_SETLK)
  if (!use_ofd || atomic_load_explicit(use_ofd, memory_order_relaxed)) {
    int ofd_cmd = blocking ? F_OFD_SETLKW : F_OFD_SETLK;
    do {
      r = fcntl(fd, ofd_cmd, &fl);
    } while (r == -1 && errno == EINTR);
    if (r == 0) {
      if (use_ofd && atomic_load_explicit(use_ofd, memory_order_relaxed) != 1) {
        atomic_store_explicit(use_ofd, 1, memory_order_relaxed);
      }
      return 0;
    }
    if (lock_type == F_UNLCK || errno != EINVAL) {
      return r;
    }
    /* Kernel/FS does not support OFD locks: fall back to POSIX F_SETLK(W). */
    if (use_ofd) atomic_store_explicit(use_ofd, 0, memory_order_relaxed);
  }
#else
  (void)use_ofd;
#endif
  int posix_cmd = blocking ? F_SETLKW : F_SETLK;
  do {
    r = fcntl(fd, posix_cmd, &fl);
  } while (r == -1 && errno == EINTR);
  return r;
}

static int shm_fcntl_lock_byte0(int fd, short lock_type, int blocking, _Atomic int *use_ofd) {
  return shm_fcntl_lock_byte(fd, 0, lock_type, blocking, use_ofd);
}

static inline off_t shm_slot_lock_offset(int32_t slot) {
  return (off_t)MVCC_SHM_SIZE + (off_t)slot;
}

static int shm_fcntl_lock_slot(MvccShmInode *inode, int32_t slot, short lock_type) {
  return shm_fcntl_lock_byte(inode->fd, shm_slot_lock_offset(slot), lock_type, 0, &inode->use_ofd);
}

static inline int shm_inode_owns_slot_locked(const MvccShmInode *inode, int32_t slot) {
  return (inode->owned_slots[slot >> 6] & (1ULL << (slot & 63))) != 0ULL;
}

static inline void shm_inode_set_slot_locked(MvccShmInode *inode, int32_t slot) {
  uint64_t bit = 1ULL << (slot & 63);
  if ((inode->owned_slots[slot >> 6] & bit) == 0ULL) {
    inode->owned_slots[slot >> 6] |= bit;
    inode->owned_slot_count++;
  }
}

static inline void shm_inode_clr_slot_locked(MvccShmInode *inode, int32_t slot) {
  uint64_t bit = 1ULL << (slot & 63);
  if ((inode->owned_slots[slot >> 6] & bit) != 0ULL) {
    inode->owned_slots[slot >> 6] &= ~bit;
    if (inode->owned_slot_count > 0) inode->owned_slot_count--;
  }
}

static inline uint64_t shm_meta_be64(const uint8_t *p) {
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
         ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
         ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
         ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

/* Read big-endian txid from a 4096-byte CowMetaHdr page (offset 8). */
static inline uint64_t shm_meta_txid(const uint8_t *buf) {
  return shm_meta_be64(buf + 8);
}

static MvccShmInode *shm_table_find_locked(dev_t dev, ino_t ino) {
  for (MvccShmInode *it = g_shm_table; it != NULL; it = it->next) {
    if (it->dev == dev && it->ino == ino &&
        atomic_load_explicit(&it->dead, memory_order_acquire) == 0u) {
      return it;
    }
  }
  return NULL;
}

/* Check whether `pid` has exited (fallback only when kernel fcntl locks are unavailable):
 *   kill(pid, 0) == 0                     -> ALIVE (return 0)
 *   kill(pid, 0) == -1 && errno == EPERM  -> ALIVE under another UID (return 0)
 *   kill(pid, 0) == -1 && errno == ESRCH  -> DEAD (return 1, safe to reclaim) */
static int shm_pid_is_dead(uint32_t pid, uint32_t my_pid) {
  if (pid == 0 || pid == my_pid) return 0;
  if (pid > (uint32_t)INT32_MAX) return 0;
  return (kill((pid_t)pid, 0) == -1 && errno == ESRCH) ? 1 : 0;
}

/* Kernel-enforced dead-reader check immune to PID reuse and cross-UID EPERM.
 * When `pid` belongs to another process, tries a non-blocking F_WRLCK on byte
 * `MVCC_SHM_SIZE + slot`. If another live process owns that slot, the kernel
 * returns EACCES/EAGAIN; if the owner crashed or was SIGKILL'd, the kernel
 * already released the lock so F_WRLCK succeeds and we safely reclaim the slot.
 * Returns 1 if dead (and cleared if `reclaim != 0`), 0 if alive. */
static int shm_slot_is_dead_or_reclaim(MvccShmInode *inode, int32_t slot,
                                       uint32_t pid, uint32_t my_pid, int reclaim) {
  if (pid == 0 || pid == my_pid) return 0;
  if (inode->inherited_ofd) {
    if (!shm_pid_is_dead(pid, my_pid)) return 0;
    if (reclaim) {
      MvccShmRegion *reg = inode->region;
      SHM_GUARD_BEGIN(inode) {
      } SHM_GUARD_BODY {
        MvccShmReaderSlot *s = &reg->readers[slot];
        uint32_t expected = pid;
        if (atomic_compare_exchange_strong_explicit(&s->pid, &expected, my_pid,
                                                    memory_order_acq_rel, memory_order_relaxed)) {
          atomic_store_explicit(&s->active, 0u, memory_order_release);
          atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
          atomic_store_explicit(&s->pid, 0u, memory_order_release);
        }
      } SHM_GUARD_END();
    }
    return 1;
  }
  pthread_mutex_lock(&inode->slot_mu);
  if (shm_inode_owns_slot_locked(inode, slot)) {
    pthread_mutex_unlock(&inode->slot_mu);
    return 0;
  }
  int lrc = shm_fcntl_lock_slot(inode, slot, F_WRLCK);
  if (lrc == 0) {
    /* No other live process holds the kernel byte lock on this slot. */
    if (reclaim) {
      MvccShmRegion *reg = inode->region;
      SHM_GUARD_BEGIN(inode) {
        /* truncated; unlock and report dead */
      } SHM_GUARD_BODY {
        MvccShmReaderSlot *s = &reg->readers[slot];
        if (atomic_load_explicit(&s->pid, memory_order_acquire) == pid) {
          atomic_store_explicit(&s->active, 0u, memory_order_release);
          atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
          atomic_store_explicit(&s->pid, 0u, memory_order_release);
        }
      } SHM_GUARD_END();
    }
    shm_fcntl_lock_slot(inode, slot, F_UNLCK);
    pthread_mutex_unlock(&inode->slot_mu);
    return 1;
  }
  int err = errno;
  pthread_mutex_unlock(&inode->slot_mu);
  if (err == EACCES || err == EAGAIN) {
    return 0; /* Another live process holds the slot lock. */
  }
  /* Filesystem lacks fcntl lock support (ENOLCK/ENOSYS/EOPNOTSUPP): fall back. */
  return shm_pid_is_dead(pid, my_pid);
}

static void shm_tls_init(void);

static int64_t shm_open_impl(const uint8_t *db_path, uint64_t path_len, int read_only) {
  if (!db_path || path_len == 0 || path_len > 4090) return 0;
  pthread_once(&g_shm_sigbus_once, shm_sigbus_install);
  pthread_once(&g_shm_tls_once, shm_tls_init);

  char db_buf[4096];
  memcpy(db_buf, db_path, (size_t)path_len);
  db_buf[path_len] = '\0';

  char shm_path[4096];
  memcpy(shm_path, db_path, (size_t)path_len);
  memcpy(shm_path + path_len, "-shm", 5); /* includes NUL terminator */

  pthread_mutex_lock(&g_shm_table_mu);

  /* Fast path: if already mapped in this process, reuse without calling open()/close()! */
  struct stat st;
  if (stat(shm_path, &st) == 0) {
    MvccShmInode *existing = shm_table_find_locked(st.st_dev, st.st_ino);
    if (existing) {
      atomic_fetch_add_explicit(&existing->refcount, 1ULL, memory_order_acq_rel);
      pthread_mutex_unlock(&g_shm_table_mu);
      return (int64_t)(uintptr_t)existing;
    }
  }

  int open_flags = O_RDWR | O_CREAT | O_CLOEXEC;
  if (read_only && access(db_buf, W_OK) != 0) {
    open_flags = O_RDWR | O_CLOEXEC;
  }

  int fd;
  do {
    fd = (open_flags & O_CREAT) ? open(shm_path, open_flags, 0644) : open(shm_path, open_flags);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) {
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  if (fstat(fd, &st) != 0) {
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  /* Guard against rare symlink/create race targeting an already-open inode in this process. */
  MvccShmInode *race_existing = shm_table_find_locked(st.st_dev, st.st_ino);
  if (race_existing) {
    /* Wait for writer_mu & slot_mu so close(fd) cannot drop active POSIX fcntl locks. */
    pthread_mutex_lock(&race_existing->writer_mu);
    pthread_mutex_lock(&race_existing->slot_mu);
    close(fd);
    if (!atomic_load_explicit(&race_existing->use_ofd, memory_order_relaxed)) {
      for (int32_t s = 0; s < MVCC_SHM_SLOTS; s++) {
        if (shm_inode_owns_slot_locked(race_existing, s)) {
          (void)shm_fcntl_lock_slot(race_existing, s, F_WRLCK);
        }
      }
    }
    pthread_mutex_unlock(&race_existing->slot_mu);
    pthread_mutex_unlock(&race_existing->writer_mu);
    atomic_fetch_add_explicit(&race_existing->refcount, 1ULL, memory_order_acq_rel);
    pthread_mutex_unlock(&g_shm_table_mu);
    return (int64_t)(uintptr_t)race_existing;
  }

  /* Serialize cross-process initial ftruncate + magic initialization on byte 0. */
  _Atomic int init_ofd = 1;
  if (shm_fcntl_lock_byte0(fd, F_WRLCK, 1, &init_ofd) != 0) {
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  if (fstat(fd, &st) != 0) {
    shm_fcntl_lock_byte0(fd, F_UNLCK, 0, &init_ofd);
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  if (st.st_size < MVCC_SHM_SIZE) {
    int trc;
    do {
      trc = ftruncate(fd, MVCC_SHM_SIZE);
    } while (trc != 0 && errno == EINTR);
    if (trc != 0) {
      shm_fcntl_lock_byte0(fd, F_UNLCK, 0, &init_ofd);
      close(fd);
      pthread_mutex_unlock(&g_shm_table_mu);
      return 0;
    }
  }

  void *mapped = mmap(NULL, MVCC_SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (mapped == MAP_FAILED) {
    shm_fcntl_lock_byte0(fd, F_UNLCK, 0, &init_ofd);
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  /* Verify backing file wasn't externally truncated between ftruncate() and mmap(). */
  if (fstat(fd, &st) != 0 || st.st_size < MVCC_SHM_SIZE) {
    munmap(mapped, MVCC_SHM_SIZE);
    shm_fcntl_lock_byte0(fd, F_UNLCK, 0, &init_ofd);
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    sqlite_io_set_page_err(2);
    return 0;
  }

  MvccShmRegion *reg = (MvccShmRegion *)mapped;
  MvccShmInode init_guard;
  memset(&init_guard, 0, sizeof(init_guard));
  init_guard.region = reg;
  int init_sigbus = 0;
  SHM_GUARD_BEGIN(&init_guard) {
    init_sigbus = 1;
  } SHM_GUARD_BODY {
    if (atomic_load_explicit(&reg->magic, memory_order_acquire) != MVCC_SHM_MAGIC) {
      memset(reg, 0, MVCC_SHM_SIZE);
      for (int i = 0; i < MVCC_SHM_SLOTS; i++) {
        atomic_store_explicit(&reg->readers[i].pid, 0u, memory_order_relaxed);
        atomic_store_explicit(&reg->readers[i].active, 0u, memory_order_relaxed);
        atomic_store_explicit(&reg->readers[i].snap_ver, UINT64_MAX, memory_order_relaxed);
      }
      atomic_store_explicit(&reg->commit_seq, 0ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->meta_slot, 0ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->next_rowid, 1ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->next_table_epoch, 1ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->next_index_epoch, 1ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->total_commits, 0ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->durable_txid, 0ULL, memory_order_relaxed);
      atomic_store_explicit(&reg->init_done, 1ULL, memory_order_release);
      atomic_store_explicit(&reg->magic, MVCC_SHM_MAGIC, memory_order_release);
    }
  } SHM_GUARD_END();

  shm_fcntl_lock_byte0(fd, F_UNLCK, 0, &init_ofd);
  if (init_sigbus) {
    munmap(reg, MVCC_SHM_SIZE);
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  MvccShmInode *inode = (MvccShmInode *)calloc(1, sizeof(MvccShmInode));
  if (!inode) {
    munmap(reg, MVCC_SHM_SIZE);
    close(fd);
    pthread_mutex_unlock(&g_shm_table_mu);
    return 0;
  }

  inode->dev      = st.st_dev;
  inode->ino      = st.st_ino;
  inode->gen      = g_shm_inode_gen++;
  inode->fd       = fd;
  atomic_init(&inode->use_ofd, atomic_load_explicit(&init_ofd, memory_order_relaxed));
  inode->region   = reg;
  inode->shm_path = strdup(shm_path);
  inode->inherited_ofd = 0;
  inode->owned_slot_count = 0;
  inode->overflow_slot = -1;
  inode->ovf_entries = NULL;
  inode->ovf_cap = 0;
  inode->ovf_active = 0;
  inode->ovf_free_head = -1;
  inode->ovf_min_ver = UINT64_MAX;
  atomic_init(&inode->refcount, 1ULL);
  atomic_init(&inode->dead, 0u);
  pthread_mutex_init(&inode->writer_mu, NULL);
  pthread_mutex_init(&inode->slot_mu, NULL);
  inode->next = g_shm_table;
  g_shm_table = inode;

  pthread_mutex_unlock(&g_shm_table_mu);
  return (int64_t)(uintptr_t)inode;
}

int64_t sqlite_shm_open(const uint8_t *db_path, uint64_t path_len) {
  return shm_open_impl(db_path, path_len, 0);
}

int64_t sqlite_shm_open_ro(const uint8_t *db_path, uint64_t path_len) {
  return shm_open_impl(db_path, path_len, 1);
}

void sqlite_shm_close(int64_t handle) {
  if (handle == 0) return;
  MvccShmInode *target = (MvccShmInode *)(uintptr_t)handle;

  pthread_mutex_lock(&g_shm_table_mu);
  MvccShmInode **pp = &g_shm_table;
  while (*pp != NULL && *pp != target) {
    pp = &(*pp)->next;
  }
  if (*pp == NULL) {
    pthread_mutex_unlock(&g_shm_table_mu);
    return;
  }

  uint64_t cur_rc = atomic_load_explicit(&target->refcount, memory_order_acquire);
  if (cur_rc > 1) {
    atomic_store_explicit(&target->refcount, cur_rc - 1, memory_order_release);
    pthread_mutex_unlock(&g_shm_table_mu);
    return;
  }

  /* Last handle in this process is closing: clear any reader slots owned by my_pid
   * (including idle sticky TLS slots from still-alive threads) before munmap.
   * Guard against SIGBUS if `-shm` was externally truncated below MVCC_SHM_SIZE. */
  if (shm_inode_alive(target)) {
    uint32_t my_pid = (uint32_t)getpid();
    SHM_GUARD_BEGIN(target) {
      /* truncated mid-close; skip remaining slots safely */
    } SHM_GUARD_BODY {
      for (int32_t i = 0; i < MVCC_SHM_SLOTS; i++) {
        MvccShmReaderSlot *s = &target->region->readers[i];
        if (atomic_load_explicit(&s->pid, memory_order_acquire) == my_pid) {
          atomic_store_explicit(&s->active, 0u, memory_order_release);
          atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
          atomic_store_explicit(&s->pid, 0u, memory_order_release);
        }
      }
    } SHM_GUARD_END();
  }

  *pp = target->next;
  pthread_mutex_unlock(&g_shm_table_mu);

  if (target->region) munmap(target->region, MVCC_SHM_SIZE);
  if (target->fd >= 0) close(target->fd);
  free(target->ovf_entries);
  free(target->shm_path);
  pthread_mutex_destroy(&target->slot_mu);
  pthread_mutex_destroy(&target->writer_mu);
  free(target);
}

int32_t sqlite_shm_lock_writer(int64_t handle) {
  if (handle == 0) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return -1;
  if (pthread_mutex_lock(&inode->writer_mu) != 0) return -1;
  if (!shm_inode_alive(inode)) {
    pthread_mutex_unlock(&inode->writer_mu);
    return -1;
  }
  if (shm_fcntl_lock_byte0(inode->fd, F_WRLCK, 1, &inode->use_ofd) != 0) {
    pthread_mutex_unlock(&inode->writer_mu);
    return -1;
  }
  return 0;
}

int32_t sqlite_shm_unlock_writer(int64_t handle) {
  if (handle == 0) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (shm_inode_fast_alive(inode)) {
    uint64_t my_pid = (uint64_t)shm_my_pid();
    SHM_GUARD_BEGIN(inode) {
      /* ignore SIGBUS during unlock cleanup */
    } SHM_GUARD_BODY {
      if (atomic_load_explicit(&inode->region->vacuum_pid, memory_order_acquire) == my_pid) {
        atomic_store_explicit(&inode->region->vacuum_pid, 0ULL, memory_order_seq_cst);
      }
    } SHM_GUARD_END();
  }
  int rc = shm_fcntl_lock_byte0(inode->fd, F_UNLCK, 0, &inode->use_ofd) == 0 ? 0 : -1;
  pthread_mutex_unlock(&inode->writer_mu);
  return rc;
}

void sqlite_shm_begin_vacuum(int64_t handle) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  uint64_t my_pid = (uint64_t)shm_my_pid();
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    atomic_store_explicit(&inode->region->vacuum_pid, my_pid, memory_order_seq_cst);
  } SHM_GUARD_END();
}

void sqlite_shm_end_vacuum(int64_t handle) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    atomic_store_explicit(&inode->region->vacuum_pid, 0ULL, memory_order_seq_cst);
  } SHM_GUARD_END();
}

static inline int32_t shm_check_vacuum_locked_region(MvccShmRegion *reg, uint32_t my_pid) {
  uint64_t vpid = atomic_load_explicit(&reg->vacuum_pid, memory_order_seq_cst);
  if (__builtin_expect(vpid == 0ULL, 1)) return 0;
  if (vpid != (uint64_t)my_pid && shm_pid_is_dead((uint32_t)vpid, my_pid)) {
    uint64_t exp = vpid;
    (void)atomic_compare_exchange_strong_explicit(&reg->vacuum_pid, &exp, 0ULL,
                                                  memory_order_seq_cst, memory_order_relaxed);
    return 0;
  }
  return 1;
}

int32_t sqlite_shm_is_vacuum_active(int64_t handle) {
  if (handle == 0) return 0;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 0;
  uint32_t my_pid = shm_my_pid();
  int32_t active = 0;
  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    active = shm_check_vacuum_locked_region(inode->region, my_pid);
  } SHM_GUARD_END();
  return active;
}

uint64_t sqlite_shm_commit_seq(int64_t handle) {
  if (handle == 0) return 0;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 0;
  uint64_t res = 0;
  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    res = atomic_load_explicit(&inode->region->commit_seq, memory_order_seq_cst);
  } SHM_GUARD_END();
  return res;
}

uint64_t sqlite_shm_meta_slot(int64_t handle) {
  if (handle == 0) return 0;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 0;
  uint64_t res = 0;
  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    res = atomic_load_explicit(&inode->region->meta_slot, memory_order_acquire);
  } SHM_GUARD_END();
  return res;
}

uint64_t sqlite_shm_next_rowid(int64_t handle) {
  if (handle == 0) return 1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 1;
  uint64_t res = 1;
  SHM_GUARD_BEGIN(inode) {
    return 1;
  } SHM_GUARD_BODY {
    res = atomic_load_explicit(&inode->region->next_rowid, memory_order_acquire);
  } SHM_GUARD_END();
  return res;
}

uint64_t sqlite_shm_next_table_epoch(int64_t handle) {
  if (handle == 0) return 1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 1;
  uint64_t res = 1;
  SHM_GUARD_BEGIN(inode) {
    return 1;
  } SHM_GUARD_BODY {
    res = atomic_load_explicit(&inode->region->next_table_epoch, memory_order_acquire);
  } SHM_GUARD_END();
  return res;
}

uint64_t sqlite_shm_next_index_epoch(int64_t handle) {
  if (handle == 0) return 1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 1;
  uint64_t res = 1;
  SHM_GUARD_BEGIN(inode) {
    return 1;
  } SHM_GUARD_BODY {
    res = atomic_load_explicit(&inode->region->next_index_epoch, memory_order_acquire);
  } SHM_GUARD_END();
  return res;
}

void sqlite_shm_publish(int64_t handle,
                        uint64_t new_commit_seq,
                        uint64_t new_meta_slot,
                        uint64_t next_rowid,
                        uint64_t next_tbl_ep,
                        uint64_t next_idx_ep) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    atomic_store_explicit(&reg->meta_slot, new_meta_slot, memory_order_release);
    atomic_store_explicit(&reg->next_rowid, next_rowid, memory_order_release);
    atomic_store_explicit(&reg->next_table_epoch, next_tbl_ep, memory_order_release);
    atomic_store_explicit(&reg->next_index_epoch, next_idx_ep, memory_order_release);
    atomic_fetch_add_explicit(&reg->total_commits, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&reg->commit_seq, new_commit_seq, memory_order_seq_cst);
  } SHM_GUARD_END();
}

void sqlite_shm_sync_from_meta(int64_t handle,
                               uint64_t disk_commit_seq,
                               uint64_t disk_meta_slot,
                               uint64_t next_rowid,
                               uint64_t next_tbl_ep,
                               uint64_t next_idx_ep) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    uint64_t cur = atomic_load_explicit(&reg->commit_seq, memory_order_acquire);
    if (disk_commit_seq > cur) {
      atomic_store_explicit(&reg->meta_slot, disk_meta_slot, memory_order_release);
      atomic_store_explicit(&reg->next_rowid, next_rowid, memory_order_release);
      atomic_store_explicit(&reg->next_table_epoch, next_tbl_ep, memory_order_release);
      atomic_store_explicit(&reg->next_index_epoch, next_idx_ep, memory_order_release);
      atomic_store_explicit(&reg->commit_seq, disk_commit_seq, memory_order_seq_cst);
    } else if (disk_commit_seq < cur &&
               atomic_load_explicit(&inode->refcount, memory_order_acquire) == 1) {
      /* Fresh open on a DB whose newer meta slot was corrupted/rolled back while a stale
       * `-shm` remained on disk: if no other live process or active reader is pinned,
       * reset SHM commit_seq & meta_slot to match the valid fallback meta slot on disk. */
      uint32_t my_pid = (uint32_t)getpid();
      int has_live_reader = 0;
      for (int32_t i = 0; i < MVCC_SHM_SLOTS; i++) {
        MvccShmReaderSlot *s = &reg->readers[i];
        uint32_t pid = atomic_load_explicit(&s->pid, memory_order_acquire);
        if (pid == 0) continue;
        if (pid != my_pid) {
          if (shm_slot_is_dead_or_reclaim(inode, i, pid, my_pid, 1)) continue;
          has_live_reader = 1;
          break;
        }
        if (atomic_load_explicit(&s->active, memory_order_acquire) != 0) {
          has_live_reader = 1;
          break;
        }
      }
      if (!has_live_reader) {
        /* The disk went back (power loss): what was durable past it is gone. */
        if (atomic_load_explicit(&reg->durable_txid, memory_order_acquire) > disk_commit_seq)
          atomic_store_explicit(&reg->durable_txid, disk_commit_seq, memory_order_release);
        atomic_store_explicit(&reg->meta_buf[0].seq, 0ULL, memory_order_release);
        atomic_store_explicit(&reg->meta_buf[1].seq, 0ULL, memory_order_release);
        atomic_store_explicit(&reg->meta_slot, disk_meta_slot, memory_order_release);
        atomic_store_explicit(&reg->next_rowid, next_rowid, memory_order_release);
        atomic_store_explicit(&reg->next_table_epoch, next_tbl_ep, memory_order_release);
        atomic_store_explicit(&reg->next_index_epoch, next_idx_ep, memory_order_release);
        atomic_store_explicit(&reg->commit_seq, disk_commit_seq, memory_order_seq_cst);
      }
    }
  } SHM_GUARD_END();
}

/* Publish the meta (`len` = MVCC_SHM_META_LEN bytes) before `sqlite_shm_publish`. Caller
 * holds the writer lock. If a crashed writer left an unpublished meta (txid > commit_seq)
 * in `meta_buf[cur_idx]`, overwrite that slot in place so the last published meta in the
 * alternate buffer remains intact for concurrent readers. */
void sqlite_shm_publish_meta(int64_t handle, const uint8_t *meta, uint64_t len) {
  if (handle == 0 || len != MVCC_SHM_META_LEN) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    uint64_t cur_idx = atomic_load_explicit(&reg->meta_idx, memory_order_acquire) & 1;
    uint64_t pub_seq = atomic_load_explicit(&reg->commit_seq, memory_order_acquire);
    uint64_t cur_s   = atomic_load_explicit(&reg->meta_buf[cur_idx].seq, memory_order_acquire);
    int cur_unpublished = (cur_s != 0 && (cur_s & 1) == 0 &&
                           shm_meta_txid(reg->meta_buf[cur_idx].bytes) > pub_seq);
    uint64_t i = cur_unpublished ? cur_idx : (1 - cur_idx);
    uint64_t s = atomic_load_explicit(&reg->meta_buf[i].seq, memory_order_relaxed);
    uint64_t odd = (s | 1) + ((s & 1) ? 2 : 0); /* next odd value */
    atomic_store_explicit(&reg->meta_buf[i].seq, odd, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    memcpy(reg->meta_buf[i].bytes, meta, MVCC_SHM_META_LEN);
    atomic_store_explicit(&reg->meta_buf[i].seq, odd + 1, memory_order_release);
    atomic_store_explicit(&reg->meta_idx, i, memory_order_release);
  } SHM_GUARD_END();
}

/* Drop the published meta (it is newer than the disk: a recovery rolled the file back).
 * Readers then read the meta slots. Caller holds the writer lock. */
void sqlite_shm_forget_meta(int64_t handle) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    atomic_store_explicit(&reg->meta_buf[0].seq, 0ULL, memory_order_release);
    atomic_store_explicit(&reg->meta_buf[1].seq, 0ULL, memory_order_release);
  } SHM_GUARD_END();
}

/* Copy a consistent `meta_buf[idx]` into `out`. Returns 0 on success, -1 if empty/torn. */
static int shm_try_read_meta_slot(MvccShmRegion *reg, uint64_t idx, uint8_t *out) {
  for (int tries = 0; tries < 64; tries++) {
    uint64_t s1 = atomic_load_explicit(&reg->meta_buf[idx].seq, memory_order_acquire);
    if (s1 == 0) return -1;
    if (s1 & 1) continue;
    memcpy(out, reg->meta_buf[idx].bytes, MVCC_SHM_META_LEN);
    atomic_thread_fence(memory_order_acquire);
    if (atomic_load_explicit(&reg->meta_buf[idx].seq, memory_order_relaxed) == s1) {
      return 0;
    }
  }
  return -1;
}

/* Copy the newest PUBLISHED meta (whose txid <= commit_seq) into `out` (MVCC_SHM_META_LEN bytes).
 * Never exposes an unpublished meta written by a racing or crashed writer prior to
 * `sqlite_shm_publish`. Returns 0 on success, -1 if none is available or the region is gone. */
int32_t sqlite_shm_read_meta(int64_t handle, uint8_t *out, uint64_t len) {
  if (handle == 0 || len != MVCC_SHM_META_LEN) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return -1;
  MvccShmRegion *reg = inode->region;
  volatile int32_t rc = -1;
  SHM_GUARD_BEGIN(inode) {
    return -1;
  } SHM_GUARD_BODY {
    for (int tries = 0; tries < 10000; tries++) {
      uint64_t pub_seq = atomic_load_explicit(&reg->commit_seq, memory_order_seq_cst);
      uint64_t i = atomic_load_explicit(&reg->meta_idx, memory_order_acquire) & 1;
      uint64_t s1 = atomic_load_explicit(&reg->meta_buf[i].seq, memory_order_acquire);
      if (s1 == 0) break;
      if (s1 & 1) continue; /* writer mid-copy */
      memcpy(out, reg->meta_buf[i].bytes, MVCC_SHM_META_LEN);
      atomic_thread_fence(memory_order_acquire);
      if (atomic_load_explicit(&reg->meta_buf[i].seq, memory_order_relaxed) != s1) {
        continue;
      }
      uint64_t m_txid = shm_meta_txid(out);
      if (m_txid <= pub_seq) {
        rc = 0;
        break;
      }
      /* Re-check commit_seq once in case writer finished sqlite_shm_publish right after our load. */
      uint64_t pub_seq2 = atomic_load_explicit(&reg->commit_seq, memory_order_seq_cst);
      if (m_txid <= pub_seq2) {
        rc = 0;
        break;
      }
      /* Unpublished meta in meta_buf[i] (crashed or mid-publish writer): try the alternate buffer! */
      uint64_t alt = 1 - i;
      if (shm_try_read_meta_slot(reg, alt, out) == 0 && shm_meta_txid(out) <= pub_seq2) {
        rc = 0;
        break;
      }
      /* Neither SHM buffer holds a published <= commit_seq meta; caller falls back to disk. */
      break;
    }
  } SHM_GUARD_END();
  return rc;
}

uint64_t sqlite_shm_durable_txid(int64_t handle) {
  if (handle == 0) return 0;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return 0;
  MvccShmRegion *reg = inode->region;
  uint64_t v = 0;
  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    v = atomic_load_explicit(&reg->durable_txid, memory_order_acquire);
  } SHM_GUARD_END();
  return v;
}

/* Raise durable_txid to `txid` (the caller has fsynced and `txid` is published). */
void sqlite_shm_note_durable(int64_t handle, uint64_t txid) {
  if (handle == 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    uint64_t cur = atomic_load_explicit(&reg->durable_txid, memory_order_acquire);
    while (cur < txid &&
           !atomic_compare_exchange_weak_explicit(&reg->durable_txid, &cur, txid,
                                                  memory_order_acq_rel, memory_order_acquire)) {
    }
  } SHM_GUARD_END();
}

/* Claim one OS .shm reader slot [0..253]. Caller holds `inode->slot_mu`. */
static int32_t shm_claim_os_slot_locked(MvccShmInode *inode, uint32_t my_pid, uint64_t snap_ver) {
  MvccShmRegion *reg = inode->region;
  uint32_t act = (snap_ver != UINT64_MAX) ? 1u : 0u;
  int32_t claimed = -1;

  SHM_GUARD_BEGIN(inode) {
    return -1;
  } SHM_GUARD_BODY {
    /* Claim sticky-eligible even slots [0, 2, ..., 126] FIRST (64 slots, stride
       2 * 64B = 128B) starting from a thread-striped offset so up to 64 threads
       always obtain a sticky TLS slot on disjoint 128B Apple Silicon cache-line
       pairs without changing the on-disk MVCCSHM3 layout. Then fall back to the
       remaining even slots [128, 130, ..., 252], and finally odd slots [1..253]. */
    const int32_t half_slots = MVCC_SHM_SLOTS / 2; /* 127 */
    const int32_t sticky_even = (half_slots < 64) ? half_slots : 64; /* 64 */
    const int32_t hi_even = half_slots - sticky_even; /* 63 */
    const uint64_t stripe = sqlite_thread_stripe();
    for (int32_t pass = 0; pass < 3 && claimed < 0; pass++) {
      int32_t count = (pass == 0) ? sticky_even : (pass == 1 ? hi_even : half_slots);
      if (count <= 0) continue;
      int32_t start = (int32_t)((stripe * 7ULL) % (uint64_t)count);
      for (int32_t k = 0; k < count; k++) {
        int32_t off = start + k;
        if (off >= count) off -= count;
        int32_t i;
        if (pass == 0) {
          i = off * 2;
        } else if (pass == 1) {
          i = (sticky_even + off) * 2;
        } else {
          i = off * 2 + 1;
        }
        if (shm_inode_owns_slot_locked(inode, i)) continue;
        MvccShmReaderSlot *s = &reg->readers[i];
        uint32_t old_pid = atomic_load_explicit(&s->pid, memory_order_acquire);
        if (old_pid == my_pid) continue;
        int got_lock = 0;
        if (inode->inherited_ofd) {
          if (old_pid != 0 && !shm_pid_is_dead(old_pid, my_pid)) continue;
        } else {
          int lrc = shm_fcntl_lock_slot(inode, i, F_WRLCK);
          if (lrc == 0) {
            got_lock = 1;
          } else if (errno == EACCES || errno == EAGAIN) {
            continue; /* Another live process holds this slot lock. */
          } else {
            /* FS lacks fcntl locks: fall back to PID liveness check. */
            if (old_pid != 0 && !shm_pid_is_dead(old_pid, my_pid)) continue;
          }
        }
        uint32_t expected = old_pid;
        if (atomic_compare_exchange_strong_explicit(&s->pid, &expected, my_pid,
                                                    memory_order_acq_rel,
                                                    memory_order_relaxed)) {
          shm_inode_set_slot_locked(inode, i);
          atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
          atomic_store_explicit(&s->active, act, memory_order_seq_cst);
          claimed = i;
          break;
        }
        if (got_lock) {
          shm_fcntl_lock_slot(inode, i, F_UNLCK);
        }
      }
    }
  } SHM_GUARD_END();
  return claimed;
}

static void shm_ovf_publish_locked(MvccShmInode *inode, uint64_t min_ver) {
  int32_t oslot = inode->overflow_slot;
  if (oslot < 0 || !shm_inode_fast_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    MvccShmReaderSlot *s = &reg->readers[oslot];
    if (min_ver == UINT64_MAX) {
      atomic_store_explicit(&s->active, 0u, memory_order_seq_cst);
      atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_seq_cst);
    } else {
      atomic_store_explicit(&s->snap_ver, min_ver, memory_order_seq_cst);
      atomic_store_explicit(&s->active, 1u, memory_order_seq_cst);
    }
  } SHM_GUARD_END();
}

static uint64_t shm_ovf_recompute_min_locked(const MvccShmInode *inode) {
  uint64_t mv = UINT64_MAX;
  for (uint32_t i = 0; i < inode->ovf_cap; i++) {
    if (inode->ovf_entries[i].active && inode->ovf_entries[i].snap_ver < mv) {
      mv = inode->ovf_entries[i].snap_ver;
    }
  }
  return mv;
}

/* Multiplex >MVCC_SHM_PER_PROC_SOFT_CAP in-process snapshots onto one OS .shm anchor slot,
 * publishing the exact minimum pinned snap_ver across all overflow entries without changing
 * the 24 KiB MVCCSHM3 layout or starving other OS processes. Caller holds `inode->slot_mu`. */
static int32_t shm_ovf_pin_locked(MvccShmInode *inode, uint32_t my_pid, uint64_t snap_ver) {
  int just_claimed_anchor = 0;
  if (inode->overflow_slot < 0) {
    int32_t anchor = shm_claim_os_slot_locked(inode, my_pid, snap_ver);
    if (anchor < 0) return -1;
    inode->overflow_slot = anchor;
    inode->ovf_min_ver = snap_ver;
    just_claimed_anchor = 1;
  }
  int32_t idx = inode->ovf_free_head;
  if (idx < 0) {
    uint32_t old_cap = inode->ovf_cap;
    if (old_cap >= MVCC_SHM_OVF_MAX) {
      if (just_claimed_anchor) {
        int32_t oslot = inode->overflow_slot;
        inode->overflow_slot = -1;
        inode->ovf_min_ver = UINT64_MAX;
        SHM_GUARD_BEGIN(inode) { } SHM_GUARD_BODY {
          MvccShmReaderSlot *s = &inode->region->readers[oslot];
          atomic_store_explicit(&s->active, 0u, memory_order_release);
          atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
          atomic_store_explicit(&s->pid, 0u, memory_order_release);
        } SHM_GUARD_END();
        shm_inode_clr_slot_locked(inode, oslot);
        (void)shm_fcntl_lock_slot(inode, oslot, F_UNLCK);
      }
      return -1;
    }
    uint32_t new_cap = old_cap ? (old_cap * 2u) : 128u;
    if (new_cap > MVCC_SHM_OVF_MAX) new_cap = MVCC_SHM_OVF_MAX;
    ShmOvfEntry *nb = (ShmOvfEntry *)realloc(inode->ovf_entries, (size_t)new_cap * sizeof(ShmOvfEntry));
    if (!nb) {
      if (just_claimed_anchor) {
        int32_t oslot = inode->overflow_slot;
        inode->overflow_slot = -1;
        inode->ovf_min_ver = UINT64_MAX;
        SHM_GUARD_BEGIN(inode) { } SHM_GUARD_BODY {
          MvccShmReaderSlot *s = &inode->region->readers[oslot];
          atomic_store_explicit(&s->active, 0u, memory_order_release);
          atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
          atomic_store_explicit(&s->pid, 0u, memory_order_release);
        } SHM_GUARD_END();
        shm_inode_clr_slot_locked(inode, oslot);
        (void)shm_fcntl_lock_slot(inode, oslot, F_UNLCK);
      }
      return -1;
    }
    for (uint32_t i = old_cap; i < new_cap; i++) {
      nb[i].snap_ver = UINT64_MAX;
      nb[i].active = 0u;
      nb[i].next_free = (i + 1u < new_cap) ? (int32_t)(i + 1u) : -1;
    }
    inode->ovf_entries = nb;
    inode->ovf_cap = new_cap;
    idx = (int32_t)old_cap;
    inode->ovf_free_head = nb[idx].next_free;
  } else {
    inode->ovf_free_head = inode->ovf_entries[idx].next_free;
  }

  inode->ovf_entries[idx].snap_ver = snap_ver;
  inode->ovf_entries[idx].active = 1u;
  inode->ovf_entries[idx].next_free = -1;
  inode->ovf_active++;
  if (!just_claimed_anchor && snap_ver < inode->ovf_min_ver) {
    inode->ovf_min_ver = snap_ver;
    shm_ovf_publish_locked(inode, snap_ver);
  }
  return (int32_t)(MVCC_SHM_OVERFLOW_FLAG | (uint32_t)idx);
}

int32_t sqlite_shm_pin_reader(int64_t handle, uint64_t snap_ver) {
  if (handle == 0) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return -1;
  MvccShmRegion *reg = inode->region;
  uint32_t my_pid = shm_my_pid();
  uint32_t act = (snap_ver != UINT64_MAX) ? 1u : 0u;
  int32_t claimed = -1;

  pthread_mutex_lock(&inode->slot_mu);
  if (inode->overflow_slot >= 0 || inode->owned_slot_count >= MVCC_SHM_PER_PROC_SOFT_CAP) {
    claimed = shm_ovf_pin_locked(inode, my_pid, snap_ver);
  } else {
    claimed = shm_claim_os_slot_locked(inode, my_pid, snap_ver);
  }
  pthread_mutex_unlock(&inode->slot_mu);
  if (claimed < 0) {
    /* Never let a thread starve itself against its own idle sticky TLS slot. */
    ShmTlsState *tls = g_shm_tls;
    if (tls) {
      for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
        ShmTlsEntry *e = &tls->entries[i];
        if (e->slot >= 0 && e->slot < (MVCC_SHM_STICKY_MAX * 2) && (e->slot & 1) == 0 &&
            e->dev == inode->dev && e->ino == inode->ino &&
            e->inode_gen == inode->gen && e->owner_pid == my_pid) {
          int32_t sidx = e->slot;
          _Atomic uint32_t *st_atom = &inode->sticky[sidx >> 1].state;
          uint32_t exp = 0u;
          if (!atomic_compare_exchange_strong_explicit(st_atom, &exp, SHM_STICKY_BUSY,
                                                       memory_order_acq_rel, memory_order_relaxed)) {
            continue;
          }
          SHM_GUARD_BEGIN(inode) {
            e->slot = -1;
            atomic_store_explicit(st_atom, 0u, memory_order_release);
            return -1;
          } SHM_GUARD_BODY {
            MvccShmReaderSlot *s = &reg->readers[sidx];
            if (atomic_load_explicit(&s->pid, memory_order_acquire) == my_pid &&
                atomic_load_explicit(&s->active, memory_order_acquire) == 0u) {
              e->slot = -1;
              atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
              atomic_store_explicit(&s->active, act, memory_order_seq_cst);
              claimed = sidx;
            }
          } SHM_GUARD_END();
          atomic_store_explicit(st_atom, 0u, memory_order_release);
          if (claimed >= 0) break;
        }
      }
    }
  }
  if (claimed < 0) {
    sqlite_io_set_page_err(3);
  }
  return claimed;
}

static inline uint32_t shm_sticky_lock(_Atomic uint32_t *st_atom) {
  uint32_t st = atomic_load_explicit(st_atom, memory_order_acquire);
  for (;;) {
    if (__builtin_expect((st & SHM_STICKY_BUSY) != 0u, 0)) {
      sched_yield();
      st = atomic_load_explicit(st_atom, memory_order_acquire);
      continue;
    }
    if (atomic_compare_exchange_weak_explicit(st_atom, &st, st | SHM_STICKY_BUSY,
                                              memory_order_acq_rel, memory_order_acquire)) {
      return st;
    }
  }
}

void sqlite_shm_update_reader(int64_t handle, int32_t slot, uint64_t snap_ver) {
  if (handle == 0 || slot < 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return;
  if ((slot & MVCC_SHM_OVERFLOW_FLAG) != 0) {
    uint32_t idx = (uint32_t)(slot & MVCC_SHM_OVF_IDX_MASK);
    pthread_mutex_lock(&inode->slot_mu);
    if (idx < inode->ovf_cap && inode->ovf_entries[idx].active) {
      uint64_t old_ver = inode->ovf_entries[idx].snap_ver;
      inode->ovf_entries[idx].snap_ver = snap_ver;
      if (snap_ver < inode->ovf_min_ver) {
        inode->ovf_min_ver = snap_ver;
        shm_ovf_publish_locked(inode, snap_ver);
      } else if (old_ver == inode->ovf_min_ver && snap_ver > old_ver) {
        uint64_t mv = shm_ovf_recompute_min_locked(inode);
        if (mv != inode->ovf_min_ver) {
          inode->ovf_min_ver = mv;
          shm_ovf_publish_locked(inode, mv);
        }
      }
    }
    pthread_mutex_unlock(&inode->slot_mu);
    return;
  }
  int32_t idx = slot & ~MVCC_SHM_NONSTICKY_FLAG;
  if (idx >= MVCC_SHM_SLOTS) return;
  MvccShmRegion *reg = inode->region;
  int is_sticky = (!(slot & MVCC_SHM_NONSTICKY_FLAG)) && ((idx & 1) == 0) && (idx < MVCC_SHM_STICKY_MAX * 2);
  if (is_sticky) {
    _Atomic uint32_t *st_atom = &inode->sticky[idx >> 1].state;
    uint32_t st = shm_sticky_lock(st_atom);
    int is_nested = (st & SHM_STICKY_COUNT_MASK) > 1u;
    SHM_GUARD_BEGIN(inode) {
      atomic_store_explicit(st_atom, st, memory_order_release);
      return;
    } SHM_GUARD_BODY {
      MvccShmReaderSlot *s = &reg->readers[idx];
      if (is_nested) {
        uint64_t cur_sv = atomic_load_explicit(&s->snap_ver, memory_order_relaxed);
        if (snap_ver < cur_sv) {
          atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
        }
      } else if (snap_ver == UINT64_MAX) {
        atomic_store_explicit(&s->active, 0u, memory_order_seq_cst);
        atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_seq_cst);
      } else {
        atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
        atomic_store_explicit(&s->active, 1u, memory_order_seq_cst);
      }
    } SHM_GUARD_END();
    atomic_store_explicit(st_atom, st, memory_order_release);
    return;
  }
  SHM_GUARD_BEGIN(inode) {
    return;
  } SHM_GUARD_BODY {
    MvccShmReaderSlot *s = &reg->readers[idx];
    if (snap_ver == UINT64_MAX) {
      atomic_store_explicit(&s->active, 0u, memory_order_seq_cst);
      atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_seq_cst);
    } else {
      atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
      atomic_store_explicit(&s->active, 1u, memory_order_seq_cst);
    }
  } SHM_GUARD_END();
}

static void shm_ovf_unpin(MvccShmInode *inode, int32_t token) {
  uint32_t idx = (uint32_t)(token & MVCC_SHM_OVF_IDX_MASK);
  pthread_mutex_lock(&inode->slot_mu);
  if (idx < inode->ovf_cap && inode->ovf_entries[idx].active) {
    uint64_t old_ver = inode->ovf_entries[idx].snap_ver;
    inode->ovf_entries[idx].active = 0u;
    inode->ovf_entries[idx].snap_ver = UINT64_MAX;
    inode->ovf_entries[idx].next_free = inode->ovf_free_head;
    inode->ovf_free_head = (int32_t)idx;
    if (inode->ovf_active > 0) inode->ovf_active--;
    if (inode->ovf_active == 0) {
      int32_t oslot = inode->overflow_slot;
      inode->overflow_slot = -1;
      inode->ovf_min_ver = UINT64_MAX;
      if (oslot >= 0) {
        if (shm_inode_fast_alive(inode)) {
          SHM_GUARD_BEGIN(inode) { } SHM_GUARD_BODY {
            MvccShmReaderSlot *s = &inode->region->readers[oslot];
            atomic_store_explicit(&s->active, 0u, memory_order_release);
            atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
            atomic_store_explicit(&s->pid, 0u, memory_order_release);
          } SHM_GUARD_END();
        }
        shm_inode_clr_slot_locked(inode, oslot);
        (void)shm_fcntl_lock_slot(inode, oslot, F_UNLCK);
      }
    } else if (old_ver == inode->ovf_min_ver) {
      uint64_t mv = shm_ovf_recompute_min_locked(inode);
      if (mv != inode->ovf_min_ver) {
        inode->ovf_min_ver = mv;
        shm_ovf_publish_locked(inode, mv);
      }
    }
  }
  pthread_mutex_unlock(&inode->slot_mu);
}

void sqlite_shm_unpin_reader(int64_t handle, int32_t slot) {
  if (handle == 0 || slot < 0) return;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if ((slot & MVCC_SHM_OVERFLOW_FLAG) != 0) {
    shm_ovf_unpin(inode, slot);
    return;
  }
  if (slot >= MVCC_SHM_SLOTS) return;
  if (!shm_inode_fast_alive(inode)) return;
  MvccShmRegion *reg = inode->region;
  pthread_mutex_lock(&inode->slot_mu);
  SHM_GUARD_BEGIN(inode) {
    shm_inode_clr_slot_locked(inode, slot);
    (void)shm_fcntl_lock_slot(inode, slot, F_UNLCK);
    pthread_mutex_unlock(&inode->slot_mu);
    return;
  } SHM_GUARD_BODY {
    MvccShmReaderSlot *s = &reg->readers[slot];
    atomic_store_explicit(&s->active, 0u, memory_order_release);
    atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
    atomic_store_explicit(&s->pid, 0u, memory_order_release);
  } SHM_GUARD_END();
  shm_inode_clr_slot_locked(inode, slot);
  (void)shm_fcntl_lock_slot(inode, slot, F_UNLCK);
  pthread_mutex_unlock(&inode->slot_mu);
}

static void shm_tls_destroy(void *arg) {
  ShmTlsState *tls = (ShmTlsState *)arg;
  if (!tls) return;
  g_shm_tls = NULL;
  uint32_t my_pid = (uint32_t)getpid();
  pthread_mutex_lock(&g_shm_table_mu);
  for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
    ShmTlsEntry *e = &tls->entries[i];
    if (e->slot >= 0 && e->owner_pid == my_pid) {
      MvccShmInode *inode = shm_table_find_locked(e->dev, e->ino);
      if (inode && inode->gen == e->inode_gen && e->slot < (MVCC_SHM_STICKY_MAX * 2) &&
          (e->slot & 1) == 0 && shm_inode_alive(inode)) {
        _Atomic uint32_t *st_atom = &inode->sticky[e->slot >> 1].state;
        uint32_t st = shm_sticky_lock(st_atom);
        if ((st & SHM_STICKY_COUNT_MASK) > 0u) {
          /* A migrated TxState on another thread still holds this sticky slot;
           * mark it DETACHED so the last fast_unpin releases it cleanly. */
          atomic_store_explicit(st_atom, st | SHM_STICKY_DETACHED, memory_order_release);
        } else {
          pthread_mutex_lock(&inode->slot_mu);
          SHM_GUARD_BEGIN(inode) {
            /* truncated mid-destroy; skip safely */
          } SHM_GUARD_BODY {
            MvccShmReaderSlot *s = &inode->region->readers[e->slot];
            atomic_store_explicit(&s->active, 0u, memory_order_release);
            atomic_store_explicit(&s->snap_ver, UINT64_MAX, memory_order_release);
            atomic_store_explicit(&s->pid, 0u, memory_order_release);
          } SHM_GUARD_END();
          atomic_store_explicit(st_atom, 0u, memory_order_release);
          shm_inode_clr_slot_locked(inode, e->slot);
          (void)shm_fcntl_lock_slot(inode, e->slot, F_UNLCK);
          pthread_mutex_unlock(&inode->slot_mu);
        }
      }
    }
    e->slot = -1;
    e->depth = 0;
  }
  pthread_mutex_unlock(&g_shm_table_mu);
  if (tls->is_heap) {
    free(tls);
  } else {
    atomic_store_explicit(&tls->in_use, 0u, memory_order_release);
  }
}

static void shm_atfork_child(void) {
  g_shm_fault_guard.active = 0;
  atomic_store_explicit(&g_shm_cached_pid, (uint32_t)getpid(), memory_order_relaxed);
  g_shm_tls = NULL;
  pthread_setspecific(g_shm_tls_key, NULL);
  for (int i = 0; i < MVCC_SHM_TLS_POOL_SIZE; i++) {
    atomic_store_explicit(&g_shm_tls_pool[i].in_use, 0u, memory_order_relaxed);
    g_shm_tls_pool[i].is_heap = 0;
    for (int j = 0; j < MVCC_SHM_TLS_MAX; j++) {
      g_shm_tls_pool[i].entries[j].slot = -1;
      g_shm_tls_pool[i].entries[j].depth = 0;
    }
  }
  for (MvccShmInode *it = g_shm_table; it != NULL; it = it->next) {
    memset(it->owned_slots, 0, sizeof(it->owned_slots));
    it->owned_slot_count = 0;
    it->overflow_slot = -1;
    it->ovf_entries = NULL;
    it->ovf_cap = 0;
    it->ovf_active = 0;
    it->ovf_free_head = -1;
    it->ovf_min_ver = UINT64_MAX;
    for (int i = 0; i < MVCC_SHM_STICKY_MAX; i++) {
      atomic_store_explicit(&it->sticky[i].state, 0u, memory_order_relaxed);
    }
    /* Give the forked child its own independent Open File Description so F_OFD_SETLK
     * locks on writer byte 0 and reader slot bytes mutually exclude parent vs child! */
    if (it->fd >= 0 && it->shm_path) {
      int nfd;
      do {
        nfd = open(it->shm_path, O_RDWR | O_CLOEXEC);
      } while (nfd < 0 && errno == EINTR);
      struct stat nst;
      if (nfd >= 0 && fstat(nfd, &nst) == 0 && nst.st_dev == it->dev && nst.st_ino == it->ino) {
        close(it->fd);
        it->fd = nfd;
        it->inherited_ofd = 0;
      } else {
        if (nfd >= 0) close(nfd);
        it->inherited_ofd = 1;
      }
    } else if (it->fd >= 0) {
      it->inherited_ofd = 1;
    }
  }
}

static void shm_tls_init(void) {
  for (int i = 0; i < MVCC_SHM_TLS_POOL_SIZE; i++) {
    atomic_init(&g_shm_tls_pool[i].in_use, 0u);
    g_shm_tls_pool[i].is_heap = 0;
    for (int j = 0; j < MVCC_SHM_TLS_MAX; j++) {
      g_shm_tls_pool[i].entries[j].slot = -1;
      g_shm_tls_pool[i].entries[j].depth = 0;
    }
  }
  atomic_store_explicit(&g_shm_cached_pid, (uint32_t)getpid(), memory_order_relaxed);
  pthread_key_create(&g_shm_tls_key, shm_tls_destroy);
  pthread_atfork(NULL, NULL, shm_atfork_child);
}

static ShmTlsState *shm_tls_get(void) {
  ShmTlsState *tls = g_shm_tls;
  if (tls) return tls;
  pthread_once(&g_shm_tls_once, shm_tls_init);
  for (int i = 0; i < MVCC_SHM_TLS_POOL_SIZE; i++) {
    uint32_t expected = 0u;
    if (atomic_compare_exchange_strong_explicit(&g_shm_tls_pool[i].in_use, &expected, 1u,
                                                memory_order_acq_rel, memory_order_relaxed)) {
      tls = &g_shm_tls_pool[i];
      tls->is_heap = 0;
      for (int j = 0; j < MVCC_SHM_TLS_MAX; j++) {
        tls->entries[j].slot = -1;
        tls->entries[j].depth = 0;
      }
      g_shm_tls = tls;
      pthread_setspecific(g_shm_tls_key, tls);
      return tls;
    }
  }
  tls = (ShmTlsState *)calloc(1, sizeof(ShmTlsState));
  if (!tls) return NULL;
  tls->is_heap = 1;
  for (int j = 0; j < MVCC_SHM_TLS_MAX; j++) {
    tls->entries[j].slot = -1;
    tls->entries[j].depth = 0;
  }
  g_shm_tls = tls;
  pthread_setspecific(g_shm_tls_key, tls);
  return tls;
}

int32_t sqlite_shm_fast_pin(int64_t handle, uint64_t snap_ver) {
  if (handle == 0) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return -1;
  MvccShmRegion *reg = inode->region;

  ShmTlsState *tls = shm_tls_get();
  uint32_t my_pid = atomic_load_explicit(&g_shm_cached_pid, memory_order_relaxed);
  dev_t dev = inode->dev;
  ino_t ino = inode->ino;
  uint64_t gen = inode->gen;

  int already_has_sticky = 0;
  if (tls) {
    for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
      ShmTlsEntry *e = &tls->entries[i];
      if (e->slot >= 0 &&
          e->dev == dev &&
          e->ino == ino &&
          e->inode_gen == gen &&
          e->owner_pid == my_pid) {
        int32_t slot = e->slot;
        _Atomic uint32_t *st_atom = &inode->sticky[slot >> 1].state;
        uint32_t st = shm_sticky_lock(st_atom);
        if (__builtin_expect((st & SHM_STICKY_DETACHED) != 0u, 0)) {
          atomic_store_explicit(st_atom, st, memory_order_release);
          e->slot = -1;
          e->depth = 0;
          break;
        }
        uint32_t cnt = st & SHM_STICKY_COUNT_MASK;
        if (__builtin_expect(cnt > 0u, 0)) {
          /* Sticky slot is already pinned by an active transaction on this thread;
           * allocate an independent non-sticky slot so overlapping transactions
           * keep exact snap_ver lifetimes and preserve 254-slot exhaustion bounds. */
          atomic_store_explicit(st_atom, st, memory_order_release);
          already_has_sticky = 1;
          break;
        }
        int hit = 0;
        SHM_GUARD_BEGIN(inode) {
          atomic_store_explicit(st_atom, 0u, memory_order_release);
          e->slot = -1;
          e->depth = 0;
          return -1;
        } SHM_GUARD_BODY {
          MvccShmReaderSlot *s = &reg->readers[slot];
          if (atomic_load_explicit(&s->pid, memory_order_relaxed) == my_pid) {
            uint64_t prev_sv = atomic_load_explicit(&s->snap_ver, memory_order_relaxed);
            if (prev_sv != snap_ver) {
              atomic_store_explicit(&s->snap_ver, snap_ver, memory_order_seq_cst);
            }
            atomic_store_explicit(&s->active, (snap_ver != UINT64_MAX) ? 1u : 0u, memory_order_seq_cst);
            hit = 1;
          }
        } SHM_GUARD_END();
        if (hit) {
          atomic_store_explicit(st_atom, 1u, memory_order_release);
          return slot;
        }
        atomic_store_explicit(st_atom, 0u, memory_order_release);
        e->slot = -1;
        e->depth = 0;
      }
    }
  }

  int32_t slot = sqlite_shm_pin_reader(handle, snap_ver);
  if (slot < 0) return -1;

  /* Cap sticky TLS slots to the first 64 even (128B-aligned) slots [0, 2, ..., 126]
   * so idle thread-pool threads can never exhaust the 254-slot SHM reader table. */
  if (!already_has_sticky && tls && (slot & 1) == 0 && slot < (MVCC_SHM_STICKY_MAX * 2)) {
    int free_idx = -1;
    for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
      if (tls->entries[i].slot < 0 || tls->entries[i].owner_pid != my_pid) {
        free_idx = i;
        break;
      }
    }
    if (free_idx < 0) {
      pthread_mutex_lock(&g_shm_table_mu);
      for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
        ShmTlsEntry *e = &tls->entries[i];
        MvccShmInode *live = shm_table_find_locked(e->dev, e->ino);
        if (!live || live->gen != e->inode_gen) {
          e->slot = -1;
          e->depth = 0;
          if (free_idx < 0) free_idx = i;
        }
      }
      pthread_mutex_unlock(&g_shm_table_mu);
    }
    if (free_idx >= 0) {
      atomic_store_explicit(&inode->sticky[slot >> 1].state, 1u, memory_order_release);
      tls->entries[free_idx].dev = dev;
      tls->entries[free_idx].ino = ino;
      tls->entries[free_idx].slot = slot;
      tls->entries[free_idx].owner_pid = my_pid;
      tls->entries[free_idx].depth = 1;
      tls->entries[free_idx].inode_gen = gen;
      return slot;
    }
  }

  return slot | MVCC_SHM_NONSTICKY_FLAG;
}

void sqlite_shm_fast_unpin(int64_t handle, int32_t token);

/* Single-guard verified autocommit fast-pin:
 *   >= 0 : pinned sticky/nonsticky slot token; guaranteed `!vacuum_active` AND `commit_seq == expected_ver`
 *   -1   : SHM error / slot exhaustion (sets page_err)
 *   -2   : cross-process VACUUM active (slot NOT left pinned; caller backs off & retries)
 *   -3   : SHM commit_seq != expected_ver (slot NOT left pinned; caller runs slow sync-and-pin loop) */
int32_t sqlite_shm_fast_pin_current(int64_t handle, uint64_t expected_ver) {
  if (handle == 0) return -1;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_fast_alive(inode)) return -1;
  MvccShmRegion *reg = inode->region;

  ShmTlsState *tls = shm_tls_get();
  uint32_t my_pid = atomic_load_explicit(&g_shm_cached_pid, memory_order_relaxed);
  dev_t dev = inode->dev;
  ino_t ino = inode->ino;
  uint64_t gen = inode->gen;

  if (tls) {
    for (int i = 0; i < MVCC_SHM_TLS_MAX; i++) {
      ShmTlsEntry *e = &tls->entries[i];
      if (e->slot >= 0 &&
          e->dev == dev &&
          e->ino == ino &&
          e->inode_gen == gen &&
          e->owner_pid == my_pid) {
        int32_t slot = e->slot;
        _Atomic uint32_t *st_atom = &inode->sticky[slot >> 1].state;
        uint32_t st = shm_sticky_lock(st_atom);
        if (__builtin_expect((st & SHM_STICKY_DETACHED) != 0u, 0)) {
          atomic_store_explicit(st_atom, st, memory_order_release);
          e->slot = -1;
          e->depth = 0;
          break;
        }
        uint32_t cnt = st & SHM_STICKY_COUNT_MASK;
        if (__builtin_expect(cnt > 0u, 0)) {
          atomic_store_explicit(st_atom, st, memory_order_release);
          break;
        }
        int32_t res = -4; /* -4 = stale slot, fall through */
        SHM_GUARD_BEGIN(inode) {
          atomic_store_explicit(st_atom, 0u, memory_order_release);
          e->slot = -1;
          e->depth = 0;
          return -1;
        } SHM_GUARD_BODY {
          MvccShmReaderSlot *s = &reg->readers[slot];
          if (atomic_load_explicit(&s->pid, memory_order_relaxed) == my_pid) {
            uint64_t prev_sv = atomic_load_explicit(&s->snap_ver, memory_order_relaxed);
            if (prev_sv != expected_ver) {
              atomic_store_explicit(&s->snap_ver, expected_ver, memory_order_seq_cst);
            }
            atomic_store_explicit(&s->active, (expected_ver != UINT64_MAX) ? 1u : 0u, memory_order_seq_cst);
            if (__builtin_expect(shm_check_vacuum_locked_region(reg, my_pid) != 0, 0)) {
              atomic_store_explicit(&s->active, 0u, memory_order_release);
              res = -2;
            } else if (__builtin_expect(
                atomic_load_explicit(&reg->commit_seq, memory_order_seq_cst) == expected_ver, 1)) {
              res = slot;
            } else {
              atomic_store_explicit(&s->active, 0u, memory_order_release);
              res = -3;
            }
          }
        } SHM_GUARD_END();
        if (res >= 0) {
          atomic_store_explicit(st_atom, 1u, memory_order_release);
          return res;
        }
        atomic_store_explicit(st_atom, 0u, memory_order_release);
        if (res != -4) return res;
        e->slot = -1;
        e->depth = 0;
      }
    }
  }

  /* First access on this thread (or non-sticky fallback): acquire via sqlite_shm_fast_pin, then verify. */
  int32_t tok = sqlite_shm_fast_pin(handle, expected_ver);
  if (tok < 0) return -1;
  if (sqlite_shm_is_vacuum_active(handle) != 0) {
    sqlite_shm_fast_unpin(handle, tok);
    return -2;
  }
  if (sqlite_shm_commit_seq(handle) != expected_ver) {
    sqlite_shm_fast_unpin(handle, tok);
    return -3;
  }
  return tok;
}

void sqlite_shm_fast_unpin(int64_t handle, int32_t token) {
  if (handle == 0 || token < 0) return;
  if ((token & MVCC_SHM_OVERFLOW_FLAG) != 0) {
    shm_ovf_unpin((MvccShmInode *)(uintptr_t)handle, token);
    return;
  }
  if (token & MVCC_SHM_NONSTICKY_FLAG) {
    sqlite_shm_unpin_reader(handle, token & ~MVCC_SHM_NONSTICKY_FLAG);
    return;
  }
  if (token >= (MVCC_SHM_STICKY_MAX * 2) || (token & 1) != 0) {
    sqlite_shm_unpin_reader(handle, token);
    return;
  }
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  _Atomic uint32_t *st_atom = &inode->sticky[token >> 1].state;
  uint32_t st = shm_sticky_lock(st_atom);
  uint32_t cnt = st & SHM_STICKY_COUNT_MASK;
  uint32_t detached = st & SHM_STICKY_DETACHED;
  if (cnt == 0u) {
    atomic_store_explicit(st_atom, st, memory_order_release);
    return;
  }
  if (cnt > 1u) {
    atomic_store_explicit(st_atom, (cnt - 1u) | detached, memory_order_release);
    return;
  }
  if (__builtin_expect(detached != 0u, 0)) {
    /* Owning thread already exited and transferred ownership to the last holder. */
    atomic_store_explicit(st_atom, 0u, memory_order_release);
    sqlite_shm_unpin_reader(handle, token);
    return;
  }
  if (!shm_inode_fast_alive(inode)) {
    atomic_store_explicit(st_atom, 0u, memory_order_release);
    return;
  }
  MvccShmRegion *reg = inode->region;
  SHM_GUARD_BEGIN(inode) {
    atomic_store_explicit(st_atom, 0u, memory_order_release);
    return;
  } SHM_GUARD_BODY {
    atomic_store_explicit(&reg->readers[token].active, 0u, memory_order_release);
  } SHM_GUARD_END();
  atomic_store_explicit(st_atom, 0u, memory_order_release);
}

uint64_t sqlite_shm_min_reader_snap(int64_t handle, uint64_t fallback_ver) {
  if (handle == 0) return fallback_ver;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_alive(inode)) return 0;
  MvccShmRegion *reg = inode->region;
  uint64_t min_v = fallback_ver;
  uint32_t my_pid = shm_my_pid();

  atomic_thread_fence(memory_order_seq_cst);

  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    for (int32_t i = 0; i < MVCC_SHM_SLOTS; i++) {
      MvccShmReaderSlot *s = &reg->readers[i];
      uint32_t pid = atomic_load_explicit(&s->pid, memory_order_acquire);
      if (pid == 0) continue;

      if (pid != my_pid && shm_slot_is_dead_or_reclaim(inode, i, pid, my_pid, 1)) {
        continue;
      }

      uint32_t act = atomic_load_explicit(&s->active, memory_order_seq_cst);
      if (act != 0) {
        uint64_t sv = atomic_load_explicit(&s->snap_ver, memory_order_acquire);
        if (sv < min_v) min_v = sv;
      }
    }
  } SHM_GUARD_END();
  return min_v;
}

int32_t sqlite_shm_check_alive(int64_t handle) {
  if (handle == 0) return 0;
  MvccShmInode *inode = (MvccShmInode *)(uintptr_t)handle;
  if (!shm_inode_alive(inode)) return 0;
  struct stat st;
  if (fstat(inode->fd, &st) != 0) return 0;
  if (st.st_size < MVCC_SHM_SIZE || st.st_nlink == 0) {
    if (st.st_size < MVCC_SHM_SIZE) {
      atomic_store_explicit(&inode->dead, 1u, memory_order_release);
      sqlite_io_set_page_err(2);
    }
    return 0;
  }
  int32_t ok = 0;
  SHM_GUARD_BEGIN(inode) {
    return 0;
  } SHM_GUARD_BODY {
    ok = atomic_load_explicit(&inode->region->magic, memory_order_acquire) == MVCC_SHM_MAGIC ? 1 : 0;
  } SHM_GUARD_END();
  return ok;
}

int32_t sqlite_shm_is_valid(int64_t handle) {
  return sqlite_shm_check_alive(handle);
}

/* ============================================================================
 * Weak fallback stubs for `sqlite_obj_*` when `sqlite/s3_store.c` is not linked
 * (e.g. standalone unit tests of `cow-pager.rkt` / `mvcc.rkt` using only `c_mem.c`).
 * Full builds pass `--extra-c sqlite/s3_store.c`, whose strong definitions override these.
 * ============================================================================ */

#ifndef SQLITE_NO_OBJ_WEAK_STUBS
#if defined(__GNUC__) || defined(__clang__)
#define SQLITE_OBJ_WEAK __attribute__((weak))
#else
#define SQLITE_OBJ_WEAK
#endif

SQLITE_OBJ_WEAK int64_t sqlite_obj_open_uri(const uint8_t *uri, uint64_t uri_len) {
  (void)uri; (void)uri_len; return 0;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_open_custom(const uint8_t *prefix, uint64_t prefix_len,
                                               const void *ops, void *ops_ctx,
                                               int32_t take_ownership,
                                               const uint8_t *cache_dir, uint64_t cache_dir_len,
                                               uint64_t cache_mb, uint64_t chunk_pages) {
  (void)prefix; (void)prefix_len; (void)ops; (void)ops_ctx; (void)take_ownership;
  (void)cache_dir; (void)cache_dir_len; (void)cache_mb; (void)chunk_pages;
  return 0;
}
SQLITE_OBJ_WEAK void sqlite_obj_close(int64_t handle) { (void)handle; }
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_read_page(int64_t handle, uint64_t seg_id, uint64_t page_idx,
                                                   uint8_t *out_buf, uint64_t out_cap, uint64_t *out_req_id) {
  (void)handle; (void)seg_id; (void)page_idx; (void)out_buf; (void)out_cap;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_finish_read_page(int64_t handle, uint64_t req_id, uint64_t page_idx,
                                                    uint8_t *out_buf, uint64_t out_cap) {
  (void)handle; (void)req_id; (void)page_idx; (void)out_buf; (void)out_cap;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_copy_window_from_req(int64_t handle, uint64_t req_id,
                                                        uint64_t start_page, uint64_t max_pages,
                                                        uint8_t *out_buf, uint64_t out_cap) {
  (void)handle; (void)req_id; (void)start_page; (void)max_pages; (void)out_buf; (void)out_cap;
  return -1;
}
SQLITE_OBJ_WEAK void sqlite_obj_prefetch_page(int64_t handle, uint64_t seg_id, uint64_t page_idx) {
  (void)handle; (void)seg_id; (void)page_idx;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_put_seg(int64_t handle, uint64_t seg_id,
                                                 const uint8_t *data, uint64_t len, uint64_t *out_req_id) {
  (void)handle; (void)seg_id; (void)data; (void)len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int32_t sqlite_obj_finish_op(int64_t handle, uint64_t req_id) {
  (void)handle; (void)req_id; return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_get_head(int64_t handle, uint64_t *out_req_id) {
  (void)handle; if (out_req_id) *out_req_id = 0; return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_get_head_cond(int64_t handle,
                                                       const uint8_t *if_none_match_etag,
                                                       uint64_t etag_len, uint64_t *out_req_id) {
  (void)handle; (void)if_none_match_etag; (void)etag_len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_finish_get_head(int64_t handle, uint64_t req_id,
                                                   uint8_t *out_data, uint64_t dcap,
                                                   uint8_t *out_etag, uint64_t ecap,
                                                   uint64_t *out_etag_len) {
  (void)handle; (void)req_id; (void)out_data; (void)dcap; (void)out_etag; (void)ecap;
  if (out_etag_len) *out_etag_len = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_cas_head(int64_t handle,
                                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                                  const uint8_t *data, uint64_t len, uint64_t *out_req_id) {
  (void)handle; (void)expected_etag; (void)expected_etag_len; (void)data; (void)len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_finish_cas_head(int64_t handle, uint64_t req_id,
                                                   uint8_t *out_etag, uint64_t ecap) {
  (void)handle; (void)req_id; (void)out_etag; (void)ecap;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_delete_seg(int64_t handle, uint64_t seg_id, uint64_t *out_req_id) {
  (void)handle; (void)seg_id; if (out_req_id) *out_req_id = 0; return -1;
}
SQLITE_OBJ_WEAK void sqlite_obj_get_stats_raw(int64_t handle,
                                              uint64_t *gets, uint64_t *puts,
                                              uint64_t *cas_puts, uint64_t *cas_conflicts,
                                              uint64_t *deletes, uint64_t *disk_hits,
                                              uint64_t *ring_hits, uint64_t *coalesced,
                                              uint64_t *prefetches, uint64_t *bytes_read,
                                              uint64_t *bytes_written, uint64_t *peak_in_flight) {
  (void)handle;
  if (gets) *gets = 0; if (puts) *puts = 0; if (cas_puts) *cas_puts = 0;
  if (cas_conflicts) *cas_conflicts = 0; if (deletes) *deletes = 0;
  if (disk_hits) *disk_hits = 0; if (ring_hits) *ring_hits = 0;
  if (coalesced) *coalesced = 0; if (prefetches) *prefetches = 0;
  if (bytes_read) *bytes_read = 0; if (bytes_written) *bytes_written = 0;
  if (peak_in_flight) *peak_in_flight = 0;
}
SQLITE_OBJ_WEAK int32_t sqlite_obj_set_ref_info(int64_t handle, int32_t ref_kind,
                                                const uint8_t *ref_name, uint64_t ref_len) {
  (void)handle; (void)ref_kind; (void)ref_name; (void)ref_len; return -1;
}
SQLITE_OBJ_WEAK int32_t sqlite_obj_get_ref_info(int64_t handle, int32_t *out_ref_kind,
                                                uint8_t *out_name, uint64_t cap, uint64_t *out_len) {
  (void)handle;
  if (out_ref_kind) *out_ref_kind = 0;
  if (out_name && cap > 0) out_name[0] = 0;
  if (out_len) *out_len = 0;
  return -1;
}
SQLITE_OBJ_WEAK int32_t sqlite_obj_set_head_rel_key(int64_t handle,
                                                    const uint8_t *rel_key, uint64_t rel_len) {
  (void)handle; (void)rel_key; (void)rel_len; return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_get_meta(int64_t handle,
                                                  const uint8_t *rel_key, uint64_t rel_len,
                                                  uint64_t *out_req_id) {
  (void)handle; (void)rel_key; (void)rel_len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_peek_req_len(int64_t handle, uint64_t req_id) {
  (void)handle; (void)req_id; return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_finish_get_meta(int64_t handle, uint64_t req_id,
                                                   uint8_t *out_data, uint64_t dcap,
                                                   uint8_t *out_etag, uint64_t ecap,
                                                   uint64_t *out_etag_len) {
  (void)handle; (void)req_id; (void)out_data; (void)dcap; (void)out_etag; (void)ecap;
  if (out_etag_len) *out_etag_len = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_cas_meta(int64_t handle,
                                                  const uint8_t *rel_key, uint64_t rel_len,
                                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                                  const uint8_t *data, uint64_t len,
                                                  uint64_t *out_req_id) {
  (void)handle; (void)rel_key; (void)rel_len; (void)expected_etag; (void)expected_etag_len;
  (void)data; (void)len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK int64_t sqlite_obj_begin_delete_meta(int64_t handle,
                                                     const uint8_t *rel_key, uint64_t rel_len,
                                                     uint64_t *out_req_id) {
  (void)handle; (void)rel_key; (void)rel_len;
  if (out_req_id) *out_req_id = 0;
  return -1;
}
SQLITE_OBJ_WEAK uint64_t sqlite_obj_mono_ms(void) { return 0; }
SQLITE_OBJ_WEAK uint64_t sqlite_obj_wall_ms(void) { return 0; }
SQLITE_OBJ_WEAK uint64_t sqlite_obj_rand_u64(void) { return 1; }
#endif /* !SQLITE_NO_OBJ_WEAK_STUBS */
