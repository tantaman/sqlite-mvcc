/*
 * fuzz_ring_fault.c: kills sqlite-mvccd in the middle of its work.
 *
 * fuzz_ring.c loads this into the daemon with LD_PRELOAD. It counts the calls
 * that write or sync a file or send on a socket, in a file that both processes
 * map. When the count reaches the number that the fuzzer chose, the daemon gets
 * SIGKILL just before that call, or with only a part of it done.
 *
 * SIGKILL leaves what the kernel has already taken. Lost power does not: that is
 * what test_power_loss.c is for.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "fuzz_ring_fault.h"

static FaultPlan *plan;

__attribute__((constructor)) static void start(void) {
    const char *path = getenv(FAULT_FILE_ENV);
    int fd = path ? open(path, O_RDWR) : -1;
    void *p = fd >= 0 ? mmap(NULL, sizeof *plan, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (fd >= 0) close(fd);
    if (p != MAP_FAILED) plan = p;
}

/* Counts a call. True if it is the last one. */
static int last_call(void) {
    return plan && atomic_fetch_add(&plan->calls, 1) + 1 == atomic_load(&plan->kill_at);
}

static void die(void) {
    kill(getpid(), SIGKILL);
    for (;;) pause();
}

#define REAL(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))

/* How much of a write gets done. The kernel takes a file's data page by page, so a cut falls between
 * two pages. `at` is where in the file it starts, or -1 for a socket, where a cut falls anywhere. */
static size_t part_of(size_t n, off_t at) {
    size_t cut = (size_t)((double)n * atomic_load(&plan->cut_percent) / 100);
    if (at < 0) return cut;
    size_t end = ((size_t)at + cut) / 4096 * 4096;
    return end > (size_t)at ? end - (size_t)at : 0;
}

ssize_t pwrite(int fd, const void *buf, size_t n, off_t at) {
    if (last_call()) {
        size_t part = part_of(n, at);
        if (part) (void)!REAL(pwrite)(fd, buf, part, at);
        die();
    }
    return REAL(pwrite)(fd, buf, n, at);
}

ssize_t write(int fd, const void *buf, size_t n) {
    if (last_call()) {
        size_t part = part_of(n, lseek(fd, 0, SEEK_CUR));
        if (part) (void)!REAL(write)(fd, buf, part);
        die();
    }
    return REAL(write)(fd, buf, n);
}

ssize_t send(int fd, const void *buf, size_t n, int flags) {
    if (last_call()) {
        size_t part = part_of(n, -1);
        if (part) (void)!REAL(send)(fd, buf, part, flags);
        die();
    }
    return REAL(send)(fd, buf, n, flags);
}

int fsync(int fd) { if (last_call()) die(); return REAL(fsync)(fd); }
int fdatasync(int fd) { if (last_call()) die(); return REAL(fdatasync)(fd); }
int ftruncate(int fd, off_t n) { if (last_call()) die(); return REAL(ftruncate)(fd, n); }
int rename(const char *from, const char *to) { if (last_call()) die(); return REAL(rename)(from, to); }
int unlink(const char *path) { if (last_call()) die(); return REAL(unlink)(path); }
