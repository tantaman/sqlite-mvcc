/*
 * daemon/poller.h — Minimal Cross-Platform kqueue (macOS/BSD) / epoll (Linux) Wrapper.
 */

#ifndef DAEMON_POLLER_H
#define DAEMON_POLLER_H

#include <errno.h>
#include <stdint.h>
#include <unistd.h>

#define DAEMON_EV_READ  1u
#define DAEMON_EV_WRITE 2u
#define DAEMON_EV_ERR   4u
#define DAEMON_EV_EOF   8u

/* There is deliberately no `fd` here: epoll reports either the registered pointer or the
 * fd, never both, so only `udata` means the same thing on every platform. */
typedef struct DaemonPollEvent {
    void    *udata;
    uint32_t events;
} DaemonPollEvent;

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define DAEMON_USE_KQUEUE 1
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>

typedef struct DaemonPoller {
    int kq;
} DaemonPoller;

static inline void daemon_poller_clear(DaemonPoller *p) {
    if (p) p->kq = -1;
}

static inline int daemon_poller_init(DaemonPoller *p) {
    p->kq = kqueue();
    return p->kq < 0 ? -1 : 0;
}

static inline void daemon_poller_close(DaemonPoller *p) {
    if (p && p->kq >= 0) {
        close(p->kq);
        p->kq = -1;
    }
}

static inline int daemon_poller_update(DaemonPoller *p, int fd,
                                       uint32_t old_mask, uint32_t new_mask,
                                       void *udata) {
    if (old_mask == new_mask) return 0;
    struct kevent evs[2];
    int n = 0;
    if ((old_mask & DAEMON_EV_READ) != (new_mask & DAEMON_EV_READ)) {
        EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_READ,
               (new_mask & DAEMON_EV_READ) ? (EV_ADD | EV_ENABLE) : EV_DELETE,
               0, 0, udata);
    }
    if ((old_mask & DAEMON_EV_WRITE) != (new_mask & DAEMON_EV_WRITE)) {
        EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_WRITE,
               (new_mask & DAEMON_EV_WRITE) ? (EV_ADD | EV_ENABLE) : EV_DELETE,
               0, 0, udata);
    }
    if (n == 0) return 0;
    if (kevent(p->kq, evs, n, NULL, 0, NULL) == 0) return 0;
    /* Fallback per-filter so ENOENT on EV_DELETE doesn't abort a paired EV_ADD */
    for (int i = 0; i < n; i++) {
        if (kevent(p->kq, &evs[i], 1, NULL, 0, NULL) < 0) {
            if (evs[i].flags == EV_DELETE && errno == ENOENT) continue;
            return -1;
        }
    }
    return 0;
}

static inline int daemon_poller_set(DaemonPoller *p, int fd, uint32_t mask, void *udata) {
    struct kevent evs[2];
    int n = 0;
    EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_READ,
           (mask & DAEMON_EV_READ) ? (EV_ADD | EV_ENABLE) : EV_DELETE,
           0, 0, udata);
    EV_SET(&evs[n++], (uintptr_t)fd, EVFILT_WRITE,
           (mask & DAEMON_EV_WRITE) ? (EV_ADD | EV_ENABLE) : EV_DELETE,
           0, 0, udata);
    /* Ignore ENOENT from deleting a filter that wasn't registered */
    for (int i = 0; i < n; i++) {
        if (kevent(p->kq, &evs[i], 1, NULL, 0, NULL) < 0) {
            if (evs[i].flags == EV_DELETE && errno == ENOENT) continue;
            return -1;
        }
    }
    return 0;
}

static inline void daemon_poller_del(DaemonPoller *p, int fd) {
    struct kevent evs[2];
    EV_SET(&evs[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&evs[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent(p->kq, &evs[0], 1, NULL, 0, NULL);
    (void)kevent(p->kq, &evs[1], 1, NULL, 0, NULL);
}

static inline int daemon_poller_wait(DaemonPoller *p, DaemonPollEvent *out,
                                     int max_events, int timeout_ms) {
    struct kevent kevs[256];
    int cap = max_events < 256 ? max_events : 256;
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    int n = kevent(p->kq, NULL, 0, kevs, cap, tsp);
    if (n <= 0) return n;
    for (int i = 0; i < n; i++) {
        out[i].udata = kevs[i].udata;
        uint32_t ev = 0;
        if (kevs[i].filter == EVFILT_READ)  ev |= DAEMON_EV_READ;
        if (kevs[i].filter == EVFILT_WRITE) ev |= DAEMON_EV_WRITE;
        if (kevs[i].flags & EV_EOF)         ev |= DAEMON_EV_EOF;
        if (kevs[i].flags & EV_ERROR)       ev |= DAEMON_EV_ERR;
        out[i].events = ev;
    }
    return n;
}

#elif defined(__linux__)
#define DAEMON_USE_EPOLL 1
#include <sys/epoll.h>

typedef struct DaemonPoller {
    int ep;
} DaemonPoller;

static inline void daemon_poller_clear(DaemonPoller *p) {
    if (p) p->ep = -1;
}

static inline int daemon_poller_init(DaemonPoller *p) {
    p->ep = epoll_create1(EPOLL_CLOEXEC);
    return p->ep < 0 ? -1 : 0;
}

static inline void daemon_poller_close(DaemonPoller *p) {
    if (p && p->ep >= 0) {
        close(p->ep);
        p->ep = -1;
    }
}

static inline int daemon_poller_update(DaemonPoller *p, int fd,
                                       uint32_t old_mask, uint32_t new_mask,
                                       void *udata) {
    if (old_mask == new_mask) return 0;
    if (new_mask == 0) {
        (void)epoll_ctl(p->ep, EPOLL_CTL_DEL, fd, NULL);
        return 0;
    }
    struct epoll_event ev;
    ev.events = 0;
    if (new_mask & DAEMON_EV_READ)  ev.events |= EPOLLIN | EPOLLRDHUP;
    if (new_mask & DAEMON_EV_WRITE) ev.events |= EPOLLOUT;
    ev.data.ptr = udata;
    if (old_mask == 0) {
        if (epoll_ctl(p->ep, EPOLL_CTL_ADD, fd, &ev) == 0) return 0;
        if (errno == EEXIST) return epoll_ctl(p->ep, EPOLL_CTL_MOD, fd, &ev);
        return -1;
    }
    if (epoll_ctl(p->ep, EPOLL_CTL_MOD, fd, &ev) == 0) return 0;
    if (errno == ENOENT) return epoll_ctl(p->ep, EPOLL_CTL_ADD, fd, &ev);
    return -1;
}

static inline int daemon_poller_set(DaemonPoller *p, int fd, uint32_t mask, void *udata) {
    struct epoll_event ev;
    ev.events = 0;
    if (mask & DAEMON_EV_READ)  ev.events |= EPOLLIN | EPOLLRDHUP;
    if (mask & DAEMON_EV_WRITE) ev.events |= EPOLLOUT;
    ev.data.ptr = udata;
    if (epoll_ctl(p->ep, EPOLL_CTL_MOD, fd, &ev) == 0) return 0;
    if (errno == ENOENT) {
        return epoll_ctl(p->ep, EPOLL_CTL_ADD, fd, &ev);
    }
    return -1;
}

static inline void daemon_poller_del(DaemonPoller *p, int fd) {
    (void)epoll_ctl(p->ep, EPOLL_CTL_DEL, fd, NULL);
}

static inline int daemon_poller_wait(DaemonPoller *p, DaemonPollEvent *out,
                                     int max_events, int timeout_ms) {
    struct epoll_event eevs[256];
    int cap = max_events < 256 ? max_events : 256;
    int n = epoll_wait(p->ep, eevs, cap, timeout_ms);
    if (n <= 0) return n;
    for (int i = 0; i < n; i++) {
        out[i].udata = eevs[i].data.ptr;
        uint32_t ev = 0;
        if (eevs[i].events & EPOLLIN)    ev |= DAEMON_EV_READ;
        if (eevs[i].events & EPOLLOUT)   ev |= DAEMON_EV_WRITE;
        if (eevs[i].events & EPOLLRDHUP) ev |= DAEMON_EV_EOF;
        if (eevs[i].events & (EPOLLERR | EPOLLHUP)) ev |= DAEMON_EV_ERR | DAEMON_EV_EOF;
        out[i].events = ev;
    }
    return n;
}

#else
#error "Unsupported platform for daemon/poller.h (requires kqueue or epoll)"
#endif

#endif /* DAEMON_POLLER_H */
