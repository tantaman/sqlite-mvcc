/* fuzz_ring_fault.h: what fuzz_ring.c tells the library that it loads into the daemon. */

#ifndef FUZZ_RING_FAULT_H
#define FUZZ_RING_FAULT_H

#include <stdatomic.h>

#define FAULT_FILE_ENV "FUZZ_RING_FAULT_FILE"

/* In a file that both processes map. */
typedef struct {
    atomic_long calls;          /* writes, syncs and sends so far */
    atomic_long kill_at;        /* die at this one; 0 is never */
    atomic_int cut_percent;     /* how much of that write to do first */
} FaultPlan;

#endif
