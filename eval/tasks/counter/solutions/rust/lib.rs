// Lock-free fixed-capacity hash table with linear probing. See the C reference for the
// design: at least 2 * max_keys slots, inserts reserve capacity first, key 0 is a separate cell.
use std::sync::atomic::{AtomicU64, Ordering::*};

pub struct Counter {
    keys: Vec<AtomicU64>,
    counts: Vec<AtomicU64>,
    mask: usize,
    max: u64,
    reserved: AtomicU64,
    present: AtomicU64,
    zero_present: AtomicU64,
    zero_count: AtomicU64,
}

#[inline]
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x ^ (x >> 32)
}

impl Counter {
    fn new(max: u64) -> Counter {
        let mut cap = 16usize;
        while (cap as u64) < 2 * max {
            cap <<= 1;
        }
        Counter {
            keys: (0..cap).map(|_| AtomicU64::new(0)).collect(),
            counts: (0..cap).map(|_| AtomicU64::new(0)).collect(),
            mask: cap - 1,
            max,
            reserved: AtomicU64::new(0),
            present: AtomicU64::new(0),
            zero_present: AtomicU64::new(0),
            zero_count: AtomicU64::new(0),
        }
    }

    // Fails only when max keys are actually present; waits out in-flight inserts.
    fn reserve(&self) -> bool {
        let mut r = self.reserved.load(Relaxed);
        loop {
            if r < self.max {
                match self.reserved.compare_exchange_weak(r, r + 1, AcqRel, Relaxed) {
                    Ok(_) => return true,
                    Err(cur) => r = cur,
                }
                continue;
            }
            if self.present.load(Acquire) >= self.max {
                return false;
            }
            std::hint::spin_loop();
            r = self.reserved.load(Relaxed);
        }
    }

    fn add_one(&self, k: u64) -> bool {
        if k == 0 {
            if self.zero_present.load(Acquire) == 0 {
                if !self.reserve() {
                    if self.zero_present.load(Acquire) == 0 {
                        return false;
                    }
                } else if self.zero_present.compare_exchange(0, 1, AcqRel, Acquire).is_ok() {
                    self.present.fetch_add(1, AcqRel);
                } else {
                    self.reserved.fetch_sub(1, AcqRel);
                }
            }
            self.zero_count.fetch_add(1, Relaxed);
            return true;
        }
        let mut i = mix(k) as usize & self.mask;
        loop {
            let mut cur = self.keys[i].load(Acquire);
            if cur == 0 {
                if !self.reserve() {
                    cur = self.keys[i].load(Acquire);
                    if cur == 0 {
                        return false;
                    }
                } else {
                    match self.keys[i].compare_exchange(0, k, AcqRel, Acquire) {
                        Ok(_) => {
                            self.present.fetch_add(1, AcqRel);
                            self.counts[i].fetch_add(1, Relaxed);
                            return true;
                        }
                        Err(other) => {
                            self.reserved.fetch_sub(1, AcqRel);
                            cur = other;
                        }
                    }
                }
            }
            if cur == k {
                self.counts[i].fetch_add(1, Relaxed);
                return true;
            }
            i = (i + 1) & self.mask;
        }
    }

    fn get(&self, k: u64) -> u64 {
        if k == 0 {
            return self.zero_count.load(Relaxed);
        }
        let mut i = mix(k) as usize & self.mask;
        loop {
            let cur = self.keys[i].load(Acquire);
            if cur == k {
                return self.counts[i].load(Relaxed);
            }
            if cur == 0 {
                return 0;
            }
            i = (i + 1) & self.mask;
        }
    }
}

#[no_mangle]
pub extern "C" fn counter_new(max_keys: u64) -> *mut Counter {
    Box::into_raw(Box::new(Counter::new(max_keys)))
}

#[no_mangle]
pub extern "C" fn counter_add(c: *const Counter, keys: *const u64, n: u64) -> u64 {
    let c: &Counter = unsafe { &*c };
    let keys: &[u64] = unsafe { std::slice::from_raw_parts(keys, n as usize) };
    keys.iter().filter(|&&k| !c.add_one(k)).count() as u64
}

#[no_mangle]
pub extern "C" fn counter_get(c: *const Counter, key: u64) -> u64 {
    let c: &Counter = unsafe { &*c };
    c.get(key)
}

#[no_mangle]
pub extern "C" fn counter_distinct(c: *const Counter) -> u64 {
    let c: &Counter = unsafe { &*c };
    c.present.load(Relaxed)
}

#[no_mangle]
pub extern "C" fn counter_free(c: *mut Counter) {
    drop(unsafe { Box::from_raw(c) });
}
