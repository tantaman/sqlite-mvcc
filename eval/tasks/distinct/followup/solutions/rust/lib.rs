// Open-addressing hash table from value to occurrence count (linear probing, grown at
// load 1/2). Key 0 marks an empty slot, so occurrences of 0 are counted separately.

#[inline]
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x ^ (x >> 32)
}

struct Counts {
    keys: Vec<u64>,
    counts: Vec<u64>,
    used: usize,
    zeros: u64,
}

impl Counts {
    fn probe(keys: &[u64], v: u64) -> usize {
        let mask = keys.len() - 1;
        let mut i = mix(v) as usize & mask;
        while keys[i] != v && keys[i] != 0 {
            i = (i + 1) & mask;
        }
        i
    }

    fn of(vals: &[u64]) -> Counts {
        let mut t = Counts { keys: vec![0; 1024], counts: vec![0; 1024], used: 0, zeros: 0 };
        for &v in vals {
            if v == 0 {
                t.zeros += 1;
                continue;
            }
            let i = Self::probe(&t.keys, v);
            if t.keys[i] == v {
                t.counts[i] += 1;
                continue;
            }
            t.keys[i] = v;
            t.counts[i] = 1;
            t.used += 1;
            if t.used * 2 > t.keys.len() {
                t.grow();
            }
        }
        t
    }

    fn grow(&mut self) {
        let cap = self.keys.len() * 2;
        let (mut keys, mut counts) = (vec![0; cap], vec![0; cap]);
        for (&k, &c) in self.keys.iter().zip(&self.counts) {
            if k != 0 {
                let j = Self::probe(&keys, k);
                keys[j] = k;
                counts[j] = c;
            }
        }
        self.keys = keys;
        self.counts = counts;
    }
}

unsafe fn input<'a>(vals: *const u64, n: u64) -> &'a [u64] {
    if n == 0 { &[] } else { std::slice::from_raw_parts(vals, n as usize) }
}

#[no_mangle]
pub unsafe extern "C" fn count_distinct(vals: *const u64, n: u64) -> u64 {
    let t = Counts::of(input(vals, n));
    t.used as u64 + (t.zeros > 0) as u64
}

#[no_mangle]
pub unsafe extern "C" fn mode_u64(vals: *const u64, n: u64) -> u64 {
    let t = Counts::of(input(vals, n));
    // 0 is the smallest value, so it starts as the best and wins ties.
    let (mut best, mut best_count) = (0u64, t.zeros);
    for (&k, &c) in t.keys.iter().zip(&t.counts) {
        if k != 0 && (c > best_count || (c == best_count && k < best)) {
            best = k;
            best_count = c;
        }
    }
    best
}
