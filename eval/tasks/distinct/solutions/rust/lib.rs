// Open-addressing hash set with linear probing, grown at load 1/2. Key 0 marks an empty
// slot, so the value 0 is tracked separately.

#[inline]
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x = (x ^ (x >> 32)).wrapping_mul(0xD6E8FEB86659FD93);
    x ^ (x >> 32)
}

#[inline]
fn probe(keys: &[u64], v: u64) -> usize {
    let mask = keys.len() - 1;
    let mut i = mix(v) as usize & mask;
    while keys[i] != v && keys[i] != 0 {
        i = (i + 1) & mask;
    }
    i
}

fn distinct(vals: &[u64]) -> u64 {
    let mut keys = vec![0u64; 1024];
    let mut used = 0usize;
    let mut zero = false;
    for &v in vals {
        if v == 0 {
            zero = true;
            continue;
        }
        let i = probe(&keys, v);
        if keys[i] == 0 {
            keys[i] = v;
            used += 1;
            if used * 2 > keys.len() {
                let mut bigger = vec![0u64; keys.len() * 2];
                for &k in keys.iter().filter(|&&k| k != 0) {
                    let j = probe(&bigger, k);
                    bigger[j] = k;
                }
                keys = bigger;
            }
        }
    }
    used as u64 + zero as u64
}

#[no_mangle]
pub unsafe extern "C" fn count_distinct(vals: *const u64, n: u64) -> u64 {
    let v = if n == 0 { &[][..] } else { std::slice::from_raw_parts(vals, n as usize) };
    distinct(v)
}
