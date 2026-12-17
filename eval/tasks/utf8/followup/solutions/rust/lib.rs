#[no_mangle]
pub extern "C" fn utf8_validate(s: *const u8, len: u64) -> i64 {
    let s: &[u8] = unsafe { std::slice::from_raw_parts(s, len as usize) };
    validate(s)
}

#[inline]
fn cont(x: u8) -> bool {
    x & 0xC0 == 0x80
}

/// Length of the valid sequence at the start of `t`, or 0 if it is ill-formed.
#[inline]
fn seq_len(t: &[u8]) -> usize {
    let b = t[0];
    let (n, lo, hi) = match b {
        0x00..=0x7F => return 1,
        0xC2..=0xDF => (2, 0x80, 0xBF),
        0xE0 => (3, 0xA0, 0xBF),
        0xED => (3, 0x80, 0x9F),
        0xE1..=0xEF => (3, 0x80, 0xBF),
        0xF0 => (4, 0x90, 0xBF),
        0xF4 => (4, 0x80, 0x8F),
        0xF1..=0xF3 => (4, 0x80, 0xBF),
        _ => return 0,
    };
    if t.len() < n || t[1] < lo || t[1] > hi || !t[2..n].iter().all(|&x| cont(x)) {
        return 0;
    }
    n
}

fn validate(s: &[u8]) -> i64 {
    let (mut i, mut count) = (0usize, 0i64);
    while i < s.len() {
        if s.len() - i >= 16 {
            let w0 = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let w1 = u64::from_le_bytes(s[i + 8..i + 16].try_into().unwrap());
            if (w0 | w1) & 0x8080_8080_8080_8080 == 0 {
                i += 16;
                count += 16;
                continue;
            }
        }
        let n = seq_len(&s[i..]);
        if n == 0 {
            return -1 - i as i64;
        }
        i += n;
        count += 1;
    }
    count
}

#[no_mangle]
pub extern "C" fn utf8_to_utf16(s: *const u8, len: u64, out: *mut u16, cap: u64) -> i64 {
    let s: &[u8] = unsafe { std::slice::from_raw_parts(s, len as usize) };
    let out: &mut [u16] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    if validate(s) < 0 {
        return -1;
    }
    let (mut i, mut n) = (0usize, 0usize);
    while i < s.len() {
        let k = seq_len(&s[i..]);
        let b = s[i] as u32;
        let mut cp = match k {
            1 => b,
            2 => b & 0x1F,
            3 => b & 0x0F,
            _ => b & 0x07,
        };
        for &x in &s[i + 1..i + k] {
            cp = (cp << 6) | (x as u32 & 0x3F);
        }
        i += k;
        if cp < 0x10000 {
            match out.get_mut(n) {
                Some(slot) => *slot = cp as u16,
                None => return -2,
            }
            n += 1;
        } else {
            if out.len() - n < 2 {
                return -2;
            }
            let v = cp - 0x10000;
            out[n] = (0xD800 + (v >> 10)) as u16;
            out[n + 1] = (0xDC00 + (v & 0x3FF)) as u16;
            n += 2;
        }
    }
    n as i64
}
