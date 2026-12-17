#[no_mangle]
pub extern "C" fn varint_encode(vals: *const u64, n: u64, out: *mut u8, cap: u64) -> i64 {
    let vals: &[u64] = unsafe { std::slice::from_raw_parts(vals, n as usize) };
    let out: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    encode(vals.iter().copied(), out).map_or(-1, |n| n as i64)
}

fn encode(vals: impl Iterator<Item = u64>, out: &mut [u8]) -> Option<usize> {
    let mut pos = 0;
    for v0 in vals {
        let mut v = v0;
        loop {
            let slot = out.get_mut(pos)?;
            pos += 1;
            if v < 0x80 {
                *slot = v as u8;
                break;
            }
            *slot = (v as u8) | 0x80;
            v >>= 7;
        }
    }
    Some(pos)
}

#[no_mangle]
pub extern "C" fn varint_decode(inp: *const u8, len: u64, out: *mut u64, cap: u64) -> i64 {
    let inp: &[u8] = unsafe { std::slice::from_raw_parts(inp, len as usize) };
    let out: &mut [u64] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    match decode(inp, out, |u| u) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}

fn decode<T>(inp: &[u8], out: &mut [T], map: impl Fn(u64) -> T) -> Result<usize, i64> {
    let (mut count, mut cur, mut k) = (0usize, 0u64, 0u32);
    for &b in inp {
        if k == 9 && b > 1 {
            return Err(-2);
        }
        cur |= ((b & 0x7f) as u64) << (7 * k);
        if b & 0x80 != 0 {
            k += 1;
            continue;
        }
        *out.get_mut(count).ok_or(-3)? = map(cur);
        count += 1;
        cur = 0;
        k = 0;
    }
    if k != 0 { Err(-1) } else { Ok(count) }
}

#[no_mangle]
pub extern "C" fn zigzag_encode(vals: *const i64, n: u64, out: *mut u8, cap: u64) -> i64 {
    let vals: &[i64] = unsafe { std::slice::from_raw_parts(vals, n as usize) };
    let out: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    encode(vals.iter().map(|&v| ((v << 1) ^ (v >> 63)) as u64), out).map_or(-1, |n| n as i64)
}

#[no_mangle]
pub extern "C" fn zigzag_decode(inp: *const u8, len: u64, out: *mut i64, cap: u64) -> i64 {
    let inp: &[u8] = unsafe { std::slice::from_raw_parts(inp, len as usize) };
    let out: &mut [i64] = unsafe { std::slice::from_raw_parts_mut(out, cap as usize) };
    match decode(inp, out, |u| ((u >> 1) as i64) ^ -((u & 1) as i64)) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
}
