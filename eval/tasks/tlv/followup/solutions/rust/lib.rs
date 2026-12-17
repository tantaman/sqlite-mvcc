// Parser for the LM record container.

fn parse(b: &[u8], recs: &mut [u32]) -> i64 {
    if b.len() < 6 || b[0] != b'L' || b[1] != b'M' {
        return -1;
    }
    let (ver, flags) = (b[2], b[3]);
    if !(ver == 1 || ver == 2) || flags & !1 != 0 {
        return -2;
    }
    let wide_ok = ver == 2; // version 2: types >= 0x80 have a 4-byte length
    let mut end = b.len();
    if flags & 1 != 0 {
        if b.len() < 10 {
            return -3;
        }
        end = b.len() - 4;
        let sum = b[..end].iter().fold(0u32, |s, &x| s.wrapping_add(x as u32));
        if sum != u32::from_le_bytes([b[end], b[end + 1], b[end + 2], b[end + 3]]) {
            return -4;
        }
    }
    let count = u16::from_le_bytes([b[4], b[5]]) as usize;
    if recs.len() < 3 * count {
        return -6;
    }
    let mut pos = 6;
    for r in recs[..3 * count].chunks_exact_mut(3) {
        let left = end - pos;
        if left < 3 {
            return -3;
        }
        let typ = b[pos];
        let vlen;
        if wide_ok && typ & 0x80 != 0 {
            if left < 5 {
                return -3;
            }
            vlen = u32::from_le_bytes([b[pos + 1], b[pos + 2], b[pos + 3], b[pos + 4]]) as usize;
            pos += 5;
        } else {
            vlen = u16::from_le_bytes([b[pos + 1], b[pos + 2]]) as usize;
            pos += 3;
        }
        if end - pos < vlen {
            return -3;
        }
        r[0] = typ as u32;
        r[1] = pos as u32;
        r[2] = vlen as u32;
        pos += vlen;
    }
    if pos == end {
        count as i64
    } else {
        -5
    }
}

#[no_mangle]
pub unsafe extern "C" fn tlv_parse(buf: *const u8, len: u64, recs: *mut u32, cap: u64) -> i64 {
    let b = if len == 0 { &[][..] } else { std::slice::from_raw_parts(buf, len as usize) };
    let r = if cap == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(recs, cap as usize) };
    parse(b, r)
}
