// Strict RFC 4648 Base64, table driven.

static STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static STD_VAL: [u8; 256] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 62, 255, 255, 255, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 255, 255, 255, 255, 255, 255,
    255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 255, 255, 255, 255, 255,
    255, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
];
static URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static URL_VAL: [u8; 256] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 62, 255, 255,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 255, 255, 255, 255, 255, 255,
    255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 255, 255, 255, 255, 63,
    255, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
];

unsafe fn slices<'a>(input: *const u8, len: u64, out: *mut u8, cap: u64) -> (&'a [u8], &'a mut [u8]) {
    let i = if len == 0 { &[][..] } else { std::slice::from_raw_parts(input, len as usize) };
    let o = if cap == 0 { &mut [][..] } else { std::slice::from_raw_parts_mut(out, cap as usize) };
    (i, o)
}

fn encode(alpha: &[u8; 64], pad: bool, input: &[u8], out: &mut [u8]) -> i64 {
    let rem = input.len() % 3;
    let need = input.len() / 3 * 4 + if rem == 0 { 0 } else if pad { 4 } else { rem + 1 };
    if need > out.len() {
        return -1;
    }
    let out = &mut out[..need];
    let mut chunks = input.chunks_exact(3);
    let mut o = out.chunks_exact_mut(4);
    for (c, w) in (&mut chunks).zip(&mut o) {
        let v = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
        w[0] = alpha[(v >> 18) as usize];
        w[1] = alpha[(v >> 12 & 63) as usize];
        w[2] = alpha[(v >> 6 & 63) as usize];
        w[3] = alpha[(v & 63) as usize];
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let at = input.len() / 3 * 4;
        let w = &mut out[at..];
        let v = (tail[0] as u32) << 16 | if tail.len() == 2 { (tail[1] as u32) << 8 } else { 0 };
        w[0] = alpha[(v >> 18) as usize];
        w[1] = alpha[(v >> 12 & 63) as usize];
        if tail.len() == 2 {
            w[2] = alpha[(v >> 6 & 63) as usize];
        } else if pad {
            w[2] = b'=';
        }
        if pad {
            w[3] = b'=';
        }
    }
    need as i64
}

fn decode(tbl: &[u8; 256], pad: bool, input: &[u8], out: &mut [u8]) -> i64 {
    let mut chars = input.len();
    if pad {
        if chars % 4 != 0 {
            return -1;
        }
        if chars > 0 && input[chars - 1] == b'=' {
            chars -= 1;
            if input[chars - 1] == b'=' {
                chars -= 1;
            }
        }
    } else if chars % 4 == 1 {
        return -1;
    }
    let data = &input[..chars];
    if data.iter().fold(0u8, |acc, &c| acc | tbl[c as usize]) & 0x80 != 0 {
        return -1;
    }
    let rem = chars % 4;
    if rem == 2 && tbl[data[chars - 1] as usize] & 15 != 0 {
        return -1;
    }
    if rem == 3 && tbl[data[chars - 1] as usize] & 3 != 0 {
        return -1;
    }
    let need = chars / 4 * 3 + if rem == 0 { 0 } else { rem - 1 };
    if need > out.len() {
        return -2;
    }
    let out = &mut out[..need];
    let mut groups = data.chunks_exact(4);
    for (g, w) in (&mut groups).zip(out.chunks_exact_mut(3)) {
        let v = (tbl[g[0] as usize] as u32) << 18
            | (tbl[g[1] as usize] as u32) << 12
            | (tbl[g[2] as usize] as u32) << 6
            | tbl[g[3] as usize] as u32;
        w[0] = (v >> 16) as u8;
        w[1] = (v >> 8) as u8;
        w[2] = v as u8;
    }
    let tail = groups.remainder();
    if tail.len() >= 2 {
        let at = chars / 4 * 3;
        let mut v = (tbl[tail[0] as usize] as u32) << 18 | (tbl[tail[1] as usize] as u32) << 12;
        if tail.len() == 3 {
            v |= (tbl[tail[2] as usize] as u32) << 6;
        }
        out[at] = (v >> 16) as u8;
        if tail.len() == 3 {
            out[at + 1] = (v >> 8) as u8;
        }
    }
    need as i64
}

#[no_mangle]
pub unsafe extern "C" fn base64_encode(r#in: *const u8, len: u64, out: *mut u8, cap: u64) -> i64 {
    let (i, o) = slices(r#in, len, out, cap);
    encode(STD, true, i, o)
}

#[no_mangle]
pub unsafe extern "C" fn base64_decode(r#in: *const u8, len: u64, out: *mut u8, cap: u64) -> i64 {
    let (i, o) = slices(r#in, len, out, cap);
    decode(&STD_VAL, true, i, o)
}

#[no_mangle]
pub unsafe extern "C" fn base64url_encode(r#in: *const u8, len: u64, out: *mut u8, cap: u64) -> i64 {
    let (i, o) = slices(r#in, len, out, cap);
    encode(URL, false, i, o)
}

#[no_mangle]
pub unsafe extern "C" fn base64url_decode(r#in: *const u8, len: u64, out: *mut u8, cap: u64) -> i64 {
    let (i, o) = slices(r#in, len, out, cap);
    decode(&URL_VAL, false, i, o)
}
