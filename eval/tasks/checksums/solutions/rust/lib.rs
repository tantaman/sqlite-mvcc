const MOD: u32 = 65521;
const NMAX: usize = 5552;

#[no_mangle]
pub extern "C" fn adler32(buf: *const u8, len: u64) -> u32 {
    let buf: &[u8] = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in buf.chunks(NMAX) {
        let mut blocks = chunk.chunks_exact(16);
        for blk in &mut blocks {
            for &x in blk {
                a += x as u32;
                b += a;
            }
        }
        for &x in blocks.remainder() {
            a += x as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

#[no_mangle]
pub extern "C" fn fnv1a64(buf: *const u8, len: u64) -> u64 {
    let buf: &[u8] = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let mut h: u64 = 0xcbf29ce484222325;
    for &x in buf {
        h ^= x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
