const MOD: u32 = 65521;
const NMAX: usize = 5552;

fn adler_update(adler: u32, buf: &[u8]) -> u32 {
    let (mut a, mut b) = ((adler & 0xFFFF) % MOD, (adler >> 16) % MOD);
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
pub extern "C" fn adler32(buf: *const u8, len: u64) -> u32 {
    adler_update(1, unsafe { std::slice::from_raw_parts(buf, len as usize) })
}

#[no_mangle]
pub extern "C" fn adler32_update(adler: u32, buf: *const u8, len: u64) -> u32 {
    adler_update(adler, unsafe { std::slice::from_raw_parts(buf, len as usize) })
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

const fn crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ (0xEDB88320 & 0u32.wrapping_sub(c & 1));
            k += 1;
        }
        t[0][n] = c;
        n += 1;
    }
    let mut s = 1;
    while s < 8 {
        let mut n = 0;
        while n < 256 {
            let prev = t[s - 1][n];
            t[s][n] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            n += 1;
        }
        s += 1;
    }
    t
}

static CRC: [[u32; 256]; 8] = crc_tables();

#[no_mangle]
pub extern "C" fn crc32(buf: *const u8, len: u64) -> u32 {
    let buf: &[u8] = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let mut c = 0xFFFF_FFFFu32;
    let mut chunks = buf.chunks_exact(8);
    for b in &mut chunks {
        let lo = c ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        c = CRC[7][(lo & 0xFF) as usize]
            ^ CRC[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC[4][(lo >> 24) as usize]
            ^ CRC[3][b[4] as usize]
            ^ CRC[2][b[5] as usize]
            ^ CRC[1][b[6] as usize]
            ^ CRC[0][b[7] as usize];
    }
    for &x in chunks.remainder() {
        c = (c >> 8) ^ CRC[0][((c ^ x as u32) & 0xFF) as usize];
    }
    c ^ 0xFFFF_FFFF
}
