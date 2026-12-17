Two additions are needed:

1. **Streaming Adler-32.** Add `adler32_update(adler, buf, len)`, which continues a
   checksum from a previous value, so data can be checksummed in pieces:
   `adler32_update(adler32(a), b) == adler32(a ++ b)` and `adler32_update(1, x) == adler32(x)`.
   The incoming value may be any value previously returned by `adler32` or
   `adler32_update`. Avoid duplicating the checksum loop: `adler32` and `adler32_update`
   should share their implementation.

2. **CRC-32.** Add `crc32(buf, len)`: the CRC-32 used by zlib, gzip and PNG (reflected
   polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, final XOR `0xFFFFFFFF`). For
   example `crc32("123456789") == 0xCBF43926`. It is benchmarked on large buffers, so a
   table-driven implementation (or better) is expected rather than a bit-at-a-time loop.

`adler32` and `fnv1a64` must keep working exactly as before.
