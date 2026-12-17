Implement two classic checksums over byte buffers.

**Adler-32** (RFC 1950). Keep two sums modulo 65521 (the largest prime below 2^16):
`a` starts at 1 and adds each byte; `b` starts at 0 and adds the running `a` after each
byte. The result is `(b << 16) | a`. For example `adler32("Wikipedia") == 0x11E60398`.

**FNV-1a, 64-bit.** Start from the offset basis `0xcbf29ce484222325`; for each byte,
XOR the byte into the hash, then multiply by the prime `0x100000001b3` modulo 2^64.
For example `fnv1a64("a") == 0xaf63dc4c8601ec8c`.

Both functions must handle any length, including 0 and inputs of hundreds of megabytes,
and must be fast: they are benchmarked on large buffers.
