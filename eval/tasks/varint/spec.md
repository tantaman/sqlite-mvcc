Implement encoding and decoding of unsigned LEB128 variable-length integers, the format
used by Protocol Buffers, WebAssembly and DWARF.

**Format.** A 64-bit value is split into 7-bit groups, least significant group first.
Each group is stored in one byte; the high bit (0x80) of a byte is set when more bytes
follow. Every value takes 1 to 10 bytes. Examples:

| value | bytes |
|---|---|
| 0 | `00` |
| 127 | `7f` |
| 128 | `80 01` |
| 300 | `ac 02` |
| 2^64 - 1 | `ff ff ff ff ff ff ff ff ff 01` |

**Encoding** writes the shortest encoding of each value, one after another. If the
encoding of all values does not fit in `cap` bytes, return -1 (the contents of `out` are
then unspecified, but nothing outside `out[0..cap)` may be written). Otherwise return the
number of bytes written.

**Decoding** reads values left to right and stores them in `out`. It must reject bad input
with these return values, checked as each byte is read:

* **-2**: a value whose 10th byte is greater than 1. Such a value is longer than 10 bytes
  (the 10th byte has its continuation bit set) or does not fit in 64 bits.
* **-1**: the input ends in the middle of a value (its last byte has the continuation bit
  set).
* **-3**: a value is complete but `cap` values have already been stored.

Non-minimal encodings that fit these rules (for example `80 00` for 0) are accepted.
Otherwise return the number of values decoded. Empty input decodes to 0 values.

Both functions are benchmarked on a million values of mixed sizes.
