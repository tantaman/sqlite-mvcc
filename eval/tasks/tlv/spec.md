Implement a parser for the "LM" binary record container. All multi-byte integers are
little-endian.

**Header** (6 bytes):

| offset | size | field |
|---|---|---|
| 0 | 2 | magic: the bytes `'L'` (0x4C), `'M'` (0x4D) |
| 2 | 1 | version: must be 1 |
| 3 | 1 | flags: bit 0 = checksum trailer present; every other bit must be 0 |
| 4 | 2 | `count`: number of records (u16) |

**Records** follow the header, back to back, exactly `count` of them. Each record is a
type byte (u8), a value length (u16) and then that many value bytes.

**Trailer.** If flag bit 0 is set, the last 4 bytes of the buffer are a u32 checksum: the sum,
modulo 2^32, of every byte before the trailer (header and records), each taken as an
unsigned number from 0 to 255. The records then end where the trailer begins. Without the
flag there is no trailer and the records end at the end of the buffer.

**Output.** For record `k` (from 0), write its type to `recs[3k]`, the offset of its first
value byte from the start of `buf` to `recs[3k+1]`, and its value length to `recs[3k+2]`, then
return `count`. Buffers are smaller than 4 GiB, so offsets fit in 32 bits.

**Errors.** Check in this order and return the code of the first that applies:

1. `-1`: the buffer is shorter than 6 bytes, or the magic is wrong.
2. `-2`: the version is not 1, or a flag bit other than bit 0 is set.
3. Only with the checksum flag: `-3` if the buffer is shorter than 10 bytes (no room for
   a trailer after the header); otherwise `-4` if the checksum does not match.
4. `-6`: `recs` is too small to hold `3 * count` values (`cap < 3 * count`).
5. `-3`: a record (its type, its length field or its value) does not fit before the end of
   the record area.
6. `-5`: bytes are left in the record area after `count` records.

On error, the contents of `recs` are unspecified, but nothing outside `recs[0..cap)` may be
written. `buf` must never be modified, and must never be read outside `buf[0..len)`, even when
the input is malformed: the tests put buffers right against unreadable memory.

The benchmark parses containers of tens of thousands of records, with and without checksums.
