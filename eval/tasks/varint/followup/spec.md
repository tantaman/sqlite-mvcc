Signed integers are needed too. Add `zigzag_encode` and `zigzag_decode`, which store
signed 64-bit values using ZigZag encoding before LEB128, as Protocol Buffers' `sint64`
does: a value `v` is mapped to the unsigned value `(v << 1) ^ (v >> 63)` (arithmetic shift),
so small magnitudes stay short: 0 → 0, -1 → 1, 1 → 2, -2 → 3, and so on. Decoding maps an
unsigned `u` back with `(u >> 1) ^ -(u & 1)`.

They follow exactly the same rules as `varint_encode` and `varint_decode` (capacity, the
error codes -1, -2 and -3, and their order). Share the code with the existing functions
rather than duplicating the encoding and decoding loops. `varint_encode` and
`varint_decode` must keep working exactly as before.
