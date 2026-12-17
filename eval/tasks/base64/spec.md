Implement Base64 (RFC 4648, section 4) with the standard alphabet
`A-Z a-z 0-9 + /` and `=` padding.

**Encoding.** Every 3 input bytes become 4 output characters. A final group of 1 or 2
bytes is padded: 1 byte gives 2 characters and `==`, 2 bytes give 3 characters and `=`.
So the output is always `4 * ceil(len / 3)` bytes. If that does not fit in `cap`, return -1
without writing outside `out[0..cap)`. Examples: `""` → `""`, `"f"` → `"Zg=="`,
`"fo"` → `"Zm8="`, `"foo"` → `"Zm9v"`, `"foobar"` → `"Zm9vYmFy"`.

**Decoding is strict**: the input must be exactly what the encoder would produce for
some byte string. Return -1 when:

* the length is not a multiple of 4;
* any character is outside the alphabet (this includes whitespace and line breaks);
* `=` appears anywhere other than as the last one or two characters;
* the unused low bits of the last character before the padding are not zero (for example
  `"Zh=="` is invalid, because `"Zg=="` is the only encoding of `"f"`).

Invalid input returns -1 even if the decoded data would also not fit. Otherwise, if the
decoded bytes do not fit in `cap`, return -2. Otherwise return the number of bytes decoded.

Both directions are benchmarked on megabytes of data.
