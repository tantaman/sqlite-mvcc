Add `utf8_to_utf16(s, len, out, cap)`, which converts UTF-8 to UTF-16 (as used by
JavaScript, Java and Windows): each code point below U+10000 becomes one 16-bit unit with
its value, and each code point from U+10000 up becomes a surrogate pair:
`0xD800 + ((cp - 0x10000) >> 10)` followed by `0xDC00 + ((cp - 0x10000) & 0x3FF)`.

* If the input is not valid UTF-8 (by exactly the rules `utf8_validate` uses), return -1,
  whatever `cap` is. Invalid input wins even when the output would also not fit.
* Otherwise, if the result does not fit in `cap` units, return -2. Nothing outside
  `out[0..cap)` may be written.
* Otherwise write the units and return how many were written.

Reuse the existing validation logic rather than writing a second copy of the UTF-8 rules.
`utf8_validate` must keep working exactly as before. The conversion is benchmarked.
