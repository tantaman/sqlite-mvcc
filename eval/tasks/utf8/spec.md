Implement a strict UTF-8 validator that also counts code points.

Valid UTF-8 is defined by RFC 3629 (Unicode Table 3-7). A code point is encoded by one of
these byte sequences, and nothing else is valid:

| code points | byte 1 | byte 2 | byte 3 | byte 4 |
|---|---|---|---|---|
| U+0000..U+007F | 00..7F | | | |
| U+0080..U+07FF | C2..DF | 80..BF | | |
| U+0800..U+0FFF | E0 | A0..BF | 80..BF | |
| U+1000..U+CFFF | E1..EC | 80..BF | 80..BF | |
| U+D000..U+D7FF | ED | 80..9F | 80..BF | |
| U+E000..U+FFFF | EE..EF | 80..BF | 80..BF | |
| U+10000..U+3FFFF | F0 | 90..BF | 80..BF | 80..BF |
| U+40000..U+FFFFF | F1..F3 | 80..BF | 80..BF | 80..BF |
| U+100000..U+10FFFF | F4 | 80..8F | 80..BF | 80..BF |

So overlong encodings (C0, C1, E0 80..9F, F0 80..8F), UTF-16 surrogates (ED A0..BF),
values above U+10FFFF (F4 90.., F5..FF), stray continuation bytes and truncated
sequences are all invalid.

`utf8_validate(s, len)` returns the number of code points when the whole buffer is valid.
Otherwise it returns `-(1 + i)`, where `i` is the offset of the first byte of the first
ill-formed sequence: scanning from the start, sequence by sequence, `i` is where the first
sequence that does not match the table begins (a sequence cut off by the end of the
buffer starts at its first byte). For example, for `61 E2 82 28` the result is -2: `61` is
fine, and the sequence starting at offset 1 is ill-formed.

The validator is benchmarked on several megabytes of mostly-ASCII and of multilingual text.
