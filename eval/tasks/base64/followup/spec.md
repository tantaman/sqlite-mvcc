Add the URL- and filename-safe variant (RFC 4648 section 5), as used in JWTs:

* `base64url_encode` uses the alphabet `A-Z a-z 0-9 - _` (`-` for 62 and `_` for 63
  instead of `+` and `/`) and writes **no padding**: a final group of 1 byte gives 2
  characters and of 2 bytes gives 3. `"f"` → `"Zg"`, `"fo"` → `"Zm8"`, `"foo"` → `"Zm9v"`.
* `base64url_decode` accepts exactly that output: URL-safe alphabet, no `=` at all, length
  not congruent to 1 modulo 4, and zero unused bits in the last character. Return values
  and their order are the same as for `base64_decode` (-1 invalid first, then -2).

Share the implementation between the standard and URL-safe variants (parameterize the
alphabet and padding) instead of copying it. `base64_encode` and `base64_decode` must keep
working exactly as before.
