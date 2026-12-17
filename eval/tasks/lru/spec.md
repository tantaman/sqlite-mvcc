Build an in-memory cache of byte strings with least-recently-used eviction, the kind a
server keeps in front of a slow store. Keys are 64-bit integers; values are byte strings
of any length (0 included). The cache owns a private copy of every value it stores, and
its size limit is on the total length of the stored values.

The cache is a handle created by `lru_new(capacity)` and released by `lru_free`; several
caches may exist at once and never share state. Calls on one cache never overlap (no
thread safety is needed).

Recency: `lru_put` and a successful `lru_get` make their key the most recently used entry.
Nothing else changes the order (`lru_remove`, `lru_count` and `lru_bytes` do not, and
neither does a failed `lru_put` or `lru_get`).

`lru_put(c, key, val, len)`:

* If `len > capacity`, it returns -1 and the cache is unchanged (an existing value under
  `key` stays, with its recency).
* Otherwise it stores a copy of the `len` bytes under `key` (replacing and releasing any
  old value of `key`), makes `key` the most recently used entry, and then, while the stored
  values total more than `capacity` bytes, evicts the least recently used entry. The entry
  just put is never evicted (it fits on its own). It returns how many entries it evicted.

`lru_get(c, key, out, cap)` returns the value's length and copies `min(cap, length)` bytes
of it to `out`, or returns -1 if `key` is absent. A short `cap` (even 0) is fine: the
caller learns the full length from the result.

Example, with `c = lru_new(10)`:

    lru_put(c, 1, "aaaa", 4)      -> 0       order (most recent first): 1
    lru_put(c, 2, "bbbb", 4)      -> 0       2, 1           bytes: 8
    lru_get(c, 1, out, 16)        -> 4       1, 2           out = "aaaa"
    lru_put(c, 3, "cccc", 4)      -> 1       3, 1           2 evicted (8 + 4 > 10)
    lru_get(c, 2, out, 16)        -> -1
    lru_put(c, 1, "zz", 2)        -> 0       1, 3           bytes: 6
    lru_put(c, 4, "0123456789", 10) -> 2     4              bytes: 10
    lru_put(c, 5, "01234567890", 11) -> -1   4              unchanged
    lru_get(c, 4, out, 3)         -> 10      out = "012"

The grader checks memory as well as results: tests run under AddressSanitizer and
LeakSanitizer, so every value that is replaced, evicted or removed, and everything left
in a cache when it is freed, must be released exactly once. Performance: the benchmark
runs millions of mixed gets and puts with values of 16 to 1024 bytes against caches of
thousands to hundreds of thousands of entries, and compares the time with an optimized C
implementation.
