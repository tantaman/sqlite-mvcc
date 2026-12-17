Build a counter that many threads can update at once: a fixed-capacity map from 64-bit keys
to 64-bit counts. Services use it to tally events (user ids, hashes, flow ids) from several
worker threads into one table, so `counter_add` must be safe to call concurrently on the
same counter, and it should get faster, not slower, as threads are added.

The caller owns threads; the library only provides the counter. A counter is created with
`counter_new(max_keys)` and is the only state: two counters never share anything, and
several counters may be in use at once (from different threads too).

Semantics:

* `counter_add(c, keys, n)` counts each occurrence of each key. Every u64 value is a valid
  key, 0 and 2^64-1 included.
* A counter holds at most `max_keys` distinct keys. When an occurrence of a key that is not
  yet present arrives and `max_keys` distinct keys are already present, that occurrence is
  dropped (not counted) and the key stays absent. Occurrences of keys already present are
  always counted. `counter_add` returns how many of its `n` occurrences it dropped.
* With concurrent callers, every call behaves as if its occurrences were applied one at a
  time in some interleaving with the other threads' occurrences: no count is ever lost, a
  key is never present twice, and the number of distinct keys never exceeds `max_keys`.
  In particular, an occurrence is dropped only if `max_keys` distinct keys really are
  present at that moment: if all the keys ever added have at most `max_keys` distinct
  values, nothing is ever dropped, however the threads interleave. When the counter fills
  up under concurrent inserts, which of the competing new keys get in is unspecified, but
  every occurrence is either counted or reported as dropped.
* `counter_get` and `counter_distinct` may run while other threads add. They return a value
  that was current at some moment during the call (counts and the distinct count only grow).
* `counter_free` releases all memory. It is never called concurrently with other calls on
  the same counter.

Examples (single-threaded), with `c = counter_new(3)`:

    counter_add(c, {7, 7, 0}, 3)     -> 0      counts: 7:2, 0:1
    counter_add(c, {9, 5, 7, 5}, 4)  -> 2      9 is the third key; 5 is dropped twice
    counter_get(c, 7)                -> 3
    counter_get(c, 5)                -> 0
    counter_distinct(c)              -> 3

Performance: the grader's benchmark adds millions of keys from 1 and from 4 threads at
once, with few and with many distinct keys, and compares the time with an optimized C
implementation. Memory use should stay proportional to `max_keys`.
