Add `mode_u64`, which returns the most frequent value in the array. If several values occur
equally often, it returns the smallest of them; for an empty array it returns 0.

The same input rules apply (read-only input, any 64-bit value including 0, millions of
values, no leaks). Build it on the same data structure as `count_distinct` rather than
writing a second, separate implementation. `count_distinct` must keep working and stay fast.
