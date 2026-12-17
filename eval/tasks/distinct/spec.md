Count how many distinct values an array of unsigned 64-bit integers contains.

* Any 64-bit value can appear, including 0 and 2^64 - 1.
* The input is read-only: do not modify it (not even temporarily).
* Arrays can hold several million values. You may allocate memory, but everything you
  allocate must be freed before the function returns: the tests check for leaks, and call
  the function many times.

The benchmark counts millions of values with very different shapes: mostly repeated
values, all-distinct values, and regular patterns such as multiples of a large power of two
(for example `i << 32`). The cost per value should stay low for all of them.
