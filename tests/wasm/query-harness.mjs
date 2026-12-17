// Prints the lines of experiments/query/expected/pool_test.out from a
// WebAssembly build of Worked Example 2 linked with query-host.c.
// Usage: node query-harness.mjs <query.wasm>
import { readFileSync } from 'node:fs';

const { instance } = await WebAssembly.instantiate(readFileSync(process.argv[2]));
const { run_tests, memory, __heap_base } = instance.exports;
const base = __heap_base.value;
run_tests(base);
const v = new BigInt64Array(memory.buffer, base, 30);
const c = (i, k) => v[i * 6 + k];
console.log([
  `ok: ret=${c(0, 0)} bytes=${c(0, 1)} first=(${c(0, 2)},${c(0, 3)}) pins=${c(0, 4)} unpins=${c(0, 5)}`,
  `tx too small: ret=${c(1, 0)} bytes=${c(1, 1)} pins=${c(1, 4)} unpins=${c(1, 5)}`,
  `short request: ret=${c(2, 0)} pins=${c(2, 4)} unpins=${c(2, 5)}`,
  `bad magic: ret=${c(3, 0)} pins=${c(3, 4)} unpins=${c(3, 5)}`,
  `pin fails: ret=${c(4, 0)} pins=${c(4, 4)} unpins=${c(4, 5)}`,
].join('\n'));
