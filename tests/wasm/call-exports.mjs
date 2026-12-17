// Calls exports of a WebAssembly module and prints one result per line.
// Usage: node call-exports.mjs <module.wasm> '<json calls>'
//   calls: [["name", [arg, ...], repeat?], ...]; an integer argument written as a
//   string ("10") is passed as a BigInt (for i64 parameters), a number as-is.
//   With `repeat`, the call is made that many times and the last result printed.
// After the calls it prints "pages <n>", the module's memory size in 64 KiB pages.
import { readFileSync } from 'node:fs';

const [wasmPath, callsJson] = process.argv.slice(2);
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath));
const e = instance.exports;
for (const [name, args, repeat = 1] of JSON.parse(callsJson)) {
  const vals = args.map((a) => (typeof a === 'string' ? BigInt(a) : a));
  let r;
  for (let i = 0; i < repeat; i++) r = e[name](...vals);
  console.log(String(r));
}
console.log(`pages ${e.memory.buffer.byteLength / 65536}`);
