// Runs experiments/packet/harness.c's cases against a WebAssembly build of
// Worked Example 1 and prints the same lines as expected/harness.out.
// Usage: node packet-harness.mjs <packet.wasm> <32|64>
import { readFileSync } from 'node:fs';

const [wasmPath, bits] = process.argv.slice(2);
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath));
const { process_packet, memory, __heap_base } = instance.exports;
// No runtime allocator is linked, so memory from __heap_base up is ours.
const base = Number(__heap_base.value);
const ptr = bits === '64' ? BigInt(base) : base;
// Some linkers put the heap exactly at the end of the initial memory.
// Reserve the packet before taking a view since grow replaces the buffer.
if (base + 8 > memory.buffer.byteLength) memory.grow(bits === '64' ? 1n : 1);
const b = new Uint8Array(memory.buffer, base, 8);
b.set([0xAA, 0, 0x34, 0x12, 0, 0, 0xCD, 0xAB]);
const hex = (v) => '0x' + (v >>> 0).toString(16);
const lines = [
  `ok off=2 -> ${hex(process_packet(ptr, 8n, 2n))} (b[1]=${b[1]})`,
  `ok off=6 -> ${hex(process_packet(ptr, 8n, 6n))}`,
  `off=7 (oob) -> ${process_packet(ptr, 8n, 7n)}`,
  `off=UINT64_MAX -> ${process_packet(ptr, 8n, 0xFFFFFFFFFFFFFFFFn)}`,
  `len=7 -> ${process_packet(ptr, 7n, 0n)}`,
];
b[0] = 0;
lines.push(`bad magic -> ${process_packet(ptr, 8n, 2n)}`);
console.log(lines.join('\n'));
