// Prints a WebAssembly module's imports and exports as JSON:
//   {"imports": ["env.pool_pin", ...], "exports": ["memory", ...]}
// Usage: node module-info.mjs <module.wasm>
import { readFileSync } from 'node:fs';

const m = new WebAssembly.Module(readFileSync(process.argv[2]));
console.log(JSON.stringify({
  imports: WebAssembly.Module.imports(m).map((i) => `${i.module}.${i.name}`),
  exports: WebAssembly.Module.exports(m).map((e) => e.name),
}));
