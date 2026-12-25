// Dedicated Web Worker for the live checker on ./bedrock.html. Runs the real
// compiler, bedrockc.wasm, on the program in the editor.
//
// In:  { id, action: "check" | "test" | "ir" | "audit", source }
// Out: { ready: true, wasmBytes } once, or { fatal } if loading failed; then
//      { id, ok, output, ms } for each request.

import { runBedrockc } from "./bedrock-wasi.js";

// All of bedrock/std, because the compiler checks that the package is complete.
export const STD_FILES = [
  "bytes-sugar.rkt", "bytes.rkt", "channel.rkt", "cstring.rkt", "dst.rkt", "fiber.rkt", "fmt.rkt",
  "hashmap.rkt", "intern.rkt", "main.rkt", "once.rkt", "option.rkt", "optional-box.rkt", "oracle.rkt",
  "os.rkt", "pool.rkt", "prop.rkt", "result.rkt", "str.rkt", "sync.rkt", "sys-test.rkt",
  "sys.rkt", "task.rkt", "vec.rkt",
];

const PROGRAM = "/work/main.rkt";
const IR_DIR = "/out";

const ARGS = {
  check: ["check", PROGRAM],
  test: ["test", PROGRAM, "--mode", "interp"],
  ir: ["build", PROGRAM, "--emit-cgus-dir", IR_DIR],
  audit: ["audit", PROGRAM],
};

let modulePromise = null;
// bedrockc finds the repository root by looking for this file.
const files = { "/bedrock/main.rkt": "" };

async function fetchBytes(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function load() {
  const [wasm] = await Promise.all([
    fetchBytes("./bedrockc.wasm"),
    ...STD_FILES.map(async (name) => {
      files[`/bedrock/std/${name}`] = await fetchBytes(`./bedrock-std/${name}`);
    }),
  ]);
  const module = await WebAssembly.compile(wasm);
  self.postMessage({ ready: true, wasmBytes: wasm.length });
  return module;
}

// The compiler writes one file per codegen unit. Show the program's own, not the
// ones that hold standard library code.
function programIr(written) {
  const units = [...written].filter(([path]) => path.startsWith(`${IR_DIR}/`));
  const own = units.filter(([path]) => path.includes("main_rkt"));
  const td = new TextDecoder();
  return (own.length ? own : units).map(([, bytes]) => td.decode(bytes)).join("\n");
}

function run(module, action, source) {
  const res = runBedrockc(module, ARGS[action], { ...files, [PROGRAM]: source });
  const ok = res.code === 0;
  let output = `${res.stdout}${res.stderr}`;
  if (ok && action === "ir") output = programIr(res.files);
  if (/expansion needed/.test(res.stderr)) {
    output += "note: a module here uses Racket macros, which this page cannot expand.\n";
  }
  return { ok, output: output.replaceAll("/work/", "").replaceAll("/bedrock/std/", "bedrock/std/") };
}

self.addEventListener("message", async ({ data }) => {
  const { id, action, source } = data;
  let module;
  try {
    module = await modulePromise;
  } catch {
    return; // already reported as `fatal`
  }
  const t0 = performance.now();
  try {
    const { ok, output } = run(module, action, source);
    self.postMessage({ id, ok, output, ms: performance.now() - t0 });
  } catch (e) {
    self.postMessage({ id, ok: false, output: `bedrockc crashed: ${e.message}\n`, ms: performance.now() - t0 });
  }
});

modulePromise = load();
modulePromise.catch((e) => self.postMessage({ fatal: e.message }));
