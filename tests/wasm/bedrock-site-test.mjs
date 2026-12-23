#!/usr/bin/env node
// Runs the live checker behind `web/bedrock.html` (`web/bedrock-worker.js` with
// `build/wasm/bedrockc.wasm`) on every example program shown on that page.
//
// Usage: node tests/wasm/bedrock-site-test.mjs [build/wasm/bedrockc.wasm]

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const wasmPath = path.resolve(repoRoot, process.argv[2] || "build/wasm/bedrockc.wasm");
const web = (name) => path.join(repoRoot, "web", name);

// Web Worker globals, so that the worker module runs unmodified.
const waiting = new Map();
let onMessage;
let signalReady;
const ready = new Promise((resolve) => { signalReady = resolve; });
globalThis.self = {
  addEventListener(_type, fn) { onMessage = fn; },
  postMessage(msg) {
    if (msg.ready || msg.fatal) signalReady(msg);
    else waiting.get(msg.id)(msg);
  },
};
globalThis.fetch = async (url) => {
  const std = url.match(/^\.\/bedrock-std\/(.+)$/);
  const file = std ? path.join(repoRoot, "bedrock/std", std[1]) : wasmPath;
  return new Response(fs.readFileSync(file));
};

const { STD_FILES } = await import(web("bedrock-worker.js"));
const { EXAMPLES } = await import(web("bedrock-examples.js"));

let nextId = 1;
function run(action, source) {
  const id = nextId++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    onMessage({ data: { id, action, source } });
  });
}

const boot = await ready;
assert.equal(boot.fatal, undefined, boot.fatal);

// The page fetches the library by name, so a new std module must be listed too.
const stdOnDisk = fs.readdirSync(path.join(repoRoot, "bedrock/std")).filter((f) => f.endsWith(".rkt"));
assert.deepEqual([...STD_FILES].sort(), stdOnDisk.sort(), "STD_FILES in web/bedrock-worker.js");
console.log(`  [PASS] loads ${path.relative(repoRoot, wasmPath)} and ${STD_FILES.length} std modules`);

async function expectAccepted(name, source) {
  const check = await run("check", source);
  assert.ok(check.ok, `${name}: ${check.output}`);
  assert.match(check.output, /trapped: 0/);
  const ir = await run("ir", source);
  assert.ok(ir.ok, `${name}: ${ir.output}`);
  assert.match(ir.output, /^define /m);
  const test = await run("test", source);
  assert.ok(test.ok, `${name}: ${test.output}`);
  const audit = await run("audit", source);
  assert.match(audit.output, /SMT Solver: built-in solver/);
}

for (const { id, source, expect, fix } of EXAMPLES) {
  if (!expect) {
    await expectAccepted(id, source);
    console.log(`  [PASS] ${id}: accepted`);
    continue;
  }
  const refused = await run("check", source);
  assert.equal(refused.ok, false, `${id} must be refused`);
  assert.ok(refused.output.includes(expect), `${id}: ${refused.output}`);
  assert.match(refused.output, /main\.rkt:\d+:\d+/, "the page marks this line");
  assert.ok(source.includes(fix[0]), `${id}: the fix does not apply`);
  await expectAccepted(`${id} with its fix`, source.replace(fix[0], () => fix[1]));
  console.log(`  [PASS] ${id}: refused, and accepted with its fix`);
}

// The page prints these values, so they should be ones a reader can follow.
const overflow = await run("check", EXAMPLES.find((e) => e.id === "overflow").source);
assert.match(overflow.output, /counterexample: off = 18446744073709551614, n = 0/);
assert.match(overflow.output, /hint: .*\(and \(>= n 2\) \(<= off \(- n 2\)\)\)/);

// Programs in the page's text must be right too.
const html = fs.readFileSync(web("bedrock.html"), "utf8");
const blocks = [...html.matchAll(/<code data-lang="bedrock">([\s\S]*?)<\/code>/g)].map((m) =>
  m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"));
assert.ok(blocks.length > 0);
for (const source of blocks) {
  const res = await run("check", source);
  assert.ok(res.ok, `${source}\n${res.output}`);
}
console.log(`  [PASS] the ${blocks.length} programs in the page's text are accepted`);

const macros = await run("check", "#lang bedrock\n(define-syntax (m stx) stx)\n(define-fn (f) -> u64 0)\n");
assert.equal(macros.ok, false);
assert.match(macros.output, /note: .*Racket macros/);
console.log("  [PASS] a module that needs Racket is refused with a note");
