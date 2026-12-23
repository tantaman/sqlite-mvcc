// bedrock(7) manual page controller: the live checker.
// Zero external dependencies. Talks to ./bedrock-worker.js, which runs bedrockc.wasm.

import { escHtml, fmtBytes, highlightBedrock } from "./man.js";
import { EXAMPLES } from "./bedrock-examples.js";

const TYPING_DELAY_MS = 250;
// Every example takes well under a second. This is for an obligation that is too
// hard for the solver, such as an identity between products of 64-bit variables.
const RUN_LIMIT_MS = 10_000;

const COMMANDS = {
  check: "bedrockc check main.rkt",
  test: "bedrockc test main.rkt --mode interp",
  ir: "bedrockc build main.rkt --target wasm32 -o main.wasm --emit-ll main.ll",
  audit: "bedrockc audit main.rkt",
};

const $ = (id) => document.getElementById(id);
const $src = $("bk-src");
const $code = $("bk-code");
const $gutter = $("bk-gutter");
const $mark = $("bk-mark");
const $lineFixWrap = $("bk-line-fix-wrap");
const $lineFix = $("bk-line-fix");
const $out = $("bk-out");
const $dot = $("bk-dot");
const $ver = $("bk-ver");
const $status = $("bk-status");
const $fix = $("bk-fix");
const $reset = $("bk-reset");
const $tabs = [...document.querySelectorAll("[data-action]")];

let action = "check";
let example = EXAMPLES[0];
let worker = null;
let nextId = 1;
let running = null; // { id, action, timer }
let queued = false;
let typingTimer = null;
let markedLine = 0;

function setDot(state) {
  $dot.className = `live-dot ${state}`;
}

function canFix(src = $src.value) {
  return Boolean(example.fix && src.includes(example.fix[0]));
}

function syncFix() {
  const fixable = canFix();
  $fix.hidden = !fixable;
  $lineFixWrap.hidden = !(fixable && markedLine > 0);
}

function paint() {
  const src = $src.value;
  // The trailing space keeps the last line's height when the text ends in "\n".
  $code.innerHTML = `${highlightBedrock(src)} `;
  $gutter.textContent = Array.from({ length: src.split("\n").length }, (_, i) => i + 1).join("\n");
  syncFix();
  $reset.disabled = src === example.source;
}

function markLine(line) {
  markedLine = line;
  $mark.hidden = !line;
  if (line) {
    const idx = String(line - 1);
    $mark.style.setProperty("--line", idx);
    $lineFixWrap.style.setProperty("--line", idx);
  }
  syncFix();
}

function run() {
  clearTimeout(typingTimer);
  if (!worker) return;
  if (running) {
    queued = true;
    return;
  }
  queued = false;
  const id = nextId++;
  running = { id, action, timer: setTimeout(giveUp, RUN_LIMIT_MS) };
  worker.postMessage({ id, action, source: $src.value });
}

function giveUp() {
  worker.terminate();
  running = null;
  markLine(0);
  show(action, `stopped after ${RUN_LIMIT_MS / 1000} s\n`, false);
  $status.textContent = "This proof is too hard for the solver on this page.";
  startWorker({ runWhenReady: queued });
}

function show(forAction, output, ok) {
  $out.innerHTML =
    `<div class="pg-line cmd"><span class="prompt-tag">$ </span>${escHtml(COMMANDS[forAction])}</div>` +
    `<div class="pg-line ${ok ? "stdout" : "stderr"}">${escHtml(output.trimEnd())}</div>`;
  $out.scrollTop = 0;
  setDot(ok ? "ready" : "err");
}

// "139 obls: 122 T1 / 3 cache / 14 built-in solver / trapped: 0, 242.9 ms"
function describe(output, ok, ms) {
  const time = `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`;
  if (/^Tests: /m.test(output)) return `<strong>tests ${ok ? "passed" : "failed"}</strong> · ${time}`;
  if (!ok) return `<strong>refused</strong> · ${time}`;
  const m = output.match(/(\d+) obls: (\d+) T1 \/ (\d+) cache \/ (\d+) /);
  if (!m) return `<strong>ok</strong> · ${time}`;
  const [, total, rules, repeats, solver] = m.map(Number);
  if (total === 0) return `<strong>accepted</strong> · nothing to prove · ${time}`;
  const how = [`${rules} by rules`];
  if (solver) how.push(`${solver} by the solver`);
  if (repeats) how.push(`${repeats} repeated`);
  return `<strong>accepted</strong> · ${total} obligations proved (${how.join(", ")}) · ${time}`;
}

function onMessage({ data }) {
  if (data.fatal) {
    setDot("err");
    $status.textContent = `Could not load the compiler: ${data.fatal}`;
    return;
  }
  if (data.ready) {
    $ver.textContent = `bedrockc · wasm32 · ${fmtBytes(data.wasmBytes)}`;
    return;
  }
  if (!running || data.id !== running.id) return;
  clearTimeout(running.timer);
  const done = running;
  running = null;
  if (queued) {
    run(); // the text or the tab changed meanwhile, so this result is stale
    return;
  }
  show(done.action, data.output, data.ok);
  const at = data.ok ? null : data.output.match(/(?<![\w/])main\.rkt:(\d+):\d+/);
  markLine(at ? Number(at[1]) : 0);
  $status.innerHTML = describe(data.output, data.ok, data.ms);
}

function startWorker({ runWhenReady }) {
  setDot("");
  worker = new Worker("./bedrock-worker.js", { type: "module" });
  worker.addEventListener("message", onMessage);
  worker.addEventListener("error", (e) => onMessage({ data: { fatal: e.message || "worker error" } }));
  if (runWhenReady) {
    // The first run also waits for the download, so it has no time limit.
    worker.addEventListener("message", ({ data }) => data.ready && run(), { once: true });
  }
}

function load(next) {
  example = next;
  $src.value = next.source;
  for (const chip of $("bk-chips").children) {
    chip.setAttribute("aria-pressed", String(chip.dataset.example === next.id));
  }
  markLine(0);
  paint();
  run();
}

for (const ex of EXAMPLES) {
  const chip = document.createElement("button");
  chip.type = "button";
  chip.className = "cli-chip";
  chip.dataset.example = ex.id;
  chip.textContent = ex.label;
  chip.addEventListener("click", () => load(ex));
  $("bk-chips").append(chip);
}

for (const link of document.querySelectorAll("[data-example-link]")) {
  link.addEventListener("click", () => {
    const next = EXAMPLES.find((e) => e.id === link.dataset.exampleLink);
    if (next) load(next);
  });
}

for (const tab of $tabs) {
  tab.addEventListener("click", () => {
    action = tab.dataset.action;
    for (const t of $tabs) {
      t.classList.toggle("active", t === tab);
      t.setAttribute("aria-pressed", String(t === tab));
    }
    run();
  });
}

$src.addEventListener("input", () => {
  markLine(0);
  paint();
  clearTimeout(typingTimer);
  typingTimer = setTimeout(run, TYPING_DELAY_MS);
});

function applyFix() {
  if (!canFix()) return;
  $src.value = $src.value.replace(example.fix[0], () => example.fix[1]);
  markLine(0);
  paint();
  run();
}

$fix.addEventListener("click", applyFix);
$lineFix.addEventListener("click", applyFix);

$reset.addEventListener("click", () => load(example));

load(example);
startWorker({ runWhenReady: true });
