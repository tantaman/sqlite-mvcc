// kvist(3) manual page controller: live wasm32/R2 CLI.
// Zero external dependencies. Connects directly to ./worker.js + ./sqlite_mvcc.wasm.

import { escHtml, fmtBytes } from "./man.js";

/* ==========================================================================
   Embedded Live WASM + Cloudflare R2 CLI
   ========================================================================== */

const HISTORY_KEY = "lang-maker-sqlite-mvcc-history-v1";
const MAX_HISTORY = 200;
const LOCAL_DB_PATH = "/demo.db";
const URL_PARAMS = new URLSearchParams(window.location.search);
const R2_RW_URI =
  URL_PARAMS.get("r2_rw") ||
  "s3://sqlite-mvcc-r2-proxy.tantaman.workers.dev/rw?rw=1";
const R2_5G_URI =
  URL_PARAMS.get("r2") ||
  "s3://pub-7c3b7e7967da444b8134e8008fb63e8b.r2.dev/issues5g";
const R2_DEMO_URI = "s3://pub-7c3b7e7967da444b8134e8008fb63e8b.r2.dev/demo";
const TAB_TAG = `web-${Math.random().toString(36).slice(2, 6)}`;

function resolveInitialSource() {
  const raw = (URL_PARAMS.get("source") || "").trim().toLowerCase();
  if (raw === "r2-5g" || raw === "5g" || raw === "5gb" || raw === "big5g" || raw === "issues5g" || raw === "issues") return "r2-5g";
  if (raw === "r2-demo" || raw === "demo" || raw === "ro") return "r2-demo";
  if (raw === "r2-rw" || raw === "rw" || raw === "cas") return "r2-rw";
  return "local";
}

function sourceToDbPath(src) {
  if (src === "r2-rw") return R2_RW_URI;
  if (src === "r2-5g") return R2_5G_URI;
  if (src === "r2-demo") return R2_DEMO_URI;
  return LOCAL_DB_PATH;
}

const PLAYGROUND_CHIPS = {
  local: [
    {
      label: "seed demo",
      run: true,
      shortLabel: "-- Seed events table + index + aggregate",
      sql: [
        "CREATE TABLE IF NOT EXISTS events (",
        "  id INTEGER PRIMARY KEY,",
        "  service TEXT NOT NULL,",
        "  latency_ms REAL NOT NULL,",
        "  meta TEXT DEFAULT '{}'",
        ");",
        "CREATE INDEX IF NOT EXISTS idx_events_svc ON events(service, latency_ms);",
        "INSERT OR REPLACE INTO events VALUES",
        "  (1, 'ingest', 1.4, '{\"region\":\"iad\"}'),",
        "  (2, 'ingest', 2.1, '{\"region\":\"sjc\"}'),",
        "  (3, 'query',  0.8, '{\"region\":\"fra\"}'),",
        "  (4, 'query',  4.6, '{\"region\":\"iad\"}'),",
        "  (5, 'commit', 1.9, '{\"region\":\"lhr\"}');",
        "SELECT service, COUNT(*) AS n, ROUND(AVG(latency_ms), 2) AS avg_ms, json_extract(meta, '$.region') AS region FROM events GROUP BY service ORDER BY avg_ms;",
      ].join("\n"),
    },
    {
      label: "window rank",
      run: true,
      sql: "SELECT id, service, latency_ms, RANK() OVER (PARTITION BY service ORDER BY latency_ms DESC) AS rnk FROM events ORDER BY service, rnk;",
    },
    {
      label: "recursive cte",
      run: true,
      sql: "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n < 8) SELECT n, n*n AS sq FROM seq;",
    },
    {
      label: "explain",
      run: true,
      sql: "EXPLAIN QUERY PLAN SELECT id, latency_ms FROM events WHERE service = 'query' AND latency_ms > 1.0;",
    },
  ],
  "r2-5g": [
    {
      label: "top repos",
      run: true,
      sql: "SELECT id, slug, open_issues, total_issues, total_comments FROM projects ORDER BY total_issues DESC LIMIT 10;",
    },
    {
      label: "llvm open",
      run: true,
      sql: "SELECT number, state, title, created_at FROM issues WHERE project_id = (SELECT id FROM projects WHERE slug = 'llvm/llvm-project') AND state = 'open' ORDER BY created_at DESC LIMIT 10;",
    },
    {
      label: "code FTS",
      run: true,
      sql: "SELECT i.id, (SELECT slug FROM projects WHERE id = i.project_id) AS repo, i.number, ROUND(fts_bm25('idx_issues_fts', 'segfault'), 2) AS bm25, i.title FROM issues i WHERE fts_match('idx_issues_fts', 'segfault', 10) ORDER BY bm25 DESC LIMIT 10;",
    },
    {
      label: "llvm thread",
      run: true,
      sql: "SELECT (SELECT login FROM users WHERE id = c.author_id) AS author, c.created_at, c.body FROM (SELECT author_id, created_at, body FROM comments WHERE issue_id = (SELECT id FROM issues WHERE project_id = (SELECT id FROM projects WHERE slug = 'llvm/llvm-project') AND number = 80195) ORDER BY created_at ASC LIMIT 10) c;",
    },
    {
      label: "newest",
      run: true,
      sql: "SELECT t.id, (SELECT slug FROM projects WHERE id = t.project_id) AS repo, t.number, t.state, t.title, t.created_at FROM (SELECT id, project_id, number, state, title, created_at FROM issues ORDER BY created_at DESC LIMIT 8) t;",
    },
  ],
  "r2-rw": [
    {
      label: "+1 click",
      run: true,
      sql: `UPDATE counters SET value = value + 1, updated_by = '${TAB_TAG}', updated_at = datetime('now') WHERE name = 'global_clicks';`,
    },
    {
      label: "alice -> bob",
      run: true,
      sql: "BEGIN; UPDATE accounts SET balance = balance - 10 WHERE name = 'Alice'; UPDATE accounts SET balance = balance + 10 WHERE name = 'Bob'; COMMIT;",
    },
    {
      label: "guestbook",
      run: false,
      sql: `INSERT INTO guestbook (author, message) VALUES ('${TAB_TAG}', 'Hello from ${TAB_TAG}!');`,
    },
    {
      label: "select state",
      run: true,
      sql: "SELECT * FROM accounts ORDER BY id; SELECT * FROM counters ORDER BY name;",
    },
  ],
  "r2-demo": [
    {
      label: "projects",
      run: true,
      sql: "SELECT id, slug, language, stars FROM projects ORDER BY stars DESC;",
    },
    {
      label: "telemetry join",
      run: true,
      sql: "SELECT p.slug, r.name, p.stars, COUNT(t.id) AS samples FROM projects p JOIN regions r ON r.code = p.region JOIN telemetry t ON t.project_id = p.id GROUP BY p.id ORDER BY p.stars DESC;",
    },
  ],
};

const $dot = document.getElementById("pg-dot");
const $ver = document.getElementById("pg-ver");
const $term = document.getElementById("pg-terminal");
const $out = document.getElementById("pg-output");
const $prompt = document.getElementById("pg-prompt");
const $input = document.getElementById("pg-input");
const $acHint = document.getElementById("pg-ac-hint");
const $chips = document.getElementById("pg-chips");
const $statusLine = document.getElementById("pg-status-line");
const $btnSync = document.getElementById("pg-btn-sync");
const $btnClear = document.getElementById("pg-btn-clear");
const $btnReset = document.getElementById("pg-btn-reset");
const $fullLink = document.getElementById("pg-fullscreen-link");

const worker = new Worker("./worker.js?v=6", { type: "module" });
let nextMsgId = 1;
const pending = new Map();
let busy = true;
let bootDone = false;
let currentSource = resolveInitialSource();
let lastStatus = null;
let acCycleIdx = 0;
let acLastPrefix = null;

let history = [];
try {
  const saved = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
  if (Array.isArray(saved)) history = saved.slice(-MAX_HISTORY);
} catch {}
let histIdx = history.length;
let draftLine = "";

function rpc(type, payload = {}) {
  const id = nextMsgId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, type, ...payload });
  });
}

function scrollBottom() {
  $term.scrollTop = $term.scrollHeight;
}

function appendLine(cls, text) {
  const div = document.createElement("div");
  div.className = `pg-line ${cls}`;
  div.textContent = text;
  $out.appendChild(div);
  scrollBottom();
}

function appendSystemHtml(html) {
  const div = document.createElement("div");
  div.className = "pg-line system";
  div.innerHTML = html;
  $out.appendChild(div);
  scrollBottom();
}

function appendCmd(promptText, cmdText) {
  const div = document.createElement("div");
  div.className = "pg-line cmd";
  const sp = document.createElement("span");
  sp.className = "prompt-tag";
  sp.textContent = promptText;
  div.appendChild(sp);
  div.appendChild(document.createTextNode(cmdText));
  $out.appendChild(div);
  scrollBottom();
}

function renderChunks(chunks) {
  if (!chunks || chunks.length === 0) return;
  let curStream = chunks[0].stream;
  let buf = "";
  const flush = () => {
    if (!buf) return;
    const trimmed = buf.endsWith("\n") ? buf.slice(0, -1) : buf;
    appendLine(curStream === 1 ? "stdout" : "stderr", trimmed);
    buf = "";
  };
  for (const c of chunks) {
    if (c.stream !== curStream) {
      flush();
      curStream = c.stream;
    }
    buf += c.text;
  }
  flush();
}

function formatTiming(res) {
  let s = `${res.elapsedMs.toFixed(2)} ms`;
  const q = res.r2Query;
  if (q && (q.gets > 0 || q.cacheHits > 0 || q.casPuts > 0 || q.casConflicts > 0 || q.segPuts > 0)) {
    const parts = [];
    if (q.casPuts > 0) parts.push(`${q.casPuts} CAS PUT`);
    if (q.segPuts > 0) parts.push(`${q.segPuts} seg PUT`);
    if (q.casConflicts > 0) parts.push(`${q.casConflicts} 412 retry`);
    if (q.gets > 0) parts.push(`${q.gets} R2 GET`);
    if (q.bytes > 0) parts.push(`${fmtBytes(q.bytes)}`);
    if (q.cacheHits > 0) parts.push(`${q.cacheHits} cache hit`);
    s += ` · ${parts.join(" · ")}`;
  }
  const lim = res.r2Limit;
  if (lim) {
    if (lim.clampedFrom !== null && lim.clampedFrom !== undefined && lim.clampedFrom !== "expr") {
      s += ` · LIMIT ${lim.clampedFrom} → ${lim.maxRows}`;
    } else if (lim.truncated) {
      s += ` · capped at ${lim.maxRows} rows`;
    } else if (lim.clampedFrom === "expr") {
      s += ` · max ${lim.maxRows} rows`;
    }
  }
  return `(${s})`;
}

function renderChips() {
  const list = PLAYGROUND_CHIPS[currentSource] || [];
  $chips.innerHTML = "";
  for (const item of list) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "cli-chip";
    btn.textContent = item.label;
    btn.disabled = busy;
    btn.addEventListener("click", () => {
      if (busy) return;
      if (item.run) {
        runQuick(item.sql, item.shortLabel || item.sql);
      } else {
        $input.value = item.sql;
        $input.focus();
        $input.setSelectionRange($input.value.length, $input.value.length);
        refreshAcHint();
      }
    });
    $chips.appendChild(btn);
  }
}

function getMatchingSnippets(val) {
  const list = PLAYGROUND_CHIPS[currentSource] || [];
  const q = String(val || "").trim().toLowerCase();
  if (!q) return list;
  const starts = list.filter((item) => item.sql.toLowerCase().startsWith(q));
  if (starts.length > 0) return starts;
  return list.filter(
    (item) => item.sql.toLowerCase().includes(q) || item.label.toLowerCase().includes(q)
  );
}

function refreshAcHint() {
  const matches = getMatchingSnippets($input.value);
  if (matches.length === 0 || ($input.value && matches[0].sql === $input.value)) {
    $acHint.innerHTML = "";
    return;
  }
  const next = matches[acCycleIdx % matches.length];
  const preview = next.sql.replace(/\s+/g, " ").slice(0, 76);
  $acHint.innerHTML = `<strong>Tab</strong> ${escHtml(preview)}`;
}

function syncSourceButtons() {
  document.querySelectorAll(".cli-src").forEach((btn) => {
    const on = btn.dataset.source === currentSource;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", String(on));
  });
  $fullLink.href =
    currentSource === "local"
      ? "./playground.html"
      : `./playground.html?source=${encodeURIComponent(currentSource)}`;
}

function updateStatus(st) {
  if (!st) return;
  lastStatus = st;
  const isRemote = Boolean(st.isRemote || /^s3:\/\//i.test(st.dbPath || ""));
  const isWritableRemote = Boolean(st.isWritableRemote || /\brw=1\b/i.test(st.dbPath || ""));

  if (st.version) $ver.textContent = `kvist ${st.version} · wasm32`;

  const shortDb = isRemote
    ? st.dbPath.replace(/^s3:\/\/[^/]+\//i, "r2://").replace(/\?.*$/, "")
    : st.dbPath;

  if (isRemote && st.r2Stats) {
    const capNote = st.r2MaxRows ? ` · limit <strong>${st.r2MaxRows}</strong>` : "";
    if (isWritableRemote) {
      $statusLine.innerHTML =
        `<strong>${escHtml(shortDb)}</strong> · seq <strong>${st.stats.commitSeq}</strong> · ` +
        `CAS PUT <strong>${st.r2Stats.casPuts || 0}</strong> · 412 retry <strong>${st.r2Stats.casConflicts || 0}</strong>${capNote}`;
    } else {
      $statusLine.innerHTML =
        `<strong>${escHtml(shortDb)}</strong> · ${fmtBytes(st.r2Stats.httpBytes)} · ` +
        `GET <strong>${st.r2Stats.httpGets}</strong> · cache hit <strong>${st.r2Stats.cacheHits}</strong>${capNote}`;
    }
  } else {
    $statusLine.innerHTML =
      `<strong>${escHtml(st.storage)}</strong> · ${escHtml(shortDb)} (${fmtBytes(st.dbBytes)}) · ` +
      `seq <strong>${st.stats.commitSeq}</strong> · wasm ${(st.wasmBytes / (1024 * 1024)).toFixed(1)} MiB`;
  }

  $prompt.textContent = st.inContinuation ? "  ...> " : "kvist> ";

  if (isRemote) {
    currentSource = isWritableRemote
      ? "r2-rw"
      : st.dbPath === R2_DEMO_URI
        ? "r2-demo"
        : "r2-5g";
  } else {
    currentSource = "local";
  }
  syncSourceButtons();
  renderChips();

  $btnSync.style.display = isRemote ? "" : "none";
  if (!busy) $btnReset.disabled = isRemote;
  refreshAcHint();
}

function setBusy(v, focusInput = false) {
  busy = v;
  $input.disabled = v;
  document.querySelectorAll(".cli-src, .cli-chip, .cli-text-btn").forEach((b) => {
    b.disabled = v;
  });
  if (!v && lastStatus && (lastStatus.isRemote || /^s3:\/\//i.test(lastStatus.dbPath || ""))) {
    $btnReset.disabled = true;
  }
  if (!v && focusInput) $input.focus();
}

function pushHistory(line) {
  const t = line.trim();
  if (!t) return;
  if (history[history.length - 1] !== line) {
    history.push(line);
    if (history.length > MAX_HISTORY) history = history.slice(-MAX_HISTORY);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch {}
  }
  histIdx = history.length;
}

async function runLine(line) {
  const promptShown = $prompt.textContent;
  appendCmd(promptShown, line);
  pushHistory(line);
  setBusy(true);
  try {
    const res = await rpc("evalLine", { line });
    renderChunks(res.chunks);
    if (res.evalStatus === 0 && line.trim() && !line.trim().startsWith(".")) {
      appendLine("timing", formatTiming(res));
    }
    updateStatus(res.status);
  } catch (e) {
    appendLine("stderr", `Error: ${e.message}`);
  } finally {
    setBusy(false, true);
  }
}

async function runQuick(cmd, label, focusAfter = false) {
  if (busy) return;
  appendCmd("kvist> ", label || cmd);
  setBusy(true);
  try {
    const res = await rpc("exec", { input: cmd });
    renderChunks(res.chunks);
    if (!cmd.trim().startsWith(".")) {
      appendLine("timing", formatTiming(res));
    }
    updateStatus(res.status);
  } catch (e) {
    appendLine("stderr", `Error: ${e.message}`);
  } finally {
    setBusy(false, focusAfter);
  }
}

async function switchSource(src) {
  if (!bootDone || busy) return;
  const target = sourceToDbPath(src);
  if (src === currentSource && lastStatus && lastStatus.dbPath === target) return;

  setBusy(true);
  currentSource = src;
  syncSourceButtons();
  appendSystemHtml(`opening <span class="hi">${escHtml(target)}</span>...`);

  try {
    const res = await rpc("exec", { input: `.open ${target}` });
    renderChunks(res.chunks);
    updateStatus(res.status);
    if (!res.status || res.status.dbPath !== target) return;

    if (src === "r2-rw") {
      appendSystemHtml(`<span class="ok">connected</span> as ${escHtml(TAB_TAG)} (optimistic If-Match CAS + SSI).`);
      const view = await rpc("exec", {
        input: "SELECT * FROM accounts ORDER BY id; SELECT * FROM counters ORDER BY name;",
      });
      renderChunks(view.chunks);
      updateStatus(view.status);
    } else if (src === "r2-5g") {
      appendSystemHtml(`<span class="ok">mounted</span> 5.5 GiB unpartitioned OSS issue tracker (117K repos · 410K issues · 357K comments · code FTS) over HTTPS Range GETs (max 50 rows/query).`);
    } else if (src === "r2-demo") {
      const t = await rpc("exec", { input: ".tables" });
      const tables = t.chunks.map((c) => c.text).join("").trim();
      updateStatus(t.status);
      if (tables) appendSystemHtml(`<span class="ok">mounted</span> tables: <span class="hi">${escHtml(tables)}</span>`);
    }
  } catch (e) {
    appendLine("stderr", `Switch failed: ${e.message}`);
  } finally {
    setBusy(false, false);
  }
}

worker.onmessage = (ev) => {
  const msg = ev.data;
  if (msg && msg.type === "event") {
    if (msg.event === "statusUpdate") {
      if (msg.status) updateStatus(msg.status);
      else if (msg.partialStatus && lastStatus) updateStatus({ ...lastStatus, ...msg.partialStatus });
    } else if (msg.event === "promoted") {
      if (msg.status) updateStatus(msg.status);
      appendSystemHtml(`<span class="ok">promoted</span> to shared OPFS leader.`);
    } else if (msg.event === "failover") {
      if (msg.status) updateStatus(msg.status);
      appendSystemHtml(`reconnected to active OPFS leader.`);
    } else if (msg.event === "error") {
      appendLine("stderr", `Failover error: ${msg.error || "unknown"}`);
    }
    return;
  }
  const { id, ok, error, ...rest } = msg;
  const entry = pending.get(id);
  if (!entry) return;
  pending.delete(id);
  if (ok) entry.resolve(rest);
  else entry.reject(new Error(error || "Worker error"));
};

worker.onerror = (err) => {
  $dot.className = "live-dot err";
  appendLine("stderr", `Worker error: ${err.message || err}`);
};

window.addEventListener("pagehide", () => {
  try { worker.postMessage({ type: "bye" }); } catch {}
});

document.querySelectorAll(".cli-src").forEach((btn) => {
  btn.addEventListener("click", () => switchSource(btn.dataset.source));
});

document.querySelectorAll("[data-pg-cmd]").forEach((btn) => {
  btn.addEventListener("click", () => runQuick(btn.dataset.pgCmd));
});

$btnClear.addEventListener("click", () => { $out.innerHTML = ""; });

$btnReset.addEventListener("click", async () => {
  if (busy) return;
  setBusy(true);
  try {
    const res = await rpc("resetDb");
    renderChunks(res.chunks);
    updateStatus(res.status);
    appendSystemHtml(`reset local database.`);
  } catch (e) {
    appendLine("stderr", `Reset failed: ${e.message}`);
  } finally {
    setBusy(false, true);
  }
});

$input.addEventListener("input", () => {
  acLastPrefix = null;
  acCycleIdx = 0;
  refreshAcHint();
});

$input.addEventListener("keydown", async (e) => {
  if (busy) return;
  if (e.key === "Tab") {
    const prefix = acLastPrefix !== null ? acLastPrefix : $input.value;
    const matches = getMatchingSnippets(prefix);
    if (matches.length > 0) {
      e.preventDefault();
      if (acLastPrefix === null) {
        acLastPrefix = $input.value;
        acCycleIdx = 0;
      }
      const picked = matches[acCycleIdx % matches.length];
      acCycleIdx = (acCycleIdx + 1) % matches.length;
      $input.value = picked.sql.replace(/\n/g, " ");
      $input.setSelectionRange($input.value.length, $input.value.length);
      refreshAcHint();
    }
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    const line = $input.value;
    $input.value = "";
    draftLine = "";
    acLastPrefix = null;
    acCycleIdx = 0;
    refreshAcHint();
    await runLine(line);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (histIdx === history.length) draftLine = $input.value;
    if (histIdx > 0) {
      histIdx--;
      $input.value = history[histIdx];
    }
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (histIdx < history.length) {
      histIdx++;
      $input.value = histIdx === history.length ? draftLine : history[histIdx];
    }
  } else if (e.ctrlKey && e.key.toLowerCase() === "c") {
    e.preventDefault();
    appendCmd($prompt.textContent, `${$input.value}^C`);
    $input.value = "";
    const res = await rpc("resetBuffer");
    updateStatus(res.status);
  } else if (e.ctrlKey && e.key.toLowerCase() === "l") {
    e.preventDefault();
    $out.innerHTML = "";
  }
});

$input.addEventListener("paste", async (e) => {
  const text = e.clipboardData?.getData("text");
  if (!text || !text.includes("\n")) return;
  e.preventDefault();
  const lines = ($input.value + text).replace(/\r\n/g, "\n").split("\n");
  $input.value = "";
  for (const ln of lines) {
    await runLine(ln);
  }
});

$term.addEventListener("click", () => {
  const sel = window.getSelection();
  if (sel && sel.toString().length > 0) return;
  if (!busy) $input.focus();
});

(async () => {
  syncSourceButtons();
  renderChips();
  try {
    const initDbPath = sourceToDbPath(currentSource);
    const res = await rpc("init", {
      wasmUrl: "./sqlite_mvcc.wasm?v=6",
      dbPath: initDbPath,
      mode: "box",
    });
    bootDone = true;
    updateStatus(res.status);
    renderChunks(res.chunks);
    appendSystemHtml(
      `mounted <span class="hi">${escHtml(res.status.dbPath)}</span> via ` +
      `<span class="ok">${escHtml(res.status.storage)}</span> (${fmtBytes(res.wasmModuleBytes)} wasm32).`
    );

    if (currentSource === "r2-rw") {
      const view = await rpc("exec", {
        input: "SELECT * FROM accounts ORDER BY id; SELECT * FROM counters ORDER BY name;",
      });
      renderChunks(view.chunks);
      updateStatus(view.status);
    } else if (currentSource === "r2-5g") {
      appendSystemHtml(`5.5 GiB OSS issue tracker (117K repos · 410K issues · 357K comments · code FTS, max 50 rows/query). Pick a query above or type SQL.`);
    } else if (currentSource === "local") {
      appendSystemHtml(`click <span class="hi">seed demo</span> above, switch to <span class="hi">r2 5g</span>, or enter SQL.`);
    }
    $dot.className = "live-dot ready";
    setBusy(false, false);
  } catch (e) {
    $dot.className = "live-dot err";
    appendLine("stderr", `Boot failed: ${e.message}`);
  }
})();
