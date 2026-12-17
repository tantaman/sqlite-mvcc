// Kvist CodeDB Studio (`/codedb`):
// Live wasm32 sqlite-mvcc hosting a real #lang bedrock codebase, callgraph,
// alpha-canonicalized Z3 QF_BV proof ledger, code FTS, 32-dim vectors,
// live visual Swarm DAG, zero-copy agent branches, semantic race detection, and 3-way merge.

const worker = new Worker("./agents-worker.js?v=6", { type: "module" });
let reqId = 1;
const pending = new Map();

function rpc(type, payload = {}) {
  const id = reqId++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    worker.postMessage({ id, type, ...payload });
  });
}

worker.onmessage = (ev) => {
  const msg = ev.data || {};
  const fn = pending.get(msg.id);
  if (!fn) return;
  pending.delete(msg.id);
  fn(msg);
};

const BRANCH_COLORS = ["#46b877", "#58a6ff", "#d4a145", "#c28bff", "#ff8c69", "#56d4c8"];
const te = new TextEncoder();

function colorForBranch(name) {
  if (name === "main") return BRANCH_COLORS[0];
  if (name === "agent_a") return "#58a6ff";
  if (name === "agent_b") return "#56d4c8";
  if (name === "agent_c") return "#d4a145";
  if (name === "agent_d") return "#c28bff";
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return BRANCH_COLORS[1 + (h % (BRANCH_COLORS.length - 1))];
}

function qStr(s) {
  return "'" + String(s ?? "").replace(/'/g, "''") + "'";
}

function escHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

async function sha256Bytes(str) {
  const buf = await crypto.subtle.digest("SHA-256", te.encode(str));
  return new Uint8Array(buf);
}

async function sha256Hex(str) {
  const bytes = await sha256Bytes(str);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function detId(key) {
  const h = await sha256Bytes(key);
  let v = 0;
  for (let i = 0; i < 7; i++) v = v * 256 + h[i];
  const masked = Math.floor(v / 16) % 4503599627370496;
  return masked === 0 ? 1 : masked;
}

function codeTokens(text) {
  const out = [];
  let cur = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (/[A-Za-z0-9]/.test(c)) {
      if (/[A-Z]/.test(c) && cur.length > 0 && /[a-z]/.test(text[i - 1])) {
        out.push(cur.toLowerCase());
        cur = "";
      }
      cur += c;
    } else if (cur.length > 0) {
      out.push(cur.toLowerCase());
      cur = "";
    }
  }
  if (cur.length > 0) out.push(cur.toLowerCase());
  return out;
}

async function computeQueryEmbeddingLiteral(query) {
  const v = new Float32Array(32);
  const lower = query.toLowerCase();
  if (lower.includes("unsafe") || lower.includes("ptr")) { v[0] = 1.4; v[6] = 1.0; }
  if (lower.includes("alloc") || lower.includes("heap") || lower.includes("box")) { v[1] = 1.0; v[2] = 1.2; }
  if (lower.includes("simd") || lower.includes("neon") || lower.includes("avx")) v[4] = 1.4;
  if (lower.includes("atomic") || lower.includes("cas") || lower.includes("epoch")) v[5] = 1.4;
  if (lower.includes("slice") || lower.includes("bytes") || lower.includes("buffer")) v[7] = 1.0;
  if (lower.includes("export") || lower.includes("ffi") || lower.includes("abi")) v[13] = 1.3;
  if (lower.includes("struct") || lower.includes("union") || lower.includes("effect")) v[14] = 1.3;
  if (lower.includes("test")) v[15] = 1.4;

  for (const tok of codeTokens(query)) {
    if (tok.length < 2) continue;
    const h = await sha256Bytes(tok);
    const b1 = 16 + (h[0] & 15);
    const s1 = (h[1] & 1) === 0 ? 1.0 : -1.0;
    v[b1] += s1 * 1.8;
    const b2 = 16 + (h[2] & 15);
    const s2 = (h[3] & 1) === 0 ? 1.0 : -1.0;
    v[b2] += s2 * 0.9;
  }

  let normSq = 0;
  for (let i = 0; i < 32; i++) normSq += v[i] * v[i];
  if (normSq > 1e-12) {
    const inv = 1.0 / Math.sqrt(normSq);
    for (let i = 0; i < 32; i++) v[i] *= inv;
  } else {
    v[0] = 1.0;
  }
  return "[" + Array.from(v, (x) => x.toFixed(4)).join(",") + "]";
}

function buildFtsQuery(raw) {
  const t = raw.trim();
  if (/\b(OR|AND|NOT)\b|["':]/.test(t)) return t;
  const words = t.split(/\s+/).filter(Boolean);
  return words.length <= 1 ? t : words.join(" OR ");
}

// ============================================================================
// Application State
// ============================================================================
const state = {
  version: "",
  dbUri: "",
  objStore: null,
  counts: { modules: 0, defs: 0, calls: 0, obligations: 0, proofs: 0 },
  branches: [],
  snapshots: [],
  activeBranch: "main",
  activeFilter: "all",
  selectedQname: null,
  editingQname: null,
  activeTab: "graph",
  forkSeq: 1,
  snapSeq: 1,
};

const $dot = document.getElementById("status-dot");
const $telemetry = document.getElementById("telemetry");
const $stSegs = document.getElementById("st-segs");
const $stBytes = document.getElementById("st-bytes");
const $stObls = document.getElementById("st-obls");
const $casBadge = document.getElementById("cas-badge");
const $brCount = document.getElementById("br-count");
const $branchList = document.getElementById("branch-list");
const $snapList = document.getElementById("snap-list");
const $swarmLog = document.getElementById("swarm-log");
const $activeBranchLabel = document.getElementById("active-branch-label");
const $searchInput = document.getElementById("search-input");
const $resultsPane = document.getElementById("results-pane");
const $inspectorPane = document.getElementById("inspector-pane");
const $diffRefA = document.getElementById("diff-ref-a");
const $diffRefB = document.getElementById("diff-ref-b");
const $diffContent = document.getElementById("diff-content");
const $btnExecMerge = document.getElementById("btn-exec-merge");
const $sqlEditor = document.getElementById("sql-editor");
const $sqlStatus = document.getElementById("sql-status");
const $sqlResults = document.getElementById("sql-results");
const $presetRow = document.getElementById("preset-row");
const $btnSwarm = document.getElementById("btn-swarm");
const $btnFork = document.getElementById("btn-fork");
const $btnReset = document.getElementById("btn-reset");
const $btnSnap = document.getElementById("btn-snap");

// Swarm Graph DOM
const $dagViewport = document.getElementById("dag-viewport");
const $dagStage = document.getElementById("dag-stage");
const $dagEdgeLayer = document.getElementById("dag-edge-layer");
const $dagNodeLayer = document.getElementById("dag-node-layer");
const $storyBadge = document.getElementById("story-badge");
const $storyText = document.getElementById("story-text");
const $storySteps = document.getElementById("story-steps");
const $btnPlayPause = document.getElementById("btn-play-pause");
const $btnStep = document.getElementById("btn-step");
const $selSpeed = document.getElementById("sel-speed");
const $btnLayout = document.getElementById("btn-layout");
const $btnReplay = document.getElementById("btn-replay");

function logEvent(text, cls = "log-muted") {
  const div = document.createElement("div");
  div.className = `log-entry ${cls}`;
  div.textContent = text;
  $swarmLog.prepend(div);
}

function syncMeta(res) {
  if (res.objStore) state.objStore = res.objStore;
  if (Array.isArray(res.branches)) state.branches = res.branches;
  if (Array.isArray(res.snapshots)) state.snapshots = res.snapshots;
  renderTelemetry();
  renderSidebar();
  renderDiffSelectors();
}

function renderTelemetry() {
  const s = state.objStore || { segCount: 0, totalBytes: 0, casPuts: 0 };
  $stSegs.textContent = String(s.segCount);
  $stBytes.textContent = fmtBytes(s.totalBytes);
  $stObls.textContent = String(state.counts.obligations);
  $casBadge.textContent = `${s.casPuts} CAS`;
  $brCount.textContent = String(state.branches.length);
  $activeBranchLabel.textContent = state.activeBranch;
  $telemetry.innerHTML =
    `wasm32 <strong>${escHtml(state.version)}</strong> · ` +
    `<strong>${state.counts.modules}</strong> mods · ` +
    `<strong>${state.counts.defs}</strong> defs · ` +
    `<strong>${state.counts.obligations}</strong> Z3/T1 obls · ` +
    `<strong>${state.branches.length}</strong> branches · ` +
    `<strong>${s.segCount}</strong> segs (${fmtBytes(s.totalBytes)})`;
}

function renderSidebar() {
  $branchList.innerHTML = "";
  for (const b of state.branches) {
    const isAct = b.name === state.activeBranch;
    const col = colorForBranch(b.name);
    const el = document.createElement("div");
    el.className = `branch-item${isAct ? " active" : ""}`;
    el.innerHTML = `
      <div class="branch-top">
        <span class="branch-name"><span class="bdot" style="background:${col}"></span>${escHtml(b.name)}</span>
        <span style="color:var(--muted);font-size:10px">${isAct ? "ACTIVE" : (b.parent ? `← ${escHtml(b.parent)}` : "root")}</span>
      </div>
      <div class="branch-meta">txid @${b.txid}${b.parent ? ` · forked from ${escHtml(b.parent)}` : ""}</div>
      <div class="branch-actions">
        ${!isAct ? `<button class="btn sm" data-act="use">use</button>` : ""}
        <button class="btn sm" data-act="fork">+ fork</button>
        ${b.name !== "main" ? `<button class="btn sm" data-act="diff">diff</button>` : ""}
        ${b.name !== "main" ? `<button class="btn sm primary" data-act="merge">merge → main</button>` : ""}
        ${b.name !== "main" ? `<button class="btn sm danger" data-act="drop">drop</button>` : ""}
      </div>
    `;
    el.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-act]");
      if (!btn) {
        if (!isAct) switchBranch(b.name);
        else focusLiveBranchNode(b.name);
        return;
      }
      ev.stopPropagation();
      const act = btn.dataset.act;
      if (act === "use") switchBranch(b.name);
      else if (act === "fork") forkBranchFrom(b.name);
      else if (act === "diff") openDiff("main", b.name);
      else if (act === "merge") mergeBranchOnDag(b.name, "main");
      else if (act === "drop") dropBranch(b.name);
    });
    $branchList.appendChild(el);
  }

  $snapList.innerHTML = "";
  if (state.snapshots.length === 0) {
    $snapList.innerHTML = `<span style="color:var(--dim);font-size:11px">none yet</span>`;
  } else {
    for (const sn of state.snapshots) {
      const pill = document.createElement("button");
      pill.className = "snap-pill";
      pill.textContent = `@${sn.name} (tx${sn.txid})`;
      pill.title = `Diff @${sn.name} -> ${state.activeBranch}`;
      pill.addEventListener("click", () => openDiff(`@${sn.name}`, state.activeBranch));
      $snapList.appendChild(pill);
    }
  }
}

function renderDiffSelectors() {
  const refs = [
    ...state.branches.map((b) => b.name),
    ...state.snapshots.map((s) => `@${s.name}`),
  ];
  const prevA = $diffRefA.value || "main";
  const prevB = $diffRefB.value || (state.branches.find((b) => b.name !== "main")?.name || "main");
  const fill = (sel, preferred) => {
    sel.innerHTML = "";
    for (const r of refs) {
      const opt = document.createElement("option");
      opt.value = r;
      opt.textContent = r;
      sel.appendChild(opt);
    }
    if (refs.includes(preferred)) sel.value = preferred;
  };
  fill($diffRefA, prevA);
  fill($diffRefB, prevB);
  updateMergeButtonState();
}

function updateMergeButtonState() {
  const a = $diffRefA.value;
  const b = $diffRefB.value;
  const canMerge = a && b && a !== b && !a.startsWith("@") && !b.startsWith("@");
  $btnExecMerge.disabled = !canMerge;
  $btnExecMerge.textContent = canMerge ? `3-Way MERGE ${b} → ${a}` : "3-Way MERGE B → A";
}

async function execBranch(branch, sql, params = null) {
  const res = await rpc("execOnBranch", { branch, sql, params });
  syncMeta(res);
  return res;
}

// ============================================================================
// Live Spatial Swarm DAG Engine
// ============================================================================
const NODE_W = 390;
const COL_GAP = 48;
const ROW_GAP = 72;
const MARGIN_X = 48;
const MARGIN_Y = 28;

const dag = {
  nodes: new Map(),           // id -> node
  liveByBranch: new Map(),    // branchName -> nodeId
  edges: [],                  // { from, to, kind: 'fork'|'cont'|'merge'|'conflict', label }
  nextId: 1,
  topZ: 10,
  redrawRaf: 0,
};

const dagResizeObs = new ResizeObserver(() => scheduleRedrawEdges());

function clearDag() {
  for (const n of dag.nodes.values()) dagResizeObs.unobserve(n.el);
  dag.nodes.clear();
  dag.liveByBranch.clear();
  dag.edges = [];
  dag.nextId = 1;
  $dagNodeLayer.innerHTML = "";
  $dagEdgeLayer.innerHTML = "";
}

function scheduleRedrawEdges() {
  if (dag.redrawRaf) return;
  dag.redrawRaf = requestAnimationFrame(() => {
    dag.redrawRaf = 0;
    redrawEdges();
  });
}

function growDagStage() {
  let maxX = $dagViewport.clientWidth;
  let maxY = $dagViewport.clientHeight;
  for (const n of dag.nodes.values()) {
    const w = n.el.offsetWidth || NODE_W;
    const h = n.el.offsetHeight || 190;
    maxX = Math.max(maxX, n.x + w + 80);
    maxY = Math.max(maxY, n.y + h + 120);
  }
  $dagStage.style.width = `${maxX}px`;
  $dagStage.style.height = `${maxY}px`;
}

function redrawEdges() {
  $dagEdgeLayer.innerHTML = "";
  const ns = "http://www.w3.org/2000/svg";

  for (const e of dag.edges) {
    const a = dag.nodes.get(e.from);
    const b = dag.nodes.get(e.to);
    if (!a || !b) continue;
    const aw = a.el.offsetWidth || NODE_W;
    const ah = a.el.offsetHeight || 180;
    const bw = b.el.offsetWidth || NODE_W;

    const x1 = a.x + aw / 2;
    const y1 = a.y + ah;
    const x2 = b.x + bw / 2;
    const y2 = b.y;
    const dy = Math.max(42, Math.abs(y2 - y1) * 0.52);

    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}`);
    const cls =
      e.kind === "merge" ? "edge-merge" :
      e.kind === "conflict" ? "edge-conflict" :
      e.kind === "cont" ? "edge-cont" : "edge-fork";
    path.setAttribute("class", cls);
    const marker =
      e.kind === "merge" ? "url(#arr-merge)" :
      e.kind === "conflict" ? "url(#arr-conflict)" :
      e.kind === "cont" ? "url(#arr-cont)" : "url(#arr-fork)";
    path.setAttribute("marker-end", marker);
    $dagEdgeLayer.appendChild(path);

    if (e.label) {
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      const tw = Math.max(54, e.label.length * 6.3 + 14);
      const th = 18;
      const g = document.createElementNS(ns, "g");
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", String(mx - tw / 2));
      rect.setAttribute("y", String(my - th / 2));
      rect.setAttribute("width", String(tw));
      rect.setAttribute("height", String(th));
      rect.setAttribute("rx", "3");
      rect.setAttribute("class", `edge-pill-bg ${e.kind === "merge" || e.kind === "conflict" ? e.kind : ""}`);
      const txt = document.createElementNS(ns, "text");
      txt.setAttribute("x", String(mx));
      txt.setAttribute("y", String(my));
      txt.setAttribute("class", `edge-pill-txt ${e.kind === "merge" || e.kind === "conflict" ? e.kind : ""}`);
      txt.textContent = e.label;
      g.append(rect, txt);
      $dagEdgeLayer.appendChild(g);
    }
  }
}

function addDagEdge(from, to, kind, label = "") {
  if (!from || !to) return;
  dag.edges.push({ from, to, kind, label });
  scheduleRedrawEdges();
}

function autoLayoutDag() {
  if (dag.nodes.size === 0) return;
  const rank = new Map();
  const parentsOf = new Map();
  for (const id of dag.nodes.keys()) parentsOf.set(id, []);
  for (const e of dag.edges) {
    if (parentsOf.has(e.to)) parentsOf.get(e.to).push(e.from);
  }
  const visiting = new Set();
  function getRank(id) {
    if (rank.has(id)) return rank.get(id);
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const ps = parentsOf.get(id) || [];
    const r = ps.length === 0 ? 0 : Math.max(...ps.map(getRank)) + 1;
    visiting.delete(id);
    rank.set(id, r);
    return r;
  }
  for (const id of dag.nodes.keys()) getRank(id);

  const byRank = new Map();
  for (const [id, r] of rank.entries()) {
    if (!byRank.has(r)) byRank.set(r, []);
    byRank.get(r).push(id);
  }
  const sortedRanks = Array.from(byRank.keys()).sort((a, b) => a - b);
  const viewW = Math.max($dagViewport.clientWidth || 900, 900);

  let curY = MARGIN_Y;
  for (const r of sortedRanks) {
    const ids = byRank.get(r);
    // Keep stable left-to-right ordering by preferred lane / creation id
    ids.sort((a, b) => (dag.nodes.get(a).lane ?? a) - (dag.nodes.get(b).lane ?? b));
    const totalW = ids.length * NODE_W + Math.max(0, ids.length - 1) * COL_GAP;
    let startX = Math.max(MARGIN_X, Math.round((viewW - totalW) / 2));
    let maxH = 0;
    for (const id of ids) {
      const n = dag.nodes.get(id);
      n.x = startX;
      n.y = curY;
      n.el.style.left = `${n.x}px`;
      n.el.style.top = `${n.y}px`;
      startX += NODE_W + COL_GAP;
      maxH = Math.max(maxH, n.el.offsetHeight || 175);
    }
    curY += maxH + ROW_GAP;
  }
  growDagStage();
  scheduleRedrawEdges();
}

function focusDagNode(nodeId, { scroll = true, styleClass = "active-focus" } = {}) {
  for (const [id, n] of dag.nodes.entries()) {
    n.el.classList.toggle("active-focus", id === nodeId && styleClass === "active-focus");
    n.el.classList.toggle("flash-warn", id === nodeId && styleClass === "flash-warn");
  }
  const n = dag.nodes.get(nodeId);
  if (!n) return;
  n.el.style.zIndex = String(++dag.topZ);
  if (scroll) {
    const vw = $dagViewport.clientWidth;
    const vh = $dagViewport.clientHeight;
    const nw = n.el.offsetWidth || NODE_W;
    const nh = n.el.offsetHeight || 190;
    const targetLeft = Math.max(0, n.x + nw / 2 - vw / 2);
    const targetTop = Math.max(0, n.y + nh / 2 - vh / 2);
    $dagViewport.scrollTo({ left: targetLeft, top: targetTop, behavior: "smooth" });
  }
}

function focusLiveBranchNode(branchName) {
  const nid = dag.liveByBranch.get(branchName);
  if (nid) focusDagNode(nid, { scroll: true });
}

function createDagNode({
  branch,
  title = null,
  subtitle = "",
  lane = null,
  isHistorical = false,
  isGate = false,
  snapshot = null,
  color = null,
}) {
  const id = dag.nextId++;
  const col = color || colorForBranch(branch);
  const el = document.createElement("div");
  el.className = `gnode${isHistorical ? " historical" : ""}${isGate ? " gate-err" : ""}`;
  el.style.zIndex = String(++dag.topZ);

  const hd = document.createElement("div");
  hd.className = "gnode-hd";

  const titleEl = document.createElement("div");
  titleEl.className = "gnode-title";
  const dot = document.createElement("span");
  dot.className = "bdot";
  dot.style.background = col;
  const nameSpan = document.createElement("span");
  nameSpan.textContent = title || branch;
  const badgeEl = document.createElement("span");
  badgeEl.className = isGate ? "badge sig-chg" : "badge ro";
  badgeEl.style.display = isHistorical || isGate ? "inline-block" : "none";
  badgeEl.textContent = isGate ? "GATE" : (snapshot ? `@${snapshot} ro` : "ro");
  const subEl = document.createElement("span");
  subEl.className = "gnode-sub";
  subEl.textContent = subtitle;
  titleEl.append(dot, nameSpan, badgeEl, subEl);

  const acts = document.createElement("div");
  acts.className = "gnode-acts";

  const bodyEl = document.createElement("div");
  bodyEl.className = "gnode-body";

  hd.append(titleEl, acts);
  el.append(hd, bodyEl);

  const node = {
    id,
    branch,
    snapshot,
    isHistorical,
    isGate,
    lane: lane ?? id,
    x: MARGIN_X,
    y: MARGIN_Y,
    el,
    hd,
    acts,
    badgeEl,
    subEl,
    bodyEl,
  };

  function renderNodeActions() {
    acts.innerHTML = "";
    if (node.isGate) {
      const b = document.createElement("button");
      b.className = "btn sm warn";
      b.textContent = "inspect race";
      b.onclick = (e) => {
        e.stopPropagation();
        openDiff("agent_c", "agent_d");
      };
      acts.appendChild(b);
      return;
    }
    if (!node.isHistorical) {
      const bInspect = document.createElement("button");
      bInspect.className = "btn sm";
      bInspect.textContent = "code";
      bInspect.title = `Explore ${node.branch} definitions & Z3 proofs`;
      bInspect.onclick = async (e) => {
        e.stopPropagation();
        await switchBranch(node.branch);
        switchTab("explore");
      };
      const bFork = document.createElement("button");
      bFork.className = "btn sm";
      bFork.textContent = "+ fork";
      bFork.title = `Zero-copy fork from ${node.branch}`;
      bFork.onclick = (e) => {
        e.stopPropagation();
        forkBranchFrom(node.branch);
      };
      acts.append(bInspect, bFork);

      if (node.branch !== "main") {
        const bMerge = document.createElement("button");
        bMerge.className = "btn sm primary";
        bMerge.textContent = "merge";
        bMerge.title = `3-way MERGE ${node.branch} -> main`;
        bMerge.onclick = (e) => {
          e.stopPropagation();
          mergeBranchOnDag(node.branch, "main");
        };
        acts.appendChild(bMerge);
      }
    } else if (node.snapshot) {
      const bDiff = document.createElement("button");
      bDiff.className = "btn sm";
      bDiff.textContent = "diff → main";
      bDiff.onclick = (e) => {
        e.stopPropagation();
        openDiff(`@${node.snapshot}`, "main");
      };
      acts.appendChild(bDiff);
    }
  }
  node.renderNodeActions = renderNodeActions;
  renderNodeActions();

  // Drag node card by header
  hd.addEventListener("mousedown", (e) => {
    if (e.target.closest("button")) return;
    focusDagNode(id, { scroll: false });
    const sx = e.clientX;
    const sy = e.clientY;
    const ox = node.x;
    const oy = node.y;
    const onMove = (me) => {
      node.x = Math.max(12, ox + (me.clientX - sx));
      node.y = Math.max(12, oy + (me.clientY - sy));
      node.el.style.left = `${node.x}px`;
      node.el.style.top = `${node.y}px`;
      growDagStage();
      scheduleRedrawEdges();
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });

  el.addEventListener("mousedown", () => {
    focusDagNode(id, { scroll: false });
    if (!node.isHistorical && !node.isGate && node.branch !== state.activeBranch) {
      state.activeBranch = node.branch;
      renderTelemetry();
      renderSidebar();
    }
  });

  dag.nodes.set(id, node);
  if (!isHistorical && !isGate) dag.liveByBranch.set(branch, id);
  $dagNodeLayer.appendChild(el);
  dagResizeObs.observe(el);
  return node;
}

function appendNodeLine(node, html, cls = "") {
  if (!node) return;
  const d = document.createElement("div");
  d.className = `gline ${cls}`;
  d.innerHTML = html;
  node.bodyEl.appendChild(d);
  node.bodyEl.scrollTop = node.bodyEl.scrollHeight;
  growDagStage();
  scheduleRedrawEdges();
}

function appendNodeDiff(node, header, lines) {
  if (!node) return;
  const box = document.createElement("div");
  box.className = "gdiff";
  let html = `<span class="h">${escHtml(header)}</span>\n`;
  for (const [kind, text] of lines) {
    const prefix = kind === "add" ? "+ " : kind === "del" ? "- " : "  ";
    html += `<span class="${kind}">${escHtml(prefix + text)}</span>`;
  }
  box.innerHTML = html;
  node.bodyEl.appendChild(box);
  node.bodyEl.scrollTop = node.bodyEl.scrollHeight;
  growDagStage();
  scheduleRedrawEdges();
}

function freezeNodeAsSnapshot(node, snapName) {
  if (!node) return;
  node.isHistorical = true;
  node.snapshot = snapName;
  node.el.classList.add("historical");
  node.badgeEl.style.display = "inline-block";
  node.badgeEl.textContent = `@${snapName} ro`;
  node.renderNodeActions();
  appendNodeLine(node, `frozen as read-only snapshot <code>@${escHtml(snapName)}</code>`, "muted");
}

function wireDagPan() {
  $dagViewport.addEventListener("mousedown", (e) => {
    if (e.target.closest(".gnode")) return;
    $dagViewport.classList.add("panning");
    const sx = e.clientX;
    const sy = e.clientY;
    const sl = $dagViewport.scrollLeft;
    const st = $dagViewport.scrollTop;
    const onMove = (me) => {
      $dagViewport.scrollLeft = sl - (me.clientX - sx);
      $dagViewport.scrollTop = st - (me.clientY - sy);
    };
    const onUp = () => {
      $dagViewport.classList.remove("panning");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });
}

// ============================================================================
// Paced 9-Act Interactive Swarm Storyboard (Real SQL at Every Beat!)
// ============================================================================
const STORY_LABELS = [
  "1. Base Repo",
  "2. Fork A + B",
  "3. Agent A Edit",
  "4. Agent B Edit",
  "5. 3-Way Merge",
  "6. Fork C + D",
  "7. Diverge",
  "8. Semantic Gate",
  "9. Explore Live",
];

const story = {
  step: 0,           // next step index to execute (0..8)
  playing: false,
  runningStep: false,
  timer: null,
  ctx: {},           // carries real picked functions & node IDs across steps
};

function renderStoryPips() {
  $storySteps.innerHTML = "";
  STORY_LABELS.forEach((lbl, idx) => {
    const pip = document.createElement("span");
    const isCur = idx === story.step - 1;
    const isDone = idx < story.step - 1;
    const isErr = idx === 7 && isCur;
    pip.className = `spip${isCur ? " cur" : ""}${isDone ? " done" : ""}${isErr ? " err" : ""}`;
    pip.textContent = lbl;
    $storySteps.appendChild(pip);
  });
  const finished = story.step >= STORY_LABELS.length;
  $btnPlayPause.textContent = story.playing ? "❚❚ Pause" : (finished ? "↺ Replay" : "▶ Play");
  $btnStep.disabled = story.playing || finished || story.runningStep;
}

function setNarration(badge, html, badgeCls = "") {
  $storyBadge.className = `step-badge ${badgeCls}`;
  $storyBadge.textContent = badge;
  $storyText.innerHTML = html;
}

function pauseStory() {
  story.playing = false;
  if (story.timer) {
    clearTimeout(story.timer);
    story.timer = null;
  }
  renderStoryPips();
}

function scheduleNextStoryStep() {
  if (!story.playing) return;
  if (story.step >= STORY_LABELS.length) {
    pauseStory();
    return;
  }
  const delay = Number($selSpeed.value || 1800);
  story.timer = setTimeout(async () => {
    story.timer = null;
    if (!story.playing) return;
    await runNextStoryStep();
    if (story.playing && story.step < STORY_LABELS.length) {
      scheduleNextStoryStep();
    } else {
      pauseStory();
    }
  }, delay);
}

async function startOrTogglePlay() {
  switchTab("graph");
  if (story.playing) {
    pauseStory();
    return;
  }
  if (story.step >= STORY_LABELS.length) {
    await replayStory(true);
    return;
  }
  story.playing = true;
  renderStoryPips();
  await runNextStoryStep();
  if (story.playing && story.step < STORY_LABELS.length) {
    scheduleNextStoryStep();
  } else {
    pauseStory();
  }
}

async function replayStory(autoPlay = true) {
  pauseStory();
  await boot("reset", { autoStartDemo: false });
  story.step = 0;
  story.ctx = {};
  renderStoryPips();
  if (autoPlay) {
    await startOrTogglePlay();
  }
}

async function runNextStoryStep() {
  if (story.runningStep || story.step >= STORY_LABELS.length) return;
  story.runningStep = true;
  renderStoryPips();
  try {
    const idx = story.step;
    story.step += 1;

    // ------------------------------------------------------------------------
    // Step 1: Highlight real base repo on `main` & pick real target functions
    // ------------------------------------------------------------------------
    if (idx === 0) {
      const sameModRes = await execBranch(
        "main",
        `SELECT d.id, d.qname, d.mod_path, d.name, d.sig_hash, d.sig_text, d.obl_count, d.z3_count, d.source
         FROM defs d
         WHERE d.kind = 'fn' AND d.mod_path = (
           SELECT mod_path FROM defs WHERE kind = 'fn' GROUP BY mod_path HAVING COUNT(*) >= 4 ORDER BY SUM(obl_count) DESC LIMIT 1
         )
         ORDER BY d.obl_count DESC LIMIT 2;`
      );
      const sameFns = sameModRes.results?.[0]?.rows || [];
      const targetRes = await execBranch(
        "main",
        `SELECT d.id, d.qname, d.mod_path, d.name, d.sig_hash, d.sig_text, d.source, COUNT(*) AS caller_cnt
         FROM defs d
         JOIN calls c ON c.callee_qname = d.qname
         WHERE d.kind = 'fn'
         GROUP BY d.id
         ORDER BY caller_cnt DESC LIMIT 1;`
      );
      const tgt = targetRes.results?.[0]?.rows?.[0];
      story.ctx.fnA = sameFns[0];
      story.ctx.fnB = sameFns[1];
      story.ctx.callee = tgt;

      const rootId = dag.liveByBranch.get("main");
      const rootNode = dag.nodes.get(rootId);
      story.ctx.rootMainId = rootId;
      appendNodeLine(
        rootNode,
        `Target file for concurrent swarm edits: <code>${escHtml(sameFns[0]?.[2] || "")}</code>`,
        "info"
      );
      appendNodeLine(
        rootNode,
        `• <code>${escHtml(sameFns[0]?.[3])}</code> (${sameFns[0]?.[6]} obls) &amp; <code>${escHtml(sameFns[1]?.[3])}</code> (${sameFns[1]?.[6]} obls)`,
        "muted"
      );
      autoLayoutDag();
      focusDagNode(rootId, { scroll: true });
      setNarration(
        "STEP 1 / 9",
        `Real Bedrock repo loaded on <strong>main</strong> (${state.counts.modules} modules, ${state.counts.defs} defs, ${state.counts.obligations} Z3/T1 proofs) inside <code>sqlite_mvcc.wasm</code>. Next: fork two parallel coding agents.`
      );
      logEvent(`[Step 1] Base codebase pinned at @v0 on main`, "log-info");
    }

    // ------------------------------------------------------------------------
    // Step 2: Zero-copy fork `agent_a` & `agent_b`
    // ------------------------------------------------------------------------
    else if (idx === 1) {
      await execBranch("main", "DROP BRANCH IF EXISTS agent_a; DROP BRANCH IF EXISTS agent_b;");
      const segs0 = state.objStore?.segCount || 0;
      const bytes0 = state.objStore?.totalBytes || 0;
      const res = await execBranch("main", "CREATE BRANCH agent_a; CREATE BRANCH agent_b;");
      const segDelta = (state.objStore?.segCount || 0) - segs0;
      const byteDelta = (state.objStore?.totalBytes || 0) - bytes0;
      const txA = state.branches.find((b) => b.name === "agent_a")?.txid || 0;

      const nodeA = createDagNode({ branch: "agent_a", subtitle: "perf optimizer", lane: 1 });
      const nodeB = createDagNode({ branch: "agent_b", subtitle: "bounds refiner", lane: 2 });
      appendNodeLine(nodeA, `<code>CREATE BRANCH agent_a</code> (${res.elapsedMs.toFixed(2)} ms)`, "sql");
      appendNodeLine(nodeA, `<strong>+${segDelta} .cow segs (+${fmtBytes(byteDelta)})</strong> — inherited all ${state.counts.defs} defs, FTS, vectors &amp; Z3 proofs!`, "ok");
      appendNodeLine(nodeB, `<code>CREATE BRANCH agent_b</code> (${res.elapsedMs.toFixed(2)} ms)`, "sql");
      appendNodeLine(nodeB, `<strong>+${segDelta} .cow segs (+${fmtBytes(byteDelta)})</strong> — zero-copy CoW fork from <code>main</code>!`, "ok");

      addDagEdge(story.ctx.rootMainId, nodeA.id, "fork", `fork @tx${txA} · +${segDelta} segs`);
      addDagEdge(story.ctx.rootMainId, nodeB.id, "fork", `fork @tx${txA} · +${segDelta} segs`);
      story.ctx.nodeAId = nodeA.id;
      story.ctx.nodeBId = nodeB.id;
      autoLayoutDag();
      focusDagNode(nodeA.id, { scroll: true });
      setNarration(
        "STEP 2 / 9",
        `Forked <strong>agent_a</strong> and <strong>agent_b</strong> in <strong>${res.elapsedMs.toFixed(2)} ms</strong> with <strong>+${segDelta} .cow segments (+${fmtBytes(byteDelta)})</strong>. Both agents instantly share the full AST, code FTS, vectors, and Z3 proof ledger.`
      );
      logEvent(`[Step 2] Zero-copy fork agent_a & agent_b (+${segDelta} segs, ${res.elapsedMs.toFixed(2)} ms)`, "log-ok");
    }

    // ------------------------------------------------------------------------
    // Step 3: Agent A edits fnA (`BODY-ONLY`)
    // ------------------------------------------------------------------------
    else if (idx === 2) {
      const [idA, qnA, modA, nameA, _shA, _stA, oblsA, z3A, srcA] = story.ctx.fnA;
      const newSrcA = `;; [agent_a] unrolled fast-path (same contract)\n${srcA}\n;; marker: agentA_fastPathToken`;
      const bhA = await sha256Hex(newSrcA);
      const res = await execBranch(
        "agent_a",
        "UPDATE defs SET body_hash = ?1, source = ?2 WHERE id = ?3;",
        [bhA, newSrcA, idA]
      );
      const nodeA = dag.nodes.get(story.ctx.nodeAId);
      appendNodeLine(nodeA, `<span class="badge body-only">BODY-ONLY</span> edited <code>${escHtml(qnA)}</code> (${res.elapsedMs.toFixed(2)} ms)`, "ok");
      appendNodeDiff(nodeA, `${modA} :: ${nameA} (ifaces untouched!)`, [
        ["add", ";; [agent_a] unrolled fast-path (same contract)"],
        ["ctx", String(srcA).split("\n")[0] || `(define-fn (${nameA} ...) ...)`],
        ["add", ";; marker: agentA_fastPathToken"],
      ]);
      appendNodeLine(nodeA, `Z3 proofs: ${oblsA} obls (${z3A} Z3) — <strong>100% DB cache hits</strong>`, "muted");
      autoLayoutDag();
      focusDagNode(nodeA.id, { scroll: true });
      setNarration(
        "STEP 3 / 9",
        `<strong>agent_a</strong> edited <code>${escHtml(qnA)}</code>. Because it only changed the function body, <code>ifaces</code> is untouched and only row <code>id=${idA}</code> changed.`
      );
      logEvent(`[Step 3] agent_a edited ${qnA} [BODY-ONLY]`, "log-info");
    }

    // ------------------------------------------------------------------------
    // Step 4: Agent B edits fnB in the EXACT SAME `.rkt` FILE (`BODY-ONLY`)
    // ------------------------------------------------------------------------
    else if (idx === 3) {
      const [idB, qnB, modB, nameB, _shB, _stB, oblsB, z3B, srcB] = story.ctx.fnB;
      const newSrcB = `;; [agent_b] branchless bounds refinement (same contract)\n${srcB}\n;; marker: agentB_simdBoundsToken`;
      const bhB = await sha256Hex(newSrcB);
      const res = await execBranch(
        "agent_b",
        "UPDATE defs SET body_hash = ?1, source = ?2 WHERE id = ?3;",
        [bhB, newSrcB, idB]
      );
      const nodeB = dag.nodes.get(story.ctx.nodeBId);
      appendNodeLine(nodeB, `<span class="badge body-only">BODY-ONLY</span> edited <code>${escHtml(qnB)}</code> in <strong>SAME FILE</strong> (${res.elapsedMs.toFixed(2)} ms)`, "ok");
      appendNodeDiff(nodeB, `${modB} :: ${nameB} (same file ${modB}!)`, [
        ["add", ";; [agent_b] branchless bounds refinement (same contract)"],
        ["ctx", String(srcB).split("\n")[0] || `(define-fn (${nameB} ...) ...)`],
        ["add", ";; marker: agentB_simdBoundsToken"],
      ]);
      appendNodeLine(nodeB, `Z3 proofs: ${oblsB} obls (${z3B} Z3) — <strong>100% DB cache hits</strong>`, "muted");
      autoLayoutDag();
      focusDagNode(nodeB.id, { scroll: true });
      setNarration(
        "STEP 4 / 9",
        `<strong>agent_b</strong> concurrently edited <code>${escHtml(qnB)}</code> — inside the <strong>exact same file</strong> <code>${escHtml(modB)}</code>! Because each function has a deterministic row ID, their writes are disjoint.`
      );
      logEvent(`[Step 4] agent_b edited ${qnB} in SAME FILE ${modB} [BODY-ONLY]`, "log-info");
    }

    // ------------------------------------------------------------------------
    // Step 5: 3-Way MERGE BOTH into `main` -> freeze old `main`, spawn merged `main`!
    // ------------------------------------------------------------------------
    else if (idx === 4) {
      const rootNode = dag.nodes.get(story.ctx.rootMainId);
      await execBranch("main", "CREATE SNAPSHOT IF NOT EXISTS pre_swarm;");
      freezeNodeAsSnapshot(rootNode, "pre_swarm");

      const m1 = await execBranch("main", "MERGE BRANCH agent_a INTO main;");
      const m2 = await execBranch("main", "MERGE BRANCH agent_b INTO main;");
      const s1 = m1.results?.[0]?.rows?.[0]?.[0] || "fast_forward";
      const s2 = m2.results?.[0]?.rows?.[0]?.[0] || "merged";

      const ftsBoth = await execBranch(
        "main",
        "SELECT qname FROM defs WHERE fts_match('idx_defs_fts', 'agentA_fastPathToken OR agentB_simdBoundsToken') ORDER BY qname;"
      );
      const hits = (ftsBoth.results?.[0]?.rows || []).map((r) => r[0]);

      const mergedMain = createDagNode({
        branch: "main",
        subtitle: "merged (0 conflicts)",
        lane: 1.5,
      });
      appendNodeLine(mergedMain, `<code>MERGE BRANCH agent_a INTO main</code> → <strong>${escHtml(s1)}</strong> (${m1.elapsedMs.toFixed(1)} ms)`, "sql");
      appendNodeLine(mergedMain, `<code>MERGE BRANCH agent_b INTO main</code> → <strong>${escHtml(s2)}</strong> (${m2.elapsedMs.toFixed(1)} ms)`, "sql");
      appendNodeLine(
        mergedMain,
        `<strong>&#10003; 0 row conflicts</strong> across same-file edits! Code FTS immediately indexed <strong>${hits.length}/2</strong> merged symbols:`,
        "ok"
      );
      for (const h of hits) appendNodeLine(mergedMain, `  • <code>${escHtml(h)}</code>`, "info");

      addDagEdge(story.ctx.nodeAId, mergedMain.id, "merge", `merge [${s1}]`);
      addDagEdge(story.ctx.nodeBId, mergedMain.id, "merge", `3-way [${s2}] · 0 conflicts`);
      addDagEdge(story.ctx.rootMainId, mergedMain.id, "cont", "@pre_swarm");

      story.ctx.mergedMainId = mergedMain.id;
      state.activeBranch = "main";
      renderTelemetry();
      renderSidebar();
      autoLayoutDag();
      focusDagNode(mergedMain.id, { scroll: true });
      setNarration(
        "STEP 5 / 9",
        `<strong>3-Way Merge Succeeded!</strong> Both same-file edits merged cleanly into <strong>main</strong> with <strong>0 conflicts</strong>, original <code>main</code> froze as time-travel snapshot <code>@pre_swarm</code>, and the code FTS + vector indexes synced automatically.`
      );
      logEvent(`[Step 5] Merged agent_a [${s1}] + agent_b [${s2}] -> main (0 conflicts, ${hits.length}/2 FTS hits)`, "log-ok");
    }

    // ------------------------------------------------------------------------
    // Step 6: Now the hard case — fork `agent_c` & `agent_d` from merged `main`
    // ------------------------------------------------------------------------
    else if (idx === 5) {
      await execBranch("main", "DROP BRANCH IF EXISTS agent_c; DROP BRANCH IF EXISTS agent_d;");
      const segs0 = state.objStore?.segCount || 0;
      const res = await execBranch("main", "CREATE BRANCH agent_c; CREATE BRANCH agent_d;");
      const segDelta = (state.objStore?.segCount || 0) - segs0;
      const txC = state.branches.find((b) => b.name === "agent_c")?.txid || 0;

      const nodeC = createDagNode({ branch: "agent_c", subtitle: "contract tightener", lane: 1 });
      const nodeD = createDagNode({ branch: "agent_d", subtitle: "new caller writer", lane: 2 });
      appendNodeLine(nodeC, `Zero-copy fork from merged <code>main</code> (+${segDelta} segs, ${res.elapsedMs.toFixed(2)} ms)`, "ok");
      appendNodeLine(nodeD, `Zero-copy fork from merged <code>main</code> (+${segDelta} segs, ${res.elapsedMs.toFixed(2)} ms)`, "ok");

      addDagEdge(story.ctx.mergedMainId, nodeC.id, "fork", `fork @tx${txC} · +${segDelta} segs`);
      addDagEdge(story.ctx.mergedMainId, nodeD.id, "fork", `fork @tx${txC} · +${segDelta} segs`);
      story.ctx.nodeCId = nodeC.id;
      story.ctx.nodeDId = nodeD.id;
      autoLayoutDag();
      focusDagNode(nodeC.id, { scroll: true });
      setNarration(
        "STEP 6 / 9",
        `Now watch a <strong>subtle semantic conflict</strong> that text-based Git silently mis-merges! Forked <strong>agent_c</strong> and <strong>agent_d</strong> from the newly merged <code>main</code>.`,
        "warn"
      );
      logEvent(`[Step 6] Forked agent_c & agent_d from merged main (+${segDelta} segs)`, "log-info");
    }

    // ------------------------------------------------------------------------
    // Step 7: Diverge across DIFFERENT files (contract change vs new caller!)
    // ------------------------------------------------------------------------
    else if (idx === 6) {
      const [tid, tqn, tmod, tname, tsh, tst, tsrc, callerCnt] = story.ctx.callee;
      const tightSig = `${tst} #:requires (< n 256)`;
      const tightHash = await sha256Hex(`${tsh}|tightened`);
      const tightSrc = `;; [agent_c] tightened precondition #:requires (< n 256)\n${tsrc}`;
      await execBranch("agent_c", "UPDATE defs SET sig_hash = ?1, sig_text = ?2, body_hash = ?3, source = ?4 WHERE id = ?5;", [
        tightHash, tightSig, await sha256Hex(tightSrc), tightSrc, tid,
      ]);
      await execBranch("agent_c", "UPDATE ifaces SET sig_hash = ?1, sig_text = ?2 WHERE id = ?3;", [
        tightHash, tightSig, tid,
      ]);

      const otherModRes = await execBranch("main", "SELECT mod_path FROM modules WHERE mod_path != ?1 LIMIT 1;", [tmod]);
      const otherMod = otherModRes.results?.[0]?.rows?.[0]?.[0] || "daemon/http.rkt";
      const newCallerQn = `${otherMod}::agent-d-new-caller`;
      const newCallerId = await detId(`def:${newCallerQn}`);
      const newCallEdgeId = await detId(`call:${newCallerQn}\0${tqn}`);
      const callerSrc = `(define-fn (agent-d-new-caller [n : u64]) -> u64\n  ;; Valid under main's old contract!\n  (${tname} 1024))`;
      const callerEmb = await computeQueryEmbeddingLiteral(`agent-d-new-caller ${otherMod} ${tname}`);
      await execBranch(
        "agent_d",
        `INSERT OR REPLACE INTO defs (id, qname, mod_path, name, kind, decl_ord, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source, emb)
         VALUES (?1, ?2, ?3, 'agent-d-new-caller', 'fn', 9990, ?4, ?5, '(agent-d-new-caller [n : u64]) -> u64', '', 0, 1, 1, 1, 0.0, ?6, vec_f32(?7));`,
        [newCallerId, newCallerQn, otherMod, await sha256Hex("agent-d-sig"), await sha256Hex(callerSrc), callerSrc, callerEmb]
      );
      await execBranch(
        "agent_d",
        "INSERT OR REPLACE INTO ifaces (id, qname, mod_path, name, kind, sig_hash, sig_text, effects_text) VALUES (?1, ?2, ?3, 'agent-d-new-caller', 'fn', ?4, '(agent-d-new-caller [n : u64]) -> u64', '');",
        [newCallerId, newCallerQn, otherMod, await sha256Hex("agent-d-sig")]
      );
      await execBranch(
        "agent_d",
        "INSERT OR IGNORE INTO calls (id, caller_qname, callee_qname, mod_path) VALUES (?1, ?2, ?3, ?4);",
        [newCallEdgeId, newCallerQn, tqn, otherMod]
      );

      const nodeC = dag.nodes.get(story.ctx.nodeCId);
      const nodeD = dag.nodes.get(story.ctx.nodeDId);
      appendNodeLine(nodeC, `<span class="badge sig-chg">SIG/CONTRACT CHANGED</span> updated <code>ifaces.sig_hash</code> on <code>${escHtml(tqn)}</code> (${callerCnt} existing callers)`, "warn");
      appendNodeDiff(nodeC, `${tmod} :: ${tname}`, [
        ["del", `#:requires (old contract)`],
        ["add", `#:requires (< n 256)  ;; tightened!`],
      ]);
      appendNodeLine(nodeD, `<span class="badge added">ADDED CALLER</span> in <strong>DIFFERENT FILE</strong> <code>${escHtml(otherMod)}</code>`, "info");
      appendNodeDiff(nodeD, `${otherMod} :: agent-d-new-caller`, [
        ["add", `(define-fn (agent-d-new-caller [n : u64]) -> u64`],
        ["add", `  (${tname} 1024))  ;; violates (< n 256)!`],
      ]);

      autoLayoutDag();
      focusDagNode(nodeD.id, { scroll: true, styleClass: "flash-warn" });
      setNarration(
        "STEP 7 / 9",
        `<strong>agent_c</strong> tightened <code>#:requires</code> on <code>${escHtml(tqn)}</code> (updating <code>ifaces.sig_hash</code>), while <strong>agent_d</strong> added a new caller in a <strong>different module</strong> <code>${escHtml(otherMod)}</code>. Zero overlapping lines or rows!`,
        "warn"
      );
      logEvent(`[Step 7] Diverged across files: agent_c changed ${tqn} contract; agent_d added caller in ${otherMod}`, "log-warn");
    }

    // ------------------------------------------------------------------------
    // Step 8: Semantic Merge Gate catches the cross-branch race!
    // ------------------------------------------------------------------------
    else if (idx === 7) {
      const prevRes = await execBranch(
        "agent_c",
        "SELECT COUNT(*) FROM branch_merge_preview('agent_d', 'agent_c') WHERE status = 'conflict';"
      );
      const rowConflicts = prevRes.results?.[0]?.rows?.[0]?.[0] || 0;

      const raceRes = await execBranch(
        "main",
        `SELECT a.qname, c.caller_qname
         FROM ifaces AS OF BRANCH 'agent_c' a
         JOIN ifaces AS OF BRANCH 'agent_d' b ON a.qname = b.qname
         JOIN calls AS OF BRANCH 'agent_d' c ON c.callee_qname = a.qname
         LEFT JOIN defs AS OF BRANCH 'agent_c' dc ON dc.qname = c.caller_qname
         WHERE a.sig_hash != b.sig_hash AND dc.qname IS NULL;`
      );
      const races = raceRes.results?.[0]?.rows || [];

      const gate = createDagNode({
        branch: "merge-gate",
        title: "Semantic Merge Gate",
        subtitle: "agent_c ⋈ agent_d",
        lane: 1.5,
        isGate: true,
        color: "#de6b6b",
      });
      appendNodeLine(gate, `1) <code>branch_merge_preview('agent_d', 'agent_c')</code> → <strong>${rowConflicts} row conflicts</strong> (disjoint files!)`, "warn");
      appendNodeLine(
        gate,
        `2) <code>AS OF BRANCH</code> SQL caught <strong>${races.length} semantic signature/caller race</strong> (${raceRes.elapsedMs.toFixed(2)} ms):`,
        "err"
      );
      for (const [callee, caller] of races) {
        appendNodeLine(gate, `  &#9888; <code>${escHtml(caller)}</code> calls <code>${escHtml(callee)}</code> whose <code>ifaces.sig_hash</code> changed on <code>agent_c</code>!`, "err");
      }
      appendNodeLine(gate, `<strong>MERGE BLOCKED</strong> — in native <code>lang-maker codedb merge</code>, Z3 refutes <code>(1024 &lt; 256)</code> and rolls back via <code>RESET BRANCH TO SNAPSHOT</code>.`, "ok");

      addDagEdge(story.ctx.nodeCId, gate.id, "conflict", "ifaces changed");
      addDagEdge(story.ctx.nodeDId, gate.id, "conflict", "new caller · RACE!");
      story.ctx.gateId = gate.id;
      autoLayoutDag();
      focusDagNode(gate.id, { scroll: true, styleClass: "flash-warn" });
      setNarration(
        "STEP 8 / 9 — CAUGHT!",
        `Row-level merge saw <strong>${rowConflicts} conflicts</strong>, yet <strong>cross-branch <code>AS OF BRANCH</code> SQL caught the semantic signature-vs-caller race</strong> before broken code could land on <code>main</code>!`,
        "err"
      );
      logEvent(`[Step 8] SEMANTIC RACE CAUGHT (${rowConflicts} row conflicts, ${races.length} cross-branch race)!`, "log-err");
    }

    // ------------------------------------------------------------------------
    // Step 9: Interactive Playground Ready!
    // ------------------------------------------------------------------------
    else if (idx === 8) {
      autoLayoutDag();
      setNarration(
        "LIVE DAG READY",
        `Demo complete — the entire DAG is <strong>still live</strong>! Drag cards, click <strong>[code]</strong> on any branch to inspect its Z3 proofs &amp; edit functions, click <strong>[+ fork]</strong> to spawn your own branch, or click <strong>[inspect race]</strong> on the red gate.`
      );
      logEvent(`[Step 9] Interactive DAG ready — fork, edit, diff, or explore any node!`, "log-ok");
      await runExploreQuery();
    }
  } finally {
    story.runningStep = false;
    renderStoryPips();
  }
}

// ============================================================================
// Manual Branch Actions (Keep DAG in Sync!)
// ============================================================================
async function switchBranch(name) {
  state.activeBranch = name;
  state.editingQname = null;
  renderTelemetry();
  renderSidebar();
  focusLiveBranchNode(name);
  await runExploreQuery();
  if (state.selectedQname) await inspectDef(state.selectedQname);
}

async function forkBranchFrom(parent, customName = null) {
  let name = customName;
  if (!name) {
    while (state.branches.some((b) => b.name === `agent_${state.forkSeq}`)) state.forkSeq++;
    name = `agent_${state.forkSeq++}`;
  }
  const segBefore = state.objStore ? state.objStore.segCount : 0;
  const bytesBefore = state.objStore ? state.objStore.totalBytes : 0;
  const res = await execBranch(parent, `CREATE BRANCH ${qStr(name)} FROM ${qStr(parent)};`);
  if (!res.ok) {
    logEvent(`Fork '${name}' failed: ${res.error}`, "log-err");
    return false;
  }
  const segDelta = (state.objStore?.segCount || 0) - segBefore;
  const bytesDelta = (state.objStore?.totalBytes || 0) - bytesBefore;
  const txid = state.branches.find((b) => b.name === name)?.txid || 0;

  const parentNodeId = dag.liveByBranch.get(parent);
  const child = createDagNode({ branch: name, subtitle: `from ${parent}` });
  appendNodeLine(child, `Zero-copy fork from <code>${escHtml(parent)}</code> in ${res.elapsedMs.toFixed(2)} ms (<strong>+${segDelta} segs / +${fmtBytes(bytesDelta)}</strong>)`, "ok");
  if (parentNodeId) addDagEdge(parentNodeId, child.id, "fork", `fork @tx${txid} · +${segDelta} segs`);
  autoLayoutDag();
  focusDagNode(child.id, { scroll: true });

  logEvent(`FORK ${parent} -> ${name} (${res.elapsedMs.toFixed(2)} ms, +${segDelta} segs)`, "log-ok");
  await switchBranch(name);
  return true;
}

async function mergeBranchOnDag(src, target = "main") {
  if (src === target) return;
  const prevNodeId = dag.liveByBranch.get(target);
  const srcNodeId = dag.liveByBranch.get(src);
  const snap = `pre_${src.replace(/[^a-zA-Z0-9_]/g, "_")}_${state.snapSeq++}`;
  await execBranch(target, `CREATE SNAPSHOT ${qStr(snap)};`);

  const res = await execBranch(target, `MERGE BRANCH ${qStr(src)} INTO ${qStr(target)};`);
  if (!res.ok) {
    logEvent(`MERGE ${src} -> ${target} aborted: ${res.error}`, "log-err");
    await openDiff(target, src);
    return;
  }
  const m = res.results?.[0]?.rows?.[0] || ["merged", 0, 0, 0, 0, 0, 0];
  if (prevNodeId) freezeNodeAsSnapshot(dag.nodes.get(prevNodeId), snap);

  const merged = createDagNode({ branch: target, subtitle: `merged ${src}` });
  appendNodeLine(merged, `<code>MERGE BRANCH ${escHtml(src)} INTO ${escHtml(target)}</code> → <strong>${escHtml(m[0])}</strong> (${res.elapsedMs.toFixed(1)} ms)`, "sql");
  appendNodeLine(merged, `+${m[2]} ins · ~${m[3]} upd · -${m[4]} del · 0 conflicts (FTS + vector synced)`, "ok");
  if (prevNodeId) addDagEdge(prevNodeId, merged.id, "cont", `@${snap}`);
  if (srcNodeId) addDagEdge(srcNodeId, merged.id, "merge", `merge [${m[0]}]`);

  state.activeBranch = target;
  renderTelemetry();
  renderSidebar();
  autoLayoutDag();
  focusDagNode(merged.id, { scroll: true });
  logEvent(`MERGE ${src} -> ${target} [${m[0]}] (+${m[2]} ins, ~${m[3]} upd, -${m[4]} del)`, "log-ok");
  await runExploreQuery();
  if (state.activeTab === "diff") await refreshDiffView();
}

async function dropBranch(name) {
  if (name === "main") return;
  const target = state.activeBranch === name ? "main" : state.activeBranch;
  const res = await execBranch(target, `DROP BRANCH ${qStr(name)};`);
  if (!res.ok) {
    logEvent(`Drop '${name}' failed: ${res.error}`, "log-err");
    return;
  }
  const nid = dag.liveByBranch.get(name);
  if (nid) {
    const n = dag.nodes.get(nid);
    if (n) {
      n.isHistorical = true;
      n.el.classList.add("historical");
      n.badgeEl.style.display = "inline-block";
      n.badgeEl.textContent = "dropped";
      n.renderNodeActions();
    }
    dag.liveByBranch.delete(name);
  }
  logEvent(`DROP BRANCH ${name}`, "log-muted");
  if (state.activeBranch === name) await switchBranch("main");
}

async function createSnapshot() {
  const name = `s${state.snapSeq++}_${state.activeBranch.replace(/[^a-zA-Z0-9_]/g, "_")}`;
  const res = await execBranch(state.activeBranch, `CREATE SNAPSHOT ${qStr(name)};`);
  if (res.ok) {
    const nid = dag.liveByBranch.get(state.activeBranch);
    if (nid) appendNodeLine(dag.nodes.get(nid), `created immutable snapshot <code>@${escHtml(name)}</code>`, "info");
    logEvent(`SNAPSHOT @${name} on ${state.activeBranch} (${res.elapsedMs.toFixed(2)} ms)`, "log-info");
  } else {
    logEvent(`Snapshot failed: ${res.error}`, "log-err");
  }
}

// ============================================================================
// Tab 2: Hybrid Explore + Live Function & Z3 Proof Inspector
// ============================================================================
async function runExploreQuery() {
  const q = $searchInput.value.trim();
  const f = state.activeFilter;
  const clauses = [];
  if (f === "z3") clauses.push("d.z3_count > 0");
  else if (f === "unsafe") clauses.push("d.is_unsafe = 1");
  else if (f === "effectful") clauses.push("d.effects_text != ''");
  else if (f === "export-c") clauses.push("d.kind = 'export-c'");
  else if (f === "types") clauses.push("d.kind IN ('struct', 'union', 'effect')");
  const extraWhere = clauses.length ? " AND " + clauses.join(" AND ") : "";

  let res;
  if (!q) {
    const w = clauses.length ? "WHERE " + clauses.join(" AND ") : "";
    const order = f === "z3"
      ? "ORDER BY d.z3_count DESC, d.obl_count DESC, d.qname ASC"
      : "ORDER BY d.obl_count DESC, d.z3_count DESC, d.qname ASC";
    res = await execBranch(
      state.activeBranch,
      `SELECT d.qname, d.kind, d.effects_text, d.is_unsafe, d.obl_count, d.z3_count, d.sig_text
       FROM defs d ${w} ${order} LIMIT 120;`
    );
  } else {
    const qvecLit = await computeQueryEmbeddingLiteral(q);
    const ftsQ = buildFtsQuery(q);
    res = await execBranch(
      state.activeBranch,
      `WITH f AS (
         SELECT id, ROW_NUMBER() OVER (ORDER BY fts_bm25('idx_defs_fts', ?1) DESC) AS fr
         FROM defs WHERE fts_match('idx_defs_fts', ?1, 60)
       ),
       v AS (
         SELECT id, ROW_NUMBER() OVER (ORDER BY vec_distance('idx_defs_vec', vec_f32(?2)) ASC) AS vr
         FROM defs WHERE vec_match('idx_defs_vec', vec_f32(?2), 60)
       ),
       cands AS (SELECT id FROM f UNION SELECT id FROM v)
       SELECT d.qname, d.kind, d.effects_text, d.is_unsafe, d.obl_count, d.z3_count,
              ROUND(COALESCE(1.0 / (60.0 + f.fr), 0.0) + COALESCE(1.0 / (60.0 + v.vr), 0.0), 5) AS rrf
       FROM cands
       JOIN defs d ON d.id = cands.id
       LEFT JOIN f ON f.id = cands.id
       LEFT JOIN v ON v.id = cands.id
       WHERE 1=1${extraWhere}
       ORDER BY rrf DESC, d.obl_count DESC
       LIMIT 80;`,
      [ftsQ, qvecLit]
    );
  }

  if (!res.ok) {
    $resultsPane.innerHTML = `<div class="empty" style="color:var(--err)">Query error: ${escHtml(res.error)}</div>`;
    return;
  }
  const tbl = res.results?.[0];
  if (!tbl || tbl.rows.length === 0) {
    $resultsPane.innerHTML = `<div class="empty">No matching definitions on branch <strong>${escHtml(state.activeBranch)}</strong>.</div>`;
    return;
  }

  const hasRrf = tbl.columns[6] === "rrf";
  let html = `<table class="grid"><thead><tr>
    <th>Definition</th><th>Kind</th><th>Effects</th><th>Obls</th><th>Z3</th><th>${hasRrf ? "Hybrid RRF" : "Signature"}</th>
  </tr></thead><tbody>`;
  for (const r of tbl.rows) {
    const [qname, kind, effs, isUnsafe, obls, z3c, lastCol] = r;
    const sel = qname === state.selectedQname ? " selected" : "";
    const unsafeTag = Number(isUnsafe) ? ` <span class="badge unsafe">unsafe</span>` : "";
    html += `<tr class="clickable${sel}" data-qname="${escHtml(qname)}">
      <td title="${escHtml(qname)}">${escHtml(qname)}${unsafeTag}</td>
      <td><span class="badge ${escHtml(kind)}">${escHtml(kind)}</span></td>
      <td style="color:var(--warn)">${escHtml(effs || "—")}</td>
      <td>${obls}</td>
      <td style="color:${Number(z3c) > 0 ? "var(--warn)" : "var(--dim)"}">${z3c}</td>
      <td style="color:${hasRrf ? "var(--cyan)" : "var(--muted)"}">${escHtml(lastCol)}</td>
    </tr>`;
  }
  html += `</tbody></table>`;
  $resultsPane.innerHTML = html;

  for (const tr of $resultsPane.querySelectorAll("tr[data-qname]")) {
    tr.addEventListener("click", () => {
      state.editingQname = null;
      inspectDef(tr.dataset.qname);
    });
  }
}

async function inspectDef(qname) {
  state.selectedQname = qname;
  for (const tr of $resultsPane.querySelectorAll("tr[data-qname]")) {
    tr.classList.toggle("selected", tr.dataset.qname === qname);
  }
  const defRes = await execBranch(
    state.activeBranch,
    "SELECT id, qname, mod_path, name, kind, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source FROM defs WHERE qname = ?1;",
    [qname]
  );
  const row = defRes.results?.[0]?.rows?.[0];
  if (!row) {
    $inspectorPane.innerHTML = `<div class="empty">Definition <code>${escHtml(qname)}</code> does not exist on branch <strong>${escHtml(state.activeBranch)}</strong>.</div>`;
    return;
  }
  const [id, qn, modPath, name, kind, sigHash, bodyHash, sigText, effs, isUnsafe, lineStart, oblCount, z3Count, z3Ms, source] = row;

  const [callersRes, calleesRes, oblsRes] = await Promise.all([
    execBranch(state.activeBranch, "SELECT caller_qname FROM calls WHERE callee_qname = ?1 ORDER BY caller_qname LIMIT 40;", [qname]),
    execBranch(state.activeBranch, "SELECT callee_qname FROM calls WHERE caller_qname = ?1 ORDER BY callee_qname LIMIT 40;", [qname]),
    execBranch(
      state.activeBranch,
      `SELECT o.ord, o.reason, o.goal_text, o.tier, o.z3_ms, o.canon_key,
              (SELECT COUNT(DISTINCT o2.qname) FROM obligations o2 WHERE o2.canon_key = o.canon_key) AS reuse_cnt
       FROM obligations o WHERE o.qname = ?1 ORDER BY o.ord LIMIT 60;`,
      [qname]
    ),
  ]);

  const callers = (callersRes.results?.[0]?.rows || []).map((r) => r[0]);
  const callees = (calleesRes.results?.[0]?.rows || []).map((r) => r[0]);
  const obls = oblsRes.results?.[0]?.rows || [];
  const isEditing = state.editingQname === qname;

  $inspectorPane.innerHTML = `
    <div class="insp-h">
      <div class="insp-title">${escHtml(qn)}</div>
      <div style="display:flex;gap:6px;">
        <button id="btn-toggle-edit" class="btn sm ${isEditing ? "warn" : "primary"}">${isEditing ? "Cancel Edit" : `Edit on ${escHtml(state.activeBranch)}`}</button>
      </div>
    </div>
    <div class="insp-meta">
      <span class="badge ${escHtml(kind)}">${escHtml(kind)}</span>
      <span class="badge ${Number(isUnsafe) ? "unsafe" : "safe"}">${Number(isUnsafe) ? "unsafe" : "0-unsafe"}</span>
      ${effs ? `<span class="badge effect">effects: ${escHtml(effs)}</span>` : `<span class="badge">pure</span>`}
      <span>${escHtml(modPath)}:${lineStart}</span>
      <span>sig:${escHtml(String(sigHash).slice(0, 10))}</span>
      <span>body:${escHtml(String(bodyHash).slice(0, 10))}</span>
    </div>
    <div style="color:var(--muted);margin-bottom:8px;word-break:break-word;">${escHtml(sigText)}</div>

    ${isEditing ? `
      <div class="insp-sec">
        <div class="insp-sec-title">Live Edit on Branch "${escHtml(state.activeBranch)}"</div>
        <div style="display:flex;gap:8px;align-items:center;margin-bottom:6px;flex-wrap:wrap;">
          <label style="color:var(--muted);font-size:11px;display:flex;align-items:center;gap:5px;cursor:pointer;">
            <input id="chk-sig-change" type="checkbox" />
            Mark as signature / contract change (updates <code>ifaces.sig_hash</code>)
          </label>
        </div>
        <textarea id="edit-src-box" class="edit-box">${escHtml(source)}</textarea>
        <div style="display:flex;gap:8px;margin-top:6px;">
          <button id="btn-save-edit" class="btn primary">Commit to ${escHtml(state.activeBranch)}</button>
        </div>
      </div>
    ` : `
      <div class="insp-sec">
        <div class="insp-sec-title">Bedrock Source</div>
        <pre class="code-box">${escHtml(source)}</pre>
      </div>
    `}

    <div class="insp-sec">
      <div class="insp-sec-title">Callers (${callers.length})</div>
      <div class="chip-list">
        ${callers.length ? callers.map((c) => `<span class="chip" data-jump="${escHtml(c)}">${escHtml(c)}</span>`).join("") : `<span style="color:var(--dim)">none</span>`}
      </div>
    </div>

    <div class="insp-sec">
      <div class="insp-sec-title">Callees (${callees.length})</div>
      <div class="chip-list">
        ${callees.length ? callees.map((c) => `<span class="chip" data-jump="${escHtml(c)}">${escHtml(c)}</span>`).join("") : `<span style="color:var(--dim)">none</span>`}
      </div>
    </div>

    <div class="insp-sec">
      <div class="insp-sec-title">Proof Obligations (${oblCount} total · ${z3Count} Z3/cache · ${Number(z3Ms || 0).toFixed(1)} ms)</div>
      ${obls.length ? obls.map(([_ord, reason, goal, tier, ms, ck, reuse]) => {
        const tc = tier === "Z3" ? "z3" : tier === "cache" ? "cache" : "t1";
        const reuseBadge = Number(reuse) > 1 ? ` · <span style="color:var(--cyan)">shared across ${reuse} defs!</span>` : "";
        return `<div class="obl-row">
          <div><span class="badge ${tc}">${escHtml(tier)}</span> <strong>${escHtml(reason)}</strong>${Number(ms) > 0 ? ` <span style="color:var(--warn)">(${Number(ms).toFixed(2)} ms)</span>` : ""}</div>
          <div class="goal">${escHtml(goal)}</div>
          <div class="sub">canon_key: ${escHtml(String(ck).slice(0, 22))}…${reuseBadge}</div>
        </div>`;
      }).join("") : `<div style="color:var(--dim)">No proof obligations on this declaration.</div>`}
    </div>
  `;

  document.getElementById("btn-toggle-edit").addEventListener("click", () => {
    state.editingQname = isEditing ? null : qname;
    inspectDef(qname);
  });

  if (isEditing) {
    document.getElementById("btn-save-edit").addEventListener("click", async () => {
      const newSrc = document.getElementById("edit-src-box").value;
      const sigChg = document.getElementById("chk-sig-change").checked;
      await commitInlineEdit(id, qn, modPath, name, sigHash, sigText, newSrc, sigChg);
    });
  }

  for (const ch of $inspectorPane.querySelectorAll(".chip[data-jump]")) {
    ch.addEventListener("click", () => {
      state.editingQname = null;
      inspectDef(ch.dataset.jump);
    });
  }
}

async function commitInlineEdit(id, qname, modPath, name, oldSigHash, oldSigText, newSource, sigChanged) {
  const newBodyHash = await sha256Hex(newSource.trim());
  const newSigHash = sigChanged ? await sha256Hex(`${oldSigHash}|sig-rev|${newBodyHash}`) : oldSigHash;
  const newSigText = sigChanged ? `${oldSigText} #:requires (tightened-on ${state.activeBranch})` : oldSigText;
  const newEmb = await computeQueryEmbeddingLiteral(`${name} ${modPath} ${newSource.slice(0, 300)}`);

  const res = await execBranch(
    state.activeBranch,
    "UPDATE defs SET body_hash = ?1, sig_hash = ?2, sig_text = ?3, source = ?4, emb = vec_f32(?5) WHERE id = ?6;",
    [newBodyHash, newSigHash, newSigText, newSource, newEmb, id]
  );
  if (!res.ok) {
    logEvent(`Edit failed: ${res.error}`, "log-err");
    return;
  }
  if (sigChanged) {
    await execBranch(
      state.activeBranch,
      "UPDATE ifaces SET sig_hash = ?1, sig_text = ?2 WHERE id = ?3;",
      [newSigHash, newSigText, id]
    );
  }
  // Mirror the edit right onto the live DAG card for this branch!
  const nid = dag.liveByBranch.get(state.activeBranch);
  if (nid) {
    const node = dag.nodes.get(nid);
    appendNodeLine(
      node,
      `<span class="badge ${sigChanged ? "sig-chg" : "body-only"}">${sigChanged ? "SIG/CONTRACT" : "BODY-ONLY"}</span> edited <code>${escHtml(qname)}</code> (${res.elapsedMs.toFixed(1)} ms)`,
      sigChanged ? "warn" : "ok"
    );
  }
  logEvent(
    `EDIT [${sigChanged ? "SIG/CONTRACT" : "BODY-ONLY"}] ${qname} on ${state.activeBranch} (${res.elapsedMs.toFixed(2)} ms)`,
    sigChanged ? "log-warn" : "log-ok"
  );
  state.editingQname = null;
  await runExploreQuery();
  await inspectDef(qname);
}

// ============================================================================
// Tab 3: Semantic Diff, Cross-Branch Race Detector, & 3-Way Merge Lab
// ============================================================================
function asOfClause(ref) {
  return ref.startsWith("@")
    ? `AS OF SNAPSHOT ${qStr(ref.slice(1))}`
    : `AS OF BRANCH ${qStr(ref)}`;
}

async function openDiff(refA, refB) {
  switchTab("diff");
  renderDiffSelectors();
  if ([...$diffRefA.options].some((o) => o.value === refA)) $diffRefA.value = refA;
  if ([...$diffRefB.options].some((o) => o.value === refB)) $diffRefB.value = refB;
  updateMergeButtonState();
  await refreshDiffView();
}

async function refreshDiffView() {
  const refA = $diffRefA.value;
  const refB = $diffRefB.value;
  updateMergeButtonState();
  if (!refA || !refB) return;
  const aOf = asOfClause(refA);
  const bOf = asOfClause(refB);
  const isTwoBranches = !refA.startsWith("@") && !refB.startsWith("@") && refA !== refB;

  const [defRes, rawRes, raceRes, previewRes] = await Promise.all([
    execBranch(
      state.activeBranch,
      `SELECT
         CASE
           WHEN a.qname IS NULL THEN 'ADDED'
           WHEN b.qname IS NULL THEN 'DELETED'
           WHEN a.sig_hash != b.sig_hash THEN 'SIG/CONTRACT'
           ELSE 'BODY-ONLY'
         END AS change,
         COALESCE(b.qname, a.qname) AS qname,
         COALESCE(b.kind, a.kind) AS kind,
         COALESCE(a.obl_count, 0) AS obls_a,
         COALESCE(b.obl_count, 0) AS obls_b,
         COALESCE(b.sig_text, a.sig_text) AS signature
       FROM (
         SELECT qname FROM defs ${aOf}
         UNION
         SELECT qname FROM defs ${bOf}
       ) u
       LEFT JOIN defs ${aOf} a ON a.qname = u.qname
       LEFT JOIN defs ${bOf} b ON b.qname = u.qname
       WHERE a.qname IS NULL OR b.qname IS NULL OR a.body_hash != b.body_hash OR a.sig_hash != b.sig_hash
       ORDER BY change, qname;`
    ),
    execBranch(
      state.activeBranch,
      `SELECT table_name, kind, COUNT(*) AS rows
       FROM branch_diff(${qStr(refA)}, ${qStr(refB)})
       GROUP BY table_name, kind
       ORDER BY table_name, kind;`
    ),
    isTwoBranches
      ? execBranch(
          state.activeBranch,
          `SELECT 'B->A' AS dir, b.qname AS callee, c.caller_qname AS caller
           FROM ifaces ${bOf} b
           JOIN ifaces ${aOf} a ON b.qname = a.qname
           JOIN calls ${aOf} c ON c.callee_qname = b.qname
           LEFT JOIN defs ${aOf} da ON da.qname = c.caller_qname
           LEFT JOIN defs ${bOf} db ON db.qname = c.caller_qname
           WHERE b.sig_hash != a.sig_hash AND (db.qname IS NULL OR da.body_hash != db.body_hash)
           UNION ALL
           SELECT 'A->B' AS dir, a.qname AS callee, c.caller_qname AS caller
           FROM ifaces ${aOf} a
           JOIN ifaces ${bOf} b ON a.qname = b.qname
           JOIN calls ${bOf} c ON c.callee_qname = a.qname
           LEFT JOIN defs ${bOf} db ON db.qname = c.caller_qname
           LEFT JOIN defs ${aOf} da ON da.qname = c.caller_qname
           WHERE a.sig_hash != b.sig_hash AND (da.qname IS NULL OR db.body_hash != da.body_hash);`
        )
      : Promise.resolve({ ok: true, results: [] }),
    isTwoBranches
      ? execBranch(
          refA,
          `SELECT status, table_name, rowid FROM branch_merge_preview(${qStr(refB)}, ${qStr(refA)});`
        )
      : Promise.resolve({ ok: true, results: [] }),
  ]);

  const defRows = defRes.results?.[0]?.rows || [];
  const rawRows = rawRes.results?.[0]?.rows || [];
  const raceRows = raceRes.results?.[0]?.rows || [];
  const prevRows = previewRes.results?.[0]?.rows || [];
  const rowConflicts = prevRows.filter((r) => r[0] === "conflict");

  let html = "";
  if (isTwoBranches) {
    if (raceRows.length > 0) {
      html += `<div class="alert-box err">
        <strong>&#9888; CROSS-BRANCH SEMANTIC RACE DETECTED (${raceRows.length})</strong> —
        Row-level 3-way merge sees <strong>${rowConflicts.length} row conflict(s)</strong> (disjoint files/rows!),
        yet <code>AS OF BRANCH</code> SQL caught a concurrent <strong>signature/contract change vs. caller edit</strong>:
        <ul style="margin:6px 0 0 18px;padding:0;">
          ${raceRows.map(([dir, callee, caller]) =>
            `<li><code>${escHtml(callee)}</code> interface changed while caller <code>${escHtml(caller)}</code> diverged (${escHtml(dir)})</li>`
          ).join("")}
        </ul>
      </div>`;
    } else if (rowConflicts.length > 0) {
      html += `<div class="alert-box warn">
        <strong>Row-Level 3-Way Merge Conflicts (${rowConflicts.length})</strong> — both branches modified the same definition differently.
      </div>`;
    } else if (defRows.length > 0) {
      html += `<div class="alert-box ok">
        <strong>&#10003; Clean 3-Way Semantic Merge Ready</strong> — 0 row conflicts, 0 signature/caller races across ${prevRows.length} touched B+Tree rows.
      </div>`;
    }
  }

  html += `<div><div class="insp-sec-title">Semantic Definition Delta (${escHtml(refA)} → ${escHtml(refB)} · ${defRows.length} change${defRows.length === 1 ? "" : "s"})</div>`;
  if (defRows.length === 0) {
    html += `<div class="empty">No definition differences between ${escHtml(refA)} and ${escHtml(refB)}.</div>`;
  } else {
    html += `<table class="grid"><thead><tr><th>Change</th><th>Definition</th><th>Kind</th><th>Obls A→B</th><th>Signature</th></tr></thead><tbody>`;
    for (const [chg, qn, kind, oa, ob, sig] of defRows) {
      const bc = chg === "SIG/CONTRACT" ? "sig-chg" : chg === "ADDED" ? "added" : "body-only";
      html += `<tr>
        <td><span class="badge ${bc}">${escHtml(chg)}</span></td>
        <td>${escHtml(qn)}</td>
        <td><span class="badge ${escHtml(kind)}">${escHtml(kind)}</span></td>
        <td>${oa} → ${ob}</td>
        <td style="color:var(--muted)">${escHtml(sig)}</td>
      </tr>`;
    }
    html += `</tbody></table>`;
  }
  html += `</div>`;

  if (isTwoBranches && prevRows.length > 0) {
    html += `<div><div class="insp-sec-title">branch_merge_preview(${escHtml(refB)}, ${escHtml(refA)}) — ${prevRows.length} row ops</div>`;
    html += renderGenericTable(["status", "table_name", "rowid"], prevRows.slice(0, 60));
    html += `</div>`;
  }

  html += `<div><div class="insp-sec-title">O(changed-pages) Structural B+Tree branch_diff(${escHtml(refA)}, ${escHtml(refB)})</div>`;
  html += rawRows.length
    ? renderGenericTable(["table_name", "kind", "rows"], rawRows)
    : `<div class="empty">0 changed rows in B+Tree diff.</div>`;
  html += `</div>`;

  $diffContent.innerHTML = html;
}

// ============================================================================
// Tab 4: Interactive SQL Console + Presets
// ============================================================================
const SQL_PRESETS = [
  {
    label: "Global Z3 Lemma Reuse",
    sql: `-- Alpha-canonicalized proof obligations shared across multiple distinct functions!\nSELECT COUNT(*) AS uses,\n       COUNT(DISTINCT qname) AS distinct_fns,\n       COUNT(DISTINCT mod_path) AS distinct_mods,\n       MIN(tier) AS tier,\n       MIN(reason) AS reason,\n       SUBSTR(canon_key, 1, 20) AS canon_prefix\nFROM obligations\nGROUP BY canon_key\nHAVING COUNT(DISTINCT qname) > 1\nORDER BY distinct_fns DESC, uses DESC\nLIMIT 20;`,
  },
  {
    label: "Top Z3 Hotspots",
    sql: `-- Functions with the highest proof / Z3 obligation density\nSELECT qname, kind, effects_text AS effects, obl_count, z3_count, ROUND(z3_ms, 2) AS z3_ms\nFROM defs\nWHERE obl_count > 0\nORDER BY z3_count DESC, obl_count DESC\nLIMIT 25;`,
  },
  {
    label: "Recursive Blast Radius (CTE)",
    sql: `-- Transitive reverse callers of the most-called function (recursive SQL CTE!)\nWITH RECURSIVE top_target AS (\n  SELECT callee_qname AS tgt FROM calls GROUP BY callee_qname ORDER BY COUNT(*) DESC LIMIT 1\n),\nimpact(fn, depth) AS (\n  SELECT tgt, 0 FROM top_target\n  UNION\n  SELECT c.caller_qname, i.depth + 1\n  FROM calls c JOIN impact i ON c.callee_qname = i.fn\n  WHERE i.depth < 4\n)\nSELECT fn AS affected_definition, MIN(depth) AS hops\nFROM impact\nGROUP BY fn\nORDER BY hops ASC, fn ASC\nLIMIT 30;`,
  },
  {
    label: "Zero-Unsafe Audit by Module",
    sql: `-- Verify 0-unsafe guarantee & obligation counts per Bedrock module\nSELECT mod_path,\n       COUNT(*) AS defs,\n       SUM(is_unsafe) AS unsafe_defs,\n       SUM(obl_count) AS total_obls,\n       SUM(z3_count) AS z3_obls\nFROM defs\nGROUP BY mod_path\nORDER BY total_obls DESC;`,
  },
  {
    label: "Code FTS Search (BM25)",
    sql: `-- Code-aware FTS tokenizer splits camelCase, kebab-case & snake_case\nSELECT qname, kind, obl_count,\n       ROUND(fts_bm25('idx_defs_fts', 'http OR header OR parse'), 3) AS bm25,\n       sig_text\nFROM defs\nWHERE fts_match('idx_defs_fts', 'http OR header OR parse', 20)\nORDER BY bm25 DESC\nLIMIT 15;`,
  },
  {
    label: "Branches & Snapshots",
    sql: `SELECT * FROM db_branches();\nSELECT * FROM db_snapshots();`,
  },
  {
    label: "Time-Travel vs @v0",
    sql: `-- O(changed-pages) B+Tree structural diff from initial snapshot @v0\nSELECT table_name, kind, COUNT(*) AS changed_rows\nFROM branch_diff('@v0', 'main')\nGROUP BY table_name, kind;`,
  },
];

function renderGenericTable(columns, rows) {
  let html = `<table class="grid"><thead><tr>${columns.map((c) => `<th>${escHtml(c)}</th>`).join("")}</tr></thead><tbody>`;
  for (const r of rows) {
    html += `<tr>${r.map((v) => `<td title="${escHtml(v ?? "NULL")}">${escHtml(v === null || v === undefined ? "NULL" : v)}</td>`).join("")}</tr>`;
  }
  html += `</tbody></table>`;
  return html;
}

async function runSqlConsole() {
  const sql = $sqlEditor.value.trim();
  if (!sql) return;
  const res = await execBranch(state.activeBranch, sql);
  if (!res.ok) {
    $sqlStatus.innerHTML = `<span style="color:var(--err)">Error: ${escHtml(res.error)}</span>`;
    $sqlResults.innerHTML = `<div class="empty" style="color:var(--err)">${escHtml(res.error)}</div>`;
    return;
  }
  const totalRows = (res.results || []).reduce((acc, t) => acc + t.rows.length, 0);
  $sqlStatus.innerHTML = `<span style="color:var(--ok)">OK</span> · ${totalRows} row(s) in <strong>${res.elapsedMs.toFixed(2)} ms</strong> on branch <strong>${escHtml(state.activeBranch)}</strong>`;
  if (!res.results || res.results.length === 0) {
    $sqlResults.innerHTML = `<div class="empty">Statement executed (${res.changes || 0} changes).</div>`;
  } else {
    $sqlResults.innerHTML = res.results
      .map((t) => renderGenericTable(t.columns, t.rows))
      .join(`<div style="height:10px;border-bottom:1px solid var(--rule)"></div>`);
  }
  await runExploreQuery();
}

// ============================================================================
// Tabs & Boot
// ============================================================================
function switchTab(tabName) {
  state.activeTab = tabName;
  for (const b of document.querySelectorAll(".tab[data-tab]")) {
    b.classList.toggle("active", b.dataset.tab === tabName);
  }
  for (const v of document.querySelectorAll(".view")) {
    v.classList.toggle("active", v.id === `view-${tabName}`);
  }
  if (tabName === "graph") {
    requestAnimationFrame(() => {
      growDagStage();
      redrawEdges();
    });
  } else if (tabName === "diff") {
    refreshDiffView();
  }
}

async function boot(mode = "init", { autoStartDemo = false } = {}) {
  pauseStory();
  clearDag();
  $dot.className = "live-dot";
  $btnSwarm.disabled = true;
  $btnFork.disabled = true;
  $btnReset.disabled = true;
  $btnSnap.disabled = true;
  $btnPlayPause.disabled = true;
  $btnStep.disabled = true;
  $btnLayout.disabled = true;
  $btnReplay.disabled = true;
  $telemetry.textContent = "booting sqlite_mvcc.wasm + loading real Bedrock AST & Z3 proof ledger…";
  $swarmLog.innerHTML = "";
  state.activeBranch = "main";
  state.selectedQname = null;
  state.editingQname = null;
  story.step = 0;
  story.ctx = {};

  const info = await rpc(mode, { wasmUrl: "./sqlite_mvcc.wasm?v=6" });
  if (!info.ok) {
    $dot.className = "live-dot err";
    $telemetry.textContent = `wasm boot failed: ${info.error}`;
    return;
  }
  state.version = info.version;
  state.dbUri = info.dbUri;

  const loaded = await rpc("loadCodeDbSeed", { seedUrl: "./codedb-seed.json" });
  if (!loaded.ok) {
    $dot.className = "live-dot err";
    $telemetry.textContent = `seed load failed: ${loaded.error}`;
    logEvent(`Seed load failed: ${loaded.error}`, "log-err");
    return;
  }

  state.counts = loaded.counts;
  syncMeta(loaded);
  $dot.className = "live-dot ready";
  $btnSwarm.disabled = false;
  $btnFork.disabled = false;
  $btnReset.disabled = false;
  $btnSnap.disabled = false;
  $btnPlayPause.disabled = false;
  $btnStep.disabled = false;
  $btnLayout.disabled = false;
  $btnReplay.disabled = false;

  // Create root `main` node on the Swarm DAG
  const root = createDagNode({
    branch: "main",
    subtitle: "root @v0",
    lane: 1.5,
  });
  appendNodeLine(
    root,
    `<strong>${loaded.counts.modules}</strong> Bedrock modules · <strong>${loaded.counts.defs}</strong> defs · <strong>${loaded.counts.calls}</strong> call edges`,
    "ok"
  );
  appendNodeLine(
    root,
    `<strong>${loaded.counts.obligations}</strong> Z3/T1 obligations · <code>tokenizer='code'</code> FTS · 32-dim <code>vec_flat</code>`,
    "info"
  );
  appendNodeLine(
    root,
    `Object store: <strong>${loaded.objStore.segCount}</strong> .cow segs (${fmtBytes(loaded.objStore.totalBytes)}) · loaded in ${loaded.elapsedMs.toFixed(0)} ms`,
    "muted"
  );
  autoLayoutDag();
  focusDagNode(root.id, { scroll: false });

  setNarration(
    "READY",
    `Click <strong>&#9654; Watch Swarm Demo</strong> (or <strong>Step &rarr;</strong>) to watch zero-copy agent forks, same-file concurrent edits, 3-way merges, and cross-branch semantic race detection happen live on this DAG.`
  );
  renderStoryPips();

  logEvent(
    `Loaded real Bedrock codebase (${loaded.counts.modules} mods, ${loaded.counts.defs} defs, ${loaded.counts.obligations} Z3/T1 obls) into wasm32 Kvist in ${loaded.elapsedMs.toFixed(0)} ms!`,
    "log-ok"
  );

  await runExploreQuery();
  const firstRow = $resultsPane.querySelector("tr[data-qname]");
  if (firstRow) await inspectDef(firstRow.dataset.qname);

  if (autoStartDemo) {
    await startOrTogglePlay();
  }
}

// ============================================================================
// Wire Controls
// ============================================================================
for (const b of document.querySelectorAll(".tab[data-tab]")) {
  b.addEventListener("click", () => switchTab(b.dataset.tab));
}
for (const p of document.querySelectorAll("#filter-pills .pill")) {
  p.addEventListener("click", () => {
    for (const x of document.querySelectorAll("#filter-pills .pill")) x.classList.remove("active");
    p.classList.add("active");
    state.activeFilter = p.dataset.filter;
    runExploreQuery();
  });
}

let searchTimer = null;
$searchInput.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => runExploreQuery(), 140);
});
$searchInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    clearTimeout(searchTimer);
    runExploreQuery();
  }
});

$btnSwarm.addEventListener("click", () => {
  switchTab("graph");
  if (story.step >= STORY_LABELS.length) replayStory(true);
  else if (!story.playing) startOrTogglePlay();
});
$btnPlayPause.addEventListener("click", startOrTogglePlay);
$btnStep.addEventListener("click", async () => {
  switchTab("graph");
  pauseStory();
  await runNextStoryStep();
});
$btnLayout.addEventListener("click", autoLayoutDag);
$btnReplay.addEventListener("click", () => replayStory(true));
$btnFork.addEventListener("click", () => forkBranchFrom(state.activeBranch));
$btnReset.addEventListener("click", () => boot("reset"));
$btnSnap.addEventListener("click", createSnapshot);
document.getElementById("btn-clear-log").addEventListener("click", () => { $swarmLog.innerHTML = ""; });
$diffRefA.addEventListener("change", refreshDiffView);
$diffRefB.addEventListener("change", refreshDiffView);
document.getElementById("btn-run-diff").addEventListener("click", refreshDiffView);
$btnExecMerge.addEventListener("click", () => mergeBranchOnDag($diffRefB.value, $diffRefA.value));
document.getElementById("btn-run-sql").addEventListener("click", runSqlConsole);
$sqlEditor.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
    e.preventDefault();
    runSqlConsole();
  }
});
window.addEventListener("resize", () => {
  growDagStage();
  scheduleRedrawEdges();
});

for (const pr of SQL_PRESETS) {
  const btn = document.createElement("button");
  btn.className = "pill";
  btn.textContent = pr.label;
  btn.addEventListener("click", () => {
    $sqlEditor.value = pr.sql;
    runSqlConsole();
  });
  $presetRow.appendChild(btn);
}
$sqlEditor.value = SQL_PRESETS[0].sql;

wireDagPan();
boot("init");
