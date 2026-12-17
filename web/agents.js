// Vertical Top-to-Bottom Spatial DAG of live wasm32 sqlite-mvcc CLI panes (`/agents`).
// Time flows strictly downward:
//   - Forking spawns a child CLI pane below its parent with a downward `fork @txN` edge.
//   - Merging snapshots the target into a dimmed read-only time-travel pane (`?snapshot=`)
//     and spawns the new live target pane below both incoming branches (zero backward arrows!).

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

// ============================================================================
// Graph State (Node-ID based so a branch can have historical + live nodes)
// ============================================================================
const PANE_W = 450;
const PANE_H = 300;
const COL_GAP = 48;
const ROW_GAP = 76;
const MARGIN_X = 48;
const MARGIN_Y = 36;

const BRANCH_COLORS = ["#46b877", "#58a6ff", "#d4a145", "#c28bff", "#ff8c69", "#56d4c8"];

let wasmVersion = "";
let dbUri = "";
let objStore = null;
let branchesMeta = new Map();     // branchName -> { name, parent, txid, expiresAtMs }
let snapshotsMeta = [];
let nodes = new Map();            // nodeId -> PaneNode
let liveNodeByBranch = new Map(); // branchName -> nodeId (the single LIVE pane for this branch)
let edges = [];                   // { id, from, to, kind: 'fork'|'continue'|'merge', label }
let focusedNodeId = null;
let hoveredNodeId = null;
let topZ = 10;
let nodeSeq = 1;
let edgeSeq = 1;
let forkCounter = 1;
let snapSeqByBranch = new Map();  // branchName -> counter for pre-merge snapshots

const $viewport = document.getElementById("viewport");
const $stage = document.getElementById("stage");
const $edgeLayer = document.getElementById("edge-layer");
const $paneLayer = document.getElementById("pane-layer");
const $statusDot = document.getElementById("status-dot");
const $telemetry = document.getElementById("telemetry");
const $btnSeed = document.getElementById("btn-seed");
const $btnLayout = document.getElementById("btn-layout");
const $btnReset = document.getElementById("btn-reset");

const resizeObserver = new ResizeObserver(() => scheduleRedrawEdges());

function qStr(s) {
  return "'" + String(s ?? "").replace(/'/g, "''") + "'";
}

function fmtBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function colorForBranch(name) {
  if (name === "main") return BRANCH_COLORS[0];
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return BRANCH_COLORS[1 + (h % (BRANCH_COLORS.length - 1))];
}

function getLiveNode(branchName) {
  const nid = liveNodeByBranch.get(branchName);
  return nid ? nodes.get(nid) : null;
}

function nextPreMergeSnapName(branchName) {
  const clean = String(branchName).replace(/[^a-zA-Z0-9_-]/g, "_");
  let n = (snapSeqByBranch.get(clean) || 0) + 1;
  while (snapshotsMeta.some((s) => s.name === `${clean}_s${n}`)) n++;
  snapSeqByBranch.set(clean, n);
  return `${clean}_s${n}`;
}

function updateTelemetry() {
  const nb = branchesMeta.size;
  const ns = snapshotsMeta.length;
  const segs = objStore ? objStore.segCount : 0;
  const bytes = objStore ? fmtBytes(objStore.totalBytes) : "0 B";
  $telemetry.innerHTML =
    `wasm32 <strong>${wasmVersion}</strong> · ` +
    `<strong>${nb}</strong> branch${nb === 1 ? "" : "es"}` +
    (ns > 0 ? ` · <strong>${ns}</strong> snap${ns === 1 ? "" : "s"}` : "") +
    ` · <strong>${segs}</strong> seg${segs === 1 ? "" : "s"} (${bytes})`;
}

// ============================================================================
// ASCII Box Table Formatter
// ============================================================================
function formatBoxTable(columns, rows, maxCell = 44) {
  const clip = (v) => {
    const s = v === null || v === undefined ? "NULL" : String(v).replace(/\s+/g, " ");
    return s.length > maxCell ? s.slice(0, maxCell - 1) + "…" : s;
  };
  const cols = columns.map((c) => clip(c));
  const body = rows.map((r) => r.map(clip));
  const widths = cols.map((c, i) => {
    let w = c.length;
    for (const r of body) if ((r[i] || "").length > w) w = r[i].length;
    return Math.max(w, 1);
  });
  const pad = (s, w) => s + " ".repeat(Math.max(0, w - s.length));
  const top = "┌" + widths.map((w) => "─".repeat(w + 2)).join("┬") + "┐";
  const mid = "├" + widths.map((w) => "─".repeat(w + 2)).join("┼") + "┤";
  const bot = "└" + widths.map((w) => "─".repeat(w + 2)).join("┴") + "┘";
  const hd = "│ " + cols.map((c, i) => pad(c, widths[i])).join(" │ ") + " │";
  const lines = [top, hd, mid];
  for (const r of body) {
    lines.push("│ " + widths.map((w, i) => pad(r[i] || "", w)).join(" │ ") + " │");
  }
  lines.push(bot);
  return lines.join("\n");
}

// ============================================================================
// Terminal Output & Pane Lifecycle
// ============================================================================
function appendLine(pane, text, cls = "sys", { wrap = false } = {}) {
  const pre = document.createElement("pre");
  pre.className = `line ${cls}${wrap ? " wrap" : ""}`;
  pre.textContent = text;
  pane.outEl.appendChild(pre);
  pane.outEl.scrollTop = pane.outEl.scrollHeight;
  return pre;
}

function appendCmd(pane, sql) {
  const pre = document.createElement("pre");
  pre.className = "line cmd wrap";
  const tag = document.createElement("span");
  tag.className = "ptag";
  tag.textContent = `${pane.promptPrefix}> `;
  pre.appendChild(tag);
  pre.appendChild(document.createTextNode(sql));
  pane.outEl.appendChild(pre);
  pane.outEl.scrollTop = pane.outEl.scrollHeight;
}

function flashPane(pane, kind = "ok") {
  if (!pane) return;
  const cls = kind === "err" ? "flash-err" : "flash-ok";
  pane.el.classList.remove("flash-ok", "flash-err");
  void pane.el.offsetWidth;
  pane.el.classList.add(cls);
  setTimeout(() => pane.el.classList.remove(cls), 900);
}

function focusNode(nodeId) {
  for (const [id, p] of nodes.entries()) {
    p.el.classList.toggle("focused", id === nodeId);
  }
  const pane = nodes.get(nodeId);
  if (pane) {
    focusedNodeId = nodeId;
    pane.el.style.zIndex = String(++topZ);
    pane.inputEl.focus();
  }
}

function resolveMergeTarget(srcBranch) {
  const meta = branchesMeta.get(srcBranch);
  if (meta && meta.parent && liveNodeByBranch.has(meta.parent) && meta.parent !== srcBranch) {
    return meta.parent;
  }
  return "main";
}

function createPaneNode({
  branch,
  snapshot = null,
  isPendingMerge = false,
  pendingSrc = null,
  parentNodeIds = [],
  subtitle = "",
  x = null,
  y = null,
  intro = null,
} = {}) {
  const id = `n${nodeSeq++}`;
  const isMain = branch === "main";
  const isHist = Boolean(snapshot);

  const el = document.createElement("section");
  el.className = `pane${isHist ? " historical" : ""}${isPendingMerge ? " pending-merge" : ""}`;
  el.dataset.nodeId = id;
  el.style.zIndex = String(++topZ);

  // Header
  const hd = document.createElement("div");
  hd.className = "pane-hd";

  const title = document.createElement("div");
  title.className = "pane-title";
  const dot = document.createElement("span");
  dot.className = "branch-dot";
  dot.style.background = colorForBranch(branch);
  const nameEl = document.createElement("span");
  nameEl.className = "branch-name";
  nameEl.textContent = branch;
  const subEl = document.createElement("span");
  subEl.className = "branch-tx";
  subEl.textContent = subtitle || (isMain ? "root" : "");
  const badgeEl = document.createElement("span");
  badgeEl.className = `ro-badge${isPendingMerge ? " conflict" : ""}`;
  badgeEl.style.display = (isHist || isPendingMerge) ? "inline-block" : "none";
  badgeEl.textContent = isPendingMerge ? "conflict" : (isHist ? `@${snapshot} ro` : "");
  title.append(dot, nameEl, subEl, badgeEl);

  const actions = document.createElement("div");
  actions.className = "pane-actions";

  // Output & Prompt
  const outEl = document.createElement("div");
  outEl.className = "pane-out";

  const inRow = document.createElement("div");
  inRow.className = "pane-in";
  const promptLbl = document.createElement("span");
  promptLbl.className = "prompt-lbl";
  const promptPrefix = isHist ? `${branch}@${snapshot}` : branch;
  promptLbl.textContent = `${promptPrefix}>`;
  const inputEl = document.createElement("input");
  inputEl.type = "text";
  inputEl.autocomplete = "off";
  inputEl.spellcheck = false;
  inputEl.disabled = isPendingMerge;
  inputEl.placeholder = isPendingMerge
    ? "resolve conflict above before running SQL..."
    : (isHist
        ? `read-only time-travel SELECT @${snapshot}`
        : (isMain ? "SQL or .help (Enter to run)" : `SQL on ${branch} (Enter to run)`));
  inRow.append(promptLbl, inputEl);

  hd.append(title, actions);
  el.append(hd, outEl, inRow);

  const pane = {
    id,
    branch,
    snapshot,
    isHistorical: isHist,
    isPendingMerge,
    pendingSrc,
    onAbortPending: null,
    promptPrefix,
    el,
    hd,
    actions,
    subEl,
    badgeEl,
    promptLbl,
    outEl,
    inputEl,
    x: x ?? MARGIN_X,
    y: y ?? MARGIN_Y,
    history: [],
    histIdx: 0,
    mergeBtn: null,
  };

  function renderHeaderActions() {
    actions.innerHTML = "";
    pane.mergeBtn = null;

    if (pane.isPendingMerge) {
      const abortBtn = document.createElement("button");
      abortBtn.type = "button";
      abortBtn.className = "pbtn drop";
      abortBtn.textContent = "abort ×";
      abortBtn.title = "Abort merge and remove pending pane";
      abortBtn.onclick = (e) => {
        e.stopPropagation();
        if (pane.onAbortPending) pane.onAbortPending();
      };
      actions.appendChild(abortBtn);
      return;
    }

    // Both live panes AND historical snapshot panes can fork!
    const forkBtn = document.createElement("button");
    forkBtn.type = "button";
    forkBtn.className = "pbtn fork";
    forkBtn.textContent = "+ fork";
    forkBtn.title = pane.isHistorical
      ? `Fork a writable branch from historical snapshot '@${pane.snapshot}'`
      : `Fork a new branch CLI from '${pane.branch}'`;
    forkBtn.onclick = (e) => {
      e.stopPropagation();
      openInlineFork(pane);
    };
    actions.appendChild(forkBtn);

    if (!pane.isHistorical && pane.branch !== "main") {
      const diffBtn = document.createElement("button");
      diffBtn.type = "button";
      diffBtn.className = "pbtn";
      diffBtn.textContent = "diff";
      diffBtn.title = "Show branch_diff vs parent";
      diffBtn.onclick = (e) => {
        e.stopPropagation();
        runDiffInPane(pane);
      };
      actions.appendChild(diffBtn);

      const tgt = resolveMergeTarget(pane.branch);
      const mergeBtn = document.createElement("button");
      mergeBtn.type = "button";
      mergeBtn.className = "pbtn merge";
      mergeBtn.textContent = `merge → ${tgt}`;
      mergeBtn.title = `3-way MERGE BRANCH '${pane.branch}' INTO '${tgt}'`;
      mergeBtn.onclick = (e) => {
        e.stopPropagation();
        initiateMerge(pane.branch, resolveMergeTarget(pane.branch));
      };
      pane.mergeBtn = mergeBtn;
      actions.appendChild(mergeBtn);

      const dropBtn = document.createElement("button");
      dropBtn.type = "button";
      dropBtn.className = "pbtn drop";
      dropBtn.textContent = "×";
      dropBtn.title = `DROP BRANCH '${pane.branch}' + sweep`;
      dropBtn.onclick = (e) => {
        e.stopPropagation();
        dropBranchPane(pane.branch);
      };
      actions.appendChild(dropBtn);
    }
  }
  pane.renderHeaderActions = renderHeaderActions;
  renderHeaderActions();

  // Drag pane by title bar
  hd.addEventListener("mousedown", (e) => {
    if (e.target.closest("button, input")) return;
    focusNode(id);
    const startX = e.clientX;
    const startY = e.clientY;
    const origX = pane.x;
    const origY = pane.y;
    const onMove = (me) => {
      pane.x = Math.max(12, origX + (me.clientX - startX));
      pane.y = Math.max(12, origY + (me.clientY - startY));
      pane.el.style.left = `${pane.x}px`;
      pane.el.style.top = `${pane.y}px`;
      growStageToFit();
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
    el.style.zIndex = String(++topZ);
    for (const [nid, p] of nodes.entries()) p.el.classList.toggle("focused", nid === id);
    focusedNodeId = id;
  });
  outEl.addEventListener("click", () => {
    if (!window.getSelection()?.toString()) inputEl.focus();
  });
  el.addEventListener("mouseenter", () => {
    hoveredNodeId = id;
    scheduleRedrawEdges();
  });
  el.addEventListener("mouseleave", () => {
    if (hoveredNodeId === id) {
      hoveredNodeId = null;
      scheduleRedrawEdges();
    }
  });

  inputEl.addEventListener("keydown", async (e) => {
    if (e.key === "Enter") {
      const cmd = inputEl.value.trim();
      if (!cmd) return;
      inputEl.value = "";
      pane.history.push(cmd);
      pane.histIdx = pane.history.length;
      await executeInPane(pane, cmd);
    } else if (e.key === "ArrowUp") {
      if (pane.histIdx > 0) {
        e.preventDefault();
        pane.histIdx--;
        inputEl.value = pane.history[pane.histIdx];
      }
    } else if (e.key === "ArrowDown") {
      if (pane.histIdx < pane.history.length) {
        e.preventDefault();
        pane.histIdx++;
        inputEl.value = pane.history[pane.histIdx] || "";
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
      e.preventDefault();
      pane.outEl.innerHTML = "";
    }
  });

  nodes.set(id, pane);
  if (!isHist && !isPendingMerge) liveNodeByBranch.set(branch, id);
  $paneLayer.appendChild(el);
  resizeObserver.observe(el);

  if (x === null || y === null) {
    placeNewNode(pane, parentNodeIds);
  } else {
    pane.el.style.left = `${pane.x}px`;
    pane.el.style.top = `${pane.y}px`;
  }

  if (intro) {
    appendLine(pane, intro, "sys", { wrap: true });
  }

  growStageToFit();
  scheduleRedrawEdges();
  return pane;
}

function freezePaneAsSnapshot(pane, snapName) {
  pane.snapshot = snapName;
  pane.isHistorical = true;
  pane.promptPrefix = `${pane.branch}@${snapName}`;
  pane.el.classList.add("historical");
  pane.badgeEl.style.display = "inline-block";
  pane.badgeEl.textContent = `@${snapName} ro`;
  pane.promptLbl.textContent = `${pane.promptPrefix}>`;
  pane.inputEl.placeholder = `read-only time-travel SELECT @${snapName}`;
  pane.renderHeaderActions();
  appendLine(pane, `— frozen as read-only snapshot @${snapName} (SELECT time-travels here; +fork branches from here)`, "meta", { wrap: true });
}

function openInlineFork(parentPane) {
  const defaultName = suggestBranchName();
  parentPane.actions.innerHTML = "";
  const wrap = document.createElement("div");
  wrap.className = "fork-inline";
  const inp = document.createElement("input");
  inp.type = "text";
  inp.value = defaultName;
  inp.placeholder = "branch name";
  const okBtn = document.createElement("button");
  okBtn.type = "button";
  okBtn.className = "pbtn fork";
  okBtn.textContent = "fork";
  const escBtn = document.createElement("button");
  escBtn.type = "button";
  escBtn.className = "pbtn";
  escBtn.textContent = "×";

  const cancel = () => {
    parentPane.renderHeaderActions();
    parentPane.inputEl.focus();
  };
  const submit = async () => {
    const raw = inp.value.trim().replace(/\s+/g, "-");
    parentPane.renderHeaderActions();
    if (!raw) return;
    await forkFromPane(parentPane, raw);
  };

  okBtn.onclick = (e) => { e.stopPropagation(); submit(); };
  escBtn.onclick = (e) => { e.stopPropagation(); cancel(); };
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); submit(); }
    else if (e.key === "Escape") { e.preventDefault(); cancel(); }
  });
  wrap.append(inp, okBtn, escBtn);
  parentPane.actions.appendChild(wrap);
  inp.focus();
  inp.select();
}

function suggestBranchName() {
  while (branchesMeta.has(`b${forkCounter}`) || liveNodeByBranch.has(`b${forkCounter}`)) {
    forkCounter++;
  }
  return `b${forkCounter++}`;
}

function addEdge(fromId, toId, kind, label) {
  if (!fromId || !toId || fromId === toId) return;
  const dup = edges.find((e) => e.from === fromId && e.to === toId && e.kind === kind);
  if (dup) {
    dup.label = label;
  } else {
    edges.push({ id: `e${edgeSeq++}`, from: fromId, to: toId, kind, label });
  }
  scheduleRedrawEdges();
}

// ============================================================================
// Vertical Top-to-Bottom DAG Layout & SVG Edge Routing
// ============================================================================
function placeNewNode(pane, parentNodeIds) {
  const parentObjs = (parentNodeIds || []).map((pid) => nodes.get(pid)).filter(Boolean);
  if (parentObjs.length === 0) {
    const vw = $viewport.clientWidth || 1200;
    pane.x = Math.max(MARGIN_X, Math.round((vw - PANE_W) / 2));
    pane.y = MARGIN_Y;
  } else {
    // Always place strictly BELOW the lowest parent so time flows downward!
    let maxBottom = 0;
    let sumCx = 0;
    for (const p of parentObjs) {
      const b = p.y + (p.el.offsetHeight || PANE_H);
      if (b > maxBottom) maxBottom = b;
      sumCx += p.x + (p.el.offsetWidth || PANE_W) / 2;
    }
    const y = maxBottom + ROW_GAP;
    let x = Math.max(MARGIN_X, Math.round(sumCx / parentObjs.length - PANE_W / 2));

    // Avoid overlapping sibling panes on the same row: alternate right/left offsets
    const overlapsAt = (candX) => {
      for (const other of nodes.values()) {
        if (other === pane) continue;
        const ow = other.el.offsetWidth || PANE_W;
        const oh = other.el.offsetHeight || PANE_H;
        const yHit = y < other.y + oh + 16 && y + PANE_H + 16 > other.y;
        const xHit = candX < other.x + ow + COL_GAP && candX + PANE_W + COL_GAP > other.x;
        if (yHit && xHit) return true;
      }
      return false;
    };

    if (overlapsAt(x)) {
      // Shift cleanly to the right of overlapping row peers
      let step = 1;
      while (step <= 20) {
        const rightX = x + step * (PANE_W + COL_GAP);
        if (!overlapsAt(rightX)) { x = rightX; break; }
        const leftX = x - step * (PANE_W + COL_GAP);
        if (leftX >= MARGIN_X && !overlapsAt(leftX)) { x = leftX; break; }
        step++;
      }
    }
    pane.x = x;
    pane.y = y;
  }
  pane.el.style.left = `${pane.x}px`;
  pane.el.style.top = `${pane.y}px`;
}

function autoLayout() {
  // Topological longest-path depth (top -> bottom)
  const inMap = new Map();
  for (const id of nodes.keys()) inMap.set(id, []);
  for (const e of edges) {
    if (nodes.has(e.from) && nodes.has(e.to)) inMap.get(e.to).push(e.from);
  }

  const depth = new Map();
  const visiting = new Set();
  function getDepth(id) {
    if (depth.has(id)) return depth.get(id);
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const pars = inMap.get(id) || [];
    let d = 0;
    for (const pid of pars) d = Math.max(d, getDepth(pid) + 1);
    visiting.delete(id);
    depth.set(id, d);
    return d;
  }
  for (const id of nodes.keys()) getDepth(id);

  // Group into horizontal layers by depth
  const layers = new Map();
  let maxDepth = 0;
  for (const [id, d] of depth.entries()) {
    if (d > maxDepth) maxDepth = d;
    if (!layers.has(d)) layers.set(d, []);
    layers.get(d).push(id);
  }

  // Compute row widths to center the whole DAG cleanly in viewport
  let maxLayerW = 0;
  for (const ids of layers.values()) {
    const w = ids.reduce((acc, id) => acc + (nodes.get(id).el.offsetWidth || PANE_W), 0)
      + Math.max(0, ids.length - 1) * COL_GAP;
    if (w > maxLayerW) maxLayerW = w;
  }
  const canvasW = Math.max($viewport.clientWidth || 1200, maxLayerW + MARGIN_X * 2);

  let curY = MARGIN_Y;
  for (let d = 0; d <= maxDepth; d++) {
    const ids = layers.get(d) || [];
    if (ids.length === 0) continue;

    // Order nodes in this layer by average parent X (barycenter) to minimize edge crossings
    if (d > 0) {
      const bary = (id) => {
        const pars = inMap.get(id) || [];
        if (pars.length === 0) return 0;
        let sum = 0;
        for (const pid of pars) {
          const p = nodes.get(pid);
          sum += p.x + (p.el.offsetWidth || PANE_W) / 2;
        }
        return sum / pars.length;
      };
      ids.sort((a, b) => bary(a) - bary(b));
    }

    const rowW = ids.reduce((acc, id) => acc + (nodes.get(id).el.offsetWidth || PANE_W), 0)
      + Math.max(0, ids.length - 1) * COL_GAP;
    let curX = Math.max(MARGIN_X, Math.round((canvasW - rowW) / 2));
    let rowMaxH = PANE_H;

    for (const id of ids) {
      const p = nodes.get(id);
      const pw = p.el.offsetWidth || PANE_W;
      const ph = p.el.offsetHeight || PANE_H;
      p.x = curX;
      p.y = curY;
      p.el.style.left = `${p.x}px`;
      p.el.style.top = `${p.y}px`;
      curX += pw + COL_GAP;
      if (ph > rowMaxH) rowMaxH = ph;
    }
    curY += rowMaxH + ROW_GAP;
  }

  growStageToFit();
  scheduleRedrawEdges();
}

function growStageToFit() {
  let maxX = $viewport.clientWidth;
  let maxY = $viewport.clientHeight;
  for (const p of nodes.values()) {
    const r = p.x + (p.el.offsetWidth || PANE_W) + 120;
    const b = p.y + (p.el.offsetHeight || PANE_H) + 160;
    if (r > maxX) maxX = r;
    if (b > maxY) maxY = b;
  }
  $stage.style.width = `${maxX}px`;
  $stage.style.height = `${maxY}px`;
}

let edgeRaf = 0;
function scheduleRedrawEdges() {
  if (edgeRaf) return;
  edgeRaf = requestAnimationFrame(() => {
    edgeRaf = 0;
    redrawEdges();
  });
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}

function drawPill(x, y, text, pillKind) {
  if (!text) return null;
  const w = Math.max(34, text.length * 6.3 + 12);
  const h = 17;
  const suffix = pillKind === "merge" ? " merge" : pillKind === "conflict" ? " conflict" : "";
  const g = svgEl("g");
  g.appendChild(svgEl("rect", {
    x: x - w / 2,
    y: y - h / 2,
    width: w,
    height: h,
    rx: 3,
    class: `edge-pill-bg${suffix}`,
  }));
  const t = svgEl("text", {
    x,
    y,
    class: `edge-pill-txt${suffix}`,
  });
  t.textContent = text;
  g.appendChild(t);
  return g;
}

function redrawEdges() {
  $edgeLayer.innerHTML = "";
  const liveEdges = edges.filter((e) => nodes.has(e.from) && nodes.has(e.to));

  // Group outgoing & incoming edges per node, sorted by opposite-end X so anchor ports never cross!
  const outByNode = new Map();
  const inByNode = new Map();
  for (const e of liveEdges) {
    if (!outByNode.has(e.from)) outByNode.set(e.from, []);
    outByNode.get(e.from).push(e);
    if (!inByNode.has(e.to)) inByNode.set(e.to, []);
    inByNode.get(e.to).push(e);
  }
  const centerX = (nid) => {
    const p = nodes.get(nid);
    return p.x + (p.el.offsetWidth || PANE_W) / 2;
  };
  for (const arr of outByNode.values()) arr.sort((a, b) => centerX(a.to) - centerX(b.to));
  for (const arr of inByNode.values()) arr.sort((a, b) => centerX(a.from) - centerX(b.from));

  const portFrac = (idx, total) => (total <= 1 ? 0.5 : 0.30 + (0.40 * idx) / (total - 1));

  for (const e of liveEdges) {
    const a = nodes.get(e.from);
    const b = nodes.get(e.to);
    const aw = a.el.offsetWidth || PANE_W;
    const ah = a.el.offsetHeight || PANE_H;
    const bw = b.el.offsetWidth || PANE_W;

    const outs = outByNode.get(e.from);
    const ins = inByNode.get(e.to);
    const x1 = a.x + aw * portFrac(outs.indexOf(e), outs.length);
    const y1 = a.y + ah;
    const x2 = b.x + bw * portFrac(ins.indexOf(e), ins.length);
    const y2 = b.y - 2;

    const dy = Math.max(42, Math.abs(y2 - y1) * 0.46);
    const d = `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}`;

    const hi = hoveredNodeId && (hoveredNodeId === e.from || hoveredNodeId === e.to);
    const isMerge = e.kind === "merge";
    const isConflict = e.kind === "conflict";
    const cls = isMerge ? "edge-merge" : isConflict ? "edge-conflict" : e.kind === "continue" ? "edge-cont" : "edge-fork";
    const marker = isMerge
      ? "url(#arrow-merge)"
      : isConflict
        ? "url(#arrow-conflict)"
        : (hi ? "url(#arrow-fork-hi)" : "url(#arrow-fork)");

    $edgeLayer.appendChild(svgEl("path", {
      d,
      class: `${cls}${hi ? " hi" : ""}`,
      "marker-end": marker,
    }));

    // Cubic Bézier midpoint at t = 0.5
    const mx = 0.5 * (x1 + x2);
    const my = 0.5 * (y1 + y2);
    const pill = drawPill(mx, my, e.label, isMerge ? "merge" : isConflict ? "conflict" : "fork");
    if (pill) $edgeLayer.appendChild(pill);
  }
}

// ============================================================================
// Sync Graph from Worker Metadata (handles both UI buttons & typed SQL!)
// ============================================================================
function syncFromMeta(res, { triggerNodeId = null } = {}) {
  if (res.objStore) objStore = res.objStore;
  if (Array.isArray(res.snapshots)) snapshotsMeta = res.snapshots;
  if (!Array.isArray(res.branches)) {
    updateTelemetry();
    return;
  }

  const prevLive = new Set(liveNodeByBranch.keys());
  const nextMap = new Map();
  for (const b of res.branches) nextMap.set(b.name, b);
  branchesMeta = nextMap;

  // 1. Spawn panes for any newly created branch (from [+ fork] OR typed CREATE BRANCH!)
  for (const b of res.branches) {
    if (!liveNodeByBranch.has(b.name)) {
      let parentNodeId = triggerNodeId;
      if (!parentNodeId && b.parent && liveNodeByBranch.has(b.parent)) {
        parentNodeId = liveNodeByBranch.get(b.parent);
      }
      if (!parentNodeId) parentNodeId = liveNodeByBranch.get("main") || null;

      const parentNode = parentNodeId ? nodes.get(parentNodeId) : null;
      const fromLabel = parentNode && parentNode.isHistorical
        ? `${parentNode.branch}@${parentNode.snapshot}`
        : (b.parent || (parentNode ? parentNode.branch : "main"));
      // Use b.txid (the child branch's actual fork_txid!), NOT parentMeta.txid!
      const forkTx = b.txid || 0;
      const forkLabel = forkTx > 0 ? `fork @tx${forkTx}` : "fork";

      const child = createPaneNode({
        branch: b.name,
        parentNodeIds: parentNodeId ? [parentNodeId] : [],
        subtitle: forkLabel,
        intro: `forked from ${fromLabel}${forkTx > 0 ? ` @tx ${forkTx}` : ""} (0 data segments copied)`,
      });
      if (parentNodeId) {
        addEdge(parentNodeId, child.id, "fork", forkLabel);
      }
    }
    // Existing panes keep their original fork label: MERGE BRANCH advances
    // fork_txid (the merge base), which no longer names the fork point.
  }

  // 2. Remove LIVE pane for dropped branches (keeps historical snapshot nodes untouched!)
  for (const oldBranch of prevLive) {
    if (!nextMap.has(oldBranch) && oldBranch !== "main") {
      const nid = liveNodeByBranch.get(oldBranch);
      liveNodeByBranch.delete(oldBranch);
      const pane = nid ? nodes.get(nid) : null;
      if (pane && !pane.isHistorical) {
        resizeObserver.unobserve(pane.el);
        pane.el.remove();
        nodes.delete(nid);
        edges = edges.filter((e) => e.from !== nid && e.to !== nid);
      }
    }
  }

  // Refresh merge target labels on all live non-main panes
  for (const nid of liveNodeByBranch.values()) {
    const p = nodes.get(nid);
    if (p && p.mergeBtn) {
      const tgt = resolveMergeTarget(p.branch);
      p.mergeBtn.textContent = `merge → ${tgt}`;
      p.mergeBtn.title = `3-way MERGE BRANCH '${p.branch}' INTO '${tgt}'`;
    }
  }

  updateTelemetry();
  growStageToFit();
  scheduleRedrawEdges();
}

// ============================================================================
// Actions: Execute SQL, Fork (from branch OR historical snapshot), Diff, Merge, Drop
// ============================================================================
async function executeInPane(pane, rawCmd) {
  const cmd = rawCmd.trim();
  if (!cmd) return;

  if (cmd === ".clear") {
    pane.outEl.innerHTML = "";
    return;
  }
  if (cmd === ".help") {
    appendCmd(pane, cmd);
    appendLine(
      pane,
      pane.isHistorical
        ? [
            `Read-only historical snapshot @${pane.snapshot}:`,
            "  SELECT * FROM <tbl>;         -- time-travel query at this point in history",
            "  click [+ fork] above         -- branch a writable CLI from this snapshot",
            "Shortcuts: .tables  .schema  .branches  .snapshots  .clear",
          ].join("\n")
        : [
            `SQL runs directly on branch '${pane.branch}':`,
            "  CREATE BRANCH exp;           -- spawns a child CLI pane below",
            "  MERGE BRANCH exp;            -- 3-way merge -> spawns new live pane below",
            "  SELECT * FROM branch_diff('main', '" + pane.branch + "');",
            "  SELECT * FROM t AS OF SNAPSHOT v0;",
            "  DROP BRANCH exp;             -- drop branch & remove pane",
            "Shortcuts: .tables  .schema  .branches  .snapshots  .clear",
          ].join("\n"),
      "sys"
    );
    return;
  }

  let sql = cmd;
  if (cmd === ".tables") sql = "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;";
  else if (cmd === ".schema") sql = "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL;";
  else if (cmd === ".branches") sql = "SELECT name, parent, fork_txid, is_current FROM db_branches();";
  else if (cmd === ".snapshots") sql = "SELECT name, source_branch, txid FROM db_snapshots();";

  // Historical snapshot pane -> run against cached read-only `?snapshot=` handle!
  if (pane.isHistorical) {
    appendCmd(pane, cmd);
    const res = await rpc("execOnSnapshot", { snapshot: pane.snapshot, sql });
    if (res.objStore) objStore = res.objStore;
    updateTelemetry();
    if (!res.ok) {
      appendLine(pane, `Error: ${res.error}`, "err", { wrap: true });
      flashPane(pane, "err");
      return res;
    }
    for (const rs of res.results || []) {
      if (rs.rows.length === 0) appendLine(pane, `(${rs.columns.join(" | ")}: 0 rows)`, "sys");
      else appendLine(pane, formatBoxTable(rs.columns, rs.rows), "tbl");
    }
    appendLine(pane, `ok @${pane.snapshot} (${res.elapsedMs.toFixed(2)} ms)`, "meta");
    return res;
  }

  // Detect manual `MERGE BRANCH <src>` typed directly in a live pane so it ALSO advances the DAG downward!
  const manualMerge = cmd.match(
    /^\s*MERGE\s+BRANCH\s+(?:'([^']+)'|"([^"]+)"|([a-zA-Z0-9_.-]+))(?:\s+INTO\s+(?:'([^']+)'|"([^"]+)"|([a-zA-Z0-9_.-]+)))?(?:\s+ON\s+CONFLICT\s+(ABORT|OURS|THEIRS))?\s*;?\s*$/i
  );
  if (manualMerge) {
    const src = manualMerge[1] || manualMerge[2] || manualMerge[3];
    const tgt = manualMerge[4] || manualMerge[5] || manualMerge[6] || pane.branch;
    const explicitPol = manualMerge[7] ? manualMerge[7].toUpperCase() : null;
    if (src && tgt === pane.branch && liveNodeByBranch.has(src)) {
      if (!explicitPol) return initiateMerge(src, tgt);
      return executeMergeAndAdvance(src, tgt, explicitPol, { typedCmd: cmd });
    }
  }

  appendCmd(pane, cmd);
  const res = await rpc("execOnBranch", { branch: pane.branch, sql });
  syncFromMeta(res, { triggerNodeId: pane.id });

  if (!res.ok) {
    appendLine(pane, `Error: ${res.error}`, "err", { wrap: true });
    flashPane(pane, "err");
    return res;
  }

  for (const rs of res.results || []) {
    if (rs.rows.length === 0) appendLine(pane, `(${rs.columns.join(" | ")}: 0 rows)`, "sys");
    else appendLine(pane, formatBoxTable(rs.columns, rs.rows), "tbl");
  }
  appendLine(pane, `ok (${res.elapsedMs.toFixed(2)} ms)`, "meta");

  // Scroll newly spawned branch pane into view if user typed CREATE BRANCH
  const createMatch = cmd.match(/^\s*CREATE\s+BRANCH\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:'([^']+)'|"([^"]+)"|([a-zA-Z0-9_.-]+))/i);
  if (createMatch) {
    const nb = createMatch[1] || createMatch[2] || createMatch[3];
    const np = nb ? getLiveNode(nb) : null;
    if (np) np.el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
  }
  return res;
}

async function forkFromPane(parentPane, newName) {
  const segsBefore = objStore ? objStore.segCount : 0;
  let sql;
  let execBranch;
  if (parentPane.isHistorical) {
    sql = `CREATE BRANCH ${qStr(newName)} FROM SNAPSHOT ${qStr(parentPane.snapshot)};`;
    execBranch = "main";
  } else {
    sql = `CREATE BRANCH ${qStr(newName)} FROM ${qStr(parentPane.branch)};`;
    execBranch = parentPane.branch;
  }

  appendCmd(parentPane, sql);
  const res = await rpc("execOnBranch", { branch: execBranch, sql });
  syncFromMeta(res, { triggerNodeId: parentPane.id });
  if (!res.ok) {
    appendLine(parentPane, `Error: ${res.error}`, "err", { wrap: true });
    flashPane(parentPane, "err");
    return;
  }
  const segsAfter = objStore ? objStore.segCount : segsBefore;
  appendLine(
    parentPane,
    `forked '${newName}' (${segsAfter - segsBefore} data segments copied, ${res.elapsedMs.toFixed(2)} ms)`,
    "ok",
    { wrap: true }
  );
  const child = getLiveNode(newName);
  if (child) {
    focusNode(child.id);
    child.el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
  }
}

async function runDiffInPane(pane) {
  const base = resolveMergeTarget(pane.branch);
  const sql = `SELECT kind, table_name, rowid, old_row, new_row FROM branch_diff(${qStr(base)}, ${qStr(pane.branch)});`;
  appendCmd(pane, sql);
  const res = await rpc("execOnBranch", { branch: pane.branch, sql });
  syncFromMeta(res);
  if (!res.ok) {
    appendLine(pane, `Error: ${res.error}`, "err", { wrap: true });
    return;
  }
  const rows = res.results?.[0]?.rows || [];
  if (rows.length === 0) {
    appendLine(pane, `no differences vs '${base}' (${res.elapsedMs.toFixed(2)} ms)`, "sys");
    return;
  }
  for (const [kind, tbl, rid, oldR, newR] of rows) {
    const sym = kind === "insert" ? "+" : kind === "delete" ? "-" : kind === "update" ? "~" : "*";
    const cls = kind === "insert" ? "ok" : kind === "delete" ? "err" : "warn";
    const idTag = rid !== null ? `#${rid}` : "";
    const detail = kind === "insert"
      ? newR
      : kind === "delete"
        ? oldR
        : kind === "update"
          ? `${oldR}  ->  ${newR}`
          : (newR || oldR || "");
    appendLine(pane, `${sym} [${kind}] ${tbl}${idTag}: ${detail}`, cls, { wrap: true });
  }
  appendLine(pane, `${rows.length} change${rows.length === 1 ? "" : "s"} (${res.elapsedMs.toFixed(2)} ms)`, "meta");
}

function removePendingMergePane(pendingPane) {
  if (!pendingPane || !nodes.has(pendingPane.id)) return;
  resizeObserver.unobserve(pendingPane.el);
  pendingPane.el.remove();
  nodes.delete(pendingPane.id);
  edges = edges.filter((e) => e.from !== pendingPane.id && e.to !== pendingPane.id);
  growStageToFit();
  scheduleRedrawEdges();
}

function promotePendingMergePane(pendingPane, srcPane, tgtBranch, srcBranch, edgeLbl) {
  pendingPane.isPendingMerge = false;
  pendingPane.pendingSrc = null;
  pendingPane.onAbortPending = null;
  pendingPane.el.classList.remove("pending-merge");
  pendingPane.badgeEl.classList.remove("conflict");
  pendingPane.badgeEl.style.display = "none";
  pendingPane.badgeEl.textContent = "";
  pendingPane.subEl.textContent = tgtBranch === "main" ? "live" : `merged ← ${srcBranch}`;
  pendingPane.inputEl.disabled = false;
  pendingPane.inputEl.placeholder = tgtBranch === "main"
    ? "SQL or .help (Enter to run)"
    : `SQL on ${tgtBranch} (Enter to run)`;
  liveNodeByBranch.set(tgtBranch, pendingPane.id);
  pendingPane.renderHeaderActions();

  // Upgrade the red conflict edge into a green merged edge!
  if (srcPane) {
    const ce = edges.find((e) => e.from === srcPane.id && e.to === pendingPane.id && e.kind === "conflict");
    if (ce) {
      ce.kind = "merge";
      ce.label = edgeLbl;
    } else {
      addEdge(srcPane.id, pendingPane.id, "merge", edgeLbl);
    }
  }
  scheduleRedrawEdges();
}

async function initiateMerge(srcBranch, tgtBranch) {
  const oldTgtPane = getLiveNode(tgtBranch);
  const srcPane = getLiveNode(srcBranch);
  if (!oldTgtPane) return;

  // Reuse existing pending conflict pane for (srcBranch -> tgtBranch) if already open
  for (const p of nodes.values()) {
    if (p.isPendingMerge && p.branch === tgtBranch && p.pendingSrc === srcBranch) {
      focusNode(p.id);
      p.el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
      return;
    }
  }

  // Preview 3-way merge first
  const prevSql = `SELECT status, table_name, rowid, ours_row, theirs_row FROM branch_merge_preview(${qStr(srcBranch)});`;
  const prev = await rpc("execOnBranch", { branch: tgtBranch, sql: prevSql });
  syncFromMeta(prev);
  if (!prev.ok) {
    focusNode(oldTgtPane.id);
    appendCmd(oldTgtPane, `MERGE BRANCH ${qStr(srcBranch)} INTO ${qStr(tgtBranch)};`);
    appendLine(oldTgtPane, `Error: ${prev.error}`, "err", { wrap: true });
    flashPane(oldTgtPane, "err");
    return;
  }

  const rows = prev.results?.[0]?.rows || [];
  const conflicts = rows.filter((r) => r[0] === "conflict");
  if (conflicts.length === 0) {
    await executeMergeAndAdvance(srcBranch, tgtBranch, "ABORT");
    return;
  }

  // Conflicts detected: spawn the NEW THIRD PANE immediately below both branches and ask to resolve THERE!
  const parentIds = [oldTgtPane.id];
  if (srcPane && srcPane.id !== oldTgtPane.id) parentIds.push(srcPane.id);

  const pendingPane = createPaneNode({
    branch: tgtBranch,
    isPendingMerge: true,
    pendingSrc: srcBranch,
    parentNodeIds: parentIds,
    subtitle: `merging ← ${srcBranch}`,
  });

  addEdge(oldTgtPane.id, pendingPane.id, "continue", tgtBranch);
  if (srcPane) {
    addEdge(srcPane.id, pendingPane.id, "conflict", `conflict (${conflicts.length})`);
  }

  appendCmd(pendingPane, `MERGE BRANCH ${qStr(srcBranch)} INTO ${qStr(tgtBranch)};`);
  appendLine(
    pendingPane,
    `3-way conflict detected (${conflicts.length} conflicting row${conflicts.length === 1 ? "" : "s"}):`,
    "err",
    { wrap: true }
  );
  for (const [, tbl, rid, oursR, theirsR] of conflicts) {
    appendLine(
      pendingPane,
      `  ! ${tbl}#${rid}\n    ours   (${tgtBranch}): ${oursR ?? "NULL"}\n    theirs (${srcBranch}): ${theirsR ?? "NULL"}`,
      "warn",
      { wrap: true }
    );
  }

  const doAbort = async () => {
    const res = await rpc("execOnBranch", {
      branch: tgtBranch,
      sql: `MERGE BRANCH ${qStr(srcBranch)} INTO ${qStr(tgtBranch)};`,
    });
    syncFromMeta(res);
    removePendingMergePane(pendingPane);
    appendLine(
      oldTgtPane,
      `merge '${srcBranch}' aborted (rolled back atomically): ${res.error || "conflict"}`,
      "err",
      { wrap: true }
    );
    focusNode(oldTgtPane.id);
    flashPane(oldTgtPane, "err");
  };
  pendingPane.onAbortPending = doAbort;

  const bar = document.createElement("div");
  bar.className = "conflict-bar";
  const lbl = document.createElement("span");
  lbl.className = "clbl";
  lbl.textContent = "resolve:";
  bar.appendChild(lbl);

  const mkBtn = (text, cls, fn) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = `pbtn ${cls}`;
    b.textContent = text;
    b.onclick = async () => {
      bar.remove();
      await fn();
    };
    return b;
  };
  bar.append(
    mkBtn(`keep ours (${tgtBranch})`, "merge", () =>
      executeMergeAndAdvance(srcBranch, tgtBranch, "OURS", { pendingPane })
    ),
    mkBtn(`take theirs (${srcBranch})`, "fork", () =>
      executeMergeAndAdvance(srcBranch, tgtBranch, "THEIRS", { pendingPane })
    ),
    mkBtn("abort (atomic rollback)", "drop", doAbort),
  );
  pendingPane.outEl.appendChild(bar);
  pendingPane.outEl.scrollTop = pendingPane.outEl.scrollHeight;

  focusNode(pendingPane.id);
  pendingPane.el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
}

// Snapshot pre-merge target -> run MERGE BRANCH -> if merged, freeze old target node as
// read-only `?snapshot=` CLI and either promote `pendingPane` or spawn the new LIVE target pane below!
async function executeMergeAndAdvance(srcBranch, tgtBranch, policy, { typedCmd = null, pendingPane = null } = {}) {
  const oldTgtPane = getLiveNode(tgtBranch);
  const srcPane = getLiveNode(srcBranch);
  if (!oldTgtPane) return;

  const clause = policy === "ABORT" ? "" : ` ON CONFLICT ${policy}`;
  const mergeSql = typedCmd || `MERGE BRANCH ${qStr(srcBranch)} INTO ${qStr(tgtBranch)}${clause};`;

  // 1. Capture an immutable pre-merge snapshot on target first
  const snapName = nextPreMergeSnapName(tgtBranch);
  const snapRes = await rpc("execOnBranch", {
    branch: tgtBranch,
    sql: `CREATE SNAPSHOT ${qStr(snapName)};`,
  });
  const haveSnap = snapRes.ok;

  // 2. Execute the actual 3-way MERGE BRANCH
  const res = await rpc("execOnBranch", { branch: tgtBranch, sql: mergeSql });

  if (!res.ok) {
    if (haveSnap) await rpc("execOnBranch", { branch: tgtBranch, sql: `DROP SNAPSHOT IF EXISTS ${qStr(snapName)};` });
    syncFromMeta(res);
    const errPane = pendingPane || oldTgtPane;
    appendCmd(errPane, mergeSql);
    appendLine(errPane, `Aborted (rolled back atomically): ${res.error}`, "err", { wrap: true });
    flashPane(errPane, "err");
    return res;
  }

  const row = res.results?.[0]?.rows?.[0];
  const status = row ? String(row[0]) : "merged";

  // If already up-to-date, don't clutter the DAG with a no-op node — just report in place!
  if (status === "up_to_date") {
    if (haveSnap) await rpc("execOnBranch", { branch: tgtBranch, sql: `DROP SNAPSHOT IF EXISTS ${qStr(snapName)};` });
    if (pendingPane) removePendingMergePane(pendingPane);
    syncFromMeta(res);
    appendCmd(oldTgtPane, mergeSql);
    for (const rs of res.results || []) appendLine(oldTgtPane, formatBoxTable(rs.columns, rs.rows), "tbl");
    appendLine(oldTgtPane, `already up to date (${res.elapsedMs.toFixed(2)} ms)`, "meta");
    return res;
  }

  // 3. Freeze old target pane in place as a full-size read-only time-travel snapshot CLI!
  if (haveSnap) {
    freezePaneAsSnapshot(oldTgtPane, snapName);
  }

  let edgeLbl = "merged";
  if (status === "fast_forward") edgeLbl = "ff";
  else if (policy !== "ABORT") edgeLbl = `merged (${policy.toLowerCase()})`;

  // 4. Promote the pending conflict pane in-place OR spawn a fresh live target pane below both inputs!
  let newTgtPane = pendingPane;
  if (newTgtPane) {
    promotePendingMergePane(newTgtPane, srcPane, tgtBranch, srcBranch, edgeLbl);
  } else {
    const parentIds = [oldTgtPane.id];
    if (srcPane && srcPane.id !== oldTgtPane.id) parentIds.push(srcPane.id);
    newTgtPane = createPaneNode({
      branch: tgtBranch,
      parentNodeIds: parentIds,
      subtitle: tgtBranch === "main" ? "live" : `merged ← ${srcBranch}`,
    });
    addEdge(oldTgtPane.id, newTgtPane.id, "continue", tgtBranch);
    if (srcPane) addEdge(srcPane.id, newTgtPane.id, "merge", edgeLbl);
  }

  syncFromMeta(res);

  appendCmd(newTgtPane, mergeSql);
  for (const rs of res.results || []) {
    appendLine(newTgtPane, formatBoxTable(rs.columns, rs.rows), "tbl");
  }
  appendLine(newTgtPane, `ok (${res.elapsedMs.toFixed(2)} ms)`, "meta");

  focusNode(newTgtPane.id);
  flashPane(newTgtPane, "ok");
  newTgtPane.el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "nearest" });
  return res;
}

async function dropBranchPane(branchName) {
  const res = await rpc("execOnBranch", {
    branch: "main",
    sql: `DROP BRANCH ${qStr(branchName)}; PRAGMA branch_sweep(0);`,
  });
  syncFromMeta(res);
  const mainPane = getLiveNode("main");
  if (mainPane) {
    if (res.ok) {
      const sw = res.results?.[0]?.rows?.[0];
      const gcNote = sw ? ` · swept ${sw[4]} heads, ${sw[3]} segs` : "";
      appendLine(mainPane, `dropped branch '${branchName}'${gcNote}`, "sys", { wrap: true });
    } else {
      appendLine(mainPane, `Error dropping '${branchName}': ${res.error}`, "err", { wrap: true });
    }
  }
}

async function seedCodeRepo() {
  const mainPane = getLiveNode("main");
  if (!mainPane) return;
  focusNode(mainPane.id);
  const sql = [
    "CREATE TABLE IF NOT EXISTS repo (id INTEGER PRIMARY KEY, path TEXT, code TEXT, emb BLOB);",
    "CREATE INDEX IF NOT EXISTS idx_code ON repo USING fts(path, code) WITH (tokenizer='code');",
    "CREATE INDEX IF NOT EXISTS idx_emb ON repo USING vec_ivf(emb) WITH (dims=4, metric='cosine', lists=2, quant='sq8');",
    "INSERT OR REPLACE INTO repo VALUES",
    "  (1, 'sqlite/engine/vec.brk', 'define-fn parseHTTPRequest_v2 kbtree_scan_range std::vec::Vec', vec_f32('[1,0,0,0]')),",
    "  (2, 'sqlite/fts.rkt', 'fts_code_emit_ident camelCase wandBlockMaxSkip', vec_f32('[0,1,0,0]')),",
    "  (3, 'src/net/http_router.rs', 'async fn dispatchHTTP2Stream() { parse_headers(); }', vec_f32('[0.9,0.1,0,0]')),",
    "  (4, 'src/storage/wal_writer.c', 'int wal_flush_frames(uint64_t lsn) { fsync_page(); }', vec_f32('[0,0,1,0]'));",
    "PRAGMA fts_optimize('idx_code');",
    "PRAGMA vec_compact('idx_emb');",
    "CREATE SNAPSHOT IF NOT EXISTS v0;",
    "SELECT id, path, code FROM repo ORDER BY id;",
  ].join("\n");

  appendCmd(mainPane, "-- seed code repo + tokenizer='code' FTS + IVF-SQ8 + SNAPSHOT v0");
  const res = await rpc("execOnBranch", { branch: "main", sql });
  syncFromMeta(res);
  if (!res.ok) {
    appendLine(mainPane, `Error: ${res.error}`, "err", { wrap: true });
    return;
  }
  const last = res.results?.[res.results.length - 1];
  if (last) appendLine(mainPane, formatBoxTable(last.columns, last.rows, 52), "tbl");
  appendLine(
    mainPane,
    `seeded (${res.elapsedMs.toFixed(2)} ms). try: SELECT id, path FROM repo WHERE fts_match('idx_code', 'http'); or click [+ fork]`,
    "ok",
    { wrap: true }
  );
  flashPane(mainPane, "ok");
}

// ============================================================================
// Canvas Panning & Boot / Reset
// ============================================================================
function wireCanvasPan() {
  $viewport.addEventListener("mousedown", (e) => {
    if (e.target.closest(".pane")) return;
    $viewport.classList.add("panning");
    const sx = e.clientX;
    const sy = e.clientY;
    const sl = $viewport.scrollLeft;
    const st = $viewport.scrollTop;
    const onMove = (me) => {
      $viewport.scrollLeft = sl - (me.clientX - sx);
      $viewport.scrollTop = st - (me.clientY - sy);
    };
    const onUp = () => {
      $viewport.classList.remove("panning");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });
}

async function initOrReset(type) {
  for (const p of nodes.values()) resizeObserver.unobserve(p.el);
  nodes.clear();
  liveNodeByBranch.clear();
  edges = [];
  branchesMeta.clear();
  snapshotsMeta = [];
  snapSeqByBranch.clear();
  forkCounter = 1;
  $paneLayer.innerHTML = "";
  $edgeLayer.innerHTML = "";

  const info = await rpc(type, { wasmUrl: "./sqlite_mvcc.wasm?v=6" });
  if (!info.ok) {
    $statusDot.className = "live-dot err";
    $telemetry.textContent = `wasm boot failed: ${info.error}`;
    return;
  }

  wasmVersion = info.version;
  dbUri = info.dbUri;
  objStore = info.objStore;
  $statusDot.className = "live-dot ready";
  $btnSeed.disabled = false;
  $btnLayout.disabled = false;
  $btnReset.disabled = false;

  for (const b of info.branches || []) branchesMeta.set(b.name, b);
  snapshotsMeta = info.snapshots || [];

  const mainPane = createPaneNode({
    branch: "main",
    subtitle: "root",
    intro:
      `kvist ${wasmVersion} (${dbUri})\n` +
      `type SQL below, or click [+ fork] to branch a new CLI pane.\n` +
      `merges flow downward and preserve pre-merge panes as read-only snapshots.`,
  });
  updateTelemetry();
  focusNode(mainPane.id);
}

$btnSeed.addEventListener("click", seedCodeRepo);
$btnLayout.addEventListener("click", autoLayout);
$btnReset.addEventListener("click", () => initOrReset("reset"));
window.addEventListener("resize", () => {
  growStageToFit();
  scheduleRedrawEdges();
});

wireCanvasPan();
initOrReset("init");
