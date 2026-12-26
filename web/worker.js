// Dedicated Web Worker hosting `sqlite_mvcc.wasm` with persistent browser storage.
//
// Primary storage backend: Origin Private File System (OPFS) via synchronous
// `FileSystemSyncAccessHandle` (1-to-1 match for `sqlite_io_pread/pwrite/sync/size/truncate`).
// Automatic fallback: IndexedDB-backed virtual filesystem when OPFS sync handles
// are unavailable.

const td = new TextDecoder("utf-8");
const te = new TextEncoder();

const OPFS_SUBDIR = "lang-maker-sqlite-mvcc";
const IDB_NAME = "lang-maker-sqlite-mvcc-vfs";
const IDB_STORE = "files";
const COW_META_MAGIC = 0x4c4d434d; // "LMCM"
const COW_FORMAT_VERSION = 6;
const COW_PAGE_SIZE = 4096;
const LEGACY_LEADER_LOCKS = ["lang-maker-sqlite-mvcc-leader-v1"];
const LEADER_LOCK = `lang-maker-sqlite-mvcc-leader-v${COW_FORMAT_VERSION}`;
const RPC_CHANNEL = `lang-maker-sqlite-mvcc-rpc-v${COW_FORMAT_VERSION}`;
const WORKER_PROTOCOL_VERSION = 4;
export const WORKER_COORD_CONFIG = Object.freeze({
  leaderLock: LEADER_LOCK,
  rpcChannel: RPC_CHANNEL,
  protocolVersion: WORKER_PROTOCOL_VERSION,
  cowFormatVersion: COW_FORMAT_VERSION,
});
const TAB_ID = globalThis.crypto?.randomUUID
  ? globalThis.crypto.randomUUID()
  : `tab-${Date.now()}-${Math.random().toString(36).slice(2)}`;

function readBeU32(bytes, off) {
  if (!bytes || bytes.length < off + 4) return null;
  return (
    ((bytes[off] << 24) >>> 0) |
    (bytes[off + 1] << 16) |
    (bytes[off + 2] << 8) |
    bytes[off + 3]
  ) >>> 0;
}

// Inspect pages 0 & 1 of a local CoW database file. Returns `{ incompatible: true, foundVersion, expectedVersion }`
// only when the file carries our `LMCM` meta magic with an unsupported format version (never touches stock
// SQLite 3 files or valid v6 databases where one of the two meta slots is current).
export function inspectLocalCowFormat(page0Head, page1Head, expectedVersion = COW_FORMAT_VERSION) {
  const m0 = readBeU32(page0Head, 0);
  const v0 = readBeU32(page0Head, 4);
  const m1 = readBeU32(page1Head, 0);
  const v1 = readBeU32(page1Head, 4);

  const has0 = m0 === COW_META_MAGIC && v0 !== null;
  const has1 = m1 === COW_META_MAGIC && v1 !== null;
  if (!has0 && !has1) return { incompatible: false };
  if ((has0 && v0 === expectedVersion) || (has1 && v1 === expectedVersion)) {
    return { incompatible: false, foundVersion: expectedVersion, expectedVersion };
  }
  return {
    incompatible: true,
    foundVersion: has0 ? v0 : v1,
    expectedVersion,
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeName(vpath) {
  const clean = String(vpath || "")
    .replace(/^\/+/, "")
    .replace(/\.\./g, "_")
    .replace(/\//g, "_");
  return clean || "demo.db";
}

function isMemoryPath(p) {
  return !p || p === ":memory:";
}

function isObjectPath(p) {
  return typeof p === "string" && /^(?:s3|mem):\/\//i.test(p.trim());
}

// ============================================================================
// Storage Backend 3: Read-Only HTTP / Cloudflare R2 Object Store
// ============================================================================

const R2_CHUNK_PAGES = 16; // 64 KiB aligned Range GETs
const R2_CHUNK_BYTES = R2_CHUNK_PAGES * 4096;
const R2_MAX_CACHED_CHUNKS = 256; // 16 MiB RAM cache
const R2_MAX_GETS_PER_QUERY = 250; // Guardrail against accidental 5 GiB full-table scans
const R2_CLI_MAX_ROWS = 50; // Forced max rows on remote R2 queries in the web CLI
const R2_CLI_MAX_COL_WIDTH = 72; // Box-mode column width cap on remote R2

function parseObjectStoreUrl(uri) {
  const s = String(uri || "").trim();
  const m = s.match(/^s3:\/\/([^/?#]+)(?:\/([^?#]*))?(?:\?(.*))?$/i);
  if (!m) return null;
  const bucket = m[1];
  const prefix = (m[2] || "").replace(/^\/+|\/+$/g, "");
  const params = new URLSearchParams(m[3] || "");
  const endpoint = (params.get("endpoint") || "").replace(/\/+$/, "");
  const pathStyle = params.get("path_style") === "1";
  const writable = params.get("rw") === "1";

  let baseUrl;
  if (endpoint) {
    baseUrl = pathStyle
      ? `${endpoint}/${bucket}${prefix ? "/" + prefix : ""}`
      : `${endpoint}${prefix ? "/" + prefix : ""}`;
  } else {
    // Public R2 or Worker domain directly in host, e.g. s3://pub-xxxx.r2.dev/demo
    baseUrl = `https://${bucket}${prefix ? "/" + prefix : ""}`;
  }
  return { baseUrl, bucket, prefix, writable };
}

function isWritableObjectPath(p) {
  if (!isObjectPath(p)) return false;
  const parsed = parseObjectStoreUrl(p);
  return Boolean(parsed && parsed.writable);
}

// Split SQL into top-level statements by `;` (ignoring `;` inside quotes and comments).
export function splitSqlStatements(sql) {
  const s = String(sql || "");
  const stmts = [];
  let cur = "";
  let inSq = false;
  let inDq = false;
  let inBt = false;
  let inBr = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    const n = s[i + 1];
    if (inLineComment) {
      cur += c;
      if (c === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      cur += c;
      if (c === "*" && n === "/") {
        cur += s[++i];
        inBlockComment = false;
      }
      continue;
    }
    if (inSq) {
      cur += c;
      if (c === "'" && n === "'") cur += s[++i];
      else if (c === "'") inSq = false;
      continue;
    }
    if (inDq) {
      cur += c;
      if (c === '"' && n === '"') cur += s[++i];
      else if (c === '"') inDq = false;
      continue;
    }
    if (inBt) {
      cur += c;
      if (c === "`" && n === "`") cur += s[++i];
      else if (c === "`") inBt = false;
      continue;
    }
    if (inBr) {
      cur += c;
      if (c === "]") inBr = false;
      continue;
    }
    if (c === "-" && n === "-") {
      inLineComment = true;
      cur += c + s[++i];
      continue;
    }
    if (c === "/" && n === "*") {
      inBlockComment = true;
      cur += c + s[++i];
      continue;
    }
    if (c === "'") { inSq = true; cur += c; continue; }
    if (c === '"') { inDq = true; cur += c; continue; }
    if (c === "`") { inBt = true; cur += c; continue; }
    if (c === "[") { inBr = true; cur += c; continue; }
    if (c === ";") {
      if (cur.trim()) stmts.push(cur.trim());
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim()) stmts.push(cur.trim());
  return stmts;
}

// Mirror `sql_buffer_complete()` in sqlite/wasm/wasm_cli.c.
export function isSqlBufferComplete(buf) {
  const s = String(buf || "");
  let inSq = false;
  let inDq = false;
  let inLineComment = false;
  let inBlockComment = false;
  let lastNonWsIsSemi = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    const n = s[i + 1];
    if (inLineComment) {
      if (c === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (c === "*" && n === "/") { inBlockComment = false; i++; }
      continue;
    }
    if (inSq) {
      if (c === "'" && n === "'") { i++; continue; }
      if (c === "'") inSq = false;
      continue;
    }
    if (inDq) {
      if (c === '"' && n === '"') { i++; continue; }
      if (c === '"') inDq = false;
      continue;
    }
    if (c === "-" && n === "-") { inLineComment = true; i++; continue; }
    if (c === "/" && n === "*") { inBlockComment = true; i++; continue; }
    if (c === "'") { inSq = true; lastNonWsIsSemi = false; continue; }
    if (c === '"') { inDq = true; lastNonWsIsSemi = false; continue; }
    if (!/\s/.test(c)) lastNonWsIsSemi = (c === ";");
  }
  return !inSq && !inDq && !inBlockComment && lastNonWsIsSemi;
}

function tokenizeSqlStatement(stmt) {
  const toks = [];
  let depth = 0;
  let i = 0;
  const n = stmt.length;
  while (i < n) {
    const c = stmt[i];
    const nxt = stmt[i + 1];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "-" && nxt === "-") {
      i += 2;
      while (i < n && stmt[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && nxt === "*") {
      i += 2;
      while (i < n && !(stmt[i] === "*" && stmt[i + 1] === "/")) i++;
      if (i < n) i += 2;
      continue;
    }
    const start = i;
    if (c === "'" || c === '"' || c === "`") {
      const q = c;
      i++;
      while (i < n) {
        if (stmt[i] === q && stmt[i + 1] === q) { i += 2; continue; }
        if (stmt[i] === q) { i++; break; }
        i++;
      }
      toks.push({ type: "quoted", text: stmt.slice(start, i), upper: "", start, end: i, depth });
      continue;
    }
    if (c === "[") {
      i++;
      while (i < n && stmt[i] !== "]") i++;
      if (i < n) i++;
      toks.push({ type: "quoted", text: stmt.slice(start, i), upper: "", start, end: i, depth });
      continue;
    }
    if (c === "(") {
      toks.push({ type: "lparen", text: "(", upper: "(", start, end: i + 1, depth });
      depth++;
      i++;
      continue;
    }
    if (c === ")") {
      depth = Math.max(0, depth - 1);
      toks.push({ type: "rparen", text: ")", upper: ")", start, end: i + 1, depth });
      i++;
      continue;
    }
    if (/[0-9]/.test(c)) {
      i++;
      while (i < n && /[0-9._eExXa-fA-F]/.test(stmt[i])) i++;
      const text = stmt.slice(start, i);
      toks.push({ type: "num", text, upper: text.toUpperCase(), start, end: i, depth });
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      i++;
      while (i < n && /[A-Za-z0-9_$]/.test(stmt[i])) i++;
      const text = stmt.slice(start, i);
      toks.push({ type: "word", text, upper: text.toUpperCase(), start, end: i, depth });
      continue;
    }
    toks.push({ type: "op", text: c, upper: c, start, end: i + 1, depth });
    i++;
  }
  return toks;
}

function parseSignedIntTokens(exprToks) {
  if (exprToks.length === 1 && exprToks[0].type === "num" && /^\d+$/.test(exprToks[0].text)) {
    return Number(exprToks[0].text);
  }
  if (
    exprToks.length === 2 &&
    exprToks[0].type === "op" &&
    (exprToks[0].text === "+" || exprToks[0].text === "-") &&
    exprToks[1].type === "num" &&
    /^\d+$/.test(exprToks[1].text)
  ) {
    const v = Number(exprToks[1].text);
    return exprToks[0].text === "-" ? -v : v;
  }
  return null;
}

// Enforce a planner-visible SQL LIMIT on top-level SELECT / WITH...SELECT / VALUES queries
// when running against remote R2. Appends `LIMIT (maxRows + 1)` (paired with `wasm_cli_set_max_rows(maxRows)`)
// so the planner unlocks indexed ORDER BY + LIMIT early-stop scans while letting the CLI detect
// whether additional rows exist beyond `maxRows` without noisy notices on small results.
export function enforceRemoteR2Limit(sql, maxRows = R2_CLI_MAX_ROWS) {
  const raw = String(sql || "");
  if (!raw.trim() || raw.trim().startsWith(".")) {
    return { sql: raw, added: false, clampedFrom: null, maxRows };
  }
  const stmts = splitSqlStatements(raw);
  if (stmts.length === 0) {
    return { sql: raw, added: false, clampedFrom: null, maxRows };
  }
  const sqlCap = maxRows + 1;
  let added = false;
  let clampedFrom = null;
  const outStmts = [];

  for (const stmt of stmts) {
    const toks = tokenizeSqlStatement(stmt);
    const top = toks.filter((t) => t.depth === 0);
    if (top.length === 0) {
      outStmts.push(stmt);
      continue;
    }
    const first = top[0];
    let isReadSelect = false;
    if (first.type === "word" && (first.upper === "SELECT" || first.upper === "VALUES")) {
      isReadSelect = true;
    } else if (first.type === "word" && first.upper === "WITH") {
      for (let k = 1; k < top.length; k++) {
        if (top[k].type !== "word") continue;
        const u = top[k].upper;
        if (u === "SELECT" || u === "VALUES") { isReadSelect = true; break; }
        if (u === "INSERT" || u === "UPDATE" || u === "DELETE" || u === "REPLACE") {
          isReadSelect = false;
          break;
        }
      }
    }
    if (!isReadSelect) {
      outStmts.push(stmt);
      continue;
    }

    // Find the last top-level LIMIT keyword (handles compound UNION/INTERSECT/EXCEPT).
    let limitTopIdx = -1;
    for (let k = 0; k < top.length; k++) {
      if (top[k].type === "word" && top[k].upper === "LIMIT") {
        limitTopIdx = k;
      }
    }

    if (limitTopIdx < 0) {
      // Insert ` LIMIT <maxRows+1>` right after the last non-comment token so trailing
      // line comments (`-- ...`) don't swallow the LIMIT clause.
      const lastTok = toks[toks.length - 1];
      outStmts.push(stmt.slice(0, lastTok.end) + ` LIMIT ${sqlCap}` + stmt.slice(lastTok.end));
      added = true;
      continue;
    }

    // Parse top-level clause after LIMIT: either `LIMIT count [OFFSET off]` or `LIMIT off, count`.
    const limitTok = top[limitTopIdx];
    const limitAllIdx = toks.indexOf(limitTok);
    let commaIdx = -1;
    let offsetIdx = -1;
    for (let k = limitAllIdx + 1; k < toks.length; k++) {
      if (toks[k].depth !== 0) continue;
      if (toks[k].type === "op" && toks[k].text === ",") { commaIdx = k; break; }
      if (toks[k].type === "word" && toks[k].upper === "OFFSET") { offsetIdx = k; break; }
    }

    let countStartIdx;
    let countEndIdx; // exclusive
    if (commaIdx >= 0) {
      countStartIdx = commaIdx + 1;
      countEndIdx = toks.length;
    } else if (offsetIdx >= 0) {
      countStartIdx = limitAllIdx + 1;
      countEndIdx = offsetIdx;
    } else {
      countStartIdx = limitAllIdx + 1;
      countEndIdx = toks.length;
    }

    const countToks = toks.slice(countStartIdx, countEndIdx);
    if (countToks.length === 0) {
      outStmts.push(stmt);
      continue;
    }

    const lit = parseSignedIntTokens(countToks);
    const spanStart = countToks[0].start;
    const spanEnd = countToks[countToks.length - 1].end;
    if (lit !== null) {
      if (lit >= 0 && lit <= maxRows) {
        outStmts.push(stmt);
      } else {
        outStmts.push(stmt.slice(0, spanStart) + String(sqlCap) + stmt.slice(spanEnd));
        clampedFrom = lit;
      }
    } else {
      const exprSrc = stmt.slice(spanStart, spanEnd);
      const clampedExpr = `(CASE WHEN (${exprSrc}) BETWEEN 0 AND ${maxRows} THEN (${exprSrc}) ELSE ${sqlCap} END)`;
      outStmts.push(stmt.slice(0, spanStart) + clampedExpr + stmt.slice(spanEnd));
      clampedFrom = "expr";
    }
  }

  return {
    sql: outStmts.join(";\n") + ";",
    added,
    clampedFrom,
    maxRows,
  };
}

const R2_RW_ALLOWED_READ_RE = /^(?:SELECT|WITH|EXPLAIN|VALUES|BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i;
const R2_RW_ALLOWED_WRITES = [
  // Counter increment (1..100)
  /^UPDATE\s+counters\s+SET\s+value\s*=\s*value\s*\+\s*(?:[1-9]|[1-9]\d|100)(?:\s*,\s*updated_by\s*=\s*'[^']{1,32}')?(?:\s*,\s*updated_at\s*=\s*datetime\('now'\))?\s+WHERE\s+name\s*=\s*'global_clicks'$/i,
  // Account balance transfer step (+/- 1..1000) on Alice/Bob/Charlie/Dave
  /^UPDATE\s+accounts\s+SET\s+balance\s*=\s*balance\s*[+-]\s*(?:[1-9]\d{0,2}|1000)\s+WHERE\s+name\s*=\s*'(?:Alice|Bob|Charlie|Dave)'$/i,
  // Guestbook insert (author <= 32 chars, message <= 200 chars)
  /^INSERT\s+INTO\s+guestbook\s*\(\s*author\s*,\s*message\s*\)\s*VALUES\s*\(\s*'(?:[^']|''){1,32}'\s*,\s*'(?:[^']|''){1,200}'\s*\)$/i,
];

function checkR2RwAllowlist(sql) {
  const trimmed = String(sql || "").trim();
  if (!trimmed || trimmed.startsWith(".")) return null;
  const stmts = splitSqlStatements(trimmed);
  for (const raw of stmts) {
    // Strip leading line comments (-- ...)
    const st = raw.replace(/^(?:--[^\n]*\n\s*)+/, "").trim();
    if (!st) continue;
    if (R2_RW_ALLOWED_READ_RE.test(st)) continue;
    // Allow read-only PRAGMAs (no `=` assignment)
    if (/^PRAGMA\s+[a-z_]+(?:\s*\([^)]*\))?$/i.test(st)) continue;
    const ok = R2_RW_ALLOWED_WRITES.some((re) => re.test(st));
    if (!ok) {
      return (
        "Error: write statement is not allow-listed in the R2 RW sandbox.\n" +
        "Allowed writes:\n" +
        "  • UPDATE counters SET value = value + 1 [, updated_by = '...'] [, updated_at = datetime('now')] WHERE name = 'global_clicks';\n" +
        "  • UPDATE accounts SET balance = balance ± N WHERE name = 'Alice'|'Bob'|'Charlie'|'Dave';\n" +
        "  • INSERT INTO guestbook (author, message) VALUES ('...', '...');\n" +
        "Tip: press Tab in the prompt to autocomplete a stock mutation.\n"
      );
    }
  }
  return null;
}

function hex16(v) {
  return BigInt(v).toString(16).padStart(16, "0");
}

// Bypass browser HTTP disk cache (including RFC 9111 heuristic caching on objects
// previously served without `Cache-Control: no-store`) for mutable `meta/*` reads
// without adding CORS-preflighted request headers.
export function appendCacheBustParam(url, token) {
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}_cb=${encodeURIComponent(String(token))}`;
}

export class HttpObjStore {
  constructor() {
    this.stores = new Map(); // handle -> { baseUrl, writable, chunkCache, httpGets, cacheHits, httpBytes, casPuts, casConflicts, segPuts }
    this.nextHandle = 1;
    this.reqNonce = 0;
    this.queryGets = 0;
    this.queryCacheHits = 0;
    this.queryBytes = 0;
    this.queryCasPuts = 0;
    this.queryCasConflicts = 0;
    this.querySegPuts = 0;
    this.budgetExceeded = false;
  }

  resetQueryBudget() {
    this.queryGets = 0;
    this.queryCacheHits = 0;
    this.queryBytes = 0;
    this.queryCasPuts = 0;
    this.queryCasConflicts = 0;
    this.querySegPuts = 0;
    this.budgetExceeded = false;
  }

  takeQueryStats() {
    return {
      gets: this.queryGets,
      cacheHits: this.queryCacheHits,
      bytes: this.queryBytes,
      casPuts: this.queryCasPuts,
      casConflicts: this.queryCasConflicts,
      segPuts: this.querySegPuts,
      budgetExceeded: this.budgetExceeded,
    };
  }

  open(uri) {
    const parsed = parseObjectStoreUrl(uri);
    if (!parsed) return 0;
    const h = this.nextHandle++;
    this.stores.set(h, {
      baseUrl: parsed.baseUrl,
      writable: parsed.writable,
      headRelKey: "meta/head",
      chunkCache: new Map(),
      httpGets: 0,
      cacheHits: 0,
      httpBytes: 0,
      casPuts: 0,
      casConflicts: 0,
      segPuts: 0,
    });
    return h;
  }

  close(h) {
    this.stores.delete(h);
  }

  getStats() {
    let httpGets = 0;
    let cacheHits = 0;
    let httpBytes = 0;
    let casPuts = 0;
    let casConflicts = 0;
    let segPuts = 0;
    for (const st of this.stores.values()) {
      httpGets += st.httpGets;
      cacheHits += st.cacheHits;
      httpBytes += st.httpBytes;
      casPuts += st.casPuts;
      casConflicts += st.casConflicts;
      segPuts += st.segPuts;
    }
    return { httpGets, cacheHits, httpBytes, casPuts, casConflicts, segPuts };
  }

  _syncRequest(method, url, headers, body = null) {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url, false);
    if (method === "GET") xhr.responseType = "arraybuffer";
    if (headers) {
      for (const [k, v] of Object.entries(headers)) {
        if (v) xhr.setRequestHeader(k, v);
      }
    }
    try {
      xhr.send(body);
    } catch {
      return { status: 0, data: new Uint8Array(0), etag: "" };
    }
    const data =
      method === "GET" && xhr.response
        ? new Uint8Array(xhr.response)
        : new Uint8Array(0);
    const etag = xhr.getResponseHeader("ETag") || "";
    return { status: xhr.status, data, etag };
  }

  _syncGet(url, headers) {
    return this._syncRequest("GET", url, headers, null);
  }

  putSeg(h, segId, bytes) {
    const st = this.stores.get(h);
    if (!st || !st.writable) return -1;
    const segHex = hex16(segId);
    const url = `${st.baseUrl}/seg/${segHex}.cow`;
    const res = this._syncRequest(
      "PUT",
      url,
      { "Content-Type": "application/octet-stream" },
      bytes
    );
    if (res.status < 200 || res.status >= 300) return -1;
    st.segPuts++;
    this.querySegPuts++;
    // Populate local chunk cache with the immutable segment we just wrote.
    const numChunks = Math.ceil(bytes.length / R2_CHUNK_BYTES);
    for (let ci = 0; ci < numChunks; ci++) {
      const start = ci * R2_CHUNK_BYTES;
      const end = Math.min(start + R2_CHUNK_BYTES, bytes.length);
      if (st.chunkCache.size >= R2_MAX_CACHED_CHUNKS) {
        const oldestKey = st.chunkCache.keys().next().value;
        st.chunkCache.delete(oldestKey);
      }
      st.chunkCache.set(`${segHex}:${ci}`, bytes.slice(start, end));
    }
    return 0;
  }

  setHeadRelKey(h, relKey) {
    const st = this.stores.get(h);
    if (!st || !relKey) return -1;
    st.headRelKey = relKey.replace(/^\/+/, "");
    return 0;
  }

  casHead(h, expEtag, bytes) {
    const st = this.stores.get(h);
    if (!st || !st.writable) return { status: -1 };
    const url = `${st.baseUrl}/${st.headRelKey}`;
    const headers = { "Content-Type": "application/octet-stream" };
    if (expEtag) headers["If-Match"] = expEtag;
    else headers["If-None-Match"] = "*";
    const res = this._syncRequest("PUT", url, headers, bytes);
    if (res.status === 412 || res.status === 409) {
      st.casConflicts++;
      this.queryCasConflicts++;
      return { status: -2 }; // DB_OBJ_CAS_CONFLICT -> triggers automatic SSI retry
    }
    if (res.status >= 200 && res.status < 300) {
      st.casPuts++;
      this.queryCasPuts++;
      return { status: 0, etag: res.etag };
    }
    return { status: -1 };
  }

  deleteSeg(h, segId) {
    const st = this.stores.get(h);
    if (!st || !st.writable) return -1;
    const url = `${st.baseUrl}/seg/${hex16(segId)}.cow`;
    const res = this._syncRequest("DELETE", url, null, null);
    return (res.status >= 200 && res.status < 300) || res.status === 404 ? 0 : -1;
  }

  getHead(h, inmEtag) {
    const st = this.stores.get(h);
    if (!st) return { status: -1 };
    const url = appendCacheBustParam(
      `${st.baseUrl}/${st.headRelKey}`,
      `v${COW_FORMAT_VERSION}_${Date.now()}_${++this.reqNonce}`
    );
    const headers = inmEtag ? { "If-None-Match": inmEtag } : null;
    const res = this._syncGet(url, headers);
    st.httpGets++;
    this.queryGets++;
    if (res.status === 304) return { status: -4 };
    if (res.status === 404) return { status: -3 };
    if (res.status >= 200 && res.status < 300) {
      st.httpBytes += res.data.length;
      this.queryBytes += res.data.length;
      return { status: res.data.length, data: res.data, etag: res.etag };
    }
    return { status: -1 };
  }

  getMeta(h, relKey) {
    const st = this.stores.get(h);
    if (!st || !relKey) return { status: -1 };
    const cleanRel = relKey.replace(/^\/+/, "");
    const url = appendCacheBustParam(
      `${st.baseUrl}/${cleanRel}`,
      `v${COW_FORMAT_VERSION}_${Date.now()}_${++this.reqNonce}`
    );
    const res = this._syncGet(url, null);
    st.httpGets++;
    this.queryGets++;
    if (res.status === 404) return { status: -3 };
    if (res.status >= 200 && res.status < 300) {
      st.httpBytes += res.data.length;
      this.queryBytes += res.data.length;
      return { status: res.data.length, data: res.data, etag: res.etag };
    }
    return { status: -1 };
  }

  casMeta(h, relKey, expEtag, bytes) {
    const st = this.stores.get(h);
    if (!st || !st.writable || !relKey) return { status: -1 };
    const cleanRel = relKey.replace(/^\/+/, "");
    const url = `${st.baseUrl}/${cleanRel}`;
    const headers = { "Content-Type": "application/octet-stream" };
    if (expEtag) headers["If-Match"] = expEtag;
    else headers["If-None-Match"] = "*";
    const res = this._syncRequest("PUT", url, headers, bytes);
    if (res.status === 412 || res.status === 409) {
      st.casConflicts++;
      this.queryCasConflicts++;
      return { status: -2 };
    }
    if (res.status >= 200 && res.status < 300) {
      st.casPuts++;
      this.queryCasPuts++;
      return { status: 0, etag: res.etag };
    }
    return { status: -1 };
  }

  deleteMeta(h, relKey) {
    const st = this.stores.get(h);
    if (!st || !st.writable || !relKey) return -1;
    const cleanRel = relKey.replace(/^\/+/, "");
    const url = `${st.baseUrl}/${cleanRel}`;
    const res = this._syncRequest("DELETE", url, null, null);
    return (res.status >= 200 && res.status < 300) || res.status === 404 ? 0 : -1;
  }

  readPage(h, segId, pageIdx, dst) {
    const st = this.stores.get(h);
    if (!st) return -1;
    const pIdx = Number(pageIdx);
    const chunkIdx = Math.floor(pIdx / R2_CHUNK_PAGES);
    const segHex = hex16(segId);
    const cacheKey = `${segHex}:${chunkIdx}`;

    let chunk = st.chunkCache.get(cacheKey);
    let chunkStartOffset = chunkIdx * R2_CHUNK_BYTES;

    if (chunk) {
      st.cacheHits++;
      this.queryCacheHits++;
    } else {
      if (this.queryGets >= R2_MAX_GETS_PER_QUERY) {
        this.budgetExceeded = true;
        return -1;
      }
      const url = `${st.baseUrl}/seg/${segHex}.cow`;
      const endByte = chunkStartOffset + R2_CHUNK_BYTES - 1;
      const res = this._syncGet(url, { Range: `bytes=${chunkStartOffset}-${endByte}` });
      st.httpGets++;
      this.queryGets++;
      if (res.status === 404) return -3;
      if (res.status !== 206 && res.status !== 200) return -1;
      st.httpBytes += res.data.length;
      this.queryBytes += res.data.length;
      if (res.status === 200) {
        // Server returned whole segment instead of Range slice; extract our aligned chunk.
        chunk = res.data.subarray(
          Math.min(chunkStartOffset, res.data.length),
          Math.min(chunkStartOffset + R2_CHUNK_BYTES, res.data.length)
        );
      } else {
        chunk = res.data;
      }
      if (st.chunkCache.size >= R2_MAX_CACHED_CHUNKS) {
        const oldestKey = st.chunkCache.keys().next().value;
        st.chunkCache.delete(oldestKey);
      }
      st.chunkCache.set(cacheKey, chunk);
    }

    const inChunkOff = (pIdx % R2_CHUNK_PAGES) * 4096;
    if (inChunkOff >= chunk.length) return 0;
    const avail = Math.min(dst.length, 4096, chunk.length - inChunkOff);
    dst.set(chunk.subarray(inChunkOff, inChunkOff + avail), 0);
    return avail;
  }
}

const httpObjStore = new HttpObjStore();

// ============================================================================
// Storage Backend 1: OPFS (`FileSystemSyncAccessHandle`)
// ============================================================================

class OpfsVfs {
  constructor(dirHandle) {
    this.kind = "OPFS";
    this.dir = dirHandle;
    this.handles = new Map(); // name -> FileSystemSyncAccessHandle
    this.fallbackMem = new Map(); // name -> { data: Uint8Array, size: number, dirty: boolean }
    this.fds = new Map(); // fd -> { name, handle?, mem?, readOnly }
    this.nextFd = 3;
  }

  static async create() {
    if (!self.navigator?.storage?.getDirectory) return null;
    const root = await navigator.storage.getDirectory();
    const dir = await root.getDirectoryHandle(OPFS_SUBDIR, { create: true });
    // Probe sync access handle support (requires dedicated Worker + secure context).
    const probeName = `.__opfs_probe_${TAB_ID.slice(0, 8)}__`;
    const probeHandle = await dir.getFileHandle(probeName, { create: true });
    if (typeof probeHandle.createSyncAccessHandle !== "function") {
      try { await dir.removeEntry(probeName); } catch {}
      return null;
    }
    const sync = await probeHandle.createSyncAccessHandle();
    sync.close();
    try { await dir.removeEntry(probeName); } catch {}

    // Retry briefly on NoModificationAllowedError during leader failover while
    // the closing leader tab's OPFS sync handles finish tearing down.
    // If an older-format tab still holds a legacy leader lock, fail fast so we
    // fall back to IndexedDB immediately (keeping remote S3 demos instant).
    const legacyHeld = await hasLegacyLeaderLock();
    const maxAttempts = legacyHeld ? 1 : 12;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const vfs = new OpfsVfs(dir);
      try {
        await vfs.preloadExisting();
        return vfs;
      } catch (err) {
        await vfs.closeAllHandles();
        const isLockErr = err && (err.name === "NoModificationAllowedError" || err.name === "InvalidStateError");
        if (!isLockErr || attempt + 1 >= maxAttempts) throw err;
        await sleep(50 * (attempt + 1));
      }
    }
    return null;
  }

  async preloadExisting() {
    if (typeof this.dir.entries !== "function") return;
    for await (const [name, entry] of this.dir.entries()) {
      if (entry.kind === "file" && !name.startsWith(".__")) {
        if (!this.handles.has(name)) {
          const sync = await entry.createSyncAccessHandle();
          this.handles.set(name, sync);
        }
      }
    }
  }

  async ensureOpenable(vpath) {
    if (isMemoryPath(vpath)) return;
    const name = normalizeName(vpath);
    if (this.handles.has(name)) return;
    const fh = await this.dir.getFileHandle(name, { create: true });
    const sync = await fh.createSyncAccessHandle();
    this.handles.set(name, sync);
  }

  exists(vpath) {
    const name = normalizeName(vpath);
    return this.handles.has(name) || this.fallbackMem.has(name);
  }

  open(vpath, readOnly) {
    const name = normalizeName(vpath);
    const handle = this.handles.get(name);
    if (handle) {
      const fd = this.nextFd++;
      this.fds.set(fd, { name, handle, readOnly: !!readOnly });
      return fd;
    }
    // File not pre-opened asynchronously (e.g., ATTACH DATABASE): serve in memory
    // and materialize to OPFS in flushAll().
    let mem = this.fallbackMem.get(name);
    if (!mem) {
      if (readOnly) return -1;
      mem = { data: new Uint8Array(0), size: 0, dirty: true };
      this.fallbackMem.set(name, mem);
    }
    const fd = this.nextFd++;
    this.fds.set(fd, { name, mem, readOnly: !!readOnly });
    return fd;
  }

  close(fd) {
    const rec = this.fds.get(fd);
    if (!rec) return 0;
    this.fds.delete(fd);
    if (rec.handle) {
      try { rec.handle.flush(); } catch {}
    }
    return 0;
  }

  pread(fd, dst, off) {
    const rec = this.fds.get(fd);
    if (!rec) return -1;
    if (rec.handle) {
      try {
        return rec.handle.read(dst, { at: off });
      } catch {
        return -1;
      }
    }
    const avail = Math.max(0, Math.min(dst.length, rec.mem.size - off));
    if (avail > 0) dst.set(rec.mem.data.subarray(off, off + avail), 0);
    return avail;
  }

  pwrite(fd, src, off) {
    const rec = this.fds.get(fd);
    if (!rec || rec.readOnly) return -1;
    if (rec.handle) {
      try {
        return rec.handle.write(src, { at: off });
      } catch {
        return -1;
      }
    }
    const end = off + src.length;
    if (end > rec.mem.data.length) {
      let cap = rec.mem.data.length || 8192;
      while (cap < end) cap *= 2;
      const grown = new Uint8Array(cap);
      grown.set(rec.mem.data.subarray(0, rec.mem.size));
      rec.mem.data = grown;
    }
    rec.mem.data.set(src, off);
    if (end > rec.mem.size) rec.mem.size = end;
    rec.mem.dirty = true;
    return src.length;
  }

  sync(fd) {
    const rec = this.fds.get(fd);
    if (!rec) return -1;
    if (rec.handle) {
      try {
        rec.handle.flush();
        return 0;
      } catch {
        return -1;
      }
    }
    return 0;
  }

  size(fd) {
    const rec = this.fds.get(fd);
    if (!rec) return -1;
    if (rec.handle) {
      try { return rec.handle.getSize(); } catch { return -1; }
    }
    return rec.mem.size;
  }

  truncate(fd, newSize) {
    const rec = this.fds.get(fd);
    if (!rec || rec.readOnly) return -1;
    if (rec.handle) {
      try {
        rec.handle.truncate(newSize);
        return 0;
      } catch {
        return -1;
      }
    }
    if (newSize < rec.mem.size) {
      rec.mem.data.fill(0, newSize, rec.mem.size);
    } else if (newSize > rec.mem.data.length) {
      const grown = new Uint8Array(newSize);
      grown.set(rec.mem.data.subarray(0, rec.mem.size));
      rec.mem.data = grown;
    }
    rec.mem.size = newSize;
    rec.mem.dirty = true;
    return 0;
  }

  fileSize(vpath) {
    if (isMemoryPath(vpath)) return 0;
    const name = normalizeName(vpath);
    const h = this.handles.get(name);
    if (h) {
      try { return h.getSize(); } catch { return 0; }
    }
    const m = this.fallbackMem.get(name);
    return m ? m.size : 0;
  }

  listFileNames() {
    const names = new Set();
    for (const name of this.handles.keys()) names.add(name);
    for (const name of this.fallbackMem.keys()) names.add(name);
    return Array.from(names);
  }

  readRange(vpath, off, len) {
    if (isMemoryPath(vpath) || len <= 0) return new Uint8Array(0);
    const name = normalizeName(vpath);
    const h = this.handles.get(name);
    if (h) {
      try {
        const sz = h.getSize();
        const avail = Math.max(0, Math.min(len, sz - off));
        if (avail <= 0) return new Uint8Array(0);
        const buf = new Uint8Array(avail);
        const n = h.read(buf, { at: off });
        return n > 0 ? buf.subarray(0, n) : new Uint8Array(0);
      } catch {
        return new Uint8Array(0);
      }
    }
    const m = this.fallbackMem.get(name);
    if (!m) return new Uint8Array(0);
    const avail = Math.max(0, Math.min(len, m.size - off));
    return avail > 0 ? m.data.slice(off, off + avail) : new Uint8Array(0);
  }

  async flushAll() {
    for (const h of this.handles.values()) {
      try { h.flush(); } catch {}
    }
    for (const [name, mem] of this.fallbackMem.entries()) {
      if (!mem.dirty) continue;
      const fh = await this.dir.getFileHandle(name, { create: true });
      const sync = await fh.createSyncAccessHandle();
      sync.truncate(mem.size);
      if (mem.size > 0) sync.write(mem.data.subarray(0, mem.size), { at: 0 });
      sync.flush();
      this.handles.set(name, sync);
      // Upgrade any open fds pointing at fallbackMem to the real OPFS handle
      for (const rec of this.fds.values()) {
        if (rec.name === name && rec.mem) {
          rec.handle = sync;
          delete rec.mem;
        }
      }
      this.fallbackMem.delete(name);
    }
  }

  async exportBytes(vpath) {
    await this.flushAll();
    const name = normalizeName(vpath);
    const h = this.handles.get(name);
    if (!h) return new Uint8Array(0);
    const sz = h.getSize();
    const out = new Uint8Array(sz);
    if (sz > 0) h.read(out, { at: 0 });
    return out;
  }

  async closeAllHandles() {
    for (const h of this.handles.values()) {
      try { h.flush(); } catch {}
      try { h.close(); } catch {}
    }
    this.handles.clear();
    this.fds.clear();
    this.fallbackMem.clear();
  }

  async deleteFile(vpath) {
    const name = normalizeName(vpath);
    const h = this.handles.get(name);
    if (h) {
      try { h.close(); } catch {}
      this.handles.delete(name);
    }
    this.fallbackMem.delete(name);
    for (const [fd, rec] of this.fds.entries()) {
      if (rec.name === name) this.fds.delete(fd);
    }
    try {
      await this.dir.removeEntry(name);
    } catch {}
  }
}

// ============================================================================
// Storage Backend 2: IndexedDB-Backed Virtual Filesystem Fallback
// ============================================================================

class IdbVfs {
  constructor(db) {
    this.kind = "IndexedDB";
    this.db = db;
    this.files = new Map(); // name -> { data: Uint8Array, size: number, dirty: boolean }
    this.fds = new Map(); // fd -> { name, readOnly }
    this.nextFd = 3;
  }

  static async create() {
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains(IDB_STORE)) {
          d.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    const vfs = new IdbVfs(db);
    await vfs.loadAll();
    return vfs;
  }

  async loadAll() {
    await new Promise((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE, "readonly");
      const store = tx.objectStore(IDB_STORE);
      const req = store.openCursor();
      req.onsuccess = () => {
        const cursor = req.result;
        if (!cursor) return;
        const name = String(cursor.key);
        const raw = cursor.value instanceof Uint8Array
          ? new Uint8Array(cursor.value)
          : new Uint8Array(cursor.value || 0);
        this.files.set(name, { data: raw, size: raw.length, dirty: false });
        cursor.continue();
      };
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async ensureOpenable(_vpath) {}

  exists(vpath) {
    return this.files.has(normalizeName(vpath));
  }

  open(vpath, readOnly) {
    const name = normalizeName(vpath);
    let f = this.files.get(name);
    if (!f) {
      if (readOnly) return -1;
      f = { data: new Uint8Array(0), size: 0, dirty: true };
      this.files.set(name, f);
    }
    const fd = this.nextFd++;
    this.fds.set(fd, { name, readOnly: !!readOnly });
    return fd;
  }

  close(fd) {
    this.fds.delete(fd);
    return 0;
  }

  pread(fd, dst, off) {
    const rec = this.fds.get(fd);
    if (!rec) return -1;
    const f = this.files.get(rec.name);
    if (!f) return -1;
    const avail = Math.max(0, Math.min(dst.length, f.size - off));
    if (avail > 0) dst.set(f.data.subarray(off, off + avail), 0);
    return avail;
  }

  pwrite(fd, src, off) {
    const rec = this.fds.get(fd);
    if (!rec || rec.readOnly) return -1;
    const f = this.files.get(rec.name);
    if (!f) return -1;
    const end = off + src.length;
    if (end > f.data.length) {
      let cap = f.data.length || 8192;
      while (cap < end) cap *= 2;
      const grown = new Uint8Array(cap);
      grown.set(f.data.subarray(0, f.size));
      f.data = grown;
    }
    f.data.set(src, off);
    if (end > f.size) f.size = end;
    f.dirty = true;
    return src.length;
  }

  sync(fd) {
    return this.fds.has(fd) ? 0 : -1;
  }

  size(fd) {
    const rec = this.fds.get(fd);
    if (!rec) return -1;
    const f = this.files.get(rec.name);
    return f ? f.size : -1;
  }

  truncate(fd, newSize) {
    const rec = this.fds.get(fd);
    if (!rec || rec.readOnly) return -1;
    const f = this.files.get(rec.name);
    if (!f) return -1;
    if (newSize < f.size) {
      f.data.fill(0, newSize, f.size);
    } else if (newSize > f.data.length) {
      const grown = new Uint8Array(newSize);
      grown.set(f.data.subarray(0, f.size));
      f.data = grown;
    }
    f.size = newSize;
    f.dirty = true;
    return 0;
  }

  fileSize(vpath) {
    if (isMemoryPath(vpath)) return 0;
    const f = this.files.get(normalizeName(vpath));
    return f ? f.size : 0;
  }

  listFileNames() {
    return Array.from(this.files.keys());
  }

  readRange(vpath, off, len) {
    if (isMemoryPath(vpath) || len <= 0) return new Uint8Array(0);
    const f = this.files.get(normalizeName(vpath));
    if (!f) return new Uint8Array(0);
    const avail = Math.max(0, Math.min(len, f.size - off));
    return avail > 0 ? f.data.slice(off, off + avail) : new Uint8Array(0);
  }

  async flushAll() {
    const dirtyEntries = [];
    for (const [name, f] of this.files.entries()) {
      if (f.dirty) dirtyEntries.push([name, f]);
    }
    if (dirtyEntries.length === 0) return;
    await new Promise((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE, "readwrite");
      const store = tx.objectStore(IDB_STORE);
      for (const [name, f] of dirtyEntries) {
        store.put(f.data.slice(0, f.size), name);
        f.dirty = false;
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async exportBytes(vpath) {
    await this.flushAll();
    const f = this.files.get(normalizeName(vpath));
    return f ? f.data.slice(0, f.size) : new Uint8Array(0);
  }

  async closeAllHandles() {
    await this.flushAll();
    this.fds.clear();
  }

  async deleteFile(vpath) {
    const name = normalizeName(vpath);
    this.files.delete(name);
    for (const [fd, rec] of this.fds.entries()) {
      if (rec.name === name) this.fds.delete(fd);
    }
    await new Promise((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).delete(name);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
}

// ============================================================================
// WASM Instance Lifecycle, Multi-Session CLI Bridge & Cross-Tab Coordination
// ============================================================================

let wasmModule = null;
let wasmModuleBytes = 0;
let vfs = null;
let instance = null;
let exp = null;
let memory = null;
let outChunks = [];
const purgedIncompatibleDbs = new Map(); // normalizedName -> { foundVersion, expectedVersion }

// Local tab preferences (persisted across leader failover).
let myWasmUrl = `./sqlite_mvcc.wasm?v=${COW_FORMAT_VERSION}`;
let myDbPath = "/demo.db";
let myMode = "box";

async function hasLegacyLeaderLock() {
  if (!self.navigator?.locks?.query) return false;
  try {
    const state = await navigator.locks.query();
    return (state.held || []).some((l) => LEGACY_LEADER_LOCKS.includes(l.name));
  } catch {
    return false;
  }
}

// Cross-tab leader/follower state.
let role = "none"; // "none" | "electing" | "leader" | "follower"
let bc = null;
let leaderReadyPromise = null;
let leaderQueue = Promise.resolve();
const sessions = new Map(); // peerId -> { sid, dbPath, mode }
const LEADER_RPC_CACHE_MAX = 256;
const leaderRpcCache = new Map(); // reqId -> { state: "pending" } | { state: "done", ok: boolean, res?, error? }

// Follower RPC tracking.
let nextFollowerReqId = 1;
const followerPending = new Map(); // reqId -> { type, payload, resolve, reject, acked, timer, sendAndSchedule }
let onLeaderElectedResolve = null;
let activeLeaderId = null;
let leaderConnected = false;

function readStr(ptr, len) {
  return td.decode(new Uint8Array(memory.buffer, ptr, len));
}

function readCStr(ptr) {
  if (!ptr) return "";
  const bytes = new Uint8Array(memory.buffer);
  let end = ptr;
  while (bytes[end] !== 0) end++;
  return td.decode(bytes.subarray(ptr, end));
}

function withCStr(str, fn) {
  const encoded = te.encode(str);
  const ptr = exp.wasm_alloc(encoded.length + 1);
  if (!ptr) throw new Error("wasm_alloc failed (out of memory)");
  const view = new Uint8Array(memory.buffer, ptr, encoded.length + 1);
  view.set(encoded);
  view[encoded.length] = 0;
  try {
    return fn(ptr);
  } finally {
    exp.wasm_free(ptr);
  }
}

function takeChunks() {
  const c = outChunks;
  outChunks = [];
  return c;
}

function instantiateWasm() {
  const imports = {
    env: {
      host_write(stream, ptr, len) {
        outChunks.push({ stream, text: readStr(ptr, len) });
      },
      host_unix_millis() {
        return BigInt(Date.now());
      },
      host_local_offset_seconds(unixSec) {
        const d = new Date(Number(unixSec) * 1000);
        return BigInt(-d.getTimezoneOffset() * 60);
      },
      host_io_exists(ptr, len) {
        return vfs.exists(readStr(ptr, len)) ? 1 : 0;
      },
      host_io_open(ptr, len, readOnly) {
        return vfs.open(readStr(ptr, len), readOnly !== 0);
      },
      host_io_close(fd) {
        return vfs.close(fd);
      },
      host_io_pread(fd, bufPtr, len, off) {
        const dst = new Uint8Array(memory.buffer, bufPtr, len);
        return BigInt(vfs.pread(fd, dst, Number(off)));
      },
      host_io_pwrite(fd, bufPtr, len, off) {
        const src = new Uint8Array(memory.buffer, bufPtr, len);
        return BigInt(vfs.pwrite(fd, src, Number(off)));
      },
      host_io_sync(fd) {
        return vfs.sync(fd);
      },
      host_io_size(fd) {
        return BigInt(vfs.size(fd));
      },
      host_io_truncate(fd, size) {
        return vfs.truncate(fd, Number(size));
      },
      host_obj_open(uriPtr, uriLen) {
        return httpObjStore.open(readStr(uriPtr, uriLen));
      },
      host_obj_close(h) {
        httpObjStore.close(h);
      },
      host_obj_get_head(h, inmPtr, inmLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        const inm = inmLen > 0 ? readStr(inmPtr, inmLen) : "";
        const res = httpObjStore.getHead(h, inm);
        if (res.status < 0) return res.status;
        const dst = new Uint8Array(memory.buffer, dataPtr, dcap);
        const n = Math.min(res.data.length, dcap);
        dst.set(res.data.subarray(0, n), 0);
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, etagPtr, ecap).set(etBytes.subarray(0, en), 0);
        new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
        return n;
      },
      host_obj_read_page(h, segId, pageIdx, bufPtr, cap) {
        const dst = new Uint8Array(memory.buffer, bufPtr, cap);
        return httpObjStore.readPage(h, segId, pageIdx, dst);
      },
      host_obj_put_seg(h, segId, dataPtr, len) {
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        return httpObjStore.putSeg(h, segId, new Uint8Array(src));
      },
      host_obj_cas_head(h, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        const res = httpObjStore.casHead(h, expEtag, new Uint8Array(src));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_seg(h, segId) {
        return httpObjStore.deleteSeg(h, segId);
      },
      host_obj_set_head_rel_key(h, relPtr, relLen) {
        return httpObjStore.setHeadRelKey(h, readStr(relPtr, relLen));
      },
      host_obj_get_meta(h, relPtr, relLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const res = httpObjStore.getMeta(h, rel);
        if (res.status < 0) return res.status;
        if (res.data.length > dcap) return res.data.length;
        const dst = new Uint8Array(memory.buffer, dataPtr, dcap);
        dst.set(res.data, 0);
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, etagPtr, ecap).set(etBytes.subarray(0, en), 0);
        new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
        return res.data.length;
      },
      host_obj_cas_meta(h, relPtr, relLen, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        const res = httpObjStore.casMeta(h, rel, expEtag, new Uint8Array(src));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_meta(h, relPtr, relLen) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        return httpObjStore.deleteMeta(h, rel);
      },
    },
  };
  instance = new WebAssembly.Instance(wasmModule, imports);
  exp = instance.exports;
  memory = exp.memory;
}

function selectSession(peerId) {
  const s = sessions.get(peerId);
  if (!s) return null;
  exp.wasm_cli_session_select(s.sid);
  return s;
}

function collectStatusFor(peerId) {
  const s = selectSession(peerId);
  const stats = {
    commits: 0,
    groupCommits: 0,
    conflicts: 0,
    commitSeq: 0,
    activeSnapshots: 0,
    fsyncs: 0,
    checkpoints: 0,
    walBytes: 0,
    epochRetired: 0,
    epochReclaimed: 0,
  };
  if (exp && s) {
    const ptr = exp.wasm_alloc(11 * 8);
    if (ptr) {
      try {
        if (exp.wasm_cli_get_stats(ptr) === 0) {
          const dv = new BigUint64Array(memory.buffer, ptr, 11);
          stats.commits = Number(dv[0]);
          stats.groupCommits = Number(dv[1]);
          stats.conflicts = Number(dv[2]);
          stats.commitSeq = Number(dv[3]);
          stats.activeSnapshots = Number(dv[4]);
          stats.fsyncs = Number(dv[5]);
          stats.checkpoints = Number(dv[6]);
          stats.walBytes = Number(dv[7]);
          stats.epochRetired = Number(dv[8]);
          stats.epochReclaimed = Number(dv[9]);
        }
      } finally {
        exp.wasm_free(ptr);
      }
    }
  }
  const dbPath = (exp && s) ? (readCStr(exp.wasm_cli_db_path()) || s.dbPath) : myDbPath;
  if (s) s.dbPath = dbPath;
  const isRemote = isObjectPath(dbPath);
  const isWritableRemote = isWritableObjectPath(dbPath);
  const r2Stats = isRemote ? httpObjStore.getStats() : null;
  return {
    version: exp ? readCStr(exp.wasm_cli_version()) : "",
    protocolVersion: WORKER_PROTOCOL_VERSION,
    cowFormatVersion: COW_FORMAT_VERSION,
    storage: isRemote ? (isWritableRemote ? "R2 (read-write)" : "R2 (read-only)") : (vfs ? vfs.kind : "none"),
    isRemote,
    isWritableRemote,
    r2MaxRows: isRemote ? R2_CLI_MAX_ROWS : 0,
    r2Stats,
    role: peerId === TAB_ID ? "leader" : "follower",
    peers: Math.max(1, sessions.size),
    dbPath,
    dbBytes: isRemote ? (r2Stats ? r2Stats.httpBytes : 0) : (vfs ? vfs.fileSize(dbPath) : 0),
    wasmBytes: memory ? memory.buffer.byteLength : 0,
    inContinuation: Boolean(s && s.pendingSql) || ((exp && s) ? exp.wasm_cli_in_continuation() !== 0 : false),
    mode: s ? s.mode : myMode,
    stats,
  };
}

function applySessionLimits(dbPath) {
  if (!exp) return;
  const remote = isObjectPath(dbPath);
  if (typeof exp.wasm_cli_set_max_rows === "function") {
    exp.wasm_cli_set_max_rows(remote ? R2_CLI_MAX_ROWS : 0);
  }
  if (typeof exp.wasm_cli_set_max_col_width === "function") {
    exp.wasm_cli_set_max_col_width(remote ? R2_CLI_MAX_COL_WIDTH : 0);
  }
}

async function resetIncompatibleLocalDb(vpath) {
  if (!vfs || isMemoryPath(vpath) || isObjectPath(vpath)) return null;
  const name = normalizeName(vpath);
  const prior = purgedIncompatibleDbs.get(name);
  if (prior) {
    purgedIncompatibleDbs.delete(name);
    return prior;
  }
  if (!vfs.exists(vpath)) return null;
  const sz = vfs.fileSize(vpath);
  if (sz < 8) return null;
  const p0 = vfs.readRange(vpath, 0, 8);
  const p1 = sz >= COW_PAGE_SIZE + 8 ? vfs.readRange(vpath, COW_PAGE_SIZE, 8) : null;
  const info = inspectLocalCowFormat(p0, p1);
  if (!info.incompatible) return null;
  await vfs.deleteFile(vpath);
  await vfs.deleteFile(`${vpath}-shm`);
  return info;
}

async function purgeIncompatibleLocalFiles() {
  if (!vfs || typeof vfs.listFileNames !== "function") return;
  for (const name of vfs.listFileNames()) {
    if (name.endsWith("-shm") || name.endsWith("-wal") || name.endsWith("-journal")) continue;
    const sz = vfs.fileSize(name);
    if (sz < 8) continue;
    const p0 = vfs.readRange(name, 0, 8);
    const p1 = sz >= COW_PAGE_SIZE + 8 ? vfs.readRange(name, COW_PAGE_SIZE, 8) : null;
    const info = inspectLocalCowFormat(p0, p1);
    if (info.incompatible) {
      await vfs.deleteFile(name);
      await vfs.deleteFile(`${name}-shm`);
      purgedIncompatibleDbs.set(name, info);
    }
  }
}

function formatIncompatibleResetNotice(dbPath, resetInfo) {
  return {
    stream: 2,
    text: `Notice: cleared incompatible local database ${dbPath} (CoW format v${resetInfo.foundVersion}; engine requires v${resetInfo.expectedVersion}).\n`,
  };
}

async function openSessionDatabase(sess, dbPath, mode) {
  sess.dbPath = dbPath || "/demo.db";
  sess.pendingSql = "";
  let resetInfo = null;
  if (!isObjectPath(sess.dbPath)) {
    await vfs.ensureOpenable(sess.dbPath);
    if (!isMemoryPath(sess.dbPath)) {
      resetInfo = await resetIncompatibleLocalDb(sess.dbPath);
      if (resetInfo) {
        await vfs.ensureOpenable(sess.dbPath);
      }
    }
  }
  exp.wasm_cli_session_select(sess.sid);
  takeChunks();
  const rc = withCStr(sess.dbPath, (p) => exp.wasm_cli_open(p));
  if (rc === 0) {
    applySessionLimits(sess.dbPath);
    if (!isMemoryPath(sess.dbPath) && !isObjectPath(sess.dbPath)) {
      withCStr("PRAGMA synchronous = FULL;", (p) => exp.wasm_cli_exec(p));
    } else if (isWritableObjectPath(sess.dbPath)) {
      withCStr("PRAGMA max_stale_ms = 0;", (p) => exp.wasm_cli_exec(p));
    }
    if (mode) {
      sess.mode = mode;
      withCStr(`.mode ${mode}`, (p) => exp.wasm_cli_exec(p));
    }
    if (!isObjectPath(sess.dbPath)) {
      await vfs.flushAll();
    }
  }
  const chunks = takeChunks();
  if (resetInfo) chunks.unshift(formatIncompatibleResetNotice(sess.dbPath, resetInfo));
  return { rc, chunks };
}

function trackModeChange(sess, text) {
  const m = String(text || "").trim().match(/^\.mode\s+(list|csv|box)\b/i);
  if (m) sess.mode = m[1].toLowerCase();
}

async function prepareForOpenDotCmd(text) {
  const m = String(text || "").trim().match(/^\.open(?:\s+(\S+))?/i);
  if (!m) return { wasOpen: false, target: null, resetInfo: null };
  let resetInfo = null;
  if (m[1] && !isMemoryPath(m[1]) && !isObjectPath(m[1])) {
    await vfs.ensureOpenable(m[1]);
    resetInfo = await resetIncompatibleLocalDb(m[1]);
    if (resetInfo) {
      await vfs.ensureOpenable(m[1]);
    }
  }
  return { wasOpen: true, target: m[1] || null, resetInfo };
}

function ensureFullSyncIfPersistent() {
  const p = readCStr(exp.wasm_cli_db_path());
  applySessionLimits(p);
  if (!isMemoryPath(p) && !isObjectPath(p)) {
    withCStr("PRAGMA synchronous = FULL;", (ptr) => exp.wasm_cli_exec(ptr));
  } else if (isWritableObjectPath(p)) {
    withCStr("PRAGMA max_stale_ms = 0;", (ptr) => exp.wasm_cli_exec(ptr));
  }
}

function enqueueLeaderOp(fn) {
  const p = leaderQueue.then(fn, fn);
  leaderQueue = p.catch(() => {});
  return p;
}

function broadcastDbState(sourcePeerId, reason) {
  if (!bc || role !== "leader") return;
  const peers = Math.max(1, sessions.size);
  // Push updated status to the leader's own UI if peer count changed or another
  // tab mutated the same shared local OPFS/IndexedDB database.
  if (sourcePeerId !== TAB_ID && sessions.has(TAB_ID)) {
    const srcSess = sessions.get(sourcePeerId);
    const leaderSess = sessions.get(TAB_ID);
    const sameSharedLocal =
      srcSess &&
      leaderSess &&
      srcSess.dbPath === leaderSess.dbPath &&
      !isObjectPath(leaderSess.dbPath) &&
      !isMemoryPath(leaderSess.dbPath);
    if (reason === "peers" || sameSharedLocal) {
      self.postMessage({
        type: "event",
        event: "statusUpdate",
        reason,
        status: collectStatusFor(TAB_ID),
      });
    }
  }
  // Notify follower tabs with a snapshot of each shared local DB's stats.
  // Remote s3:// / :memory: sessions own independent engines per tab.
  const dbSnapshots = {};
  for (const [pid, s] of sessions.entries()) {
    if (isObjectPath(s.dbPath) || isMemoryPath(s.dbPath)) continue;
    if (dbSnapshots[s.dbPath]) continue;
    const st = collectStatusFor(pid);
    dbSnapshots[s.dbPath] = {
      storage: st.storage,
      dbBytes: st.dbBytes,
      wasmBytes: st.wasmBytes,
      stats: st.stats,
      version: st.version,
    };
  }
  bc.postMessage({
    kind: "stateSync",
    from: TAB_ID,
    sourcePeerId,
    reason,
    peers,
    dbSnapshots,
  });
}

async function bootLeaderEngine(wasmUrl) {
  if (!wasmModule) {
    const resp = await fetch(wasmUrl, { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error(`Failed to fetch ${wasmUrl}: HTTP ${resp.status}`);
    }
    const bytes = await resp.arrayBuffer();
    wasmModuleBytes = bytes.byteLength;
    wasmModule = await WebAssembly.compile(bytes);
  }
  if (!vfs) {
    try {
      vfs = await OpfsVfs.create();
    } catch {
      vfs = null;
    }
    if (!vfs) {
      vfs = await IdbVfs.create();
    }
    await purgeIncompatibleLocalFiles();
  }
  if (!instance) {
    instantiateWasm();
  }
}

async function ensurePeerSession(peerId, dbPath, mode) {
  let sess = sessions.get(peerId);
  if (sess) {
    exp.wasm_cli_session_select(sess.sid);
    return { sess, rc: 0, chunks: [] };
  }
  const sid = exp.wasm_cli_session_create();
  if (sid < 0) throw new Error("Failed to create WASM CLI session");
  sess = { sid, dbPath: dbPath || "/demo.db", mode: mode || "box" };
  sessions.set(peerId, sess);
  const opened = await openSessionDatabase(sess, sess.dbPath, sess.mode);
  return { sess, rc: opened.rc, chunks: opened.chunks };
}

async function leaderHandleCommand(peerId, type, data = {}) {
  await leaderReadyPromise;
  return enqueueLeaderOp(async () => {
    if (type === "openSession" || type === "init") {
      const dbPath = data.dbPath || "/demo.db";
      const mode = data.mode || "box";
      let sess = sessions.get(peerId);
      let opened;
      if (!sess) {
        const res = await ensurePeerSession(peerId, dbPath, mode);
        sess = res.sess;
        opened = { rc: res.rc, chunks: res.chunks };
      } else if (sess.dbPath !== dbPath) {
        opened = await openSessionDatabase(sess, dbPath, mode);
      } else {
        opened = { rc: 0, chunks: [] };
      }
      const status = collectStatusFor(peerId);
      broadcastDbState(peerId, "peers");
      return {
        rc: opened.rc,
        chunks: opened.chunks,
        wasmModuleBytes,
        status,
      };
    }

    if (type === "closeSession") {
      const sess = sessions.get(peerId);
      if (sess) {
        exp.wasm_cli_session_destroy(sess.sid);
        sessions.delete(peerId);
        broadcastDbState(peerId, "peers");
      }
      return { ok: true };
    }

    // Auto-create session if a peer reconnects after failover without explicit openSession.
    const { sess } = await ensurePeerSession(
      peerId,
      data.dbPath || "/demo.db",
      data.mode || "box"
    );
    exp.wasm_cli_session_select(sess.sid);

    if (type === "evalLine") {
      const line = String(data.line ?? "");
      const inCont = Boolean(sess.pendingSql) || exp.wasm_cli_in_continuation() !== 0;
      let openPrep = { wasOpen: false, target: null, resetInfo: null };
      if (!inCont) {
        openPrep = await prepareForOpenDotCmd(line);
        trackModeChange(sess, line);
      }
      const wasOpen = openPrep.wasOpen;
      const isRemote = isObjectPath(sess.dbPath);
      const trimmedLine = line.trim();
      const isDotOrEmpty = !inCont && (!trimmedLine || trimmedLine.startsWith("."));

      if (isRemote && !isDotOrEmpty) {
        const candidate = (sess.pendingSql ? sess.pendingSql + "\n" : "") + line;
        if (!isSqlBufferComplete(candidate)) {
          sess.pendingSql = candidate;
          return {
            evalStatus: 1,
            elapsedMs: 0,
            chunks: [],
            status: collectStatusFor(peerId),
            r2Query: { gets: 0, cacheHits: 0, bytes: 0, casPuts: 0, casConflicts: 0, segPuts: 0, budgetExceeded: false },
            r2Limit: null,
          };
        }
        sess.pendingSql = "";
        exp.wasm_cli_reset_buffer();
        if (isWritableObjectPath(sess.dbPath)) {
          const denied = checkR2RwAllowlist(candidate);
          if (denied) {
            return {
              evalStatus: 0,
              elapsedMs: 0,
              chunks: [{ stream: 2, text: denied }],
              status: collectStatusFor(peerId),
              r2Query: { gets: 0, cacheHits: 0, bytes: 0, casPuts: 0, casConflicts: 0, segPuts: 0, budgetExceeded: false },
              r2Limit: null,
            };
          }
        }
        const lim = enforceRemoteR2Limit(candidate, R2_CLI_MAX_ROWS);
        applySessionLimits(sess.dbPath);
        takeChunks();
        httpObjStore.resetQueryBudget();
        const t0 = performance.now();
        withCStr(lim.sql, (p) => exp.wasm_cli_exec(p));
        await vfs.flushAll();
        const elapsedMs = performance.now() - t0;
        const chunks = takeChunks();
        const r2Query = httpObjStore.takeQueryStats();
        const truncated = typeof exp.wasm_cli_last_truncated === "function" && exp.wasm_cli_last_truncated() !== 0;
        const r2Limit = (truncated || lim.clampedFrom !== null)
          ? { maxRows: R2_CLI_MAX_ROWS, clampedFrom: lim.clampedFrom, added: lim.added, truncated }
          : null;
        if (r2Query.budgetExceeded) {
          chunks.push({
            stream: 2,
            text: `Hint: query exceeded the browser R2 read budget (${R2_MAX_GETS_PER_QUERY} HTTP Range GETs). Filter on an indexed column or add LIMIT (use EXPLAIN QUERY PLAN to verify index usage).\n`,
          });
        }
        const status = collectStatusFor(peerId);
        broadcastDbState(peerId, "command");
        return { evalStatus: 0, elapsedMs, chunks, status, r2Query, r2Limit };
      }

      if (wasOpen) sess.pendingSql = "";
      takeChunks();
      httpObjStore.resetQueryBudget();
      const t0 = performance.now();
      const evalStatus = withCStr(line, (p) => exp.wasm_cli_eval_line(p));
      if (wasOpen) ensureFullSyncIfPersistent();
      await vfs.flushAll();
      const elapsedMs = performance.now() - t0;
      const chunks = takeChunks();
      if (openPrep.resetInfo) {
        chunks.unshift(formatIncompatibleResetNotice(openPrep.target || sess.dbPath, openPrep.resetInfo));
      }
      const r2Query = httpObjStore.takeQueryStats();
      if (r2Query.budgetExceeded) {
        chunks.push({
          stream: 2,
          text: `Hint: query exceeded the browser R2 read budget (${R2_MAX_GETS_PER_QUERY} HTTP Range GETs). Filter on an indexed column or add LIMIT (use EXPLAIN QUERY PLAN to verify index usage).\n`,
        });
      }
      const status = collectStatusFor(peerId);
      broadcastDbState(peerId, "command");
      return { evalStatus, elapsedMs, chunks, status, r2Query, r2Limit: null };
    }

    if (type === "exec") {
      const input = String(data.input ?? "");
      const openPrep = await prepareForOpenDotCmd(input);
      const wasOpen = openPrep.wasOpen;
      trackModeChange(sess, input);
      const isRemote = isObjectPath(sess.dbPath);
      const isDot = input.trim().startsWith(".");
      if (isWritableObjectPath(sess.dbPath) && !wasOpen && !isDot) {
        const denied = checkR2RwAllowlist(input);
        if (denied) {
          return {
            rc: 1,
            elapsedMs: 0,
            chunks: [{ stream: 2, text: denied }],
            status: collectStatusFor(peerId),
            r2Query: { gets: 0, cacheHits: 0, bytes: 0, casPuts: 0, casConflicts: 0, segPuts: 0, budgetExceeded: false },
            r2Limit: null,
          };
        }
      }
      let execSql = input;
      let lim = null;
      if (isRemote && !wasOpen && !isDot) {
        lim = enforceRemoteR2Limit(input, R2_CLI_MAX_ROWS);
        execSql = lim.sql;
        applySessionLimits(sess.dbPath);
      }
      if (wasOpen) sess.pendingSql = "";
      takeChunks();
      httpObjStore.resetQueryBudget();
      const t0 = performance.now();
      const rc = withCStr(execSql, (p) => exp.wasm_cli_exec(p));
      if (wasOpen) ensureFullSyncIfPersistent();
      await vfs.flushAll();
      const elapsedMs = performance.now() - t0;
      const chunks = takeChunks();
      if (openPrep.resetInfo) {
        chunks.unshift(formatIncompatibleResetNotice(openPrep.target || sess.dbPath, openPrep.resetInfo));
      }
      const r2Query = httpObjStore.takeQueryStats();
      const truncated = isRemote && !wasOpen && !isDot &&
        typeof exp.wasm_cli_last_truncated === "function" && exp.wasm_cli_last_truncated() !== 0;
      const r2Limit = (lim && (truncated || lim.clampedFrom !== null))
        ? { maxRows: R2_CLI_MAX_ROWS, clampedFrom: lim.clampedFrom, added: lim.added, truncated }
        : null;
      if (r2Query.budgetExceeded) {
        chunks.push({
          stream: 2,
          text: `Hint: query exceeded the browser R2 read budget (${R2_MAX_GETS_PER_QUERY} HTTP Range GETs). Filter on an indexed column or add LIMIT (use EXPLAIN QUERY PLAN to verify index usage).\n`,
        });
      }
      const status = collectStatusFor(peerId);
      broadcastDbState(peerId, "command");
      return { rc, elapsedMs, chunks, status, r2Query, r2Limit };
    }

    if (type === "resetBuffer") {
      sess.pendingSql = "";
      exp.wasm_cli_reset_buffer();
      return { status: collectStatusFor(peerId) };
    }

    if (type === "restart") {
      // Tear down the WASM instance completely and reopen all active sessions from persisted storage.
      const savedPeers = [];
      for (const [pid, s] of sessions.entries()) {
        savedPeers.push({ pid, dbPath: s.dbPath, mode: s.mode });
        exp.wasm_cli_session_destroy(s.sid);
      }
      sessions.clear();
      await vfs.closeAllHandles();
      instance = null;
      exp = null;
      memory = null;

      if (vfs instanceof OpfsVfs) {
        await vfs.preloadExisting();
      } else {
        await vfs.loadAll();
      }
      instantiateWasm();

      let requesterChunks = [];
      let requesterRc = 0;
      for (const p of savedPeers) {
        const sid = exp.wasm_cli_session_create();
        const ns = { sid, dbPath: p.dbPath, mode: p.mode };
        sessions.set(p.pid, ns);
        const opened = await openSessionDatabase(ns, p.dbPath, p.mode);
        if (p.pid === peerId) {
          requesterChunks = opened.chunks;
          requesterRc = opened.rc;
        }
      }
      const status = collectStatusFor(peerId);
      broadcastDbState(peerId, "restart");
      return { rc: requesterRc, chunks: requesterChunks, status };
    }

    if (type === "resetDb") {
      const targetDbPath = sess.dbPath;
      if (isObjectPath(targetDbPath)) {
        throw new Error("Cannot reset a read-only R2 remote database. Switch to Local (OPFS) first.");
      }
      const savedPeers = [];
      for (const [pid, s] of sessions.entries()) {
        savedPeers.push({ pid, dbPath: s.dbPath, mode: s.mode });
        exp.wasm_cli_session_destroy(s.sid);
      }
      sessions.clear();
      await vfs.deleteFile(targetDbPath);
      await vfs.closeAllHandles();
      instance = null;
      exp = null;
      memory = null;

      if (vfs instanceof OpfsVfs) {
        await vfs.preloadExisting();
      } else {
        await vfs.loadAll();
      }
      instantiateWasm();

      let requesterChunks = [];
      let requesterRc = 0;
      for (const p of savedPeers) {
        const sid = exp.wasm_cli_session_create();
        const ns = { sid, dbPath: p.dbPath, mode: p.mode };
        sessions.set(p.pid, ns);
        const opened = await openSessionDatabase(ns, p.dbPath, p.mode);
        if (p.pid === peerId) {
          requesterChunks = opened.chunks;
          requesterRc = opened.rc;
        }
      }
      const status = collectStatusFor(peerId);
      broadcastDbState(peerId, "reset");
      return { rc: requesterRc, chunks: requesterChunks, status };
    }

    if (type === "exportDb") {
      if (isObjectPath(sess.dbPath)) {
        throw new Error("Download .db is only available for local OPFS/IndexedDB databases.");
      }
      const bytes = await vfs.exportBytes(sess.dbPath);
      return { filename: normalizeName(sess.dbPath), bytes };
    }

    throw new Error(`Unknown worker message type: ${type}`);
  });
}

// ============================================================================
// Follower RPC Client & Leader Election
// ============================================================================

function pruneLeaderRpcCache() {
  if (leaderRpcCache.size <= LEADER_RPC_CACHE_MAX) return;
  for (const [k, v] of leaderRpcCache.entries()) {
    if (v.state === "done") {
      leaderRpcCache.delete(k);
      if (leaderRpcCache.size <= LEADER_RPC_CACHE_MAX) break;
    }
  }
}

function sendFollowerRpc(type, payload = {}) {
  const reqId = `${TAB_ID}:${nextFollowerReqId++}`;
  const fullPayload = { ...payload, dbPath: payload.dbPath || myDbPath, mode: payload.mode || myMode };
  return new Promise((resolve, reject) => {
    const entry = {
      type,
      payload: fullPayload,
      resolve,
      reject,
      acked: false,
      timer: null,
      sendAndSchedule: null,
    };
    const sendOnce = () => {
      if (!followerPending.has(reqId)) return;
      if (role === "leader") {
        // We were promoted to leader while waiting — execute locally!
        followerPending.delete(reqId);
        if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
        leaderHandleCommand(TAB_ID, type, fullPayload).then(resolve, reject);
        return;
      }
      bc.postMessage({
        kind: "rpc",
        reqId,
        from: TAB_ID,
        type,
        payload: fullPayload,
      });
    };
    // Only retry unacknowledged RPCs before the leader channel is confirmed up
    // (initial leader boot / failover handoff) — never blindly resend live commands
    // every 250 ms while a slow synchronous R2 XHR is executing on the leader.
    const scheduleRetry = (attempt = 0) => {
      if (!followerPending.has(reqId) || entry.acked || (leaderConnected && type !== "openSession")) {
        return;
      }
      const delayMs = attempt === 0 ? 250 : attempt === 1 ? 500 : 1000;
      entry.timer = setTimeout(() => {
        entry.timer = null;
        if (!followerPending.has(reqId) || entry.acked) return;
        if (leaderConnected && type !== "openSession") return;
        if (attempt >= 60) {
          followerPending.delete(reqId);
          reject(new Error("Timed out waiting for OPFS leader tab"));
          return;
        }
        sendOnce();
        scheduleRetry(attempt + 1);
      }, delayMs);
    };
    entry.sendAndSchedule = () => {
      if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
      entry.acked = false;
      sendOnce();
      scheduleRetry(0);
    };
    followerPending.set(reqId, entry);
    entry.sendAndSchedule();
  });
}

function replayPendingFollowerRpcs() {
  for (const [reqId, entry] of Array.from(followerPending.entries())) {
    if (role === "leader") {
      followerPending.delete(reqId);
      if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
      leaderHandleCommand(TAB_ID, entry.type, entry.payload).then(entry.resolve, entry.reject);
    } else if (role === "follower") {
      entry.sendAndSchedule();
    }
  }
}

function setupBroadcastChannel() {
  if (bc) return;
  bc = new BroadcastChannel(RPC_CHANNEL);
  bc.onmessage = async (ev) => {
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;

    if (role === "leader") {
      if (msg.kind === "ping") {
        bc.postMessage({ kind: "pong", leaderId: TAB_ID });
        return;
      }
      if (msg.kind === "closeSession" && msg.from) {
        try {
          await leaderHandleCommand(msg.from, "closeSession", {});
        } catch {}
        return;
      }
      if (msg.kind === "rpc" && msg.from && msg.reqId) {
        // Acknowledge receipt immediately before any async await or blocking sync XHR
        // so the follower cancels any unacked boot/failover retry timer.
        bc.postMessage({ kind: "rpcAck", reqId: msg.reqId, to: msg.from, leaderId: TAB_ID });

        // Deduplicate by reqId so retried or replayed BroadcastChannel messages can
        // never execute the same write statement twice.
        const cached = leaderRpcCache.get(msg.reqId);
        if (cached) {
          if (cached.state === "done") {
            bc.postMessage({
              kind: "rpcRes",
              reqId: msg.reqId,
              to: msg.from,
              leaderId: TAB_ID,
              ok: cached.ok,
              ...(cached.ok ? { res: cached.res } : { error: cached.error }),
            });
          }
          return;
        }

        const cacheEntry = { state: "pending" };
        leaderRpcCache.set(msg.reqId, cacheEntry);
        try {
          const res = await leaderHandleCommand(msg.from, msg.type, msg.payload || {});
          cacheEntry.state = "done";
          cacheEntry.ok = true;
          cacheEntry.res = res;
          pruneLeaderRpcCache();
          bc.postMessage({
            kind: "rpcRes",
            reqId: msg.reqId,
            to: msg.from,
            leaderId: TAB_ID,
            ok: true,
            res,
          });
        } catch (err) {
          const error = err instanceof Error ? err.message : String(err);
          cacheEntry.state = "done";
          cacheEntry.ok = false;
          cacheEntry.error = error;
          pruneLeaderRpcCache();
          bc.postMessage({
            kind: "rpcRes",
            reqId: msg.reqId,
            to: msg.from,
            leaderId: TAB_ID,
            ok: false,
            error,
          });
        }
      }
      return;
    }

    // Follower or electing:
    if (msg.kind === "pong") {
      if (msg.leaderId && !activeLeaderId) activeLeaderId = msg.leaderId;
      if (onLeaderElectedResolve) {
        const fn = onLeaderElectedResolve;
        onLeaderElectedResolve = null;
        fn("follower");
      }
      return;
    }

    if (msg.kind === "leaderReady") {
      if (onLeaderElectedResolve) {
        const fn = onLeaderElectedResolve;
        onLeaderElectedResolve = null;
        fn("follower");
      }
      if (role === "follower") {
        const isFailover =
          leaderConnected &&
          (!activeLeaderId || (msg.leaderId && msg.leaderId !== activeLeaderId));
        if (msg.leaderId) activeLeaderId = msg.leaderId;
        if (isFailover) {
          // Previous leader closed and a new leader took over: re-open our session,
          // then replay any commands that were still pending when the old leader died.
          leaderConnected = false;
          try {
            const res = await sendFollowerRpc("openSession", { dbPath: myDbPath, mode: myMode });
            self.postMessage({
              type: "event",
              event: "failover",
              status: res.status,
            });
          } catch {}
          replayPendingFollowerRpcs();
        } else if (!leaderConnected) {
          // Initial leader finished booting while our first openSession was waiting.
          replayPendingFollowerRpcs();
        }
      } else if (msg.leaderId && !activeLeaderId) {
        activeLeaderId = msg.leaderId;
      }
      return;
    }

    if (msg.kind === "rpcAck" && msg.to === TAB_ID && msg.reqId) {
      leaderConnected = true;
      if (msg.leaderId) activeLeaderId = msg.leaderId;
      const entry = followerPending.get(msg.reqId);
      if (entry) {
        entry.acked = true;
        if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
      }
      return;
    }

    if (msg.kind === "rpcRes" && msg.to === TAB_ID && msg.reqId) {
      leaderConnected = true;
      if (msg.leaderId) activeLeaderId = msg.leaderId;
      const entry = followerPending.get(msg.reqId);
      if (!entry) return;
      followerPending.delete(msg.reqId);
      if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
      if (msg.ok) entry.resolve(msg.res);
      else entry.reject(new Error(msg.error || "Leader worker error"));
      return;
    }

    if (msg.kind === "stateSync" && role === "follower" && msg.sourcePeerId !== TAB_ID) {
      const snap = msg.dbSnapshots && msg.dbSnapshots[myDbPath];
      self.postMessage({
        type: "event",
        event: "statusUpdate",
        reason: msg.reason,
        partialStatus: {
          peers: msg.peers,
          ...(snap || {}),
        },
      });
    }
  };
}

async function initWithCoordination(wasmUrl, dbPath, mode) {
  myWasmUrl = wasmUrl || `./sqlite_mvcc.wasm?v=${COW_FORMAT_VERSION}`;
  myDbPath = dbPath || "/demo.db";
  myMode = mode || "box";

  const hasCoordination = Boolean(self.navigator?.locks && typeof BroadcastChannel !== "undefined");
  if (!hasCoordination) {
    role = "leader";
    leaderReadyPromise = bootLeaderEngine(myWasmUrl);
    return leaderHandleCommand(TAB_ID, "openSession", { dbPath: myDbPath, mode: myMode });
  }

  role = "electing";
  setupBroadcastChannel();

  const electionDone = new Promise((resolve) => {
    onLeaderElectedResolve = resolve;
  });

  // Check if another tab already holds the leader lock BEFORE calling request()
  // so we never mistake our own newly-granted lock for a remote leader.
  let alreadyHeldBeforeRequest = false;
  try {
    const state = await navigator.locks.query();
    alreadyHeldBeforeRequest = (state.held || []).some((l) => l.name === LEADER_LOCK);
  } catch {}

  // Request the exclusive leader lock and hold it until this worker terminates.
  navigator.locks.request(LEADER_LOCK, () => {
    const wasFollower = (role === "follower");
    role = "leader";
    leaderConnected = true;
    activeLeaderId = TAB_ID;
    leaderReadyPromise = bootLeaderEngine(myWasmUrl);

    if (onLeaderElectedResolve) {
      const fn = onLeaderElectedResolve;
      onLeaderElectedResolve = null;
      fn("leader");
    }

    if (wasFollower) {
      // Failover promotion: boot WASM + OPFS, reopen our session, announce to remaining followers.
      leaderHandleCommand(TAB_ID, "openSession", { dbPath: myDbPath, mode: myMode })
        .then((res) => {
          bc.postMessage({ kind: "leaderReady", leaderId: TAB_ID });
          self.postMessage({
            type: "event",
            event: "promoted",
            status: res.status,
          });
          replayPendingFollowerRpcs();
        })
        .catch((err) => {
          self.postMessage({
            type: "event",
            event: "error",
            error: err instanceof Error ? err.message : String(err),
          });
        });
    }

    // Never resolve so the browser holds the lock until this tab/worker closes.
    return new Promise(() => {});
  });

  if (alreadyHeldBeforeRequest && role === "electing") {
    if (onLeaderElectedResolve) {
      const fn = onLeaderElectedResolve;
      onLeaderElectedResolve = null;
      fn("follower");
    }
  }

  let pingTimer = null;
  if (role === "electing") {
    bc.postMessage({ kind: "ping", from: TAB_ID });
    pingTimer = setInterval(() => {
      if (role === "electing") bc.postMessage({ kind: "ping", from: TAB_ID });
      else { clearInterval(pingTimer); pingTimer = null; }
    }, 200);
  }

  const chosen = await electionDone;
  if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
  if (chosen === "leader") {
    const res = await leaderHandleCommand(TAB_ID, "openSession", { dbPath: myDbPath, mode: myMode });
    bc.postMessage({ kind: "leaderReady", leaderId: TAB_ID });
    return res;
  }

  role = "follower";
  const res = await sendFollowerRpc("openSession", { dbPath: myDbPath, mode: myMode });
  return res;
}

function updateLocalPrefsFromStatus(res) {
  if (res && res.status) {
    if (res.status.dbPath) myDbPath = res.status.dbPath;
    if (res.status.mode) myMode = res.status.mode;
  }
}

if (typeof self !== "undefined") {
  self.onmessage = async (ev) => {
    const { id, type, ...payload } = ev.data;
    if (type === "bye") {
      if (role === "follower" && bc) {
        bc.postMessage({ kind: "closeSession", from: TAB_ID });
      }
      return;
    }

    try {
      let res;
      if (type === "init") {
        res = await initWithCoordination(payload.wasmUrl, payload.dbPath, payload.mode);
      } else if (role === "leader") {
        res = await leaderHandleCommand(TAB_ID, type, payload);
      } else if (role === "follower") {
        res = await sendFollowerRpc(type, payload);
      } else {
        throw new Error("Worker not initialized");
      }

      updateLocalPrefsFromStatus(res);

      if (type === "exportDb" && res.bytes instanceof Uint8Array) {
        self.postMessage({ id, ok: true, ...res }, [res.bytes.buffer]);
        return;
      }
      self.postMessage({ id, ok: true, ...res });
    } catch (err) {
      self.postMessage({
        id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };
}
