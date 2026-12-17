// Dedicated Web Worker for the sqlite-mvcc Agentic Database Studio (`/agents`).
// Hosts freestanding `sqlite_mvcc.wasm` against an in-memory object store (`mem://agent_studio`)
// via the direct exported `sqlite3_*` C API, exposing typed SQL query results and live
// object-store telemetry (manifests, segments, CAS PUTs, bytes) on every operation.

const td = new TextDecoder("utf-8");
const te = new TextEncoder();

const SQLITE_OK = 0;
const SQLITE_ROW = 100;
const SQLITE_DONE = 101;
const SQLITE_INTEGER = 1;
const SQLITE_FLOAT = 2;
const SQLITE_TEXT = 3;
const SQLITE_BLOB = 4;
const SQLITE_NULL = 5;
const SQLITE_OPEN_READONLY = 1;
const SQLITE_OPEN_READWRITE = 2;
const SQLITE_OPEN_CREATE = 4;

let wasmModule = null;
let instance = null;
let exp = null;
let memory = null;
let dbPtr = 0;
let snapDbs = new Map(); // snapName -> readonly sqlite3* handle
let dbUri = "";
let objHost = null;
let runSeq = 0;

function createMemoryObjHost() {
  const PAGE_SIZE = 4096;
  const objects = new Map(); // `${base}/${relKey}` -> { data: Uint8Array, etag: string, updatedAt: number }
  const handles = new Map(); // handle -> { base: string, headRelKey: string }
  let nextHandle = 1;
  let etagSeq = 0;

  function parseBasePrefix(uri) {
    const q = uri.indexOf("?");
    const noQuery = q >= 0 ? uri.slice(0, q) : uri;
    return noQuery
      .replace(/^(mem|s3):\/\//i, "")
      .replace(/^\/+/, "")
      .replace(/\/+$/, "");
  }

  function casObject(base, rel, expEtag, data) {
    const cleanRel = rel.replace(/^\/+/, "");
    const key = `${base}/${cleanRel}`;
    const cur = objects.get(key);
    if (!expEtag) {
      if (cur) return { status: -2 };
    } else {
      if (!cur || cur.etag !== expEtag) return { status: -2 };
    }
    const etag = `"e${++etagSeq}"`;
    objects.set(key, { data: new Uint8Array(data), etag, updatedAt: Date.now() });
    host.casPuts++;
    return { status: etag.length, etag };
  }

  const host = {
    casPuts: 0,
    segPuts: 0,
    segDeletes: 0,
    metaDeletes: 0,
    objects,

    open(uri) {
      const base = parseBasePrefix(uri);
      if (!base) return 0;
      const h = nextHandle++;
      handles.set(h, { base, headRelKey: "meta/head" });
      return h;
    },

    close(h) {
      handles.delete(h);
    },

    setHeadRelKey(h, rel) {
      const entry = handles.get(h);
      if (!entry || !rel) return -1;
      entry.headRelKey = rel.replace(/^\/+/, "");
      return 0;
    },

    getHead(h, inmEtag) {
      const entry = handles.get(h);
      if (!entry) return { status: -1 };
      const cur = objects.get(`${entry.base}/${entry.headRelKey}`);
      if (!cur) return { status: -3 };
      if (inmEtag && cur.etag === inmEtag) return { status: -4 };
      return { status: cur.data.length, data: new Uint8Array(cur.data), etag: cur.etag };
    },

    readPage(h, segId, pageIdx, dst) {
      const entry = handles.get(h);
      if (!entry) return -1;
      const cur = objects.get(`${entry.base}/seg/${segId}.cow`);
      if (!cur) return -3;
      const off = Number(pageIdx) * PAGE_SIZE;
      if (off < 0 || off >= cur.data.length) return -3;
      const n = Math.min(PAGE_SIZE, cur.data.length - off, dst.length);
      dst.set(cur.data.subarray(off, off + n), 0);
      return n;
    },

    putSeg(h, segId, data) {
      const entry = handles.get(h);
      if (!entry) return -1;
      const key = `${entry.base}/seg/${segId}.cow`;
      if (objects.has(key)) return -2;
      objects.set(key, { data: new Uint8Array(data), etag: `"e${++etagSeq}"`, updatedAt: Date.now() });
      host.segPuts++;
      return 0;
    },

    casHead(h, expEtag, data) {
      const entry = handles.get(h);
      if (!entry) return { status: -1 };
      return casObject(entry.base, entry.headRelKey, expEtag, data);
    },

    deleteSeg(h, segId) {
      const entry = handles.get(h);
      if (!entry) return -1;
      const key = `${entry.base}/seg/${segId}.cow`;
      if (objects.delete(key)) host.segDeletes++;
      return 0;
    },

    getMeta(h, rel) {
      const entry = handles.get(h);
      if (!entry) return { status: -1 };
      const cur = objects.get(`${entry.base}/${rel.replace(/^\/+/, "")}`);
      if (!cur) return { status: -3 };
      return { status: cur.data.length, data: new Uint8Array(cur.data), etag: cur.etag };
    },

    casMeta(h, rel, expEtag, data) {
      const entry = handles.get(h);
      if (!entry) return { status: -1 };
      return casObject(entry.base, rel, expEtag, data);
    },

    deleteMeta(h, rel) {
      const entry = handles.get(h);
      if (!entry) return -1;
      const key = `${entry.base}/${rel.replace(/^\/+/, "")}`;
      if (objects.delete(key)) host.metaDeletes++;
      return 0;
    },

    snapshot() {
      const items = [];
      let totalBytes = 0;
      let segCount = 0;
      let segBytes = 0;
      let headCount = 0;
      let snapCount = 0;
      for (const [fullKey, v] of objects.entries()) {
        const slash = fullKey.indexOf("/");
        const rel = slash >= 0 ? fullKey.slice(slash + 1) : fullKey;
        const size = v.data.length;
        totalBytes += size;
        let kind = "meta";
        if (rel.startsWith("seg/")) {
          kind = "segment";
          segCount++;
          segBytes += size;
        } else if (rel === "meta/registry") {
          kind = "registry";
        } else if (rel === "meta/head") {
          kind = "main_head";
          headCount++;
        } else if (rel.startsWith("meta/heads/")) {
          kind = "branch_head";
          headCount++;
        } else if (rel.startsWith("meta/snaps/")) {
          kind = "snapshot";
          snapCount++;
        }
        items.push({ key: rel, kind, bytes: size, etag: v.etag });
      }
      items.sort((a, b) => a.key.localeCompare(b.key));
      return {
        totalObjects: items.length,
        totalBytes,
        segCount,
        segBytes,
        headCount,
        snapCount,
        casPuts: host.casPuts,
        segPuts: host.segPuts,
        segDeletes: host.segDeletes,
        metaDeletes: host.metaDeletes,
        items,
      };
    },
  };

  return host;
}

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

function allocBytes(u8) {
  const ptr = exp.sqlite3_malloc(u8.length + 1);
  if (!ptr) throw new Error("wasm out of memory");
  const view = new Uint8Array(memory.buffer, ptr, u8.length + 1);
  view.set(u8);
  view[u8.length] = 0;
  return ptr;
}

async function bootInstance(wasmUrl) {
  if (!wasmModule) {
    const resp = await fetch(wasmUrl || "./sqlite_mvcc.wasm", { cache: "no-store" });
    if (!resp.ok) throw new Error(`Failed to fetch ${wasmUrl}: HTTP ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    wasmModule = await WebAssembly.compile(bytes);
  }
  objHost = createMemoryObjHost();

  const imports = {
    env: {
      host_write() {},
      host_unix_millis() {
        return BigInt(Date.now());
      },
      host_local_offset_seconds(unixSec) {
        const d = new Date(Number(unixSec) * 1000);
        return BigInt(-d.getTimezoneOffset() * 60);
      },
      host_io_exists() { return 0; },
      host_io_open() { return -1; },
      host_io_close() { return 0; },
      host_io_pread() { return -1n; },
      host_io_pwrite() { return -1n; },
      host_io_sync() { return -1; },
      host_io_size() { return -1n; },
      host_io_truncate() { return -1; },
      host_obj_open(uriPtr, uriLen) {
        return objHost.open(readStr(uriPtr, uriLen));
      },
      host_obj_close(h) {
        objHost.close(h);
      },
      host_obj_get_head(h, inmPtr, inmLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        const inm = inmLen > 0 ? readStr(inmPtr, inmLen) : "";
        const res = objHost.getHead(h, inm);
        if (res.status < 0) return res.status;
        const n = Math.min(res.data.length, dcap);
        new Uint8Array(memory.buffer, dataPtr, dcap).set(res.data.subarray(0, n), 0);
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, etagPtr, ecap).set(etBytes.subarray(0, en), 0);
        new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
        return n;
      },
      host_obj_read_page(h, segId, pageIdx, bufPtr, cap) {
        return objHost.readPage(h, segId, pageIdx, new Uint8Array(memory.buffer, bufPtr, cap));
      },
      host_obj_put_seg(h, segId, dataPtr, len) {
        return objHost.putSeg(h, segId, new Uint8Array(memory.buffer, dataPtr, len));
      },
      host_obj_cas_head(h, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const res = objHost.casHead(h, expEtag, new Uint8Array(memory.buffer, dataPtr, len));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_seg(h, segId) {
        return objHost.deleteSeg(h, segId);
      },
      host_obj_set_head_rel_key(h, relPtr, relLen) {
        return objHost.setHeadRelKey(h, readStr(relPtr, relLen));
      },
      host_obj_get_meta(h, relPtr, relLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const res = objHost.getMeta(h, rel);
        if (res.status < 0) return res.status;
        if (res.data.length > dcap) return res.data.length;
        new Uint8Array(memory.buffer, dataPtr, dcap).set(res.data, 0);
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, etagPtr, ecap).set(etBytes.subarray(0, en), 0);
        new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
        return res.data.length;
      },
      host_obj_cas_meta(h, relPtr, relLen, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const res = objHost.casMeta(h, rel, expEtag, new Uint8Array(memory.buffer, dataPtr, len));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_meta(h, relPtr, relLen) {
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        return objHost.deleteMeta(h, rel);
      },
    },
  };

  instance = await WebAssembly.instantiate(wasmModule, imports);
  exp = instance.exports;
  memory = exp.memory;

  dbUri = `mem://agent_studio_${++runSeq}`;
  const uriPtr = allocBytes(te.encode(dbUri));
  const outPtr = exp.sqlite3_malloc(8);
  try {
    const rc = exp.sqlite3_open_v2(uriPtr, outPtr, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 0);
    if (rc !== SQLITE_OK) {
      throw new Error(`sqlite3_open_v2 failed (rc=${rc})`);
    }
    dbPtr = new DataView(memory.buffer).getUint32(outPtr, true);
  } finally {
    exp.sqlite3_free(uriPtr);
    exp.sqlite3_free(outPtr);
  }

  return {
    version: readCStr(exp.sqlite3_libversion()),
    dbUri,
    wasmBytes: memory.buffer.byteLength,
    objStore: objHost.snapshot(),
  };
}

// Execute a single- or multi-statement SQL string using `sqlite3_prepare_v2` + `pzTail`
// so every result set returns exact typed JS values and errors report the exact SQLite errmsg.
function runSql(sql, params = null, targetDb = dbPtr) {
  if (!targetDb) throw new Error("Database not initialized");
  const t0 = performance.now();
  const encoded = te.encode(String(sql || ""));
  const bufPtr = allocBytes(encoded);
  const pStmt = exp.sqlite3_malloc(8);
  const pTail = exp.sqlite3_malloc(8);
  const results = [];
  let curPtr = bufPtr;
  const endPtr = bufPtr + encoded.length;
  let boundUsed = false;

  try {
    while (curPtr < endPtr) {
      new DataView(memory.buffer).setUint32(pStmt, 0, true);
      new DataView(memory.buffer).setUint32(pTail, 0, true);
      const rcPrep = exp.sqlite3_prepare_v2(targetDb, curPtr, endPtr - curPtr, pStmt, pTail);
      if (rcPrep !== SQLITE_OK) {
        const msg = readCStr(exp.sqlite3_errmsg(targetDb)) || `SQLite error ${rcPrep}`;
        return {
          ok: false,
          rc: rcPrep,
          error: msg,
          results,
          elapsedMs: performance.now() - t0,
          objStore: objHost.snapshot(),
        };
      }
      const dv = new DataView(memory.buffer);
      const stmt = dv.getUint32(pStmt, true);
      const nextPtr = dv.getUint32(pTail, true);
      curPtr = nextPtr > curPtr ? nextPtr : endPtr;
      if (!stmt) continue;

      try {
        if (params && Array.isArray(params) && !boundUsed) {
          boundUsed = true;
          for (let i = 0; i < params.length; i++) {
            const idx = i + 1;
            const v = params[i];
            if (v === null || v === undefined) {
              exp.sqlite3_bind_null(stmt, idx);
            } else if (typeof v === "number") {
              if (Number.isInteger(v)) exp.sqlite3_bind_int64(stmt, idx, BigInt(v));
              else exp.sqlite3_bind_double(stmt, idx, v);
            } else if (typeof v === "bigint") {
              exp.sqlite3_bind_int64(stmt, idx, v);
            } else {
              const sBytes = te.encode(String(v));
              const sp = allocBytes(sBytes);
              try {
                // Explicit byte length triggers unconditional copy in sqlite3_bind_text64
                exp.sqlite3_bind_text(stmt, idx, sp, sBytes.length, 0);
              } finally {
                exp.sqlite3_free(sp);
              }
            }
          }
        }

        let ncols = 0;
        let columns = [];
        const rows = [];
        while (true) {
          const rcStep = exp.sqlite3_step(stmt);
          if (rcStep === SQLITE_ROW) {
            if (columns.length === 0) {
              ncols = exp.sqlite3_column_count(stmt);
              columns = new Array(ncols);
              for (let c = 0; c < ncols; c++) {
                columns[c] = readCStr(exp.sqlite3_column_name(stmt, c));
              }
            }
            const row = new Array(ncols);
            for (let c = 0; c < ncols; c++) {
              const t = exp.sqlite3_column_type(stmt, c);
              if (t === SQLITE_NULL) {
                row[c] = null;
              } else if (t === SQLITE_INTEGER) {
                const bi = exp.sqlite3_column_int64(stmt, c);
                row[c] = bi >= -9007199254740991n && bi <= 9007199254740991n ? Number(bi) : bi.toString();
              } else if (t === SQLITE_FLOAT) {
                row[c] = exp.sqlite3_column_double(stmt, c);
              } else if (t === SQLITE_BLOB) {
                const nbytes = exp.sqlite3_column_bytes(stmt, c);
                row[c] = `<BLOB ${nbytes}B>`;
              } else {
                const tp = exp.sqlite3_column_text(stmt, c);
                const nb = exp.sqlite3_column_bytes(stmt, c);
                row[c] = tp && nb > 0 ? readStr(tp, nb) : "";
              }
            }
            rows.push(row);
          } else if (rcStep === SQLITE_DONE) {
            if (columns.length === 0) {
              ncols = exp.sqlite3_column_count(stmt);
              if (ncols > 0) {
                columns = new Array(ncols);
                for (let c = 0; c < ncols; c++) {
                  columns[c] = readCStr(exp.sqlite3_column_name(stmt, c));
                }
              }
            }
            break;
          } else {
            const msg = readCStr(exp.sqlite3_errmsg(targetDb)) || `SQLite step error ${rcStep}`;
            return {
              ok: false,
              rc: rcStep,
              error: msg,
              results,
              elapsedMs: performance.now() - t0,
              objStore: objHost.snapshot(),
            };
          }
        }

        if (ncols > 0) {
          results.push({ columns, rows });
        }
      } finally {
        exp.sqlite3_finalize(stmt);
      }
    }

    return {
      ok: true,
      rc: SQLITE_OK,
      changes: exp.sqlite3_changes(targetDb),
      results,
      elapsedMs: performance.now() - t0,
      objStore: objHost.snapshot(),
    };
  } finally {
    exp.sqlite3_free(bufPtr);
    exp.sqlite3_free(pStmt);
    exp.sqlite3_free(pTail);
  }
}

function qStr(s) {
  return "'" + String(s ?? "").replace(/'/g, "''") + "'";
}

function collectGraphMeta() {
  const bRes = runSql("SELECT name, parent, fork_txid, expires_at_ms, is_current FROM db_branches();");
  const sRes = runSql("SELECT name, source_branch, txid FROM db_snapshots();");
  const branches = bRes.ok && bRes.results[0]
    ? bRes.results[0].rows.map(([name, parent, forkTxid, expiresAtMs, isCurrent]) => ({
        name: String(name),
        parent: parent ? String(parent) : "",
        txid: Number(forkTxid || 0),
        expiresAtMs: Number(expiresAtMs || 0),
        isCurrent: Number(isCurrent || 0) === 1,
      }))
    : [];
  const snapshots = sRes.ok && sRes.results[0]
    ? sRes.results[0].rows.map(([name, sourceBranch, txid]) => ({
        name: String(name),
        source: sourceBranch ? String(sourceBranch) : "",
        txid: Number(txid || 0),
      }))
    : [];
  return { branches, snapshots };
}

function getOrOpenSnapshotDb(snapName) {
  if (snapDbs.has(snapName)) return snapDbs.get(snapName);
  const snapUri = `${dbUri}?snapshot=${encodeURIComponent(snapName)}`;
  const uriPtr = allocBytes(te.encode(snapUri));
  const outPtr = exp.sqlite3_malloc(8);
  try {
    const rc = exp.sqlite3_open_v2(uriPtr, outPtr, SQLITE_OPEN_READONLY, 0);
    if (rc !== SQLITE_OK) {
      const h = new DataView(memory.buffer).getUint32(outPtr, true);
      const msg = h ? readCStr(exp.sqlite3_errmsg(h)) : `failed to open snapshot '${snapName}' (rc=${rc})`;
      if (h) try { exp.sqlite3_close(h); } catch {}
      throw new Error(msg);
    }
    const h = new DataView(memory.buffer).getUint32(outPtr, true);
    snapDbs.set(snapName, h);
    return h;
  } finally {
    exp.sqlite3_free(uriPtr);
    exp.sqlite3_free(outPtr);
  }
}

function closeAllDbs() {
  if (exp) {
    for (const h of snapDbs.values()) {
      try { exp.sqlite3_close(h); } catch {}
    }
    snapDbs.clear();
    if (dbPtr) {
      try { exp.sqlite3_close(dbPtr); } catch {}
      dbPtr = 0;
    }
  }
}

function loadCodeDbSeed(seed) {
  const t0 = performance.now();
  const schemaSql = `
    CREATE TABLE IF NOT EXISTS modules (
      id INTEGER PRIMARY KEY,
      mod_path TEXT UNIQUE NOT NULL,
      lang TEXT NOT NULL,
      was_expanded INTEGER NOT NULL,
      header_text TEXT NOT NULL,
      footer_text TEXT NOT NULL,
      source_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS defs (
      id INTEGER PRIMARY KEY,
      qname TEXT UNIQUE NOT NULL,
      mod_path TEXT NOT NULL,
      name TEXT NOT NULL,
      kind TEXT NOT NULL,
      decl_ord INTEGER NOT NULL,
      sig_hash TEXT NOT NULL,
      body_hash TEXT NOT NULL,
      sig_text TEXT NOT NULL,
      effects_text TEXT NOT NULL,
      is_unsafe INTEGER NOT NULL,
      line_start INTEGER NOT NULL,
      obl_count INTEGER NOT NULL,
      z3_count INTEGER NOT NULL,
      z3_ms REAL NOT NULL,
      source TEXT NOT NULL,
      emb BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ifaces (
      id INTEGER PRIMARY KEY,
      qname TEXT UNIQUE NOT NULL,
      mod_path TEXT NOT NULL,
      name TEXT NOT NULL,
      kind TEXT NOT NULL,
      sig_hash TEXT NOT NULL,
      sig_text TEXT NOT NULL,
      effects_text TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS calls (
      id INTEGER PRIMARY KEY,
      caller_qname TEXT NOT NULL,
      callee_qname TEXT NOT NULL,
      mod_path TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS obligations (
      id INTEGER PRIMARY KEY,
      qname TEXT NOT NULL,
      mod_path TEXT NOT NULL,
      ord INTEGER NOT NULL,
      canon_key TEXT NOT NULL,
      reason TEXT NOT NULL,
      goal_text TEXT NOT NULL,
      tier TEXT NOT NULL,
      z3_ms REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS proofs (
      id INTEGER PRIMARY KEY,
      canon_key TEXT UNIQUE NOT NULL,
      solver_ver TEXT NOT NULL,
      rlimit INTEGER NOT NULL,
      verdict TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_defs_mod ON defs(mod_path);
    CREATE INDEX IF NOT EXISTS idx_defs_kind ON defs(kind);
    CREATE INDEX IF NOT EXISTS idx_ifaces_mod ON ifaces(mod_path);
    CREATE INDEX IF NOT EXISTS idx_calls_caller ON calls(caller_qname);
    CREATE INDEX IF NOT EXISTS idx_calls_callee ON calls(callee_qname);
    CREATE INDEX IF NOT EXISTS idx_obls_qname ON obligations(qname);
    CREATE INDEX IF NOT EXISTS idx_obls_canon ON obligations(canon_key);
    CREATE INDEX IF NOT EXISTS idx_defs_fts ON defs USING fts(qname, mod_path, name, sig_text, effects_text, source) WITH (tokenizer='code');
    CREATE INDEX IF NOT EXISTS idx_defs_vec ON defs USING vec_flat(emb) WITH (dims=${Number(seed.emb_dims || 32)}, metric='cosine');
  `;
  const sRes = runSql(schemaSql);
  if (!sRes.ok) return sRes;

  const bRes = runSql("BEGIN;");
  if (!bRes.ok) return bRes;
  try {
    for (const m of seed.modules || []) {
      const r = runSql(
        "INSERT OR REPLACE INTO modules (id, mod_path, lang, was_expanded, header_text, footer_text, source_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        [m.id, m.mod_path, m.lang, m.was_expanded, m.header_text, m.footer_text, m.source_hash]
      );
      if (!r.ok) throw new Error(r.error);
    }
    for (const d of seed.defs || []) {
      const embLit = "[" + (d.emb || []).join(",") + "]";
      const r = runSql(
        "INSERT OR REPLACE INTO defs (id, qname, mod_path, name, kind, decl_ord, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source, emb) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, vec_f32(?17))",
        [
          d.id, d.qname, d.mod_path, d.name, d.kind, d.decl_ord,
          d.sig_hash, d.body_hash, d.sig_text, d.effects_text,
          d.is_unsafe, d.line_start, d.obl_count, d.z3_count, d.z3_ms,
          d.source, embLit,
        ]
      );
      if (!r.ok) throw new Error(r.error);
      const ir = runSql(
        "INSERT OR REPLACE INTO ifaces (id, qname, mod_path, name, kind, sig_hash, sig_text, effects_text) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        [d.id, d.qname, d.mod_path, d.name, d.kind, d.sig_hash, d.sig_text, d.effects_text]
      );
      if (!ir.ok) throw new Error(ir.error);
    }
    for (const c of seed.calls || []) {
      const r = runSql(
        "INSERT OR IGNORE INTO calls (id, caller_qname, callee_qname, mod_path) VALUES (?1, ?2, ?3, ?4)",
        [c.id, c.caller_qname, c.callee_qname, c.mod_path]
      );
      if (!r.ok) throw new Error(r.error);
    }
    for (const o of seed.obligations || []) {
      const r = runSql(
        "INSERT OR REPLACE INTO obligations (id, qname, mod_path, ord, canon_key, reason, goal_text, tier, z3_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        [o.id, o.qname, o.mod_path, o.ord, o.canon_key, o.reason, o.goal_text, o.tier, o.z3_ms]
      );
      if (!r.ok) throw new Error(r.error);
    }
    for (const p of seed.proofs || []) {
      const r = runSql(
        "INSERT OR IGNORE INTO proofs (id, canon_key, solver_ver, rlimit, verdict) VALUES (?1, ?2, ?3, ?4, 'proven')",
        [p.id, p.canon_key, p.solver_ver, p.rlimit]
      );
      if (!r.ok) throw new Error(r.error);
    }
    const cRes = runSql("COMMIT;");
    if (!cRes.ok) throw new Error(cRes.error);
  } catch (err) {
    runSql("ROLLBACK;");
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      elapsedMs: performance.now() - t0,
      objStore: objHost.snapshot(),
    };
  }

  runSql("PRAGMA fts_optimize('idx_defs_fts');");
  runSql("CREATE SNAPSHOT IF NOT EXISTS v0;");
  return {
    ok: true,
    elapsedMs: performance.now() - t0,
    counts: {
      modules: (seed.modules || []).length,
      defs: (seed.defs || []).length,
      calls: (seed.calls || []).length,
      obligations: (seed.obligations || []).length,
      proofs: (seed.proofs || []).length,
    },
    objStore: objHost.snapshot(),
  };
}

self.onmessage = async (ev) => {
  const { id, type, wasmUrl, sql, params, branch, snapshot, seed, seedUrl } = ev.data || {};
  try {
    if (type === "init" || type === "reset") {
      closeAllDbs();
      const info = await bootInstance(wasmUrl);
      const meta = collectGraphMeta();
      self.postMessage({ id, ok: true, ...info, ...meta });
      return;
    }
    if (type === "loadCodeDbSeed") {
      let data = seed;
      if (!data && seedUrl) {
        const resp = await fetch(seedUrl);
        if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${seedUrl}`);
        data = await resp.json();
      }
      const res = loadCodeDbSeed(data);
      const meta = collectGraphMeta();
      self.postMessage({ id, ...res, ...meta });
      return;
    }
    if (type === "execOnSnapshot") {
      const sname = String(snapshot || "");
      const sdb = getOrOpenSnapshotDb(sname);
      const res = runSql(sql, params, sdb);
      const meta = collectGraphMeta();
      self.postMessage({ id, ...res, ...meta });
      return;
    }
    if (type === "execOnBranch") {
      const target = String(branch || "main");
      const sw = runSql(`USE BRANCH ${qStr(target)};`);
      if (!sw.ok) {
        const meta = collectGraphMeta();
        self.postMessage({
          id,
          ok: false,
          rc: sw.rc,
          error: sw.error.includes("active transaction")
            ? `active transaction open on another pane — COMMIT or ROLLBACK it before running on '${target}'`
            : sw.error,
          results: [],
          elapsedMs: sw.elapsedMs,
          objStore: objHost.snapshot(),
          ...meta,
        });
        return;
      }
      const res = runSql(sql, params);
      const meta = collectGraphMeta();
      self.postMessage({ id, ...res, ...meta });
      return;
    }
    if (type === "query") {
      const res = runSql(sql, params);
      self.postMessage({ id, ...res });
      return;
    }
    if (type === "objStore") {
      self.postMessage({ id, ok: true, objStore: objHost ? objHost.snapshot() : null });
      return;
    }
    throw new Error(`Unknown worker command: ${type}`);
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
