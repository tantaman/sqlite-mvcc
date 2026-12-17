#!/usr/bin/env node
// End-to-end Node WASM test for `build/wasm/sqlite_mvcc_lib.wasm`:
//   1. Pure-async R2 object store via DB_OBJ_MISS (-5) faulting rounds + staged async write flush
//      (no synchronous XHR/network I/O — exact protocol used by Cloudflare Workers + browser Worker).
//   2. Public (`s3://pub`) + ATTACHed Private (`s3://priv` AS priv) + local VFS (`ATTACH '/explore.db' AS local_explore`).
//   3. Indexed WHERE / ORDER BY ... LIMIT pushdown on `priv.*` (asserting low page GET count vs full scan)
//      and top-N UNION ALL across `main` + `priv`.
//   4. Zero-GET post-mutation handoff via `sqlite3_mvcc_head_snapshot` -> `sqlite3_mvcc_apply_remote_head`
//      for both `main` and `priv` (including inline-delta commits and packed-segment commits).
//   5. Staged async CAS flush + simulated HTTP 412 conflict retry.
//   6. Schema-qualified `PRAGMA priv.sync_remote` and `PRAGMA priv.max_stale_ms` automatic staleness sync.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = process.argv[2] || path.resolve(__dirname, "../../build/wasm/sqlite_mvcc_lib.wasm");
const wasmModule = new WebAssembly.Module(fs.readFileSync(wasmPath));

const td = new TextDecoder("utf-8");
const te = new TextEncoder();

const SQLITE_OK = 0;
const SQLITE_ROW = 100;
const SQLITE_DONE = 101;
const SQLITE_OPEN_READWRITE = 0x00000002;
const SQLITE_OPEN_CREATE = 0x00000004;
const SQLITE_INTEGER = 1;
const SQLITE_FLOAT = 2;
const SQLITE_TEXT = 3;
const SQLITE_BLOB = 4;
const SQLITE_NULL = 5;

const DB_OBJ_MISS = -5;
const WASM_MISS_KIND_HEAD = 0;
const WASM_MISS_KIND_PAGE = 1;
const PAGE_SIZE = 4096;

function baseObjUri(uri) {
  const q = uri.indexOf("?");
  return (q >= 0 ? uri.slice(0, q) : uri).replace(/\/+$/, "");
}

// Simulated async Cloudflare R2 bucket (shared across writer and reader instances)
class AsyncR2Store {
  constructor() {
    this.heads = new Map(); // `${uri}#${relKey}` -> { data: Uint8Array, etag: string }
    this.segs = new Map();  // `${uri}#${segId}` -> Uint8Array
    this.etagSeq = 0;
    this.counts = { getHead: 0, getHead304: 0, getPage: 0, putSeg: 0, casHead: 0, cas412: 0 };
  }

  resetCounts() {
    for (const k of Object.keys(this.counts)) this.counts[k] = 0;
  }

  async getHead(uri, relKey = "meta/head", inmEtag = "") {
    await new Promise((r) => setTimeout(r, 1));
    this.counts.getHead++;
    const entry = this.heads.get(`${baseObjUri(uri)}#${relKey}`);
    if (!entry) return { status: 404, data: null, etag: "" };
    if (inmEtag && entry.etag === inmEtag) {
      this.counts.getHead304++;
      return { status: 304, data: null, etag: entry.etag };
    }
    return { status: 200, data: new Uint8Array(entry.data), etag: entry.etag };
  }

  async getPage(uri, segId, pageIdx) {
    await new Promise((r) => setTimeout(r, 1));
    this.counts.getPage++;
    const seg = this.segs.get(`${baseObjUri(uri)}#${segId}`);
    if (!seg) return null;
    const off = Number(pageIdx) * PAGE_SIZE;
    if (off >= seg.length) return null;
    return new Uint8Array(seg.subarray(off, Math.min(off + PAGE_SIZE, seg.length)));
  }

  async putSeg(uri, segId, data) {
    await new Promise((r) => setTimeout(r, 1));
    const key = `${baseObjUri(uri)}#${segId}`;
    if (this.segs.has(key)) return { ok: false, conflict: true };
    this.segs.set(key, new Uint8Array(data));
    this.counts.putSeg++;
    return { ok: true };
  }

  async casHead(uri, relKey, expEtag, data) {
    await new Promise((r) => setTimeout(r, 1));
    const key = `${baseObjUri(uri)}#${relKey}`;
    const cur = this.heads.get(key);
    if (!expEtag) {
      if (cur) {
        this.counts.cas412++;
        return { ok: false, conflict: true };
      }
    } else if (!cur || cur.etag !== expEtag) {
      this.counts.cas412++;
      return { ok: false, conflict: true };
    }
    const etag = `"r2-${++this.etagSeq}"`;
    this.heads.set(key, { data: new Uint8Array(data), etag });
    this.counts.casHead++;
    return { ok: true, etag };
  }

  async deleteSeg(uri, segId) {
    await new Promise((r) => setTimeout(r, 1));
    this.segs.delete(`${baseObjUri(uri)}#${segId}`);
  }
}

// In-memory local VFS simulating OPFS SyncAccessHandle for local_explore
class LocalMemVfs {
  constructor() {
    this.files = new Map(); // path -> Uint8Array
    this.fds = new Map();   // fd -> path
    this.nextFd = 1;
  }
  exists(path) { return this.files.has(path) ? 1 : 0; }
  open(path) {
    if (!this.files.has(path)) this.files.set(path, new Uint8Array(0));
    const fd = this.nextFd++;
    this.fds.set(fd, path);
    return fd;
  }
  close(fd) { this.fds.delete(fd); return 0; }
  size(fd) {
    const f = this.files.get(this.fds.get(fd));
    return f ? BigInt(f.length) : -1n;
  }
  pread(fd, dst, offset) {
    const f = this.files.get(this.fds.get(fd));
    if (!f) return -1n;
    const off = Number(offset);
    if (off >= f.length) return 0n;
    const n = Math.min(dst.length, f.length - off);
    dst.set(f.subarray(off, off + n), 0);
    return BigInt(n);
  }
  pwrite(fd, src, offset) {
    const path = this.fds.get(fd);
    const f = this.files.get(path);
    if (!f) return -1n;
    const off = Number(offset);
    const end = off + src.length;
    let buf = f;
    if (end > buf.length) {
      buf = new Uint8Array(end);
      buf.set(f, 0);
      this.files.set(path, buf);
    }
    buf.set(src, off);
    return BigInt(src.length);
  }
  truncate(fd, newSize) {
    const path = this.fds.get(fd);
    const f = this.files.get(path);
    if (!f) return -1;
    const sz = Number(newSize);
    const next = new Uint8Array(sz);
    next.set(f.subarray(0, Math.min(f.length, sz)), 0);
    this.files.set(path, next);
    return 0;
  }
  sync(_fd) { return 0; }
}

// Async WASM sqlite-mvcc driver with DB_OBJ_MISS faulting + staged async write flush
class AsyncSqliteClient {
  constructor(r2, { allowRemoteWrites = false, vfs = new LocalMemVfs() } = {}) {
    this.r2 = r2;
    this.allowRemoteWrites = allowRemoteWrites;
    this.vfs = vfs;
    this.nextHandle = 1;
    this.handleToUri = new Map();
    this.handleRelKey = new Map();
    this.headCache = new Map(); // `${uri}#${relKey}` -> { status: 200|404|304, data, etag }
    this.pageCache = new Map(); // `${uri}#${segId}#${pageIdx}` -> Uint8Array | null
    this.stagedSegs = [];       // { uri, segId, data }
    this.stagedHeads = [];      // { uri, relKey, expEtag, data }
    this.stagedDeletes = [];    // { uri, segId }
    this.pendingInmEtag = new Map(); // `${uri}#${relKey}` -> inmEtag

    const self = this;
    let mem = null;
    const readStr = (p, n) => td.decode(new Uint8Array(mem.buffer, p, n));

    const imports = {
      env: {
        host_unix_millis: () => BigInt(Date.now()),
        host_local_offset_seconds: () => 0,

        host_io_exists: (p, n) => self.vfs.exists(readStr(p, n)),
        host_io_open: (p, n, _f) => self.vfs.open(readStr(p, n)),
        host_io_close: (fd) => self.vfs.close(fd),
        host_io_size: (fd) => self.vfs.size(fd),
        host_io_pread: (fd, buf, len, off) => self.vfs.pread(fd, new Uint8Array(mem.buffer, buf, len), off),
        host_io_pwrite: (fd, buf, len, off) => self.vfs.pwrite(fd, new Uint8Array(mem.buffer, buf, len), off),
        host_io_sync: (fd) => self.vfs.sync(fd),
        host_io_truncate: (fd, sz) => self.vfs.truncate(fd, sz),

        host_obj_open: (uriPtr, uriLen) => {
          const uri = baseObjUri(readStr(uriPtr, uriLen));
          const h = self.nextHandle++;
          self.handleToUri.set(h, uri);
          self.handleRelKey.set(h, "meta/head");
          return h;
        },
        host_obj_close: (_h) => {},
        host_obj_set_head_rel_key: (h, kp, kl) => {
          if (!self.handleToUri.has(h)) return -1;
          self.handleRelKey.set(h, readStr(kp, kl).replace(/^\/+/, ""));
          return 0;
        },
        host_obj_get_head: (h, inmPtr, inmLen, outData, dataCap, outEtag, etagCap, outElenPtr) => {
          const uri = self.handleToUri.get(h);
          if (!uri) return -1;
          const relKey = self.handleRelKey.get(h) || "meta/head";
          const cacheKey = `${uri}#${relKey}`;
          const inm = inmPtr && inmLen > 0 ? readStr(inmPtr, inmLen) : "";
          const entry = self.headCache.get(cacheKey);
          if (!entry) {
            self.pendingInmEtag.set(cacheKey, inm);
            return DB_OBJ_MISS;
          }
          // Consume cached 304/200 entry for sync calls when inm was provided; keep 200 for open retries
          if (entry.status === 304) {
            self.headCache.delete(cacheKey);
            return -4;
          }
          if (entry.status === 404) return -3;
          if (inm && entry.etag && entry.etag === inm) return -4;
          const n = Math.min(entry.data.length, dataCap);
          new Uint8Array(mem.buffer, outData, n).set(entry.data.subarray(0, n));
          const eb = te.encode(entry.etag);
          const en = Math.min(eb.length, etagCap);
          if (en > 0) new Uint8Array(mem.buffer, outEtag, en).set(eb.subarray(0, en));
          new DataView(mem.buffer).setUint32(outElenPtr, en, true);
          return n;
        },
        host_obj_read_page: (h, segId, pageIdx, outPtr, cap) => {
          const uri = self.handleToUri.get(h);
          if (!uri) return -1;
          const key = `${uri}#${segId}#${pageIdx}`;
          if (!self.pageCache.has(key)) return DB_OBJ_MISS;
          const page = self.pageCache.get(key);
          if (!page) return -3;
          const n = Math.min(page.length, cap);
          new Uint8Array(mem.buffer, outPtr, n).set(page.subarray(0, n));
          return n;
        },
        host_obj_put_seg: (h, segId, dataPtr, dataLen) => {
          if (!self.allowRemoteWrites) return -1;
          const uri = self.handleToUri.get(h);
          if (!uri) return -1;
          const bytes = new Uint8Array(mem.buffer, dataPtr, dataLen).slice();
          self.stagedSegs.push({ uri, segId, data: bytes });
          const nPages = Math.ceil(bytes.length / PAGE_SIZE);
          for (let p = 0; p < nPages; p++) {
            const off = p * PAGE_SIZE;
            self.pageCache.set(`${uri}#${segId}#${p}`, bytes.subarray(off, Math.min(off + PAGE_SIZE, bytes.length)).slice());
          }
          return 0;
        },
        host_obj_cas_head: (h, expPtr, expLen, dataPtr, dataLen, outEtag, etagCap) => {
          if (!self.allowRemoteWrites) return -1;
          const uri = self.handleToUri.get(h);
          if (!uri) return -1;
          const relKey = self.handleRelKey.get(h) || "meta/head";
          const expEtag = expPtr && expLen > 0 ? readStr(expPtr, expLen) : "";
          const bytes = new Uint8Array(mem.buffer, dataPtr, dataLen).slice();
          self.stagedHeads.push({ uri, relKey, expEtag, data: bytes });
          const synth = `"__staged-${self.stagedHeads.length}"`;
          const eb = te.encode(synth);
          const en = Math.min(eb.length, etagCap);
          new Uint8Array(mem.buffer, outEtag, en).set(eb.subarray(0, en));
          self.headCache.set(`${uri}#${relKey}`, { status: 200, data: bytes, etag: synth });
          return en;
        },
        host_obj_delete_seg: (h, segId) => {
          if (!self.allowRemoteWrites) return -1;
          const uri = self.handleToUri.get(h);
          if (!uri) return -1;
          self.stagedDeletes.push({ uri, segId });
          return 0;
        },
        host_obj_get_meta: () => -3,
        host_obj_cas_meta: () => -1,
        host_obj_delete_meta: () => -1,
      },
    };

    this.inst = new WebAssembly.Instance(wasmModule, imports);
    this.exp = this.inst.exports;
    mem = this.exp.memory;
    this.db = 0;
    this.schemaUris = new Map(); // schema -> uri
  }

  allocCString(str) {
    const bytes = te.encode(str);
    const ptr = this.exp.wasm_alloc(bytes.length + 1);
    const u8 = new Uint8Array(this.exp.memory.buffer, ptr, bytes.length + 1);
    u8.set(bytes, 0);
    u8[bytes.length] = 0;
    return { ptr, len: bytes.length };
  }

  readCString(ptr) {
    if (!ptr) return "";
    const u8 = new Uint8Array(this.exp.memory.buffer);
    let end = ptr;
    while (u8[end] !== 0) end++;
    return td.decode(u8.subarray(ptr, end));
  }

  discardStaged() {
    for (const s of this.stagedSegs) {
      const nPages = Math.ceil(s.data.length / PAGE_SIZE);
      for (let p = 0; p < nPages; p++) this.pageCache.delete(`${s.uri}#${s.segId}#${p}`);
    }
    this.stagedSegs.length = 0;
    this.stagedHeads.length = 0;
    this.stagedDeletes.length = 0;
  }

  async resolveMisses() {
    const n = this.exp.wasm_obj_miss_count();
    if (n === 0) return 0;
    const tasks = [];
    for (let i = 0; i < n; i++) {
      const h = this.exp.wasm_obj_miss_handle(i);
      const kind = this.exp.wasm_obj_miss_kind(i);
      const seg = this.exp.wasm_obj_miss_seg(i);
      const page = this.exp.wasm_obj_miss_page(i);
      const uri = this.handleToUri.get(h);
      assert(uri, `unknown host handle ${h}`);
      if (kind === WASM_MISS_KIND_HEAD) {
        const relKey = this.handleRelKey.get(h) || "meta/head";
        const cacheKey = `${uri}#${relKey}`;
        const inm = this.pendingInmEtag.get(cacheKey) || "";
        this.pendingInmEtag.delete(cacheKey);
        tasks.push((async () => {
          const res = await this.r2.getHead(uri, relKey, inm);
          this.headCache.set(cacheKey, res);
        })());
      } else if (kind === WASM_MISS_KIND_PAGE) {
        tasks.push((async () => {
          const buf = await this.r2.getPage(uri, seg, page);
          this.pageCache.set(`${uri}#${seg}#${page}`, buf);
        })());
      }
    }
    await Promise.all(tasks);
    this.exp.wasm_obj_clear_misses();
    return n;
  }

  // Flush staged R2 PUTs + CAS HEADs asynchronously; returns { ok, conflict, publishedHeads }
  async flushStaged() {
    if (this.stagedSegs.length === 0 && this.stagedHeads.length === 0 && this.stagedDeletes.length === 0) {
      return { ok: true, conflict: false, publishedHeads: new Map() };
    }
    const segs = this.stagedSegs.splice(0);
    const heads = this.stagedHeads.splice(0);
    const deletes = this.stagedDeletes.splice(0);

    // 1. Upload all segments in parallel
    const uploaded = [];
    for (const seg of segs) {
      const res = await this.r2.putSeg(seg.uri, seg.segId, seg.data);
      if (!res.ok) {
        for (const u of uploaded) await this.r2.deleteSeg(u.uri, u.segId);
        return { ok: false, conflict: !!res.conflict, publishedHeads: new Map() };
      }
      uploaded.push(seg);
    }

    // 2. CAS each head sequentially (preserve real R2 ETag chain if multiple heads staged in one op)
    const publishedHeads = new Map(); // uri -> { data, etag }
    const realEtagByKey = new Map();  // `${uri}#${relKey}` -> realEtag
    for (const h of heads) {
      const key = `${h.uri}#${h.relKey}`;
      let expEtag = h.expEtag;
      if (expEtag.startsWith('"__staged-') && realEtagByKey.has(key)) {
        expEtag = realEtagByKey.get(key);
      }
      const res = await this.r2.casHead(h.uri, h.relKey, expEtag, h.data);
      if (!res.ok) {
        for (const u of uploaded) await this.r2.deleteSeg(u.uri, u.segId);
        this.headCache.delete(key);
        return { ok: false, conflict: !!res.conflict, publishedHeads: new Map() };
      }
      realEtagByKey.set(key, res.etag);
      this.headCache.set(key, { status: 200, data: h.data, etag: res.etag });
      publishedHeads.set(h.uri, { data: h.data, etag: res.etag });
    }

    // 3. Push real ETags back into WASM CowPager so subsequent txns use real If-Match ETags!
    for (const [schema, uri] of this.schemaUris.entries()) {
      const pub = publishedHeads.get(uri);
      if (pub && this.db) this.setHeadEtag(schema, pub.etag);
    }

    for (const d of deletes) await this.r2.deleteSeg(d.uri, d.segId);
    return { ok: true, conflict: false, publishedHeads };
  }

  async open(uri) {
    const cleanUri = baseObjUri(uri);
    for (let round = 0; round < 32; round++) {
      this.exp.wasm_obj_clear_misses();
      this.discardStaged();
      const { ptr: uPtr } = this.allocCString(cleanUri);
      const ppDb = this.exp.wasm_alloc(4);
      const rc = this.exp.sqlite3_open_v2(uPtr, ppDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 0);
      const dbPtr = new DataView(this.exp.memory.buffer).getUint32(ppDb, true);
      this.exp.wasm_free(uPtr);
      this.exp.wasm_free(ppDb);
      if (rc === SQLITE_OK && this.exp.wasm_obj_miss_count() === 0) {
        this.db = dbPtr;
        this.schemaUris.set("main", cleanUri);
        const fl = await this.flushStaged();
        assert(fl.ok, "open initial head flush failed");
        return;
      }
      if (dbPtr) this.exp.sqlite3_close_v2(dbPtr);
      this.discardStaged();
      const resolved = await this.resolveMisses();
      if (resolved === 0) throw new Error(`sqlite3_open_v2(${cleanUri}) failed rc=${rc}`);
    }
    throw new Error(`sqlite3_open_v2(${cleanUri}) exceeded miss rounds`);
  }

  async attach(uri, alias) {
    const isObj = uri.startsWith("s3://");
    const cleanUri = isObj ? baseObjUri(uri) : uri;
    await this.exec(`ATTACH DATABASE '${cleanUri}' AS ${alias}`);
    if (isObj) {
      this.schemaUris.set(alias, cleanUri);
      // Re-sync real ETag if initial head was created during ATTACH
      const head = this.headCache.get(`${cleanUri}#meta/head`);
      if (head?.etag && !head.etag.startsWith('"__staged-')) {
        this.setHeadEtag(alias, head.etag);
      }
    }
  }

  async query(sql, params = []) {
    for (let round = 0; round < 64; round++) {
      this.exp.wasm_obj_clear_misses();
      const res = this._runOnce(sql, params);
      if (this.exp.wasm_obj_miss_count() > 0) {
        this.discardStaged();
        await this.resolveMisses();
        continue;
      }
      if (res.rc !== SQLITE_OK) {
        this.discardStaged();
        throw new Error(`SQL error rc=${res.rc}: ${res.err} | SQL: ${sql}`);
      }
      const fl = await this.flushStaged();
      if (!fl.ok) {
        if (fl.conflict) {
          const err = new Error("CAS_CONFLICT");
          err.code = "CAS_CONFLICT";
          throw err;
        }
        throw new Error("R2 staged flush failed");
      }
      return { rows: res.rows, publishedHeads: fl.publishedHeads };
    }
    throw new Error(`Query exceeded 64 miss rounds: ${sql}`);
  }

  async exec(sql) {
    return this.query(sql, []);
  }

  _runOnce(sql, params) {
    const { ptr: sPtr, len: sLen } = this.allocCString(sql);
    const ppStmt = this.exp.wasm_alloc(4);
    const prepRc = this.exp.sqlite3_prepare_v2(this.db, sPtr, sLen, ppStmt, 0);
    const stmt = new DataView(this.exp.memory.buffer).getUint32(ppStmt, true);
    this.exp.wasm_free(sPtr);
    this.exp.wasm_free(ppStmt);
    if (prepRc !== SQLITE_OK) {
      const err = this.readCString(this.exp.sqlite3_errmsg(this.db));
      return { rc: prepRc, err, rows: [] };
    }
    const allocs = [];
    try {
      for (let i = 0; i < params.length; i++) {
        const v = params[i];
        const idx = i + 1;
        if (v === null || v === undefined) {
          this.exp.sqlite3_bind_null(stmt, idx);
        } else if (typeof v === "number") {
          if (Number.isInteger(v) && v >= -2147483648 && v <= 2147483647) {
            this.exp.sqlite3_bind_int(stmt, idx, v);
          } else {
            this.exp.sqlite3_bind_double(stmt, idx, v);
          }
        } else if (typeof v === "string") {
          const { ptr, len } = this.allocCString(v);
          allocs.push(ptr);
          this.exp.sqlite3_bind_text(stmt, idx, ptr, len, 0);
        } else {
          throw new Error(`Unsupported param type: ${typeof v}`);
        }
      }

      const rows = [];
      let colNames = null;
      while (true) {
        const sr = this.exp.sqlite3_step(stmt);
        if (sr === SQLITE_ROW) {
          const nc = this.exp.sqlite3_column_count(stmt);
          if (!colNames) {
            colNames = [];
            for (let c = 0; c < nc; c++) colNames.push(this.readCString(this.exp.sqlite3_column_name(stmt, c)));
          }
          const row = {};
          for (let c = 0; c < nc; c++) {
            const t = this.exp.sqlite3_column_type(stmt, c);
            if (t === SQLITE_NULL) row[colNames[c]] = null;
            else if (t === SQLITE_INTEGER) row[colNames[c]] = Number(this.exp.sqlite3_column_int64(stmt, c));
            else if (t === SQLITE_FLOAT) row[colNames[c]] = this.exp.sqlite3_column_double(stmt, c);
            else if (t === SQLITE_TEXT) {
              const p = this.exp.sqlite3_column_text(stmt, c);
              const n = this.exp.sqlite3_column_bytes(stmt, c);
              row[colNames[c]] = td.decode(new Uint8Array(this.exp.memory.buffer, p, n));
            } else if (t === SQLITE_BLOB) {
              const p = this.exp.sqlite3_column_blob(stmt, c);
              const n = this.exp.sqlite3_column_bytes(stmt, c);
              row[colNames[c]] = new Uint8Array(this.exp.memory.buffer, p, n).slice();
            }
          }
          rows.push(row);
        } else if (sr === SQLITE_DONE) {
          return { rc: SQLITE_OK, err: "", rows };
        } else {
          const err = this.readCString(this.exp.sqlite3_errmsg(this.db));
          return { rc: sr, err, rows: [] };
        }
      }
    } finally {
      this.exp.sqlite3_finalize(stmt);
      for (const p of allocs) this.exp.wasm_free(p);
    }
  }

  setHeadEtag(schema, etag) {
    const { ptr: sPtr } = this.allocCString(schema);
    const { ptr: ePtr, len: eLen } = this.allocCString(etag);
    const rc = this.exp.sqlite3_mvcc_set_head_etag(this.db, sPtr, ePtr, eLen);
    this.exp.wasm_free(sPtr);
    this.exp.wasm_free(ePtr);
    assert.equal(rc, SQLITE_OK, `set_head_etag(${schema}) failed`);
  }

  getHeadSnapshot(schema) {
    const { ptr: sPtr } = this.allocCString(schema);
    const pTxid = this.exp.wasm_alloc(8);
    const pHead = this.exp.wasm_alloc(4096);
    const pHlen = this.exp.wasm_alloc(4);
    const pEtag = this.exp.wasm_alloc(256);
    const pElen = this.exp.wasm_alloc(4);
    try {
      const rc = this.exp.sqlite3_mvcc_head_snapshot(
        this.db, sPtr, pTxid, pHead, 4096, pHlen, pEtag, 256, pElen
      );
      assert.equal(rc, SQLITE_OK, `head_snapshot(${schema}) failed rc=${rc}`);
      const dv = new DataView(this.exp.memory.buffer);
      const txid = dv.getBigUint64(pTxid, true);
      const hlen = dv.getInt32(pHlen, true);
      const elen = dv.getInt32(pElen, true);
      const head = new Uint8Array(this.exp.memory.buffer, pHead, hlen).slice();
      const etag = td.decode(new Uint8Array(this.exp.memory.buffer, pEtag, elen));
      return { txid, head, etag };
    } finally {
      this.exp.wasm_free(sPtr);
      this.exp.wasm_free(pTxid);
      this.exp.wasm_free(pHead);
      this.exp.wasm_free(pHlen);
      this.exp.wasm_free(pEtag);
      this.exp.wasm_free(pElen);
    }
  }

  async applyRemoteHead(schema, headBytes, etag) {
    for (let round = 0; round < 32; round++) {
      this.exp.wasm_obj_clear_misses();
      const { ptr: sPtr } = this.allocCString(schema);
      const pHead = this.exp.wasm_alloc(headBytes.length);
      new Uint8Array(this.exp.memory.buffer, pHead, headBytes.length).set(headBytes);
      const { ptr: ePtr, len: eLen } = this.allocCString(etag);
      const pUpd = this.exp.wasm_alloc(4);
      const rc = this.exp.sqlite3_mvcc_apply_remote_head(
        this.db, sPtr, pHead, headBytes.length, ePtr, eLen, pUpd
      );
      const updated = new DataView(this.exp.memory.buffer).getInt32(pUpd, true);
      this.exp.wasm_free(sPtr);
      this.exp.wasm_free(pHead);
      this.exp.wasm_free(ePtr);
      this.exp.wasm_free(pUpd);
      if (this.exp.wasm_obj_miss_count() > 0) {
        await this.resolveMisses();
        continue;
      }
      assert.equal(rc, SQLITE_OK, `apply_remote_head(${schema}) failed rc=${rc}`);
      const uri = this.schemaUris.get(schema);
      if (uri) this.headCache.set(`${uri}#meta/head`, { status: 200, data: headBytes.slice(), etag });
      return updated === 1;
    }
    throw new Error(`applyRemoteHead(${schema}) exceeded miss rounds`);
  }

  invalidateHeadCache(schema) {
    const uri = this.schemaUris.get(schema);
    if (uri) this.headCache.delete(`${uri}#meta/head`);
  }

  async syncRemote(schema) {
    this.invalidateHeadCache(schema);
    for (let round = 0; round < 32; round++) {
      this.exp.wasm_obj_clear_misses();
      const { ptr: sPtr } = this.allocCString(schema);
      const pUpd = this.exp.wasm_alloc(4);
      const rc = this.exp.sqlite3_mvcc_sync_remote(this.db, sPtr, pUpd);
      const updated = new DataView(this.exp.memory.buffer).getInt32(pUpd, true);
      this.exp.wasm_free(sPtr);
      this.exp.wasm_free(pUpd);
      if (this.exp.wasm_obj_miss_count() > 0) {
        await this.resolveMisses();
        continue;
      }
      assert.equal(rc, SQLITE_OK, `sync_remote(${schema}) failed rc=${rc}`);
      return updated === 1;
    }
    throw new Error(`syncRemote(${schema}) exceeded miss rounds`);
  }

  close() {
    if (this.db) {
      this.exp.sqlite3_close_v2(this.db);
      this.db = 0;
    }
  }
}

async function main() {
  const r2 = new AsyncR2Store();

  // -------------------------------------------------------------------------
  // 1. Writer seeds `s3://pub` (main) and `s3://priv` (attached) via staged async flush
  // -------------------------------------------------------------------------
  const writer = new AsyncSqliteClient(r2, { allowRemoteWrites: true });
  await writer.open("s3://pub");
  await writer.attach("s3://priv", "priv");

  await writer.exec(`CREATE TABLE items (id TEXT PRIMARY KEY, tag TEXT NOT NULL, createdAt REAL NOT NULL, body TEXT NOT NULL)`);
  await writer.exec(`CREATE INDEX items_by_created ON items (createdAt DESC, id)`);
  await writer.exec(`CREATE INDEX items_by_tag ON items (tag, createdAt DESC, id)`);

  await writer.exec(`CREATE TABLE priv.items (id TEXT PRIMARY KEY, tag TEXT NOT NULL, createdAt REAL NOT NULL, body TEXT NOT NULL)`);
  await writer.exec(`CREATE INDEX priv.priv_items_by_created ON items (createdAt DESC, id)`);
  await writer.exec(`CREATE INDEX priv.priv_items_by_tag ON items (tag, createdAt DESC, id)`);

  // Insert 300 public rows and 300 private rows (~600 B each so B+Tree spans many pages!)
  const pad = "x".repeat(550);
  await writer.exec("BEGIN");
  for (let i = 1; i <= 300; i++) {
    const id = `pub-${String(i).padStart(4, "0")}`;
    await writer.query(
      `INSERT INTO items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
      [id, i % 10 === 0 ? "featured" : "normal", i * 10, `public row ${i} ${pad}`],
    );
  }
  await writer.exec("COMMIT");

  await writer.exec("BEGIN");
  for (let i = 1; i <= 300; i++) {
    const id = `priv-${String(i).padStart(4, "0")}`;
    await writer.query(
      `INSERT INTO priv.items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
      [id, i % 10 === 0 ? "featured" : "secret", i * 10 + 5, `private row ${i} ${pad}`],
    );
  }
  await writer.exec("COMMIT");

  assert(r2.counts.putSeg >= 2, `expected segment PUTs, got ${r2.counts.putSeg}`);
  assert(r2.counts.casHead >= 4, `expected CAS HEAD PUTs, got ${r2.counts.casHead}`);
  console.log(`1. Seeded 300 public + 300 private rows via async staged flush (segs=${r2.counts.putSeg}, cas=${r2.counts.casHead})`);

  // -------------------------------------------------------------------------
  // 2. Cold Browser Reader opens `s3://pub`, ATTACHes `s3://priv` + local VFS `/explore.db`
  //    Verifies indexed pushdown on `priv.*` reads FAR fewer pages than a full scan!
  // -------------------------------------------------------------------------
  r2.resetCounts();
  const reader = new AsyncSqliteClient(r2, { allowRemoteWrites: false });
  await reader.open("s3://pub");
  await reader.attach("s3://priv", "priv");
  await reader.attach("/explore.db", "local_explore");

  // Local OPFS/VFS DB is writable even though remote R2 handles reject writes!
  await reader.exec(`CREATE TABLE local_explore.trail (id TEXT PRIMARY KEY, title TEXT NOT NULL)`);
  await reader.query(`INSERT INTO local_explore.trail (id, title) VALUES (?, ?)`, ["t1", "My Local Trail"]);
  const trailRes = await reader.query(`SELECT id, title FROM local_explore.trail WHERE id = ?`, ["t1"]);
  assert.deepEqual(trailRes.rows, [{ id: "t1", title: "My Local Trail" }]);

  // Remote write from reader must be rejected by host
  await assert.rejects(
    () => reader.query(`INSERT INTO items (id, tag, createdAt, body) VALUES ('bad', 'x', 1, 'nope')`),
    /SQL error/,
  );

  // Measure page GETs for cold indexed ORDER BY ... LIMIT 5 on ATTACHed `priv.items`!
  r2.resetCounts();
  const topPriv = await reader.query(
    `SELECT id, createdAt FROM priv.items ORDER BY createdAt DESC, id ASC LIMIT 5`
  );
  const topPrivGets = r2.counts.getPage;
  assert.deepEqual(
    topPriv.rows.map((r) => r.id),
    ["priv-0300", "priv-0299", "priv-0298", "priv-0297", "priv-0296"],
  );
  // 300 rows * ~600B = ~180 KiB (~45+ leaf pages); indexed top-5 must fetch only root+branch+1-2 leaf pages (<= 10 pages)!
  assert(
    topPrivGets <= 12,
    `Expected indexed pushdown on priv.items (<= 12 page GETs), got ${topPrivGets} page GETs!`,
  );
  console.log(`2a. Cold top-5 on ATTACHed priv.items fetched only ${topPrivGets} pages (vs ~50 full scan)!`);

  // Point lookup on ATTACHed `priv.items`
  r2.resetCounts();
  const pointPriv = await reader.query(`SELECT id, tag FROM priv.items WHERE id = ?`, ["priv-0150"]);
  const pointGets = r2.counts.getPage;
  assert.deepEqual(pointPriv.rows, [{ id: "priv-0150", tag: "featured" }]);
  assert(pointGets <= 8, `Expected point lookup pushdown on priv.items (<= 8 page GETs), got ${pointGets}`);
  console.log(`2b. Cold PK lookup on priv.items fetched only ${pointGets} pages`);

  // Indexed COUNT(*) with WHERE on ATTACHed `priv.items`
  const cntPriv = await reader.query(`SELECT COUNT(*) AS n FROM priv.items WHERE tag = ?`, ["featured"]);
  assert.equal(cntPriv.rows[0].n, 30);

  // Top-N UNION ALL across main + priv
  const merged = await reader.query(`
    SELECT id, createdAt FROM (
      SELECT id, createdAt FROM main.items ORDER BY createdAt DESC, id ASC LIMIT 6
    )
    UNION ALL
    SELECT id, createdAt FROM (
      SELECT id, createdAt FROM priv.items ORDER BY createdAt DESC, id ASC LIMIT 6
    )
    ORDER BY createdAt DESC, id ASC
    LIMIT 6
  `);
  assert.deepEqual(
    merged.rows.map((r) => r.id),
    ["priv-0300", "pub-0300", "priv-0299", "pub-0299", "priv-0298", "pub-0298"],
  );
  console.log(`2c. Top-N UNION ALL across main + priv returned exact interleaved top-6`);

  // -------------------------------------------------------------------------
  // 3. Zero-GET post-mutation handoff: writer commits -> head_snapshot -> reader apply_remote_head
  //    Test BOTH inline-delta commit (small 1-row insert) AND packed-segment commit!
  // -------------------------------------------------------------------------
  await writer.query(
    `INSERT INTO items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["pub-0301", "featured", 3010, "fresh inline-delta public row"],
  );
  await writer.query(
    `INSERT INTO priv.items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["priv-0301", "featured", 3015, "fresh inline-delta private row"],
  );
  const pubSnap = writer.getHeadSnapshot("main");
  const privSnap = writer.getHeadSnapshot("priv");
  assert.equal(pubSnap.head.length, 4096);
  assert.equal(privSnap.head.length, 4096);
  assert(pubSnap.etag.startsWith('"r2-'), `expected real R2 ETag, got ${pubSnap.etag}`);
  assert(privSnap.etag.startsWith('"r2-'), `expected real R2 ETag, got ${privSnap.etag}`);

  r2.resetCounts();
  const updPub = await reader.applyRemoteHead("main", pubSnap.head, pubSnap.etag);
  const updPriv = await reader.applyRemoteHead("priv", privSnap.head, privSnap.etag);
  assert.equal(updPub, true);
  assert.equal(updPriv, true);
  assert.equal(r2.counts.getHead, 0, "applyRemoteHead must issue ZERO GET meta/head requests!");

  const seenPub = await reader.query(`SELECT id, body FROM main.items WHERE id = ?`, ["pub-0301"]);
  const seenPriv = await reader.query(`SELECT id, body FROM priv.items WHERE id = ?`, ["priv-0301"]);
  assert.equal(seenPub.rows[0]?.body, "fresh inline-delta public row");
  assert.equal(seenPriv.rows[0]?.body, "fresh inline-delta private row");
  console.log(`3. Zero-GET apply_remote_head succeeded for both main and priv (getHead=${r2.counts.getHead})`);

  // -------------------------------------------------------------------------
  // 4. Schema-qualified PRAGMA priv.sync_remote and PRAGMA priv.max_stale_ms
  // -------------------------------------------------------------------------
  await writer.query(
    `INSERT INTO priv.items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["priv-0302", "normal", 3025, "synced via pragma"],
  );
  // Explicit PRAGMA priv.sync_remote (invalidate local head cache so async HEAD miss fires)
  r2.resetCounts();
  reader.invalidateHeadCache("priv");
  const syncRes = await reader.query(`PRAGMA priv.sync_remote`);
  assert.equal(Object.values(syncRes.rows[0])[0], 1);
  assert.equal(r2.counts.getHead, 1);
  const seen302 = await reader.query(`SELECT body FROM priv.items WHERE id = ?`, ["priv-0302"]);
  assert.equal(seen302.rows[0]?.body, "synced via pragma");

  // Conditional 304 check when nothing changed
  r2.resetCounts();
  const changedAgain = await reader.syncRemote("priv");
  assert.equal(changedAgain, false);
  assert.equal(r2.counts.getHead304, 1, "expected HTTP 304 Not Modified on unchanged sync");

  // Lazy staleness check via PRAGMA priv.max_stale_ms
  await writer.query(
    `INSERT INTO priv.items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["priv-0303", "normal", 3035, "auto-synced via max_stale_ms"],
  );
  await reader.exec(`PRAGMA priv.max_stale_ms = 5`);
  await new Promise((r) => setTimeout(r, 15));
  reader.invalidateHeadCache("priv");
  const seen303 = await reader.query(`SELECT body FROM priv.items WHERE id = ?`, ["priv-0303"]);
  assert.equal(seen303.rows[0]?.body, "auto-synced via max_stale_ms");
  console.log(`4. PRAGMA priv.sync_remote (with 304) and PRAGMA priv.max_stale_ms verified`);

  // -------------------------------------------------------------------------
  // 5. Simulated HTTP 412 CAS conflict between two concurrent writers + clean retry
  // -------------------------------------------------------------------------
  const writer2 = new AsyncSqliteClient(r2, { allowRemoteWrites: true });
  await writer2.open("s3://pub");
  // writer commits first -> advances R2 ETag behind writer2's back
  await writer.query(
    `INSERT INTO items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["pub-0302", "normal", 3020, "writer1 wins first"],
  );
  // writer2 tries to commit with stale ETag -> staged flush sees HTTP 412 CAS_CONFLICT!
  let sawConflict = false;
  try {
    await writer2.query(
      `INSERT INTO items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
      ["pub-0303", "normal", 3030, "writer2 stale attempt"],
    );
  } catch (e) {
    if (e.code === "CAS_CONFLICT") sawConflict = true;
    else throw e;
  }
  assert.equal(sawConflict, true, "expected CAS_CONFLICT on stale ETag");
  // Reopen / reload writer2 cleanly and retry -> succeeds without losing writer1's row!
  writer2.close();
  const writer2Retry = new AsyncSqliteClient(r2, { allowRemoteWrites: true });
  await writer2Retry.open("s3://pub");
  await writer2Retry.query(
    `INSERT INTO items (id, tag, createdAt, body) VALUES (?, ?, ?, ?)`,
    ["pub-0303", "normal", 3030, "writer2 retry wins"],
  );
  const both = await writer2Retry.query(
    `SELECT id FROM items WHERE id IN ('pub-0302', 'pub-0303') ORDER BY id`
  );
  assert.deepEqual(both.rows.map((r) => r.id), ["pub-0302", "pub-0303"]);
  console.log(`5. Staged async CAS 412 conflict detection & clean retry verified`);

  // -------------------------------------------------------------------------
  // 6. IS NULL index pushdown (composite DESC feed, contradictions, UNIQUE NULLs)
  // -------------------------------------------------------------------------
  await writer2Retry.exec(`
    CREATE TABLE threads (
      id TEXT PRIMARY KEY,
      parentId TEXT,
      createdAt INTEGER NOT NULL,
      uniqCode TEXT UNIQUE,
      body TEXT NOT NULL
    )
  `);
  await writer2Retry.exec(`CREATE INDEX threads_root_feed ON threads (parentId, createdAt DESC, id)`);
  await writer2Retry.exec("BEGIN");
  for (let i = 1; i <= 300; i++) {
    const id = `t-${String(i).padStart(4, "0")}`;
    const parentId = i % 4 === 0 ? "t-0001" : null;
    const uniqCode = i <= 5 ? null : `u-${i}`;
    await writer2Retry.query(
      `INSERT INTO threads (id, parentId, createdAt, uniqCode, body) VALUES (?, ?, ?, ?, ?)`,
      [id, parentId, i * 100, uniqCode, `thread-${i}-` + "x".repeat(400)],
    );
  }
  await writer2Retry.exec("COMMIT");

  const nullReader = new AsyncSqliteClient(r2, { allowRemoteWrites: false });
  await nullReader.open("s3://pub");
  r2.resetCounts();
  const top5Null = await nullReader.query(
    `SELECT id, createdAt, body FROM main.threads WHERE parentId IS NULL ORDER BY createdAt DESC, id ASC LIMIT 5`,
  );
  const isNullPages = r2.counts.getPage;
  assert.deepEqual(
    top5Null.rows.map((r) => r.id),
    ["t-0299", "t-0298", "t-0297", "t-0295", "t-0294"],
  );
  assert(
    isNullPages <= 10,
    `expected IS NULL ordered scan to fetch <=10 pages, got ${isNullPages}`,
  );
  // Contradictions with IS NULL must return 0 rows
  const contra1 = await nullReader.query(
    `SELECT id FROM main.threads WHERE parentId IS NULL AND parentId < 'z'`,
  );
  assert.equal(contra1.rows.length, 0, "IS NULL AND col < 'z' must return 0 rows");
  const contra2 = await nullReader.query(
    `SELECT id FROM main.threads WHERE parentId IS NULL AND parentId = 't-0001'`,
  );
  assert.equal(contra2.rows.length, 0, "IS NULL AND col = 'x' must return 0 rows");
  // UNIQUE index with multiple NULLs must return ALL NULL rows (not cap at 1)
  const uniqNulls = await nullReader.query(
    `SELECT id FROM main.threads WHERE uniqCode IS NULL ORDER BY id ASC`,
  );
  assert.deepEqual(
    uniqNulls.rows.map((r) => r.id),
    ["t-0001", "t-0002", "t-0003", "t-0004", "t-0005"],
  );
  nullReader.close();
  console.log(`6. IS NULL index pushdown verified (pages=${isNullPages}, contradictions=0, unique NULLs=5)`);

  writer.close();
  writer2Retry.close();
  reader.close();
  console.log("ALL sqlite_mvcc_lib.wasm R2 + ATTACH + pushdown + sync tests PASSED!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
