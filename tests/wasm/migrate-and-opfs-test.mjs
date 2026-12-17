#!/usr/bin/env node
// End-to-end verification for:
//   1. web/worker.js local OPFS/IndexedDB CoW format version guard (`inspectLocalCowFormat`)
//   2. scripts/migrate-v5-to-v6.mjs (local .db + object-store 2-PUT migration with FTS,
//      secondary indexes, inline deltas, and branches/snapshots) against real Format 6
//      `build/sqlite-mvcc` and `build/wasm/sqlite_mvcc.wasm`.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  appendCacheBustParam,
  HttpObjStore,
  inspectLocalCowFormat,
  WORKER_COORD_CONFIG,
} from "../../web/worker.js";
import {
  COW_FRAME_HDR_SIZE,
  COW_META_MAGIC,
  COW_PAGE_SIZE,
  COW_PT_CATALOG,
  COW_PT_OVERFLOW,
  crc32,
  decodeCatalog,
  decodeFrameHeader,
  decodeMetaPage,
  hex16,
  migrateLocalFile,
  migrateObjectStore,
  objMakePid,
  objPidPage,
  objPidSeg,
  packFramePages,
} from "../../scripts/migrate-v5-to-v6.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const CLI_BIN = path.join(REPO_ROOT, "build/sqlite-mvcc");
const WASM_BIN = process.argv[2] || path.join(REPO_ROOT, "build/wasm/sqlite_mvcc.wasm");

const td = new TextDecoder("utf-8");
const te = new TextEncoder();

// ============================================================================
// 1. Unit Tests for `inspectLocalCowFormat` (web/worker.js)
// ============================================================================

function makeMetaHeadStub(magic, ver) {
  const b = new Uint8Array(8);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, magic, false);
  dv.setUint32(4, ver, false);
  return b;
}

{
  // Empty / short files are untouched
  assert.deepEqual(inspectLocalCowFormat(new Uint8Array(0), null), { incompatible: false });
  assert.deepEqual(inspectLocalCowFormat(new Uint8Array(4), null), { incompatible: false });

  // Stock SQLite 3 file is untouched (so SQLITE_NOTADB still fires)
  const sqlite3Hdr = te.encode("SQLite f");
  assert.deepEqual(inspectLocalCowFormat(sqlite3Hdr, null), { incompatible: false });

  // Valid v6 files (both slots or one valid slot)
  const v6 = makeMetaHeadStub(COW_META_MAGIC, 6);
  const v5 = makeMetaHeadStub(COW_META_MAGIC, 5);
  const junk = new Uint8Array(8);
  assert.equal(inspectLocalCowFormat(v6, v6).incompatible, false);
  assert.equal(inspectLocalCowFormat(v6, junk).incompatible, false);
  assert.equal(inspectLocalCowFormat(junk, v6).incompatible, false);
  assert.equal(inspectLocalCowFormat(v6, v5).incompatible, false);

  // Stale v5 / v4 / v7 LMCM files are flagged incompatible
  const r5 = inspectLocalCowFormat(v5, v5);
  assert.equal(r5.incompatible, true);
  assert.equal(r5.foundVersion, 5);
  assert.equal(r5.expectedVersion, 6);

  const r5slot1 = inspectLocalCowFormat(junk, v5);
  assert.equal(r5slot1.incompatible, true);
  assert.equal(r5slot1.foundVersion, 5);

  const r4 = inspectLocalCowFormat(makeMetaHeadStub(COW_META_MAGIC, 4), null);
  assert.equal(r4.incompatible, true);
  assert.equal(r4.foundVersion, 4);

  console.log("  [PASS] 1. web/worker.js inspectLocalCowFormat unit checks");
}

// ============================================================================
// 1b. Unit Tests for S3/R2 Cache-Busting & Format-Versioned Leader Coordination
// ============================================================================

{
  // Format-versioned leader lock & BroadcastChannel prevent v6 tabs from following stale v5 tabs
  assert.equal(WORKER_COORD_CONFIG.cowFormatVersion, 6);
  assert.equal(WORKER_COORD_CONFIG.leaderLock, "lang-maker-sqlite-mvcc-leader-v6");
  assert.equal(WORKER_COORD_CONFIG.rpcChannel, "lang-maker-sqlite-mvcc-rpc-v6");
  assert.ok(WORKER_COORD_CONFIG.protocolVersion >= 3);

  // appendCacheBustParam handles bare URLs and URLs with existing query strings
  assert.equal(
    appendCacheBustParam("https://example.r2.dev/demo/meta/head", "v6_1"),
    "https://example.r2.dev/demo/meta/head?_cb=v6_1"
  );
  assert.equal(
    appendCacheBustParam("https://example.r2.dev/demo/meta/head?foo=1", "v6_2"),
    "https://example.r2.dev/demo/meta/head?foo=1&_cb=v6_2"
  );

  // Mock synchronous XMLHttpRequest to verify HttpObjStore cache-busting on mutable meta/*
  // reads vs clean URLs on immutable seg/*.cow reads and PUTs.
  const calls = [];
  const origXHR = globalThis.XMLHttpRequest;
  globalThis.XMLHttpRequest = class MockXHR {
    constructor() {
      this.headers = {};
      this.status = 200;
      this.response = new Uint8Array([1, 2, 3, 4]).buffer;
      this._etag = '"etag-1"';
    }
    open(method, url, asyncFlag) {
      assert.equal(asyncFlag, false);
      this.method = method;
      this.url = url;
    }
    setRequestHeader(k, v) {
      this.headers[k] = v;
    }
    getResponseHeader(name) {
      return name.toLowerCase() === "etag" ? this._etag : "";
    }
    send(body) {
      calls.push({ method: this.method, url: this.url, headers: { ...this.headers }, body });
    }
  };

  try {
    const store = new HttpObjStore();
    const h = store.open("s3://pub-example.r2.dev/issues5g?rw=1");
    assert.ok(h > 0);

    // Unconditional getHead: unique _cb query param, zero custom request headers (simple CORS GET)
    const r1 = store.getHead(h, "");
    assert.equal(r1.status, 4);
    const r2 = store.getHead(h, '"etag-1"');
    assert.equal(r2.status, 4);
    assert.match(calls[0].url, /^https:\/\/pub-example\.r2\.dev\/issues5g\/meta\/head\?_cb=v6_\d+_\d+$/);
    assert.deepEqual(calls[0].headers, {});
    assert.match(calls[1].url, /^https:\/\/pub-example\.r2\.dev\/issues5g\/meta\/head\?_cb=v6_\d+_\d+$/);
    assert.notEqual(calls[0].url, calls[1].url, "consecutive getHead calls must use distinct cache-bust tokens");
    assert.deepEqual(calls[1].headers, { "If-None-Match": '"etag-1"' });

    // getMeta: also cache-busted with unique _cb query param
    const rm = store.getMeta(h, "meta/registry");
    assert.equal(rm.status, 4);
    assert.match(calls[2].url, /^https:\/\/pub-example\.r2\.dev\/issues5g\/meta\/registry\?_cb=v6_\d+_\d+$/);
    assert.deepEqual(calls[2].headers, {});

    // readPage on immutable segment: NO cache-bust param so browser & edge caching work
    const dst = new Uint8Array(4096);
    const rp = store.readPage(h, 0x1234n, 0, dst);
    assert.equal(rp, 4);
    assert.equal(calls[3].url, "https://pub-example.r2.dev/issues5g/seg/0000000000001234.cow");
    assert.equal(calls[3].headers.Range, "bytes=0-65535");

    // casHead PUT: clean URL without _cb
    const rc = store.casHead(h, '"etag-1"', new Uint8Array(4096));
    assert.equal(rc.status, 0);
    assert.equal(calls[4].method, "PUT");
    assert.equal(calls[4].url, "https://pub-example.r2.dev/issues5g/meta/head");
  } finally {
    globalThis.XMLHttpRequest = origXHR;
  }

  console.log("  [PASS] 1b. web/worker.js R2 meta cache-busting & v6 leader coordination checks");
}

// ============================================================================
// Helper: Encode a Format 5 Catalog & Meta Page from a Real Format 6 DB
// ============================================================================

function encodeCatalogV5(cat) {
  const parts = [];
  const counts = Buffer.alloc(8);
  counts.writeUInt32BE(cat.tables.length, 0);
  counts.writeUInt32BE(cat.indexes.length, 4);
  parts.push(counts);
  const writeLenBytes = (data) => {
    const h = Buffer.alloc(4);
    h.writeUInt32BE(data.length, 0);
    parts.push(h, data);
  };
  for (const t of cat.tables) {
    const h = Buffer.alloc(44);
    h.writeUInt32BE(t.tableId, 0);
    h.writeBigUInt64BE(t.tableEpoch, 4);
    h.writeBigUInt64BE(t.rootPid, 12);
    h.writeBigUInt64BE(t.rootTxid, 20);
    h.writeBigUInt64BE(t.rootCount, 28);
    h.writeBigUInt64BE(t.rootMaxVer, 36);
    parts.push(h);
    writeLenBytes(t.name);
    writeLenBytes(t.schemaBlob);
  }
  for (const idx of cat.indexes) {
    // Format 5: 48-byte fixed header (no trailing 1-byte `flags` field!)
    const h = Buffer.alloc(48);
    h.writeUInt32BE(idx.indexId, 0);
    h.writeBigUInt64BE(idx.indexEpoch, 4);
    h.writeUInt32BE(idx.tableId, 12);
    h.writeBigUInt64BE(idx.rootPid, 16);
    h.writeBigUInt64BE(idx.rootTxid, 24);
    h.writeBigUInt64BE(idx.rootCount, 32);
    h.writeBigUInt64BE(idx.rootMaxVer, 40);
    parts.push(h);
    writeLenBytes(idx.name);
    writeLenBytes(idx.sql);
  }
  return Buffer.concat(parts);
}

function encodeMetaPageV5(hdr) {
  const out = Buffer.alloc(COW_PAGE_SIZE);
  out.writeUInt32BE(COW_META_MAGIC, 0);
  out.writeUInt32BE(5, 4);
  out.writeBigUInt64BE(hdr.txid, 8);
  out.writeBigUInt64BE(hdr.prevTxid, 16);
  out.writeBigUInt64BE(hdr.catalogPid, 24);
  out.writeBigUInt64BE(hdr.catalogTxid, 32);
  out.writeBigUInt64BE(hdr.freelistPid, 40);
  out.writeBigUInt64BE(hdr.freelistTxid, 48);
  out.writeBigUInt64BE(hdr.nextPageId, 56);
  out.writeBigUInt64BE(hdr.nextRowid, 64);
  out.writeBigUInt64BE(hdr.nextTableEpoch, 72);
  out.writeBigUInt64BE(hdr.nextIndexEpoch, 80);
  out.writeUInt16BE(hdr.delta.length, 168);
  if (hdr.delta.length > 0) hdr.delta.copy(out, 172);
  out.writeUInt32BE(crc32(out, 0, 4092), 4092);
  return out;
}

// ============================================================================
// 2. Local File Round-Trip: v6 -> synthetic exact v5 -> migrate -> v6 verify
// ============================================================================

{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mvcc-mig-local-"));
  const dbPath = path.join(tmpDir, "test.db");
  try {
    // Build a real Format 6 local DB with table, secondary index, FTS index, and rows
    const setupSql = [
      "CREATE TABLE docs (id INTEGER PRIMARY KEY, cat TEXT, title TEXT, body TEXT);",
      "CREATE INDEX idx_docs_cat ON docs(cat);",
      "CREATE INDEX idx_docs_fts ON docs USING fts(title, body) WITH (tokenizer='code');",
      "INSERT INTO docs VALUES (1, 'db', 'cow pager', 'parseHTTPRequest_v2 kbtree_scan');",
      "INSERT INTO docs VALUES (2, 'lang', 'bedrock z3', 'qf_bv proof obligation');",
      "INSERT INTO docs VALUES (3, 'db', 'hybrid search', 'bm25 wand segfault fix');",
    ].join("\n");
    execFileSync(CLI_BIN, [dbPath, setupSql], { encoding: "utf8" });

    // Downgrade the local DB to exact Format 5 on disk
    const raw = fs.readFileSync(dbPath);
    const h0 = decodeMetaPage(raw.subarray(0, COW_PAGE_SIZE));
    const h1 = decodeMetaPage(raw.subarray(COW_PAGE_SIZE, 2 * COW_PAGE_SIZE));
    const best = h0.txid >= h1.txid ? h0 : h1;
    assert.equal(best.formatVer, 6);

    // Read v6 catalog chain
    const catChunks = [];
    let pid = best.catalogPid;
    let first = true;
    while (pid !== 0n) {
      const page = raw.subarray(Number(pid) * COW_PAGE_SIZE, (Number(pid) + 1) * COW_PAGE_SIZE);
      const fh = decodeFrameHeader(page);
      assert.equal(fh.pageType, first ? COW_PT_CATALOG : COW_PT_OVERFLOW);
      catChunks.push(page.subarray(COW_FRAME_HDR_SIZE, COW_FRAME_HDR_SIZE + fh.payloadLen));
      pid = fh.nextPid;
      first = false;
    }
    const cat = decodeCatalog(Buffer.concat(catChunks), 6);
    assert.equal(cat.tables.length, 1);
    assert.equal(cat.indexes.length, 2);

    const catV5 = encodeCatalogV5(cat);
    const startPid = best.nextPageId;
    const packedV5 = packFramePages(COW_PT_CATALOG, best.catalogTxid, catV5, (k) => startPid + BigInt(k));
    const metaV5 = encodeMetaPageV5({
      ...best,
      catalogPid: packedV5.headPid,
      nextPageId: startPid + BigInt(packedV5.npages),
    });

    const fd = fs.openSync(dbPath, "r+");
    fs.writeSync(fd, packedV5.bytes, 0, packedV5.bytes.length, Number(startPid) * COW_PAGE_SIZE);
    fs.writeSync(fd, metaV5, 0, COW_PAGE_SIZE, 0);
    fs.writeSync(fd, metaV5, 0, COW_PAGE_SIZE, COW_PAGE_SIZE);
    fs.closeSync(fd);

    // Confirm Format 6 engine rejects the Format 5 DB before migration
    let rejected = false;
    try {
      execFileSync(CLI_BIN, [dbPath, "SELECT COUNT(*) FROM docs;"], { stdio: "pipe" });
    } catch {
      rejected = true;
    }
    assert.equal(rejected, true, "Format 6 CLI must reject unmigrated Format 5 DB");

    // Dry-run first
    const dry = migrateLocalFile(dbPath, { dryRun: true });
    assert.equal(dry.status, "dry-run");
    assert.equal(dry.tables.length, 1);
    assert.equal(dry.indexes.length, 2);

    // Migrate in-place
    const mig = migrateLocalFile(dbPath);
    assert.equal(mig.status, "migrated");

    // Idempotent second run
    const again = migrateLocalFile(dbPath);
    assert.equal(again.status, "already-v6");

    // Verify integrity_check, secondary index, FTS search, and new writes in Format 6 CLI
    const out = execFileSync(CLI_BIN, [
      dbPath,
      [
        "PRAGMA integrity_check;",
        "SELECT COUNT(*) FROM docs;",
        "SELECT id, title FROM docs WHERE cat = 'db' ORDER BY id;",
        "SELECT id FROM docs WHERE fts_match('idx_docs_fts', 'segfault', 5);",
        "INSERT INTO docs VALUES (4, 'db', 'post-migrate', 'new v6 write works');",
        "SELECT COUNT(*) FROM docs;",
      ].join("\n"),
    ], { encoding: "utf8" }).trim().split("\n");

    assert.deepEqual(out, ["ok", "3", "1|cow pager", "3|hybrid search", "3", "4"]);
    console.log("  [PASS] 2. Local file Format 5 -> Format 6 migration verified with real CLI");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// ============================================================================
// 3. Object-Store 2-PUT Migration (WASM + Inline Delta + FTS + Branches/Snaps)
// ============================================================================

{
  const wasmModule = new WebAssembly.Module(fs.readFileSync(WASM_BIN));

  // Simulated R2 bucket map: relKey -> { data: Buffer, etag: string }
  const bucket = new Map();
  let etagSeq = 1;
  let putLog = [];

  function runWasmSession(dbUri, commands) {
    const outChunks = [];
    let memory = null;
    const handles = new Map();
    let nextH = 1;

    const readStr = (ptr, len) => td.decode(new Uint8Array(memory.buffer, ptr, len));
    const readCStr = (ptr) => {
      const b = new Uint8Array(memory.buffer);
      let end = ptr;
      while (b[end] !== 0) end++;
      return td.decode(b.subarray(ptr, end));
    };

    const imports = {
      env: {
        host_write(stream, ptr, len) { outChunks.push({ stream, text: readStr(ptr, len) }); },
        host_unix_millis() { return BigInt(Date.now()); },
        host_local_offset_seconds() { return 0n; },
        host_io_exists() { return 0; },
        host_io_open() { return -1; },
        host_io_close() { return 0; },
        host_io_pread() { return -1n; },
        host_io_pwrite() { return -1n; },
        host_io_sync() { return -1; },
        host_io_size() { return -1n; },
        host_io_truncate() { return -1; },
        host_obj_open(uriPtr, uriLen) {
          const uri = readStr(uriPtr, uriLen);
          const h = nextH++;
          handles.set(h, { uri, headKey: "meta/head" });
          return h;
        },
        host_obj_close(h) { handles.delete(h); },
        host_obj_set_head_rel_key(h, relPtr, relLen) {
          const st = handles.get(h);
          if (!st) return -1;
          st.headKey = readStr(relPtr, relLen).replace(/^\/+/, "") || "meta/head";
          return 0;
        },
        host_obj_get_head(h, inmPtr, inmLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
          const st = handles.get(h);
          const inm = inmLen > 0 ? readStr(inmPtr, inmLen) : "";
          const obj = bucket.get(st.headKey);
          if (!obj) return -3;
          if (inm && inm === obj.etag) return -4;
          const n = Math.min(obj.data.length, dcap);
          new Uint8Array(memory.buffer, dataPtr, dcap).set(obj.data.subarray(0, n), 0);
          const eb = te.encode(obj.etag);
          const en = Math.min(eb.length, ecap);
          new Uint8Array(memory.buffer, etagPtr, ecap).set(eb.subarray(0, en), 0);
          new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
          return n;
        },
        host_obj_read_page(h, segId, pageIdx, bufPtr, cap) {
          const obj = bucket.get(`seg/${hex16(segId)}.cow`);
          if (!obj) return -3;
          const off = Number(pageIdx) * COW_PAGE_SIZE;
          const avail = Math.min(cap, COW_PAGE_SIZE, Math.max(0, obj.data.length - off));
          if (avail > 0) {
            new Uint8Array(memory.buffer, bufPtr, cap).set(obj.data.subarray(off, off + avail), 0);
          }
          return avail;
        },
        host_obj_put_seg(h, segId, dataPtr, len) {
          const key = `seg/${hex16(segId)}.cow`;
          bucket.set(key, { data: Buffer.from(new Uint8Array(memory.buffer, dataPtr, len)), etag: `"e${etagSeq++}"` });
          return 0;
        },
        host_obj_cas_head(h, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
          const st = handles.get(h);
          const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
          const cur = bucket.get(st.headKey);
          if (expEtag && (!cur || cur.etag !== expEtag)) return -2;
          if (!expEtag && cur) return -2;
          const newEtag = `"e${etagSeq++}"`;
          bucket.set(st.headKey, { data: Buffer.from(new Uint8Array(memory.buffer, dataPtr, len)), etag: newEtag });
          const eb = te.encode(newEtag);
          const en = Math.min(eb.length, ecap);
          new Uint8Array(memory.buffer, outEtagPtr, ecap).set(eb.subarray(0, en), 0);
          return en;
        },
        host_obj_delete_seg(h, segId) {
          bucket.delete(`seg/${hex16(segId)}.cow`);
          return 0;
        },
        host_obj_get_meta(h, relPtr, relLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
          const key = readStr(relPtr, relLen).replace(/^\/+/, "");
          const obj = bucket.get(key);
          if (!obj) return -3;
          if (obj.data.length > dcap) return obj.data.length;
          new Uint8Array(memory.buffer, dataPtr, dcap).set(obj.data, 0);
          const eb = te.encode(obj.etag);
          const en = Math.min(eb.length, ecap);
          new Uint8Array(memory.buffer, etagPtr, ecap).set(eb.subarray(0, en), 0);
          new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
          return obj.data.length;
        },
        host_obj_cas_meta(h, relPtr, relLen, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
          const key = readStr(relPtr, relLen).replace(/^\/+/, "");
          const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
          const cur = bucket.get(key);
          if (expEtag && (!cur || cur.etag !== expEtag)) return -2;
          if (!expEtag && cur) return -2;
          const newEtag = `"e${etagSeq++}"`;
          bucket.set(key, { data: Buffer.from(new Uint8Array(memory.buffer, dataPtr, len)), etag: newEtag });
          const eb = te.encode(newEtag);
          const en = Math.min(eb.length, ecap);
          new Uint8Array(memory.buffer, outEtagPtr, ecap).set(eb.subarray(0, en), 0);
          return en;
        },
        host_obj_delete_meta(h, relPtr, relLen) {
          const key = readStr(relPtr, relLen).replace(/^\/+/, "");
          bucket.delete(key);
          return 0;
        },
      },
    };

    const inst = new WebAssembly.Instance(wasmModule, imports);
    const exp = inst.exports;
    memory = exp.memory;
    const withCStr = (s, fn) => {
      const b = te.encode(s);
      const p = exp.wasm_alloc(b.length + 1);
      const v = new Uint8Array(memory.buffer, p, b.length + 1);
      v.set(b);
      v[b.length] = 0;
      try { return fn(p); } finally { exp.wasm_free(p); }
    };
    const sid = exp.wasm_cli_session_create();
    exp.wasm_cli_session_select(sid);
    const openRc = withCStr(dbUri, (p) => exp.wasm_cli_open(p));
    let execRcs = [];
    if (openRc === 0) {
      for (const cmd of commands) {
        execRcs.push(withCStr(cmd, (p) => exp.wasm_cli_exec(p)));
      }
    }
    exp.wasm_cli_session_destroy(sid);
    return {
      openRc,
      execRcs,
      stdout: outChunks.filter((c) => c.stream === 1).map((c) => c.text).join(""),
      stderr: outChunks.filter((c) => c.stream === 2).map((c) => c.text).join(""),
    };
  }

  // Step A: Populate an object-store DB with tables, secondary index, FTS, inline delta, snapshot & branch
  const seedRes = runWasmSession("s3://test-r2/demo?rw=1", [
    "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT, balance INTEGER);",
    "CREATE INDEX idx_acct_name ON accounts(name);",
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, body TEXT);",
    "CREATE INDEX idx_notes_fts ON notes USING fts(title, body) WITH (tokenizer='code');",
    "INSERT INTO accounts VALUES (1, 'Alice', 100), (2, 'Bob', 200);",
    "INSERT INTO notes VALUES (1, 'llvm crash', 'segfault in parseHTTPRequest_v2'), (2, 'ok', 'normal text');",
    ".snapshot create v1",
    ".branch create feat",
    "UPDATE accounts SET balance = balance + 25 WHERE name = 'Alice';", // small inline delta on main!
  ]);
  assert.equal(seedRes.openRc, 0, seedRes.stderr);

  // Also mutate `feat` branch
  const featRes = runWasmSession("s3://test-r2/demo?rw=1&branch=feat", [
    "INSERT INTO accounts VALUES (3, 'Charlie', 300);",
  ]);
  assert.equal(featRes.openRc, 0, featRes.stderr);

  // Step B: Downgrade EVERY head in the simulated R2 bucket (main, feat branch, v1 snapshot) to exact Format 5
  const existingSegKeys = Array.from(bucket.keys()).filter((k) => k.startsWith("seg/"));
  assert.ok(existingSegKeys.length >= 1);

  let synthSeg = 0x555500001n;
  for (const [key, obj] of Array.from(bucket.entries())) {
    if (key !== "meta/head" && !key.startsWith("meta/heads/") && !key.startsWith("meta/snaps/")) continue;
    const hdr = decodeMetaPage(obj.data);
    assert.equal(hdr.formatVer, 6);
    // Read v6 catalog
    const catChunks = [];
    let pid = hdr.catalogPid;
    while (pid !== 0n) {
      const seg = bucket.get(`seg/${hex16(objPidSeg(pid))}.cow`);
      const off = objPidPage(pid) * COW_PAGE_SIZE;
      const page = seg.data.subarray(off, off + COW_PAGE_SIZE);
      const fh = decodeFrameHeader(page);
      catChunks.push(page.subarray(COW_FRAME_HDR_SIZE, COW_FRAME_HDR_SIZE + fh.payloadLen));
      pid = fh.nextPid;
    }
    const cat = decodeCatalog(Buffer.concat(catChunks), 6);
    const catV5 = encodeCatalogV5(cat);
    const sid = synthSeg++;
    const packedV5 = packFramePages(COW_PT_CATALOG, hdr.catalogTxid, catV5, (k) => objMakePid(sid, k));
    bucket.set(`seg/${hex16(sid)}.cow`, { data: packedV5.bytes, etag: `"e${etagSeq++}"` });
    const metaV5 = encodeMetaPageV5({ ...hdr, catalogPid: packedV5.headPid });
    bucket.set(key, { data: metaV5, etag: `"e${etagSeq++}"` });
  }

  // Confirm main head currently has a non-empty inline delta (verifying delta preservation!)
  const preMainHdr = decodeMetaPage(bucket.get("meta/head").data);
  assert.equal(preMainHdr.formatVer, 5);
  assert.ok(preMainHdr.delta.length > 0, "expected main head to have inline delta bytes");

  // Confirm Format 6 WASM rejects unmigrated Format 5 R2 DB
  const preOpen = runWasmSession("s3://test-r2/demo?rw=1", ["SELECT * FROM accounts;"]);
  assert.notEqual(preOpen.openRc, 0, "Format 6 WASM must reject unmigrated Format 5 R2 DB");

  // Step C: Run our 2-PUT migrator against the simulated R2 bucket!
  const mockBackend = {
    async getObject(relKey) {
      const obj = bucket.get(relKey);
      return obj ? { data: Buffer.from(obj.data), etag: obj.etag } : null;
    },
    async readSegPage(segId, pageIdx) {
      const obj = bucket.get(`seg/${hex16(segId)}.cow`);
      if (!obj) throw new Error(`missing seg ${hex16(segId)}`);
      const off = pageIdx * COW_PAGE_SIZE;
      return Buffer.from(obj.data.subarray(off, off + COW_PAGE_SIZE));
    },
    async putObject(relKey, bytes, { ifMatch = null } = {}) {
      const cur = bucket.get(relKey);
      if (ifMatch && (!cur || cur.etag !== ifMatch)) {
        throw new Error(`412 CAS mismatch on ${relKey}`);
      }
      putLog.push({ relKey, bytes: bytes.length, ifMatch });
      bucket.set(relKey, { data: Buffer.from(bytes), etag: `"e${etagSeq++}"` });
    },
  };

  const results = await migrateObjectStore(mockBackend);
  // 4 heads: main + branch:feat + branch-base:feat (3-way merge ancestor) + snapshot:v1 -> exactly 2 PUTs per head!
  assert.equal(results.length, 4, `expected 4 heads migrated, got ${results.length}`);
  for (const r of results) assert.equal(r.status, "migrated");
  assert.equal(putLog.length, 8, `expected exactly 2 PUTs per head (8 total), got ${putLog.length}`);

  // Step D: Verify migrated main (incl. inline delta + FTS + new write), feat branch, and v1 snapshot in Format 6 WASM!
  const mainCheck = runWasmSession("s3://test-r2/demo?rw=1", [
    "PRAGMA integrity_check;",
    "SELECT name, balance FROM accounts ORDER BY id;",
    "SELECT id, title FROM notes WHERE fts_match('idx_notes_fts', 'segfault', 5);",
    "UPDATE accounts SET balance = balance + 5 WHERE name = 'Bob';",
    "SELECT name, balance FROM accounts WHERE name = 'Bob';",
  ]);
  assert.equal(mainCheck.openRc, 0, mainCheck.stderr);
  assert.deepEqual(mainCheck.stdout.trim().split("\n"), [
    "ok",
    "Alice|125",
    "Bob|200",
    "1|llvm crash",
    "Bob|205",
  ]);

  const featCheck = runWasmSession("s3://test-r2/demo?rw=1&branch=feat", [
    "PRAGMA integrity_check;",
    "SELECT name, balance FROM accounts ORDER BY id;",
  ]);
  assert.equal(featCheck.openRc, 0, featCheck.stderr);
  assert.deepEqual(featCheck.stdout.trim().split("\n"), [
    "ok",
    "Alice|100",
    "Bob|200",
    "Charlie|300",
  ]);

  const snapCheck = runWasmSession("s3://test-r2/demo?snapshot=v1", [
    "SELECT name, balance FROM accounts ORDER BY id;",
  ]);
  assert.equal(snapCheck.openRc, 0, snapCheck.stderr);
  assert.deepEqual(snapCheck.stdout.trim().split("\n"), [
    "Alice|100",
    "Bob|200",
  ]);

  // Step E: Confirm idempotency (second run does 0 PUTs)
  const prevPuts = putLog.length;
  const secondRun = await migrateObjectStore(mockBackend);
  assert.equal(putLog.length, prevPuts);
  for (const r of secondRun) assert.equal(r.status, "already-v6");

  console.log("  [PASS] 3. Object-store 2-PUT migration (main + inline delta + FTS + branch + snapshot) verified in wasm32");
}

console.log("\nAll OPFS format guard & Format 5 -> 6 migration tests passed!");
