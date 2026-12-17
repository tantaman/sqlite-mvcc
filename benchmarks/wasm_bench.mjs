#!/usr/bin/env node
// Head-to-head WebAssembly benchmark comparing official @sqlite.org/sqlite-wasm
// against Lang-maker MVCC SQLite WASM builds (`build/wasm/sqlite_mvcc.wasm` [-Oz]
// and `build/wasm-o3/sqlite_mvcc.wasm` [-O3]).
//
// Setup (fetches official @sqlite.org/sqlite-wasm into gitignored benchmarks/upstream/):
//   npm install --no-audit --no-fund --prefix benchmarks/upstream/sqlite-wasm @sqlite.org/sqlite-wasm
//
// Build & Run:
//   make wasm wasm-fast
//   node benchmarks/wasm_bench.mjs
//   node benchmarks/wasm_bench.mjs -n 5 --scale 400 size speedtest1-mem speedtest1-vfs sql volcano counted
//
// Suites:
//   size            Wire size (raw/gzip/brotli), WebAssembly.compile, init+open latency & memory
//   speedtest1-mem  26 core speedtest1 workloads (bakeoff.c 100..520) via raw WASM C API (:memory:)
//   speedtest1-vfs  Same 26 workloads via paged RAM-VFS (Emscripten MEMFS vs JS RAM-disk host_io_*)
//   sql             Pure-SQL shipping CLI workloads (CTE Sudoku/Mandelbrot/EXCEPT, FP, JSON, Window,
//                   Hash Join, DELETE+VACUUM) via `wasm_cli_exec` vs stock `db.exec`
//   volcano         20 Volcano streaming-executor queries (volcano_bench.c V01..V20, 50k/5k rows)
//   counted         6 Counted CoW B+Tree queries (bakeoff.c 700..750, N=50,000, 200 iters)

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const te = new TextEncoder();
const td = new TextDecoder("utf-8");

const SQLITE_OK = 0;
const SQLITE_ROW = 100;
const SQLITE_DONE = 101;
const SQLITE_INTEGER = 1;
const SQLITE_FLOAT = 2;
const SQLITE_TEXT = 3;
const SQLITE_BLOB = 4;
const SQLITE_OPEN_READWRITE = 0x00000002;
const SQLITE_OPEN_CREATE = 0x00000004;
const SQLITE_STATIC = 0;

const ALL_SUITES = ["size", "speedtest1-mem", "speedtest1-vfs", "sql", "volcano", "counted"];

// ============================================================================
// CLI Argument Parsing & Artifact Discovery
// ============================================================================
function usage() {
  console.error(`Usage: node benchmarks/wasm_bench.mjs [options] [suites...]
Options:
  -n, --runs <N>       Timed trials per suite (default: 5)
  --scale <S>          speedtest1 base rows N = 25 * S (default: 400 -> N=10000)
  --mvcc-oz <path>     Path to -Oz sqlite_mvcc.wasm (default: build/wasm/sqlite_mvcc.wasm)
  --mvcc-o3 <path>     Path to -O3 sqlite_mvcc.wasm (default: build/wasm-o3/sqlite_mvcc.wasm, or 'none')
  --stock-dir <path>   Path to @sqlite.org/sqlite-wasm dist/ directory
  -h, --help           Show this help

Suites (default: all):
  ${ALL_SUITES.join("  ")}`);
}

function parseArgs(argv) {
  const cfg = {
    runs: 5,
    scale: 400,
    mvccOz: path.join(ROOT, "build/wasm/sqlite_mvcc.wasm"),
    mvccO3: path.join(ROOT, "build/wasm-o3/sqlite_mvcc.wasm"),
    stockDir: process.env.SQLITE_WASM_DIR || null,
    suites: [],
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if ((a === "-n" || a === "--runs") && i + 1 < argv.length) {
      cfg.runs = Number(argv[++i]);
    } else if (a === "--scale" && i + 1 < argv.length) {
      cfg.scale = Number(argv[++i]);
    } else if (a === "--mvcc-oz" && i + 1 < argv.length) {
      cfg.mvccOz = path.resolve(argv[++i]);
    } else if (a === "--mvcc-o3" && i + 1 < argv.length) {
      const v = argv[++i];
      cfg.mvccO3 = v === "none" ? null : path.resolve(v);
    } else if (a === "--stock-dir" && i + 1 < argv.length) {
      cfg.stockDir = path.resolve(argv[++i]);
    } else if (a === "-h" || a === "--help") {
      usage();
      process.exit(0);
    } else if (a.startsWith("-")) {
      console.error(`Unknown option: ${a}`);
      usage();
      process.exit(2);
    } else {
      cfg.suites.push(a);
    }
  }
  if (!cfg.suites.length) cfg.suites = [...ALL_SUITES];
  for (const s of cfg.suites) {
    if (!ALL_SUITES.includes(s)) {
      console.error(`Unknown suite: ${s} (expected one of: ${ALL_SUITES.join(", ")})`);
      process.exit(2);
    }
  }
  if (!Number.isInteger(cfg.runs) || cfg.runs < 1) {
    console.error("--runs must be a positive integer");
    process.exit(2);
  }
  if (!Number.isInteger(cfg.scale) || cfg.scale < 2) {
    console.error("--scale must be an integer >= 2");
    process.exit(2);
  }
  return cfg;
}

function findStockDir(explicit) {
  const candidates = [
    explicit,
    path.join(ROOT, "benchmarks/upstream/sqlite-wasm/node_modules/@sqlite.org/sqlite-wasm/dist"),
    path.join(ROOT, "node_modules/@sqlite.org/sqlite-wasm/dist"),
  ].filter(Boolean);
  for (const d of candidates) {
    if (fs.existsSync(path.join(d, "node.mjs")) && fs.existsSync(path.join(d, "sqlite3.wasm"))) {
      return d;
    }
  }
  console.error(
    "Missing official @sqlite.org/sqlite-wasm baseline.\n" +
    "Install it into the gitignored upstream cache first:\n\n" +
    "  npm install --no-audit --no-fund --prefix benchmarks/upstream/sqlite-wasm @sqlite.org/sqlite-wasm\n\n" +
    "Or pass --stock-dir <path/to/@sqlite.org/sqlite-wasm/dist> (or set SQLITE_WASM_DIR)."
  );
  process.exit(1);
}

// ============================================================================
// Virtual RAM-Disk Host for MVCC WASM (apples-to-apples with Emscripten MEMFS)
// ============================================================================
class RamDisk {
  constructor() {
    this.files = new Map();
    this.fds = new Map();
    this.nextFd = 3;
  }
  norm(p) {
    return p.replace(/^\/+/, "") || "bench.db";
  }
  exists(p) {
    return this.files.has(this.norm(p)) ? 1 : 0;
  }
  open(p, readOnly) {
    const k = this.norm(p);
    let f = this.files.get(k);
    if (!f) {
      if (readOnly) return -1;
      f = { buf: new Uint8Array(65536), size: 0 };
      this.files.set(k, f);
    }
    const fd = this.nextFd++;
    this.fds.set(fd, f);
    return fd;
  }
  close(fd) {
    this.fds.delete(fd);
    return 0;
  }
  pread(fd, dst, len, off) {
    const f = this.fds.get(fd);
    if (!f) return -1n;
    const o = Number(off);
    if (o >= f.size) return 0n;
    const n = Math.min(len, f.size - o);
    dst.set(f.buf.subarray(o, o + n), 0);
    return BigInt(n);
  }
  pwrite(fd, src, len, off) {
    const f = this.fds.get(fd);
    if (!f) return -1n;
    const o = Number(off);
    const end = o + len;
    if (end > f.buf.length) {
      let cap = f.buf.length;
      while (cap < end) cap *= 2;
      const nb = new Uint8Array(cap);
      nb.set(f.buf.subarray(0, f.size), 0);
      f.buf = nb;
    }
    f.buf.set(src, o);
    if (end > f.size) f.size = end;
    return BigInt(len);
  }
  sync(fd) {
    return this.fds.has(fd) ? 0 : -1;
  }
  size(fd) {
    const f = this.fds.get(fd);
    return f ? BigInt(f.size) : -1n;
  }
  truncate(fd, sz) {
    const f = this.fds.get(fd);
    if (!f) return -1;
    const s = Number(sz);
    if (s < f.size) f.size = s;
    return 0;
  }
}

function makeMvccImports(getMem, ramDisk, onWrite = null) {
  function readStr(ptr, len) {
    return td.decode(new Uint8Array(getMem().buffer, ptr, len));
  }
  return {
    env: {
      host_write(stream, ptr, len) {
        if (onWrite) onWrite(stream, readStr(ptr, len));
      },
      host_unix_millis() { return BigInt(Date.now()); },
      host_local_offset_seconds() { return 0n; },
      host_io_exists(ptr, len) { return ramDisk ? ramDisk.exists(readStr(ptr, len)) : 0; },
      host_io_open(ptr, len, ro) { return ramDisk ? ramDisk.open(readStr(ptr, len), ro) : -1; },
      host_io_close(fd) { return ramDisk ? ramDisk.close(fd) : 0; },
      host_io_pread(fd, bufPtr, len, off) {
        if (!ramDisk) return -1n;
        return ramDisk.pread(fd, new Uint8Array(getMem().buffer, bufPtr, len), len, off);
      },
      host_io_pwrite(fd, bufPtr, len, off) {
        if (!ramDisk) return -1n;
        return ramDisk.pwrite(fd, new Uint8Array(getMem().buffer, bufPtr, len), len, off);
      },
      host_io_sync(fd) { return ramDisk ? ramDisk.sync(fd) : 0; },
      host_io_size(fd) { return ramDisk ? ramDisk.size(fd) : -1n; },
      host_io_truncate(fd, sz) { return ramDisk ? ramDisk.truncate(fd, sz) : 0; },
      host_obj_open() { return 0; },
      host_obj_close() {},
      host_obj_get_head() { return -1; },
      host_obj_read_page() { return -1; },
      host_obj_put_seg() { return -1; },
      host_obj_cas_head() { return -1; },
      host_obj_delete_seg() { return -1; },
      host_obj_set_head_rel_key() { return -1; },
      host_obj_get_meta() { return -1; },
      host_obj_cas_meta() { return -1; },
      host_obj_delete_meta() { return -1; },
    },
  };
}

// ============================================================================
// Unified Raw WASM C-API Driver (identical JS path for stock & MVCC)
// ============================================================================
class RawCapiEngine {
  constructor(label, exp, mem, allocFn, freeFn) {
    this.label = label;
    this.exp = exp;
    this.mem = mem;
    this.allocFn = allocFn;
    this.freeFn = freeFn;
    this.pOut = allocFn(64);
    this.pBuf1 = allocFn(512);
    this.pBuf2 = allocFn(512);
    this.pSql = allocFn(65536);
    this.pSqlCap = 65536;
  }

  memBytes() {
    return this.mem.buffer.byteLength;
  }

  writeCStrTo(ptr, str) {
    const view = new Uint8Array(this.mem.buffer, ptr);
    const res = te.encodeInto(str, view);
    view[res.written] = 0;
    return res.written;
  }

  writeSql(sql) {
    const maxBytes = sql.length * 3 + 4;
    if (maxBytes > this.pSqlCap) {
      this.freeFn(this.pSql);
      this.pSqlCap = maxBytes * 2;
      this.pSql = this.allocFn(this.pSqlCap);
    }
    return this.writeCStrTo(this.pSql, sql);
  }

  readCStr(ptr) {
    if (!ptr) return "";
    const bytes = new Uint8Array(this.mem.buffer);
    let end = ptr;
    while (bytes[end] !== 0) end++;
    return td.decode(bytes.subarray(ptr, end));
  }

  open(dbPath) {
    this.writeCStrTo(this.pBuf1, dbPath);
    const rc = this.exp.sqlite3_open_v2(this.pBuf1, this.pOut, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 0);
    if (rc !== SQLITE_OK) throw new Error(`${this.label}: open(${dbPath}) failed rc=${rc}`);
    return new DataView(this.mem.buffer).getUint32(this.pOut, true);
  }

  close(db) {
    const closeFn = this.exp.sqlite3_close_v2 || this.exp.sqlite3_close;
    const rc = closeFn(db);
    if (rc !== SQLITE_OK) throw new Error(`${this.label}: close failed rc=${rc}`);
  }

  errmsg(db) {
    return this.readCStr(this.exp.sqlite3_errmsg(db));
  }

  exec(db, sql) {
    this.writeSql(sql);
    const rc = this.exp.sqlite3_exec(db, this.pSql, 0, 0, 0);
    if (rc !== SQLITE_OK) {
      throw new Error(`${this.label}: exec failed rc=${rc}: ${this.errmsg(db)}\nSQL: ${sql.slice(0, 200)}`);
    }
  }

  prepare(db, sql) {
    const len = this.writeSql(sql);
    const rc = this.exp.sqlite3_prepare_v2(db, this.pSql, len, this.pOut, 0);
    if (rc !== SQLITE_OK) {
      throw new Error(`${this.label}: prepare failed rc=${rc}: ${this.errmsg(db)}\nSQL: ${sql}`);
    }
    return new DataView(this.mem.buffer).getUint32(this.pOut, true);
  }

  finalize(st) {
    this.exp.sqlite3_finalize(st);
  }
}

// ============================================================================
// Exact speedtest1 PRNG, swizzle, numbername & deterministic checksums
// ============================================================================
let g_st_x = 0xad131d0b >>> 0;
let g_st_y = 0x44f9eac8 >>> 0;
function speedtest1Seed() {
  g_st_x = 0xad131d0b >>> 0;
  g_st_y = 0x44f9eac8 >>> 0;
}
function speedtest1Random() {
  const mask = ((1 + (~(g_st_x & 1))) >>> 0) & 0xd0000001;
  g_st_x = ((g_st_x >>> 1) ^ mask) >>> 0;
  g_st_y = (Math.imul(g_st_y, 1103515245) + 12345) >>> 0;
  return (g_st_x ^ g_st_y) >>> 0;
}
function swizzle(inp, limit) {
  let out = 0;
  while (limit) {
    out = ((out << 1) | (inp & 1)) >>> 0;
    inp >>>= 1;
    limit >>>= 1;
  }
  return out >>> 0;
}
function roundupAllones(limit) {
  let m = 1;
  while (m < limit) m = ((m << 1) + 1) >>> 0;
  return m >>> 0;
}

const ONES = [
  "zero", "one", "two", "three", "four", "five",
  "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
  "thirteen", "fourteen", "fifteen", "sixteen", "seventeen",
  "eighteen", "nineteen"
];
const TENS = [
  "", "ten", "twenty", "thirty", "forty",
  "fifty", "sixty", "seventy", "eighty", "ninety"
];
function numbername(n) {
  n = n >>> 0;
  if (n === 0) return "zero";
  let s = "";
  if (n >= 1000000000) {
    s += numbername(Math.floor(n / 1000000000)) + " billion";
    n %= 1000000000;
  }
  if (n >= 1000000) {
    if (s) s += " ";
    s += numbername(Math.floor(n / 1000000)) + " million";
    n %= 1000000;
  }
  if (n >= 1000) {
    if (s) s += " ";
    s += numbername(Math.floor(n / 1000)) + " thousand";
    n %= 1000;
  }
  if (n >= 100) {
    if (s) s += " ";
    s += ONES[Math.floor(n / 100)] + " hundred";
    n %= 100;
  }
  if (n >= 20) {
    if (s) s += " ";
    s += TENS[Math.floor(n / 10)];
    n %= 10;
  }
  if (n > 0) {
    if (s) s += " ";
    s += ONES[n];
  }
  return s;
}

function mix32(h, x) {
  h = (h ^ (x | 0)) | 0;
  return Math.imul(h, 0x01000193) | 0;
}
function hashBytes32(h, u8, ptr, len) {
  h = mix32(h, len);
  for (let i = 0; i < len; i++) {
    h = Math.imul(h ^ u8[ptr + i], 0x01000193) | 0;
  }
  return h;
}

function stepAndHash(eng, st, cs, salt = 0) {
  const e = eng.exp;
  const ncols = e.sqlite3_column_count(st);
  let rc;
  while ((rc = e.sqlite3_step(st)) === SQLITE_ROW) {
    let rh = (0x811c9dc5 ^ ncols) | 0;
    const u8 = new Uint8Array(eng.mem.buffer);
    for (let c = 0; c < ncols; c++) {
      const ty = e.sqlite3_column_type(st, c);
      rh = mix32(rh, (c + 1) * 31 + ty);
      if (ty === SQLITE_INTEGER) {
        const v = e.sqlite3_column_int64(st, c);
        rh = mix32(rh, Number(v & 0xffffffffn));
        rh = mix32(rh, Number((v >> 32n) & 0xffffffffn));
      } else if (ty === SQLITE_FLOAT) {
        const d = e.sqlite3_column_double(st, c);
        const q = Math.round(d * 1000000.0);
        rh = mix32(rh, q | 0);
        rh = mix32(rh, Math.floor(q / 4294967296) | 0);
      } else if (ty === SQLITE_TEXT || ty === SQLITE_BLOB) {
        const ptr = e.sqlite3_column_text(st, c);
        const n = e.sqlite3_column_bytes(st, c);
        rh = hashBytes32(rh, u8, ptr, n);
      }
    }
    if (salt !== 0) rh = mix32(rh, salt);
    cs.rows++;
    if (cs.ordered) {
      cs.h1 = mix32(cs.h1, rh);
    } else {
      const m = mix32(0x9e3779b9 | 0, rh);
      cs.sum = (cs.sum + m) | 0;
      cs.xor = (cs.xor ^ m) | 0;
    }
  }
  if (rc !== SQLITE_DONE) throw new Error(`${eng.label}: step failed rc=${rc}`);
}

function makeCs(ordered = true) {
  return { ordered, rows: 0, h1: 0x811c9dc5 | 0, sum: 0, xor: 0 };
}
function csDigest(cs) {
  if (cs.ordered) return `${cs.rows}:${(mix32(cs.h1, cs.rows) >>> 0).toString(16).padStart(8, "0")}`;
  return `${cs.rows}:${((mix32(cs.rows, cs.sum) ^ Math.imul(cs.xor, 0x9e3779b9)) >>> 0).toString(16).padStart(8, "0")}`;
}
function queryHash(eng, db, sql, ordered = true) {
  const cs = makeCs(ordered);
  const st = eng.prepare(db, sql);
  stepAndHash(eng, st, cs);
  eng.finalize(st);
  return csDigest(cs);
}
function scaleCount(baseAt5000, N, minV) {
  const v = Math.floor((baseAt5000 * N + 2500) / 5000);
  return v < minV ? minV : v;
}
function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}
function fmtRatio(stockMs, mvccMs) {
  if (mvccMs <= 0.001 || stockMs <= 0.001) return "n/a";
  return stockMs >= mvccMs
    ? `**${(stockMs / mvccMs).toFixed(2)}x faster**`
    : `${(mvccMs / stockMs).toFixed(2)}x slower`;
}
function fmtKiB(bytes) {
  return `${(bytes / 1024).toFixed(1)} KiB`;
}

// ============================================================================
// Suite 0: Bundle Size, Compression, Compile & Cold Startup
// ============================================================================
async function runSizeSuite(stockDir, sqlite3InitModule, mvccSpecs) {
  console.log(`\n### Bundle Size, Compression, Startup & Initial Memory\n`);
  const stockWasmPath = path.join(stockDir, "sqlite3.wasm");
  const stockNodePath = path.join(stockDir, "node.mjs");
  const bundlerFile = fs.readdirSync(stockDir).find((f) => f.startsWith("sqlite3-bundler-friendly") && f.endsWith(".mjs"));
  const workerPath = path.join(ROOT, "web/worker.js");

  const items = [
    ["Stock sqlite3.wasm", stockWasmPath],
    ["Stock node.mjs glue", stockNodePath],
    ...(bundlerFile ? [["Stock bundler JS glue", path.join(stockDir, bundlerFile)]] : []),
    ...mvccSpecs.map((m) => [m.label, m.path]),
    ...(fs.existsSync(workerPath) ? [["MVCC web/worker.js glue", workerPath]] : []),
  ];

  console.log("| Artifact | Raw | Gzip (-9) | Brotli (-11) |");
  console.log("|:---------|----:|----------:|-------------:|");
  const measured = new Map();
  for (const [label, p] of items) {
    const raw = fs.readFileSync(p);
    const gz = zlib.gzipSync(raw, { level: 9 }).length;
    const br = zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }).length;
    measured.set(label, { raw: raw.length, gz, br });
    console.log(`| ${label} | ${fmtKiB(raw.length)} | ${fmtKiB(gz)} | ${fmtKiB(br)} |`);
  }

  // Compile + full init latency
  console.log("\n| Engine | Compile (ms) | Init + open `:memory:` (ms) | Initial Memory |");
  console.log("|:-------|-------------:|----------------------------:|---------------:|");

  const compileTimes = async (p) => {
    const src = fs.readFileSync(p);
    const ts = [];
    for (let i = 0; i < 11; i++) {
      const copy = new Uint8Array(src.length);
      copy.set(src);
      const t0 = performance.now();
      await WebAssembly.compile(copy);
      ts.push(performance.now() - t0);
    }
    return median(ts);
  };

  const stockCompile = await compileTimes(stockWasmPath);
  const stockInit = [];
  let stockMem = 0;
  for (let i = 0; i < 7; i++) {
    const t0 = performance.now();
    const s3 = await sqlite3InitModule();
    const db = new s3.oo1.DB(":memory:", "c");
    stockInit.push(performance.now() - t0);
    stockMem = s3.wasm.memory.buffer.byteLength;
    db.close();
  }
  console.log(`| Stock SQLite WASM | ${stockCompile.toFixed(2)} | ${median(stockInit).toFixed(2)} | ${(stockMem / 1048576).toFixed(2)} MiB (${stockMem / 65536} pages) |`);

  for (const m of mvccSpecs) {
    const cMs = await compileTimes(m.path);
    const src = fs.readFileSync(m.path);
    const initTs = [];
    let afterMem = 0;
    for (let i = 0; i < 7; i++) {
      const copy = new Uint8Array(src.length);
      copy.set(src);
      let mem = null;
      const t0 = performance.now();
      const { instance } = await WebAssembly.instantiate(copy, makeMvccImports(() => mem, null));
      const e = instance.exports;
      mem = e.memory;
      const pPath = e.wasm_alloc(16);
      const v = new Uint8Array(mem.buffer, pPath, 9);
      v.set(te.encode(":memory:\0"));
      e.wasm_cli_open(pPath);
      afterMem = mem.buffer.byteLength;
      e.wasm_cli_close();
      initTs.push(performance.now() - t0);
    }
    console.log(`| ${m.label} | ${cMs.toFixed(2)} | ${median(initTs).toFixed(2)} | ${(afterMem / 1048576).toFixed(2)} MiB (${afterMem / 65536} pages) |`);
  }
}

// ============================================================================
// Suite 1 & 2: speedtest1 Core (26 tests from benchmarks/bakeoff.c)
// ============================================================================
async function runSpeedtest1Suite(engFactory, dbPath, scale) {
  const eng = await engFactory();
  const e = eng.exp;
  const db = eng.open(dbPath);
  const N = 25 * scale;
  const maxb = roundupAllones(N);
  const results = [];
  const rec = (id, name, ms, hash) => results.push({ id, name, ms, hash });

  const nnCache = new Array(Math.max(maxb + 10000, N + 10000));
  const getNN = (x) => {
    let s = nnCache[x];
    if (s === undefined) { s = numbername(x); nnCache[x] = s; }
    return s;
  };

  // 100
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN; CREATE TABLE t1(a INTEGER, b INTEGER, c TEXT);");
    const st = eng.prepare(db, "INSERT INTO t1 VALUES(?1, ?2, ?3);");
    for (let i = 1; i <= N; i++) {
      const x1 = swizzle(i, maxb);
      eng.writeCStrTo(eng.pBuf1, getNN(x1));
      e.sqlite3_bind_int64(st, 1, BigInt(x1));
      e.sqlite3_bind_int(st, 2, i);
      e.sqlite3_bind_text(st, 3, eng.pBuf1, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("100 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(100, `${N} INSERTs unindexed (t1)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t1;"));
  }

  // 110
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN; CREATE TABLE t2(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);");
    const st = eng.prepare(db, "INSERT INTO t2 VALUES(?1, ?2, ?3);");
    for (let i = 1; i <= N; i++) {
      const x1 = swizzle(i, maxb);
      eng.writeCStrTo(eng.pBuf1, getNN(x1));
      e.sqlite3_bind_int(st, 1, i);
      e.sqlite3_bind_int64(st, 2, BigInt(x1));
      e.sqlite3_bind_text(st, 3, eng.pBuf1, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("110 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(110, `${N} ordered INSERTs IPK (t2)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t2;"));
  }

  // 120
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN; CREATE TABLE t3(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);");
    const st = eng.prepare(db, "INSERT INTO t3 VALUES(?1, ?2, ?3);");
    for (let i = 1; i <= N; i++) {
      const x1 = swizzle(i, maxb);
      eng.writeCStrTo(eng.pBuf1, getNN(x1));
      e.sqlite3_bind_int64(st, 1, BigInt(x1));
      e.sqlite3_bind_int(st, 2, i);
      e.sqlite3_bind_text(st, 3, eng.pBuf1, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("120 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(120, `${N} unordered INSERTs IPK (t3)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t3;"));
  }

  // 130
  {
    const n = scaleCount(50, N, 10);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), avg(b), sum(length(c)), group_concat(c) FROM t1 WHERE b BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = (speedtest1Random() % N) + 1;
      const x2 = (speedtest1Random() % 10) + Math.floor(N / 500) + 1 + x1;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(130, `${n} SELECTs BETWEEN unindexed`, performance.now() - t0, csDigest(cs));
  }

  // 140
  {
    const n = scaleCount(50, N, 10);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), avg(b), sum(length(c)), group_concat(c) FROM t1 WHERE c LIKE ?1;");
    for (let i = 1; i <= n; i++) {
      const len = eng.writeCStrTo(eng.pBuf1, `%${getNN(i)}%`);
      e.sqlite3_bind_text(st, 1, eng.pBuf1, len, SQLITE_STATIC);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(140, `${n} SELECTs LIKE unindexed`, performance.now() - t0, csDigest(cs));
  }

  // 142
  {
    const n = scaleCount(50, N, 10);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT a, b, c FROM t1 WHERE c LIKE ?1 ORDER BY b;");
    for (let i = 1; i <= n; i++) {
      const len = eng.writeCStrTo(eng.pBuf1, `%${getNN(i)}%`);
      e.sqlite3_bind_text(st, 1, eng.pBuf1, len, SQLITE_STATIC);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(142, `${n} SELECTs ORDER BY unindexed`, performance.now() - t0, csDigest(cs));
  }

  // 145
  {
    const n = scaleCount(50, N, 10);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT a, b, c FROM t1 WHERE c LIKE ?1 ORDER BY b LIMIT 10;");
    for (let i = 1; i <= n; i++) {
      const len = eng.writeCStrTo(eng.pBuf1, `%${getNN(i)}%`);
      e.sqlite3_bind_text(st, 1, eng.pBuf1, len, SQLITE_STATIC);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(145, `${n} SELECTs ORDER BY LIMIT 10`, performance.now() - t0, csDigest(cs));
  }

  // 150
  {
    const t0 = performance.now();
    eng.exec(db, `
      BEGIN;
      CREATE UNIQUE INDEX t1b ON t1(b);
      CREATE INDEX t1c ON t1(c);
      CREATE UNIQUE INDEX t2b ON t2(b);
      CREATE INDEX t2c ON t2(c);
      CREATE INDEX t3b ON t3(b);
      COMMIT;
    `);
    rec(150, `CREATE INDEX x5`, performance.now() - t0,
      queryHash(eng, db, "SELECT (SELECT count(*) FROM t1), (SELECT count(*) FROM t2), (SELECT count(*) FROM t3);"));
  }

  // 160
  {
    const n = scaleCount(500, N, 50);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE b BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = speedtest1Random() % maxb;
      const x2 = (speedtest1Random() % 10) + Math.floor(N / 500) + 1 + x1;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(160, `${n} SELECTs BETWEEN sec-idx (t2.b)`, performance.now() - t0, csDigest(cs));
  }

  // 161
  {
    const n = scaleCount(500, N, 50);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE a BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = (speedtest1Random() % N) + 1;
      const x2 = (speedtest1Random() % 10) + Math.floor(N / 500) + 1 + x1;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(161, `${n} SELECTs BETWEEN PK (t2.a)`, performance.now() - t0, csDigest(cs));
  }

  // 170
  {
    const n = scaleCount(500, N, 50);
    const cs = makeCs(true);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE c BETWEEN ?1 AND (?1 || '~');");
    for (let i = 1; i <= n; i++) {
      const x1 = swizzle(i, maxb);
      const len = eng.writeCStrTo(eng.pBuf1, getNN(x1));
      e.sqlite3_bind_text(st, 1, eng.pBuf1, len, SQLITE_STATIC);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(170, `${n} SELECTs text BETWEEN idx (t2.c)`, performance.now() - t0, csDigest(cs));
  }

  // 180
  {
    const n = scaleCount(2000, N, 100);
    const maxb2 = roundupAllones(n);
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "INSERT INTO t2 VALUES(?1, ?2, ?3);");
    for (let i = 1; i <= n; i++) {
      const bval = maxb + 1 + swizzle(i, maxb2);
      eng.writeCStrTo(eng.pBuf1, getNN(bval));
      e.sqlite3_bind_int(st, 1, N + i);
      e.sqlite3_bind_int64(st, 2, BigInt(bval));
      e.sqlite3_bind_text(st, 3, eng.pBuf1, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("180 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(180, `${n} INSERTs indexed t2 (3 idx)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t2;"));
  }

  // 190
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN; DELETE FROM t1; INSERT INTO t1 SELECT a, b, c FROM t3; COMMIT;");
    rec(190, `DELETE + refill t1 from t3`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t1;"));
  }

  // 210
  {
    const t0 = performance.now();
    eng.exec(db, "ALTER TABLE t2 ADD COLUMN d INTEGER DEFAULT 0;");
    const h = queryHash(eng, db, "SELECT count(d), sum(d), sum(b) FROM t2;");
    rec(210, `ALTER TABLE ADD COLUMN + query`, performance.now() - t0, h);
  }

  // 230
  {
    const n = scaleCount(200, N, 20);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "UPDATE t2 SET d = b * 2 WHERE b BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = speedtest1Random() % maxb;
      const x2 = (speedtest1Random() % 10) + Math.floor(N / 500) + 1 + x1;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("230 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(230, `${n} UPDATEs BETWEEN idx (t2.b)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(d), sum(b) FROM t2;"));
  }

  // 240
  {
    const n = scaleCount(1000, N, 100);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "UPDATE t2 SET d = b * 3 WHERE a = ?1;");
    for (let i = 1; i <= n; i++) {
      e.sqlite3_bind_int(st, 1, (speedtest1Random() % N) + 1);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("240 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(240, `${n} single-row UPDATEs by PK`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(d), sum(a) FROM t2;"));
  }

  // 250
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN; UPDATE t3 SET b = b + 1; COMMIT;");
    rec(250, `Big UPDATE all ${N} rows (t3)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b) FROM t3;"));
  }

  // 270
  {
    const n = scaleCount(200, N, 20);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "DELETE FROM t2 WHERE b BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = (speedtest1Random() % maxb) + 1;
      const x2 = (speedtest1Random() % 10) + Math.floor(N / 500) + 1 + x1;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("270 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(270, `${n} DELETEs BETWEEN idx (t2.b)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(d) FROM t2;"));
  }

  // 280
  {
    const n = scaleCount(1000, N, 100);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "DELETE FROM t2 WHERE a = ?1;");
    for (let i = 1; i <= n; i++) {
      e.sqlite3_bind_int(st, 1, (speedtest1Random() % N) + 1);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("280 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(280, `${n} single-row DELETEs by PK`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(b), sum(d) FROM t2;"));
  }

  // 310
  {
    const n = scaleCount(50, N, 10);
    const cs = makeCs(false);
    speedtest1Seed();
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT t1.a, t2.a, t3.b, t1.c FROM t3 JOIN t2 ON t2.a = t3.b JOIN t1 ON t1.b = t2.a WHERE t3.a BETWEEN ?1 AND ?2;");
    for (let i = 1; i <= n; i++) {
      const x1 = (speedtest1Random() % maxb) + 1;
      const x2 = (speedtest1Random() % 10) + x1 + 4;
      e.sqlite3_bind_int(st, 1, x1);
      e.sqlite3_bind_int(st, 2, x2);
      stepAndHash(eng, st, cs, i);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(310, `${n} 3-way JOINs`, performance.now() - t0, csDigest(cs));
  }

  // 320
  {
    const n = scaleCount(100, N, 20);
    const cs = makeCs(true);
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const st = eng.prepare(db, "SELECT count(*), sum(t1.a), sum((SELECT t3.b FROM t3 WHERE t3.a = t1.a)) FROM t1 WHERE t1.b <= ?1;");
    e.sqlite3_bind_int(st, 1, n);
    stepAndHash(eng, st, cs);
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(320, `Scalar subqueries in SELECT`, performance.now() - t0, csDigest(cs));
  }

  // 400
  {
    const maxb4 = roundupAllones(Math.max(1, Math.floor(N / 3)));
    const t0 = performance.now();
    eng.exec(db, "BEGIN; CREATE TABLE t4(a INTEGER PRIMARY KEY, b TEXT);");
    const st = eng.prepare(db, "INSERT OR REPLACE INTO t4 VALUES(?1, ?2);");
    for (let i = 1; i <= N; i++) {
      const x1 = swizzle(i, maxb4);
      eng.writeCStrTo(eng.pBuf1, getNN(i));
      e.sqlite3_bind_int64(st, 1, BigInt(x1));
      e.sqlite3_bind_text(st, 2, eng.pBuf1, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("400 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(400, `${N} REPLACE ops on IPK (t4)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(a), sum(length(b)) FROM t4;"));
  }

  // 410
  {
    const maxb4 = roundupAllones(Math.max(1, Math.floor(N / 3)));
    const cs = makeCs(true);
    const t0 = performance.now();
    const st = eng.prepare(db, "SELECT b FROM t4 WHERE a = ?1;");
    for (let i = 1; i <= N; i++) {
      e.sqlite3_bind_int64(st, 1, BigInt(swizzle(i, maxb4)));
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    rec(410, `${N} point SELECTs on IPK (t4.a)`, performance.now() - t0, csDigest(cs));
  }

  // 500
  {
    const n5 = scaleCount(2000, N, 100);
    const maxb5 = roundupAllones(Math.max(1, Math.floor(n5 / 3)));
    const t0 = performance.now();
    eng.exec(db, "BEGIN; CREATE TABLE t5(a TEXT PRIMARY KEY, b INT, c TEXT);");
    const st = eng.prepare(db, "INSERT OR REPLACE INTO t5 VALUES(?1, ?2, ?3);");
    for (let i = 1; i <= n5; i++) {
      const x1 = swizzle(i, maxb5);
      eng.writeCStrTo(eng.pBuf1, getNN(x1));
      eng.writeCStrTo(eng.pBuf2, getNN(i));
      e.sqlite3_bind_text(st, 1, eng.pBuf1, -1, SQLITE_STATIC);
      e.sqlite3_bind_int(st, 2, i);
      e.sqlite3_bind_text(st, 3, eng.pBuf2, -1, SQLITE_STATIC);
      if (e.sqlite3_step(st) !== SQLITE_DONE) throw new Error("500 step");
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    eng.exec(db, "COMMIT;");
    rec(500, `${n5} REPLACE ops TEXT PK (t5)`, performance.now() - t0,
      queryHash(eng, db, "SELECT count(*), sum(length(a)), sum(b), sum(length(c)) FROM t5;"));
  }

  // 510
  {
    const n5 = scaleCount(2000, N, 100);
    const maxb5 = roundupAllones(Math.max(1, Math.floor(n5 / 3)));
    const cs = makeCs(true);
    const t0 = performance.now();
    const st = eng.prepare(db, "SELECT b, c FROM t5 WHERE a = ?1;");
    for (let i = 1; i <= n5; i++) {
      const len = eng.writeCStrTo(eng.pBuf1, getNN(swizzle(i, maxb5)));
      e.sqlite3_bind_text(st, 1, eng.pBuf1, len, SQLITE_STATIC);
      stepAndHash(eng, st, cs);
      e.sqlite3_reset(st);
    }
    eng.finalize(st);
    rec(510, `${n5} point SELECTs TEXT PK (t5.a)`, performance.now() - t0, csDigest(cs));
  }

  // 520
  {
    const t0 = performance.now();
    eng.exec(db, "BEGIN;");
    const h1 = queryHash(eng, db, "SELECT DISTINCT b FROM t3;", false);
    const h2 = queryHash(eng, db, "SELECT b % 50, COUNT(*), SUM(a) FROM t3 GROUP BY b % 50;", false);
    eng.exec(db, "COMMIT;");
    rec(520, `SELECT DISTINCT + GROUP BY`, performance.now() - t0, `${h1}/${h2}`);
  }

  const peakMemBytes = eng.memBytes();
  eng.close(db);
  return { results, peakMemBytes };
}

// ============================================================================
// Suite 3: Pure-SQL Shipping Suite (CLI `wasm_cli_exec` vs stock `db.exec`)
// ============================================================================
const SUDOKU_RECURSIVE = `
WITH RECURSIVE
  input(sud) AS (VALUES('53..7....6..195....98....6.8...6...34..8.3..17...2...6.6....28....419..5....8..79')),
  digits(z, lp) AS (
    VALUES('1', 1)
    UNION ALL SELECT CAST(lp+1 AS TEXT), lp+1 FROM digits WHERE lp<9
  ),
  x(s, ind) AS (
    SELECT sud, instr(sud, '.') FROM input
    UNION ALL
    SELECT substr(s, 1, ind-1) || z || substr(s, ind+1),
           instr(substr(s, 1, ind-1) || z || substr(s, ind+1), '.')
    FROM x, digits AS z
    WHERE ind>0
      AND NOT EXISTS (
            SELECT 1 FROM digits AS lp
            WHERE z.z = substr(s, ((ind-1)/9)*9 + lp, 1)
               OR z.z = substr(s, ((ind-1)%9) + (lp-1)*9 + 1, 1)
               OR z.z = substr(s, (((ind-1)/3)%3)*3 + ((ind-1)/27)*27 + lp + ((lp-1)/3)*6, 1)
          )
  )
SELECT s FROM x WHERE ind=0;
`;

const SUDOKU_VALUES = `
WITH RECURSIVE
  input(sud) AS (VALUES('53..7....6..195....98....6.8...6...34..8.3..17...2...6.6....28....419..5....8..79')),
  digits(z, lp) AS (VALUES('1',1),('2',2),('3',3),('4',4),('5',5),('6',6),('7',7),('8',8),('9',9)),
  x(s, ind) AS (
    SELECT sud, instr(sud, '.') FROM input
    UNION ALL
    SELECT substr(s, 1, ind-1) || z || substr(s, ind+1),
           instr(substr(s, 1, ind-1) || z || substr(s, ind+1), '.')
    FROM x, digits AS z
    WHERE ind>0
      AND NOT EXISTS (
            SELECT 1 FROM digits AS lp
            WHERE z.z = substr(s, ((ind-1)/9)*9 + lp, 1)
               OR z.z = substr(s, ((ind-1)%9) + (lp-1)*9 + 1, 1)
               OR z.z = substr(s, (((ind-1)/3)%3)*3 + ((ind-1)/27)*27 + lp + ((lp-1)/3)*6, 1)
          )
  )
SELECT s FROM x WHERE ind=0;
`;

const MANDELBROT_SQL = `
WITH RECURSIVE
  xaxis(x) AS (VALUES(-2.0) UNION ALL SELECT x+0.05 FROM xaxis WHERE x<1.2),
  yaxis(y) AS (VALUES(-1.0) UNION ALL SELECT y+0.1 FROM yaxis WHERE y<1.0),
  m(iter, cx, cy, x, y) AS (
    SELECT 0, x, y, 0.0, 0.0 FROM xaxis, yaxis
    UNION ALL
    SELECT iter+1, cx, cy, x*x-y*y + cx, 2.0*x*y + cy FROM m
     WHERE (x*x + y*y) < 4.0 AND iter<28
  ),
  m2(iter, cx, cy) AS (
    SELECT max(iter), cx, cy FROM m GROUP BY cx, cy
  ),
  a(t) AS (
    SELECT group_concat( substr(' .+*#', 1+min(iter/7,4), 1), '')
    FROM m2 GROUP BY cy
  )
SELECT count(*), sum(length(t)) FROM a;
`;

async function runShippingSqlSuite(cliFactory) {
  const runner = await cliFactory();
  const results = [];
  const runCase = (id, name, sql) => {
    const t0 = performance.now();
    const out = runner.exec(sql);
    results.push({ id, name, ms: performance.now() - t0, hash: out });
  };

  runCase("C100", "CTE: Sudoku (recursive digits)", SUDOKU_RECURSIVE);
  runCase("C200", "CTE: Sudoku (VALUES digits)", SUDOKU_VALUES);
  runCase("C300", "CTE: Mandelbrot (0.05 spacing)", MANDELBROT_SQL);
  runCase("C400", "CTE: EXCEPT on 2x 250k-row tables", `
    CREATE TABLE ce1(x INTEGER);
    CREATE TABLE ce2(x INTEGER);
    WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<250000)
      INSERT INTO ce1 SELECT x FROM c;
    WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<250000)
      INSERT INTO ce2 SELECT x FROM c WHERE x % 17 != 0;
    SELECT count(*), sum(x) FROM (SELECT x FROM ce1 EXCEPT SELECT x FROM ce2);
  `);

  runCase("F100", "FP: Insert 250k float rows (CTE)", `
    CREATE TABLE fp1(a INTEGER PRIMARY KEY, x REAL, y REAL, z REAL);
    WITH RECURSIVE c(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM c WHERE n<250000)
      INSERT INTO fp1
      SELECT n,
             ((n * 1103515245 + 12345) % 1000000) / 1000.0,
             ((n * 214013 + 2531011) % 1000000) / 1000.0,
             ((n * 16807) % 1000000) / 1000.0
      FROM c;
    SELECT count(*) FROM fp1;
  `);
  runCase("F110", "FP: 6 unindexed float range queries", `
    SELECT
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 100.0 AND 200.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 200.0 AND 350.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 400.0 AND 550.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 700.0 AND 850.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 50.0 AND 175.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 800.0 AND 950.0);
  `);
  runCase("F120", "FP: Create 3 float indexes (250k rows)", `
    CREATE INDEX fp1x ON fp1(x);
    CREATE INDEX fp1y ON fp1(y);
    CREATE INDEX fp1z ON fp1(z);
    SELECT count(*) FROM fp1;
  `);
  runCase("F130", "FP: 20 indexed float range queries", `
    SELECT
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 100.0 AND 120.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 200.0 AND 220.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 300.0 AND 320.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 400.0 AND 420.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 500.0 AND 520.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 600.0 AND 620.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 700.0 AND 720.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 800.0 AND 820.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 900.0 AND 920.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 150.0 AND 170.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 250.0 AND 270.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 350.0 AND 370.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 450.0 AND 470.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 550.0 AND 570.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 650.0 AND 670.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 750.0 AND 770.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 850.0 AND 870.0) +
      (SELECT count(*) FROM fp1 WHERE z BETWEEN 50.0 AND 70.0) +
      (SELECT count(*) FROM fp1 WHERE x BETWEEN 10.0 AND 30.0) +
      (SELECT count(*) FROM fp1 WHERE y BETWEEN 950.0 AND 970.0);
  `);
  runCase("F140", "FP: 250k calls to round()", `
    SELECT cast(sum(round(x, 1) + round(y, 2)) AS INTEGER) FROM fp1;
  `);
  runCase("F150", "FP: 500k calls to printf()", `
    SELECT sum(length(printf('%.2f', x)) + length(printf('%d:%.1f', a, y))) FROM fp1;
  `);

  runCase("A01", "Bulk insert 50k rows + 2 indexes", `
    CREATE TABLE items(id INTEGER PRIMARY KEY, cat INT, val INT, doc TEXT);
    WITH RECURSIVE c(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM c WHERE n<50000)
      INSERT INTO items
      SELECT n, n % 100, (n * 7919) % 100000,
             '{"id":' || n || ',"cat":' || (n % 100) || ',"v":' || ((n * 31) % 1000) || '}'
      FROM c;
    CREATE INDEX idx_items_cat ON items(cat);
    CREATE INDEX idx_items_val ON items(val);
    SELECT count(*) FROM items;
  `);
  runCase("A02", "GROUP BY 100 buckets over 50k rows", `
    SELECT count(*), sum(s) FROM (
      SELECT cat, count(*) AS cnt, sum(val) AS s, min(val), max(val)
      FROM items GROUP BY cat
    );
  `);
  runCase("A03", "Window row_number + running sum (25k)", `
    SELECT count(*), sum(rn), sum(rs) FROM (
      SELECT id,
             row_number() OVER (PARTITION BY cat ORDER BY val, id) AS rn,
             sum(val) OVER (PARTITION BY cat ORDER BY val, id) AS rs
      FROM items WHERE id <= 25000
    );
  `);
  runCase("A04", "JSON json_extract over 25k rows", `
    SELECT count(*), sum(json_extract(doc, '$.v')) FROM items WHERE id <= 25000;
  `);
  runCase("A05", "Unindexed Hash Join (50k x 5k)", `
    CREATE TABLE dim(k INT, label TEXT);
    WITH RECURSIVE c(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM c WHERE n<5000)
      INSERT INTO dim SELECT n * 20, 'lbl_' || n FROM c;
    SELECT count(*), sum(items.val) FROM items JOIN dim ON items.val = dim.k;
  `);
  runCase("A06", "DELETE 50% of 50k rows + VACUUM", `
    DELETE FROM items WHERE id % 2 = 0;
    VACUUM;
    SELECT count(*), sum(val) FROM items;
  `);

  const peakMemBytes = runner.memBytes();
  runner.close();
  return { results, peakMemBytes };
}

// ============================================================================
// Suite 4: Volcano Streaming Executor (V01..V20)
// ============================================================================
const VOLCANO_QUERIES = [
  ["V01", "Full scan + int filter",        "SELECT id, b FROM t WHERE b % 7 = 3"],
  ["V02", "Full scan SELECT *",            "SELECT * FROM t"],
  ["V03", "Scan + text projection",        "SELECT s, r FROM t WHERE r > 0.5"],
  ["V04", "Scan + LIKE filter",            "SELECT id FROM t WHERE s LIKE 'k1%'"],
  ["V05", "Scan + text equality",          "SELECT id, a FROM t WHERE s = 'k12345x'"],
  ["V06", "PK range scan",                 "SELECT id, a, s FROM t WHERE id BETWEEN 1000 AND 30000"],
  ["V07", "Index range scan",              "SELECT id, a, s FROM t WHERE a BETWEEN 100 AND 3000"],
  ["V08", "IN-list index scan",            "SELECT id, s FROM t WHERE a IN (5, 77, 300, 901, 1500, 2222, 4000, 4999)"],
  ["V09", "OR index union",                "SELECT id, s FROM t WHERE a = 17 OR c = 4242"],
  ["V10", "TopK ORDER BY int LIMIT 100",   "SELECT id, s FROM t ORDER BY b DESC LIMIT 100"],
  ["V11", "TopK ORDER BY text LIMIT 1000", "SELECT id, s FROM t ORDER BY s LIMIT 1000"],
  ["V12", "DISTINCT unindexed",            "SELECT DISTINCT b % 1000 FROM t WHERE id > 0"],
  ["V13", "PK INLJ",                       "SELECT t.id, u.name FROM t JOIN u ON u.id = t.b WHERE t.a < 1000"],
  ["V14", "Index INLJ",                    "SELECT u.id, t.s FROM u JOIN t ON t.a = u.k WHERE u.id <= 2000"],
  ["V15", "Hash join (unindexed key)",     "SELECT t.id, u.name FROM t JOIN u ON t.e = u.k2 WHERE t.id <= 25000"],
  ["V16", "LEFT JOIN with NULLs",          "SELECT u.id, t.id FROM u LEFT JOIN t ON t.a = u.k + 100000 WHERE u.id <= 5000"],
  ["V17", "UNION ALL",                     "SELECT id FROM t WHERE b < 2000 UNION ALL SELECT id FROM u WHERE k < 2000"],
  ["V18", "Filter + arithmetic project",   "SELECT id * 2 + b, a - c, r * 1.5 FROM t WHERE c < 50000"],
  ["V19", "Cross join small",              "SELECT x.id, y.id FROM u x, u y WHERE x.id <= 100 AND y.id <= 100"],
  ["V20", "Scan + CASE/func expr",         "SELECT CASE WHEN b % 2 = 0 THEN upper(s) ELSE length(s) END FROM t WHERE id <= 30000"],
];

async function runVolcanoSuite(engFactory, scale = 50, innerRuns = 5) {
  const eng = await engFactory();
  const e = eng.exp;
  const db = eng.open(":memory:");
  const nT = 1000 * scale;
  const nU = 100 * scale;

  eng.exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, a INT, b INT, c INT, e INT, s TEXT, r REAL);");
  eng.exec(db, "CREATE TABLE u(id INTEGER PRIMARY KEY, k INT, k2 INT, name TEXT);");
  eng.exec(db, "BEGIN;");
  let ins = eng.prepare(db, "INSERT INTO t VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);");
  let rng = 0x1234567n;
  const mask64 = 0xffffffffffffffffn;
  for (let i = 1; i <= nT; i++) {
    rng = (rng ^ ((rng << 13n) & mask64)) & mask64;
    rng = (rng ^ (rng >> 7n)) & mask64;
    rng = (rng ^ ((rng << 17n) & mask64)) & mask64;
    eng.writeCStrTo(eng.pBuf1, `k${Number(rng % 100000n)}x`);
    e.sqlite3_bind_int64(ins, 1, BigInt(i));
    e.sqlite3_bind_int64(ins, 2, rng % 5000n);
    e.sqlite3_bind_int64(ins, 3, ((rng >> 16n) % BigInt(nU)) + 1n);
    e.sqlite3_bind_int64(ins, 4, (rng >> 24n) % 100000n);
    e.sqlite3_bind_int64(ins, 5, (rng >> 32n) % BigInt(nU * 4));
    e.sqlite3_bind_text(ins, 6, eng.pBuf1, -1, SQLITE_STATIC);
    e.sqlite3_bind_double(ins, 7, Number((rng >> 40n) % 1000n) / 1000.0);
    if (e.sqlite3_step(ins) !== SQLITE_DONE) throw new Error("volcano insert t");
    e.sqlite3_reset(ins);
  }
  eng.finalize(ins);
  ins = eng.prepare(db, "INSERT INTO u VALUES(?1, ?2, ?3, ?4);");
  for (let i = 1; i <= nU; i++) {
    rng = (rng ^ ((rng << 13n) & mask64)) & mask64;
    rng = (rng ^ (rng >> 7n)) & mask64;
    rng = (rng ^ ((rng << 17n) & mask64)) & mask64;
    eng.writeCStrTo(eng.pBuf1, `name-${i}`);
    e.sqlite3_bind_int64(ins, 1, BigInt(i));
    e.sqlite3_bind_int64(ins, 2, rng % 5000n);
    e.sqlite3_bind_int64(ins, 3, BigInt(i * 4));
    e.sqlite3_bind_text(ins, 4, eng.pBuf1, -1, SQLITE_STATIC);
    if (e.sqlite3_step(ins) !== SQLITE_DONE) throw new Error("volcano insert u");
    e.sqlite3_reset(ins);
  }
  eng.finalize(ins);
  eng.exec(db, "COMMIT; CREATE INDEX t_a ON t(a); CREATE INDEX t_c ON t(c); CREATE INDEX u_k ON u(k);");

  const results = [];
  for (const [id, name, sql] of VOLCANO_QUERIES) {
    const st = eng.prepare(db, sql);
    const warmCs = makeCs(false);
    stepAndHash(eng, st, warmCs);
    e.sqlite3_reset(st);
    const hash = csDigest(warmCs);

    const times = [];
    for (let r = 0; r < innerRuns; r++) {
      const t0 = performance.now();
      let rc;
      let rows = 0;
      const ncols = e.sqlite3_column_count(st);
      while ((rc = e.sqlite3_step(st)) === SQLITE_ROW) {
        rows++;
        for (let c = 0; c < ncols; c++) {
          const ty = e.sqlite3_column_type(st, c);
          if (ty === SQLITE_INTEGER) e.sqlite3_column_int64(st, c);
          else if (ty === SQLITE_FLOAT) e.sqlite3_column_double(st, c);
          else if (ty === SQLITE_TEXT) { e.sqlite3_column_text(st, c); e.sqlite3_column_bytes(st, c); }
        }
      }
      if (rc !== SQLITE_DONE) throw new Error(`volcano ${id} step rc=${rc}`);
      times.push(performance.now() - t0);
      e.sqlite3_reset(st);
      assert.equal(rows, warmCs.rows);
    }
    eng.finalize(st);
    times.sort((a, b) => a - b);
    results.push({ id, name, ms: times[times.length >> 1], hash });
  }

  const peakMemBytes = eng.memBytes();
  eng.close(db);
  return { results, peakMemBytes };
}

// ============================================================================
// Suite 5: Counted CoW B+Tree (700..750, N=50,000)
// ============================================================================
async function runCountedSuite(engFactory, nRows = 50000, iters = 200) {
  const eng = await engFactory();
  const e = eng.exp;
  const db = eng.open(":memory:");
  eng.exec(db, `
    CREATE TABLE big (a INTEGER PRIMARY KEY, b INTEGER, c INTEGER, pad TEXT);
    CREATE INDEX idx_big_b ON big(b);
    CREATE INDEX idx_big_c ON big(c);
    BEGIN;
  `);
  const ins = eng.prepare(db, "INSERT INTO big VALUES(?1, ?2, ?3, ?4);");
  for (let i = 1; i <= nRows; i++) {
    const bv = Number((BigInt(i) * 19997n) % BigInt(nRows)) + 1;
    const cv = Number((BigInt(i) * 3571n) % BigInt(nRows)) + 1;
    eng.writeCStrTo(eng.pBuf1, `row_${String(i).padStart(6, "0")}`);
    e.sqlite3_bind_int(ins, 1, i);
    e.sqlite3_bind_int(ins, 2, bv);
    e.sqlite3_bind_int(ins, 3, cv);
    e.sqlite3_bind_text(ins, 4, eng.pBuf1, -1, SQLITE_STATIC);
    if (e.sqlite3_step(ins) !== SQLITE_DONE) throw new Error("counted insert");
    e.sqlite3_reset(ins);
  }
  eng.finalize(ins);
  eng.exec(db, "COMMIT;");

  const results = [];
  const runC = (id, name, sql, ordered, bindFn) => {
    const st = eng.prepare(db, sql);
    const cs = makeCs(ordered);
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) {
      bindFn(st, i);
      stepAndHash(eng, st, cs, i + 1);
      e.sqlite3_reset(st);
    }
    const ms = performance.now() - t0;
    eng.finalize(st);
    results.push({ id, name, ms, hash: csDigest(cs) });
  };

  runC(700, `${iters}x COUNT(*) FROM big`, "SELECT COUNT(*) FROM big;", true, () => {});
  runC(710, `${iters}x COUNT(*) PK BETWEEN 5k..45k`, "SELECT COUNT(*) FROM big WHERE a BETWEEN ?1 AND ?2;", true, (st, i) => {
    e.sqlite3_bind_int(st, 1, 5000 + (i % 200));
    e.sqlite3_bind_int(st, 2, 45000 - (i % 200));
  });
  runC(720, `${iters}x COUNT(*) idx b 5k..45k`, "SELECT COUNT(*) FROM big WHERE b BETWEEN ?1 AND ?2;", true, (st, i) => {
    e.sqlite3_bind_int(st, 1, 5000 + (i % 200));
    e.sqlite3_bind_int(st, 2, 45000 - (i % 200));
  });
  runC(730, `${iters}x ORDER BY a LIMIT 10 OFFSET 45k`, "SELECT a, b FROM big ORDER BY a LIMIT 10 OFFSET ?1;", true, (st, i) => {
    e.sqlite3_bind_int(st, 1, 45000 + (i % 500));
  });
  runC(740, `${iters}x ORDER BY b LIMIT 10 OFFSET 45k`, "SELECT a, b FROM big ORDER BY b LIMIT 10 OFFSET ?1;", true, (st, i) => {
    e.sqlite3_bind_int(st, 1, 45000 + (i % 500));
  });
  runC(750, `${iters}x Multi-idx dynamic selectivity`, "SELECT a, b, c FROM big WHERE b BETWEEN ?1 AND ?2 AND c BETWEEN ?3 AND ?4;", false, (st, i) => {
    const lo = 5000 + (i % 500) * 10;
    if ((i & 1) === 0) {
      e.sqlite3_bind_int(st, 1, 100); e.sqlite3_bind_int(st, 2, 40000);
      e.sqlite3_bind_int(st, 3, lo);  e.sqlite3_bind_int(st, 4, lo + 10);
    } else {
      e.sqlite3_bind_int(st, 1, lo);  e.sqlite3_bind_int(st, 2, lo + 10);
      e.sqlite3_bind_int(st, 3, 100); e.sqlite3_bind_int(st, 4, 40000);
    }
  });

  const peakMemBytes = eng.memBytes();
  eng.close(db);
  return { results, peakMemBytes };
}

// ============================================================================
// Alternating Multi-Trial Runner & Markdown Reporter
// ============================================================================
async function runSuiteMulti(title, engines, trials, runOne) {
  const samples = new Map(engines.map((e) => [e.key, new Map()]));
  const peakMem = new Map(engines.map((e) => [e.key, []]));
  const meta = new Map();
  const refHashes = new Map();

  // Warm-up + correctness verification pass
  for (const eng of engines) {
    const { results } = await runOne(eng);
    for (const r of results) {
      meta.set(r.id, r.name);
      if (!refHashes.has(r.id)) refHashes.set(r.id, r.hash);
      else if (refHashes.get(r.id) !== r.hash) {
        throw new Error(`HASH MISMATCH in ${title} test ${r.id} (${r.name}) on ${eng.label}: expected ${refHashes.get(r.id)} vs got ${r.hash}`);
      }
    }
  }

  for (let t = 0; t < trials; t++) {
    const order = t % 2 === 0 ? engines : [...engines].reverse();
    for (const eng of order) {
      const { results, peakMemBytes } = await runOne(eng);
      peakMem.get(eng.key).push(peakMemBytes);
      for (const r of results) {
        if (refHashes.get(r.id) !== r.hash) {
          throw new Error(`HASH MISMATCH in ${title} trial ${t} test ${r.id} on ${eng.label}`);
        }
        const m = samples.get(eng.key);
        if (!m.has(r.id)) m.set(r.id, []);
        m.get(r.id).push(r.ms);
      }
    }
  }

  const mvccEngines = engines.filter((e) => e.key !== "stock");
  const headerCols = [
    "Test", "Workload", `${engines[0].label} (ms)`,
    ...mvccEngines.flatMap((m) => [`${m.label} (ms)`, `${m.short} vs Stock`]),
  ];
  const sepCols = [
    "-----:", ":---------", "----------------:",
    ...mvccEngines.flatMap(() => ["--------------:", "-------------:"]),
  ];
  console.log(`\n### ${title} (median of ${trials} trials, all checksums verified)\n`);
  console.log(`| ${headerCols.join(" | ")} |`);
  console.log(`|${sepCols.join("|")}|`);

  const totals = new Map(engines.map((e) => [e.key, 0]));
  const wins = new Map(mvccEngines.map((e) => [e.key, 0]));
  let totalCases = 0;

  for (const [id, name] of meta) {
    const s = median(samples.get("stock").get(id));
    totals.set("stock", totals.get("stock") + s);
    totalCases++;
    const cells = [id, name, s.toFixed(1)];
    for (const m of mvccEngines) {
      const v = median(samples.get(m.key).get(id));
      totals.set(m.key, totals.get(m.key) + v);
      if (v < s) wins.set(m.key, wins.get(m.key) + 1);
      cells.push(v.toFixed(1), fmtRatio(s, v));
    }
    console.log(`| ${cells.join(" | ")} |`);
  }

  const totStock = totals.get("stock");
  const totCells = ["", `**Sum of medians (${totalCases} tests)**`, `**${totStock.toFixed(1)}**`];
  for (const m of mvccEngines) {
    const v = totals.get(m.key);
    totCells.push(`**${v.toFixed(1)}**`, fmtRatio(totStock, v));
  }
  console.log(`| ${totCells.join(" | ")} |`);

  const winSummary = mvccEngines.map((m) => `${m.label} faster on ${wins.get(m.key)}/${totalCases}`).join("; ");
  const memSummary = engines
    .map((e) => `${e.short}=${(median(peakMem.get(e.key)) / 1048576).toFixed(2)} MiB`)
    .join(", ");
  console.log(`\nWin count: ${winSummary}.`);
  console.log(`Peak WASM linear memory (median): ${memSummary}`);
}

// ============================================================================
// Main
// ============================================================================
const cfg = parseArgs(process.argv.slice(2));
const stockDir = findStockDir(cfg.stockDir);
const sqlite3InitModule = (await import(pathToFileURL(path.join(stockDir, "node.mjs")).href)).default;

const mvccSpecs = [];
if (fs.existsSync(cfg.mvccOz)) {
  mvccSpecs.push({
    key: "mvcc-oz",
    label: "MVCC -Oz",
    short: "-Oz",
    path: cfg.mvccOz,
    mod: new WebAssembly.Module(fs.readFileSync(cfg.mvccOz)),
  });
}
if (cfg.mvccO3 && fs.existsSync(cfg.mvccO3)) {
  mvccSpecs.push({
    key: "mvcc-o3",
    label: "MVCC -O3",
    short: "-O3",
    path: cfg.mvccO3,
    mod: new WebAssembly.Module(fs.readFileSync(cfg.mvccO3)),
  });
}
if (mvccSpecs.length === 0) {
  console.error(`No MVCC WASM module found at ${cfg.mvccOz}. Run 'make wasm' (and optionally 'make wasm-fast') first.`);
  process.exit(1);
}

// Probe stock version
const probeS3 = await sqlite3InitModule();
const stockVersion = probeS3.version.libVersion;

const engines = [
  { key: "stock", label: `Stock ${stockVersion}`, short: "stock" },
  ...mvccSpecs,
];

function makeCapiFactory(eng) {
  return async () => {
    if (eng.key === "stock") {
      const s3 = await sqlite3InitModule();
      return new RawCapiEngine(eng.label, s3.wasm.exports, s3.wasm.memory,
        (n) => s3.wasm.exports.sqlite3_malloc(n),
        (p) => s3.wasm.exports.sqlite3_free(p));
    }
    const ramDisk = new RamDisk();
    let mem = null;
    const inst = new WebAssembly.Instance(eng.mod, makeMvccImports(() => mem, ramDisk));
    mem = inst.exports.memory;
    return new RawCapiEngine(eng.label, inst.exports, mem,
      (n) => inst.exports.wasm_alloc(n),
      (p) => inst.exports.wasm_free(p));
  };
}

function makeCliFactory(eng) {
  return async () => {
    if (eng.key === "stock") {
      const s3 = await sqlite3InitModule();
      const db = new s3.oo1.DB(":memory:", "c");
      return {
        exec(sql) {
          let out = "";
          db.exec({
            sql,
            callback(row) {
              out += row.map((v) => (v === null ? "" : String(v))).join("|") + "\n";
            },
          });
          return out.trim();
        },
        close() { db.close(); },
        memBytes() { return s3.wasm.memory.buffer.byteLength; },
      };
    }
    let mem = null;
    let stdout = "";
    let stderr = "";
    const inst = new WebAssembly.Instance(eng.mod, makeMvccImports(() => mem, null, (stream, s) => {
      if (stream === 1) stdout += s;
      else stderr += s;
    }));
    const exp = inst.exports;
    mem = exp.memory;
    let pSql = exp.wasm_alloc(65536);
    let pSqlCap = 65536;
    const writeBuf = (str) => {
      const need = str.length * 3 + 4;
      if (need > pSqlCap) {
        exp.wasm_free(pSql);
        pSqlCap = need * 2;
        pSql = exp.wasm_alloc(pSqlCap);
      }
      const view = new Uint8Array(mem.buffer, pSql);
      const r = te.encodeInto(str, view);
      view[r.written] = 0;
      return pSql;
    };
    const rcOpen = exp.wasm_cli_open(writeBuf(":memory:"));
    if (rcOpen !== 0) throw new Error(`${eng.label}: wasm_cli_open failed rc=${rcOpen}: ${stderr}`);
    return {
      exec(sql) {
        stdout = "";
        stderr = "";
        const rc = exp.wasm_cli_exec(writeBuf(sql));
        if (rc !== 0 || stderr) throw new Error(`${eng.label}: wasm_cli_exec failed rc=${rc}: ${stderr}`);
        return stdout.trim();
      },
      close() { exp.wasm_cli_close(); },
      memBytes() { return mem.buffer.byteLength; },
    };
  };
}

console.log(
  `Node ${process.version} | platform=${process.platform}/${process.arch} | ` +
  `stock=${stockVersion} | runs=${cfg.runs} | speedtest1 scale=${cfg.scale} (N=${25 * cfg.scale})`
);

for (const s of cfg.suites) {
  if (s === "size") {
    await runSizeSuite(stockDir, sqlite3InitModule, mvccSpecs);
  } else if (s === "speedtest1-mem") {
    await runSuiteMulti(`Suite 1: speedtest1 Core (C-API, :memory:, N=${25 * cfg.scale})`, engines, cfg.runs,
      (eng) => runSpeedtest1Suite(makeCapiFactory(eng), ":memory:", cfg.scale));
  } else if (s === "speedtest1-vfs") {
    let seq = 0;
    await runSuiteMulti(`Suite 2: speedtest1 Core (C-API, Paged RAM-VFS, N=${25 * cfg.scale})`, engines, cfg.runs,
      (eng) => runSpeedtest1Suite(makeCapiFactory(eng), `/bench_${seq++}.db`, cfg.scale));
  } else if (s === "sql") {
    await runSuiteMulti(`Suite 3: Shipping WASM Pure-SQL Suite (CTE / FP / JSON / Window / HashJoin / VACUUM)`, engines, cfg.runs,
      (eng) => runShippingSqlSuite(makeCliFactory(eng)));
  } else if (s === "volcano") {
    await runSuiteMulti(`Suite 4: Volcano Streaming-Executor (C-API, :memory:, 50k/5k rows)`, engines, Math.min(cfg.runs, 3),
      (eng) => runVolcanoSuite(makeCapiFactory(eng), 50, 5));
  } else if (s === "counted") {
    await runSuiteMulti(`Suite 5: Counted CoW B+Tree (C-API, :memory:, N=50,000, 200 iters)`, engines, cfg.runs,
      (eng) => runCountedSuite(makeCapiFactory(eng), 50000, 200));
  }
}
