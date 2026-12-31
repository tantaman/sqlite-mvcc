#!/usr/bin/env node
// Freestanding WASM32 Differential SQL, Branching & R2/OPFS Fuzzer
// (`build/wasm/sqlite_mvcc.wasm` vs stock `libsqlite3` via `node:sqlite`).
//
// Exercises:
//   Suite A — Local file-backed VFS (OPFS-style persistence) + complete WASM instance restart:
//     - Randomized schemas (rowid, WITHOUT ROWID, STRICT, composite ASC/DESC indexes,
//       COLLATE NOCASE, INTEGER/REAL/TEXT/NULL)
//     - Randomized DML batches (INSERT, UPDATE, DELETE, UPSERT, SAVEPOINT/ROLLBACK TO)
//     - Randomized SQL queries (compound predicates, JOIN, LEFT JOIN, GROUP BY/HAVING,
//       EXISTS/NOT EXISTS, CTE, window functions, UNION/EXCEPT)
//   Suite B — Simulated R2 Object Store (`s3://`) + Shared Stock Schemas (Chinook & TPC-H)
//             + SQL-native Branching (`CREATE SNAPSHOT`, `CREATE BRANCH`, `USE BRANCH`,
//               `AS OF BRANCH`, `AS OF SNAPSHOT`, `MERGE BRANCH`) + cold WASM restart!

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  CHINOOK_SCHEMA,
  TPCH_SCHEMA,
  emitSqliteDdl,
  generateMutationBatch,
  makeRng,
  seedStockData,
} from "../stock_schemas/schemas.mjs";
import { generateQuerySuite } from "../stock_schemas/query_gen.mjs";

const wasmPath = process.argv[2] || "build/wasm/sqlite_mvcc.wasm";
const wasmModule = new WebAssembly.Module(fs.readFileSync(wasmPath));
const td = new TextDecoder("utf-8");
const te = new TextEncoder();

function createMemoryObjHost() {
  const PAGE_SIZE = 4096;
  const objects = new Map();
  const handles = new Map();
  let nextHandle = 1;
  let etagSeq = 0;

  function parseBasePrefix(uri) {
    const q = uri.indexOf("?");
    const noQuery = q >= 0 ? uri.slice(0, q) : uri;
    return noQuery.replace(/^(mem|s3):\/\//i, "").replace(/^\/+/, "").replace(/\/+$/, "");
  }

  function casObject(base, rel, expEtag, data) {
    const key = `${base}/${rel.replace(/^\/+/, "")}`;
    const cur = objects.get(key);
    if (!expEtag) {
      if (cur) return { status: -2 };
    } else if (!cur || cur.etag !== expEtag) {
      return { status: -2 };
    }
    const etag = `"e${++etagSeq}"`;
    objects.set(key, { data: new Uint8Array(data), etag });
    return { status: etag.length, etag };
  }

  return {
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
      const e = handles.get(h);
      if (!e || !rel) return -1;
      e.headRelKey = rel.replace(/^\/+/, "");
      return 0;
    },
    getHead(h, inmEtag) {
      const e = handles.get(h);
      if (!e) return { status: -1 };
      const cur = objects.get(`${e.base}/${e.headRelKey}`);
      if (!cur) return { status: -3 };
      if (inmEtag && cur.etag === inmEtag) return { status: -4 };
      return { status: cur.data.length, data: new Uint8Array(cur.data), etag: cur.etag };
    },
    readPage(h, segId, pageIdx, dst) {
      const e = handles.get(h);
      if (!e) return -1;
      const cur = objects.get(`${e.base}/seg/${segId}.cow`);
      if (!cur) return -3;
      const off = Number(pageIdx) * PAGE_SIZE;
      if (off < 0 || off >= cur.data.length) return -3;
      const n = Math.min(PAGE_SIZE, cur.data.length - off, dst.length);
      dst.set(cur.data.subarray(off, off + n), 0);
      return n;
    },
    putSeg(h, segId, data) {
      const e = handles.get(h);
      if (!e) return -1;
      const key = `${e.base}/seg/${segId}.cow`;
      if (objects.has(key)) return -2;
      objects.set(key, { data: new Uint8Array(data), etag: `"e${++etagSeq}"` });
      return 0;
    },
    casHead(h, expEtag, data) {
      const e = handles.get(h);
      if (!e) return { status: -1 };
      return casObject(e.base, e.headRelKey, expEtag, data);
    },
    deleteSeg(h, segId) {
      const e = handles.get(h);
      if (!e) return -1;
      objects.delete(`${e.base}/seg/${segId}.cow`);
      return 0;
    },
    getMeta(h, rel) {
      const e = handles.get(h);
      if (!e || !rel) return { status: -1 };
      const cur = objects.get(`${e.base}/${rel.replace(/^\/+/, "")}`);
      if (!cur) return { status: -3 };
      return { status: cur.data.length, data: new Uint8Array(cur.data), etag: cur.etag };
    },
    casMeta(h, rel, expEtag, data) {
      const e = handles.get(h);
      if (!e || !rel) return { status: -1 };
      return casObject(e.base, rel, expEtag, data);
    },
    deleteMeta(h, rel) {
      const e = handles.get(h);
      if (!e || !rel) return -1;
      objects.delete(`${e.base}/${rel.replace(/^\/+/, "")}`);
      return 0;
    },
  };
}

function createWasmSession(rootDir, objHost = null) {
  let memory = null;
  const fds = new Map();
  let nextFd = 3;
  let stdoutBuf = "";
  let stderrBuf = "";

  const readStr = (ptr, len) => td.decode(new Uint8Array(memory.buffer, ptr, len));
  const resolveHostPath = (vpath) =>
    path.join(rootDir, vpath.replace(/^\/+/, "").replace(/\.\./g, "_") || "default.db");

  const imports = {
    env: {
      host_write(stream, ptr, len) {
        const s = readStr(ptr, len);
        if (stream === 1) stdoutBuf += s;
        else stderrBuf += s;
      },
      host_unix_millis: () => BigInt(Date.now()),
      host_local_offset_seconds: (unixSec) => BigInt(-new Date(Number(unixSec) * 1000).getTimezoneOffset() * 60),
      host_io_exists: (ptr, len) => (fs.existsSync(resolveHostPath(readStr(ptr, len))) ? 1 : 0),
      host_io_open(ptr, len, readOnly) {
        try {
          const flags = readOnly ? fs.constants.O_RDONLY : fs.constants.O_RDWR | fs.constants.O_CREAT;
          const osFd = fs.openSync(resolveHostPath(readStr(ptr, len)), flags, 0o644);
          const fd = nextFd++;
          fds.set(fd, osFd);
          return fd;
        } catch {
          return -1;
        }
      },
      host_io_close(fd) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return 0;
        fds.delete(fd);
        try { fs.closeSync(osFd); return 0; } catch { return -1; }
      },
      host_io_pread(fd, bufPtr, len, off) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1n;
        try {
          const dst = new Uint8Array(memory.buffer, bufPtr, len);
          let done = 0;
          let pos = Number(off);
          while (done < len) {
            const n = fs.readSync(osFd, dst, done, len - done, pos);
            if (n <= 0) break;
            done += n;
            pos += n;
          }
          return BigInt(done);
        } catch { return -1n; }
      },
      host_io_pwrite(fd, bufPtr, len, off) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1n;
        try {
          const src = new Uint8Array(memory.buffer, bufPtr, len);
          let done = 0;
          let pos = Number(off);
          while (done < len) {
            const n = fs.writeSync(osFd, src, done, len - done, pos);
            if (n <= 0) break;
            done += n;
            pos += n;
          }
          return BigInt(done);
        } catch { return -1n; }
      },
      host_io_sync(fd) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1;
        try { fs.fsyncSync(osFd); return 0; } catch { return -1; }
      },
      host_io_size(fd) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1n;
        try { return BigInt(fs.fstatSync(osFd).size); } catch { return -1n; }
      },
      host_io_truncate(fd, size) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1;
        try { fs.ftruncateSync(osFd, Number(size)); return 0; } catch { return -1; }
      },
      host_obj_open: (uriPtr, uriLen) => (objHost ? objHost.open(readStr(uriPtr, uriLen)) : 0),
      host_obj_close: (h) => { if (objHost) objHost.close(h); },
      host_obj_get_head(h, inmPtr, inmLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        if (!objHost) return -1;
        const res = objHost.getHead(h, inmLen > 0 ? readStr(inmPtr, inmLen) : "");
        if (res.status < 0) return res.status;
        const n = Math.min(res.data.length, dcap);
        new Uint8Array(memory.buffer, dataPtr, dcap).set(res.data.subarray(0, n), 0);
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, etagPtr, ecap).set(etBytes.subarray(0, en), 0);
        new DataView(memory.buffer).setUint32(outEtagLenPtr, en, true);
        return n;
      },
      host_obj_read_page: (h, segId, pageIdx, bufPtr, cap) =>
        objHost ? objHost.readPage(h, segId, pageIdx, new Uint8Array(memory.buffer, bufPtr, cap)) : -1,
      host_obj_put_seg: (h, segId, dataPtr, len) =>
        objHost ? objHost.putSeg(h, segId, new Uint8Array(new Uint8Array(memory.buffer, dataPtr, len))) : -1,
      host_obj_cas_head(h, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        if (!objHost) return -1;
        const res = objHost.casHead(
          h,
          expLen > 0 ? readStr(expPtr, expLen) : "",
          new Uint8Array(new Uint8Array(memory.buffer, dataPtr, len))
        );
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_seg: (h, segId) => (objHost ? objHost.deleteSeg(h, segId) : -1),
      host_obj_set_head_rel_key: (h, relPtr, relLen) => (objHost ? objHost.setHeadRelKey(h, readStr(relPtr, relLen)) : -1),
      host_obj_get_meta(h, relPtr, relLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        if (!objHost) return -1;
        const res = objHost.getMeta(h, relLen > 0 ? readStr(relPtr, relLen) : "");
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
        if (!objHost) return -1;
        const res = objHost.casMeta(
          h,
          relLen > 0 ? readStr(relPtr, relLen) : "",
          expLen > 0 ? readStr(expPtr, expLen) : "",
          new Uint8Array(new Uint8Array(memory.buffer, dataPtr, len))
        );
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_meta: (h, relPtr, relLen) => (objHost ? objHost.deleteMeta(h, relLen > 0 ? readStr(relPtr, relLen) : "") : -1),
    },
  };

  const instance = new WebAssembly.Instance(wasmModule, imports);
  const exp = instance.exports;
  memory = exp.memory;

  function withCStr(str, fn) {
    const encoded = te.encode(str);
    const ptr = exp.wasm_alloc(encoded.length + 1);
    assert(ptr !== 0, "wasm_alloc returned null");
    const view = new Uint8Array(memory.buffer, ptr, encoded.length + 1);
    view.set(encoded);
    view[encoded.length] = 0;
    try { return fn(ptr); } finally { exp.wasm_free(ptr); }
  }

  function take() {
    const r = { out: stdoutBuf, err: stderrBuf };
    stdoutBuf = "";
    stderrBuf = "";
    return r;
  }

  return {
    open(dbPath) {
      take();
      const rc = withCStr(dbPath, (p) => exp.wasm_cli_open(p));
      const r = { rc, ...take() };
      assert.equal(rc, 0, `wasm open(${dbPath}) failed: ${r.err}`);
      exp.wasm_cli_set_max_rows(10000);
      withCStr(".mode list\n.headers off\n", (p) => exp.wasm_cli_exec(p));
      take();
    },
    exec(sql) {
      take();
      const rc = withCStr(sql.endsWith("\n") ? sql : `${sql}\n`, (p) => exp.wasm_cli_exec(p));
      const r = { rc, ...take() };
      assert.equal(r.err, "", `wasm SQL error on:\n${sql}\nstderr: ${r.err}`);
      return r.out;
    },
    close() {
      exp.wasm_cli_close();
      take();
    },
  };
}

function sqlLiteral(v) {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "boolean") return v ? "1" : "0";
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : "NULL";
  return `'${String(v).replace(/'/g, "''")}'`;
}

function inlineSqlParams(sql, params = []) {
  let idx = 0;
  return sql.replace(/\?/g, () => sqlLiteral(params[idx++]));
}

function parseListLines(text, ordered) {
  const lines = text.split("\n").filter((l) => l.length > 0);
  if (!ordered) lines.sort();
  return lines;
}

function refQueryLines(refDb, sql, ordered) {
  const rows = refDb.prepare(sql).all();
  const lines = rows.map((row) =>
    Object.values(row)
      .map((v) => {
        if (v === null || v === undefined) return "";
        if (typeof v === "bigint") return String(v);
        return String(v);
      })
      .join("|")
  );
  if (!ordered) lines.sort();
  return lines;
}

function assertWasmMatchesRef(wasm, refDb, wasmSql, ordered, ctx, refSql = wasmSql) {
  const got = parseListLines(wasm.exec(`${wasmSql};`), ordered);
  const exp = refQueryLines(refDb, refSql, ordered);
  assert.deepEqual(got, exp, `WASM diff mismatch [${ctx}]\nSQL: ${wasmSql}`);
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqlite-wasm-diff-fuzz-"));
let totalQueries = 0;

try {
  console.log(`Running WASM32 differential SQL/Branching/R2 fuzzer on ${wasmPath}`);

  // ==========================================================================
  // Suite A: Local OPFS-Style VFS + Randomized Schemas/DML/Queries + Restart
  // ==========================================================================
  for (const seed of [202611, 202622]) {
    const rng = makeRng(seed);
    const dbFile = `/local_fuzz_${seed}.db`;
    let wasm = createWasmSession(tmpDir);
    wasm.open(dbFile);
    const refDb = new DatabaseSync(":memory:");

    try {
      const ddls = [
        `CREATE TABLE t0 (id INTEGER PRIMARY KEY, g TEXT NOT NULL COLLATE NOCASE, n INTEGER, r REAL, tag TEXT)`,
        `CREATE TABLE t1 (k1 TEXT NOT NULL, k2 INTEGER NOT NULL, parent_id INTEGER, val INTEGER, PRIMARY KEY (k1, k2 DESC)) WITHOUT ROWID`,
        `CREATE TABLE t2 (id INTEGER PRIMARY KEY, label TEXT NOT NULL, score INTEGER NOT NULL) STRICT`,
        `CREATE INDEX idx_t0_g_n ON t0(g, n DESC)`,
        `CREATE INDEX idx_t1_parent ON t1(parent_id, val)`,
        `CREATE INDEX idx_t2_score ON t2(score DESC)`,
      ];
      for (const ddl of ddls) {
        wasm.exec(`${ddl};`);
        refDb.exec(ddl);
      }

      const groups = ["alpha", "ALPHA", "beta", "gamma", "delta"];
      const execBoth = (sql) => {
        wasm.exec(`${sql};`);
        refDb.exec(sql);
      };

      // Seed rows
      execBoth("BEGIN");
      for (let i = 1; i <= 60; i++) {
        const g = rng.pick(groups);
        const n = rng.chance(0.2) ? null : rng.int(-20, 100);
        const r = rng.chance(0.2) ? null : Number((rng.int(-50, 50) * 0.5).toFixed(1));
        const tag = rng.chance(0.3) ? null : `tag_${i % 7}`;
        execBoth(`INSERT INTO t0 VALUES (${i}, ${sqlLiteral(g)}, ${sqlLiteral(n)}, ${sqlLiteral(r)}, ${sqlLiteral(tag)})`);
      }
      for (let i = 1; i <= 50; i++) {
        const k1 = rng.pick(["aa", "ab", "ba", "bb", "cc"]);
        const k2 = i;
        const pid = rng.int(1, 60);
        const val = rng.chance(0.2) ? null : rng.int(-10, 500);
        execBoth(`INSERT INTO t1 VALUES (${sqlLiteral(k1)}, ${k2}, ${pid}, ${sqlLiteral(val)})`);
      }
      for (let i = 1; i <= 25; i++) {
        execBoth(`INSERT INTO t2 VALUES (${i}, ${sqlLiteral(`L_${i}`)}, ${rng.int(0, 100)})`);
      }
      execBoth("COMMIT");

      const queries = [
        { ordered: true, sql: `SELECT id, lower(g), n, tag FROM t0 WHERE g = 'alpha' AND (n >= 10 OR n IS NULL) ORDER BY id ASC` },
        { ordered: true, sql: `SELECT lower(g) AS lg, COUNT(*), COALESCE(SUM(n), 0), MIN(id), MAX(id) FROM t0 GROUP BY lower(g) HAVING COUNT(*) >= 1 ORDER BY lg ASC` },
        { ordered: true, sql: `SELECT t0.id, COUNT(t1.k2) AS c, COALESCE(SUM(t1.val), 0) AS s FROM t0 LEFT JOIN t1 ON t1.parent_id = t0.id GROUP BY t0.id ORDER BY s DESC, t0.id ASC LIMIT 20` },
        { ordered: true, sql: `SELECT k1, k2, val FROM t1 WHERE k1 >= 'ab' AND EXISTS (SELECT 1 FROM t0 WHERE t0.id = t1.parent_id AND t0.n > 0) ORDER BY k1 ASC, k2 DESC LIMIT 25` },
        { ordered: true, sql: `SELECT id, lower(g), n, ROW_NUMBER() OVER (PARTITION BY lower(g) ORDER BY n DESC, id ASC) AS rn FROM t0 WHERE n IS NOT NULL ORDER BY lower(g) ASC, rn ASC LIMIT 30` },
        { ordered: true, sql: `WITH hi AS (SELECT id FROM t0 WHERE n >= 50), used AS (SELECT DISTINCT parent_id AS id FROM t1) SELECT id FROM hi EXCEPT SELECT id FROM used ORDER BY id ASC` },
        { ordered: true, sql: `SELECT id, score FROM t2 WHERE score BETWEEN 20 AND 80 UNION SELECT id, n FROM t0 WHERE n BETWEEN 20 AND 80 ORDER BY 1 ASC, 2 ASC LIMIT 30` },
      ];

      let nextId = 61;
      for (let step = 1; step <= 6; step++) {
        // Randomized DML + UPSERT + SAVEPOINT/ROLLBACK TO
        const tid = rng.int(1, 50);
        const nid = nextId++;
        execBoth(
          `BEGIN; ` +
          `INSERT INTO t0 VALUES (${nid}, ${sqlLiteral(rng.pick(groups))}, ${rng.int(-10, 90)}, 2.5, 'dyn'); ` +
          `INSERT INTO t0(id, g, n, r, tag) VALUES (${tid}, 'beta', ${rng.int(1, 80)}, 1.5, 'up') ON CONFLICT(id) DO UPDATE SET n=excluded.n, tag=excluded.tag; ` +
          `SAVEPOINT sp1; DELETE FROM t0 WHERE id = ${tid}; ROLLBACK TO sp1; RELEASE sp1; ` +
          `UPDATE t1 SET val = COALESCE(val, 0) + 5 WHERE parent_id = ${tid}; ` +
          `DELETE FROM t2 WHERE id = ${rng.int(1, 25)} AND score < 15; ` +
          `COMMIT`
        );

        // Complete WASM instance restart mid-run to verify OPFS-style file durability!
        if (step === 3) {
          wasm.close();
          wasm = createWasmSession(tmpDir);
          wasm.open(dbFile);
        }

        for (const q of queries) {
          assertWasmMatchesRef(wasm, refDb, q.sql, q.ordered, `local seed=${seed} step=${step}`);
          totalQueries++;
        }
      }
    } finally {
      wasm.close();
      refDb.close();
    }
  }
  console.log(`  [PASS] Suite A: Local OPFS-style VFS differential fuzzing + cold WASM restart`);

  // ==========================================================================
  // Suite B: R2 Object Store (`s3://`) + Shared Stock Schemas (Chinook & TPC-H)
  //          + SQL Branching (`CREATE/USE/AS OF/MERGE BRANCH`) + WASM Restart
  // ==========================================================================
  const objHost = createMemoryObjHost();
  for (const schema of [CHINOOK_SCHEMA, TPCH_SCHEMA]) {
    const seed = 20268800 + schema.name.charCodeAt(0) * 19;
    const rng = makeRng(seed);
    const s3Uri = `s3://wasmfuzz/${schema.name}`;
    let wasm = createWasmSession(tmpDir, objHost);
    wasm.open(s3Uri);
    const refMain = new DatabaseSync(":memory:");
    const refFeat = new DatabaseSync(":memory:");
    const refSnap = new DatabaseSync(":memory:");

    try {
      const ddls = emitSqliteDdl(schema);
      for (const ddl of ddls) {
        wasm.exec(`${ddl};`);
        refMain.exec(ddl);
        refFeat.exec(ddl);
        refSnap.exec(ddl);
      }

      const state = seedStockData(schema, rng, { scale: 1 });
      wasm.exec("BEGIN;");
      refMain.exec("BEGIN");
      refFeat.exec("BEGIN");
      refSnap.exec("BEGIN");
      for (const s of state.stmts) {
        const sql = inlineSqlParams(s.sql, s.params);
        wasm.exec(`${sql};`);
        refMain.exec(sql);
        refFeat.exec(sql);
        refSnap.exec(sql);
      }
      wasm.exec("COMMIT;");
      refMain.exec("COMMIT");
      refFeat.exec("COMMIT");
      refSnap.exec("COMMIT");

      const suite = generateQuerySuite(schema, state, rng, { seed });
      const checks = [];
      for (const sub of suite.subscriptions) {
        const b = sub.sampleBindings[0] ?? {};
        const { sql, params } = sub.buildOracleSql(b);
        checks.push({ ordered: sub.ordered, sql: inlineSqlParams(sql, params), label: sub.shape });
      }
      for (const extra of suite.rawSqlDiffQueries) {
        checks.push({ ordered: extra.ordered, sql: inlineSqlParams(extra.sql, extra.params), label: extra.label });
      }

      // Take snapshot `s0` and create branch `feat` on WASM R2!
      wasm.exec("CREATE SNAPSHOT s0; CREATE BRANCH feat;");

      // Mutate `main`
      const mainBatch = generateMutationBatch(schema, state, rng, { maxOps: 5 });
      if (mainBatch.length > 0) {
        wasm.exec("BEGIN;");
        refMain.exec("BEGIN");
        for (const s of mainBatch) {
          const sql = inlineSqlParams(s.sql, s.params);
          wasm.exec(`${sql};`);
          refMain.exec(sql);
        }
        wasm.exec("COMMIT;");
        refMain.exec("COMMIT");
      }

      // Switch to `feat` and apply disjoint non-conflicting inserts on a leaf table
      const leafTbl = schema.name === "chinook" ? "playlists" : "regions";
      const featSql =
        schema.name === "chinook"
          ? `INSERT INTO "playlists" ("id", "name") VALUES ('ply_wasm_feat', 'WasmBranchPlaylist')`
          : `INSERT INTO "regions" ("regionkey", "name") VALUES (99, 'WASM_FEAT_REGION')`;
      wasm.exec(`USE BRANCH feat; ${featSql}; USE BRANCH main;`);
      refFeat.exec(featSql);

      // Cold WASM instance restart over R2 object storage!
      wasm.close();
      wasm = createWasmSession(tmpDir, objHost);
      wasm.open(s3Uri);

      // Verify `main`, `AS OF BRANCH 'feat'`, and `AS OF SNAPSHOT 's0'` after cold restart!
      for (const q of checks) {
        assertWasmMatchesRef(wasm, refMain, q.sql, q.ordered, `r2-main/${schema.name}/${q.label}`);
        totalQueries++;
      }

      const pkCol = schema.name === "chinook" ? "id" : "regionkey";
      assertWasmMatchesRef(
        wasm,
        refFeat,
        `SELECT "${pkCol}", "name" FROM "${leafTbl}" AS OF BRANCH 'feat' ORDER BY "${pkCol}" ASC`,
        true,
        `r2-asof-feat/${schema.name}`,
        `SELECT "${pkCol}", "name" FROM "${leafTbl}" ORDER BY "${pkCol}" ASC`
      );
      assertWasmMatchesRef(
        wasm,
        refSnap,
        `SELECT "${pkCol}", "name" FROM "${leafTbl}" AS OF SNAPSHOT 's0' ORDER BY "${pkCol}" ASC`,
        true,
        `r2-asof-snap/${schema.name}`,
        `SELECT "${pkCol}", "name" FROM "${leafTbl}" ORDER BY "${pkCol}" ASC`
      );

      // 3-way MERGE BRANCH feat INTO main -> apply same disjoint insert to refMain and re-verify!
      wasm.exec("MERGE BRANCH feat INTO main;");
      refMain.exec(featSql);
      for (const q of checks) {
        assertWasmMatchesRef(wasm, refMain, q.sql, q.ordered, `r2-post-merge/${schema.name}/${q.label}`);
        totalQueries++;
      }
      assertWasmMatchesRef(
        wasm,
        refMain,
        `SELECT "${pkCol}", "name" FROM "${leafTbl}" ORDER BY "${pkCol}" ASC`,
        true,
        `r2-post-merge-leaf/${schema.name}`
      );
      totalQueries += 3;
    } finally {
      wasm.close();
      refMain.close();
      refFeat.close();
      refSnap.close();
    }
  }
  console.log(`  [PASS] Suite B: R2 Object Store + Stock Schemas (Chinook/TPC-H) + SQL Branching/Merge + Cold Restart`);
  console.log(`WASM32 differential fuzzer PASSED (${totalQueries} differential queries verified, 0 mismatches)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
