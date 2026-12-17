#!/usr/bin/env node
// End-to-end smoke test for the dedicated Agentic Search & Branching Studio
// (`web/agents-worker.js` + all 6 walkthrough scenarios against `build/wasm/sqlite_mvcc.wasm`).

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const wasmPath = path.resolve(repoRoot, process.argv[2] || "build/wasm/sqlite_mvcc.wasm");
const wasmBytes = fs.readFileSync(wasmPath);

// Minimal Web Worker globals so we execute the exact `web/agents-worker.js` module unmodified!
const responses = new Map();
globalThis.self = {
  onmessage: null,
  postMessage(msg) {
    const fn = responses.get(msg.id);
    if (fn) {
      responses.delete(msg.id);
      fn(msg);
    }
  },
};
globalThis.fetch = async () => ({
  ok: true,
  status: 200,
  async arrayBuffer() {
    return wasmBytes.buffer.slice(wasmBytes.byteOffset, wasmBytes.byteOffset + wasmBytes.byteLength);
  },
});

await import(path.join(repoRoot, "web/agents-worker.js"));

let nextId = 1;
function rpc(type, payload = {}) {
  const id = nextId++;
  return new Promise((resolve) => {
    responses.set(id, resolve);
    globalThis.self.onmessage({ data: { id, type, ...payload } });
  });
}

function qStr(s) {
  return "'" + String(s).replace(/'/g, "''") + "'";
}

console.log(`Testing Agent Studio Worker against ${path.relative(repoRoot, wasmPath)}...`);

// 1. Boot worker over mem://agent_studio
const boot = await rpc("init", { wasmUrl: "./sqlite_mvcc.wasm" });
assert.equal(boot.ok, true, boot.error);
assert.match(boot.version, /^3\./);
console.log(`  [PASS] boot wasm32 ${boot.version} (${boot.dbUri})`);

// 2. Seed schema, indexes & sample files + snapshot v0
const seedRes = await rpc("query", {
  sql: `
    CREATE TABLE repo (id INTEGER PRIMARY KEY, path TEXT NOT NULL, lang TEXT NOT NULL, title TEXT NOT NULL, code TEXT NOT NULL, emb BLOB NOT NULL);
    CREATE INDEX idx_code ON repo USING fts(path, title, code) WITH (tokenizer='code');
    CREATE INDEX idx_emb ON repo USING vec_ivf(emb) WITH (dims=8, metric='cosine', lists=4, quant='sq8', nprobe=4);
    BEGIN;
    INSERT INTO repo (id, path, lang, title, code, emb) VALUES
      (1, 'sqlite/engine/vec.brk', 'bedrock', 'Hybrid IVF-SQ8', 'define-fn parseHTTPRequest_v2 kbtree_scan_range std::vec::Vec', vec_f32('[0.3,0,0.2,0,0.8,0,0.3,0]')),
      (2, 'sqlite/fts.rkt', 'bedrock', 'Code FTS tokenizer', 'define-fn fts-code-emit-ident! camelCase wandBlockMaxSkip', vec_f32('[0,0,0,0,0.9,0,0.4,0]')),
      (3, 'src/net/http_router.rs', 'rust', 'Async HTTP/2 router', 'pub async fn dispatchHTTP2Stream() { parseHTTPRequest_v2(); }', vec_f32('[0.95,0.1,0,0,0,0,0,0]')),
      (5, 'sqlite/cow-pager.rkt', 'bedrock', 'Zero-copy CoW pager', 'define-fn cow-pager-alloc-page! zero_copy_storage', vec_f32('[0.1,0,0.85,0.1,0,0.4,0.2,0]')),
      (6, 'sqlite/branch.rkt', 'bedrock', 'Zero-copy branching', 'define-fn db-engine-branch-create-ex! two_phase_sweep_ttl', vec_f32('[0,0,0.3,0.1,0,0.9,0.2,0]')),
      (15, 'src/consensus/raft_log.rs', 'rust', 'Raft consensus quorum', 'pub fn appendEntriesQuorum(log: &mut std::vec::Vec<u8>) {}', vec_f32('[0.1,0,0.2,0.3,0,0,0,0.9]'));
    COMMIT;
    PRAGMA fts_optimize('idx_code');
    PRAGMA vec_compact('idx_emb');
    CREATE SNAPSHOT v0;
  `,
});
assert.equal(seedRes.ok, true, seedRes.error);
const segsAfterSeed = seedRes.objStore.segCount;
console.log(`  [PASS] seeded repo + code FTS + IVF-SQ8 + v0 (${seedRes.objStore.totalObjects} objects, ${segsAfterSeed} segs)`);

// 3. Tokenizer comparison + Hybrid RRF + EXPLAIN QUERY PLAN
const tokRes = await rpc("query", {
  sql: "SELECT fts_tokens('parseHTTPRequest', 'code'), fts_tokens('parseHTTPRequest', 'porter');",
});
assert.equal(tokRes.ok, true, tokRes.error);
assert(tokRes.results[0].rows[0][0].includes("http"), "code tokenizer splits acronym");
assert(!tokRes.results[0].rows[0][1].includes(" http "), "porter does not split camelCase");

const hybridSql = `
  WITH f AS (
    SELECT id, fts_bm25('idx_code', 'zero copy storage') AS bm25,
           1.0 / (60 + ROW_NUMBER() OVER (ORDER BY fts_bm25('idx_code', 'zero copy storage') DESC)) AS s
    FROM repo WHERE lang = 'bedrock' AND fts_match('idx_code', 'zero copy storage', 12)
  ), v AS (
    SELECT id, vec_distance('idx_emb', vec_f32('[0.1,0,0.85,0.1,0,0.4,0.2,0]')) AS dist,
           1.0 / (60 + ROW_NUMBER() OVER (ORDER BY vec_distance('idx_emb', vec_f32('[0.1,0,0.85,0.1,0,0.4,0.2,0]')) ASC)) AS s
    FROM repo WHERE lang = 'bedrock' AND vec_match('idx_emb', vec_f32('[0.1,0,0.85,0.1,0,0.4,0.2,0]'), 12)
  ), u AS (
    SELECT id, s, bm25, NULL AS dist FROM f UNION ALL SELECT id, s, NULL AS bm25, dist FROM v
  ), agg AS (
    SELECT id, SUM(s) AS rrf, MAX(bm25) AS bm25, MIN(dist) AS dist FROM u GROUP BY id
  )
  SELECT r.id, r.path, fts_highlight(r.code, 'zero copy storage', '[[', ']]', 'code'), round(a.rrf, 5)
  FROM agg a JOIN repo r ON r.id = a.id ORDER BY a.rrf DESC LIMIT 5;
`;
const hybRes = await rpc("query", { sql: hybridSql });
assert.equal(hybRes.ok, true, hybRes.error);
assert.equal(hybRes.results[0].rows[0][0], 5, "cow-pager ranked #1 in hybrid bedrock search");
const eqpRes = await rpc("query", { sql: `EXPLAIN QUERY PLAN ${hybridSql}` });
assert.equal(eqpRes.ok, true, eqpRes.error);
console.log("  [PASS] code vs porter tokenizer diff, hybrid RRF + pre-filter & EXPLAIN QUERY PLAN");

// 4. Fork 3-agent swarm (verify 0 new segments copied on fork!)
const forkRes = await rpc("query", {
  sql: `
    CREATE BRANCH 'agent-auth' EXPIRES IN 30 MINUTES;
    CREATE BRANCH 'agent-perf' EXPIRES IN 30 MINUTES;
    CREATE BRANCH 'agent-conflict' EXPIRES IN 30 MINUTES;
  `,
});
assert.equal(forkRes.ok, true, forkRes.error);
assert.equal(forkRes.objStore.segCount, segsAfterSeed, "zero-copy branch fork copied 0 data segments!");

// Apply disjoint + schema-evolving + conflicting patches across branches
let r = await rpc("query", {
  sql: `
    USE BRANCH 'agent-auth';
    INSERT OR REPLACE INTO repo (id, path, lang, title, code, emb) VALUES (30, 'src/auth/jwt_verify.rs', 'rust', 'JWT verifier', 'pub fn verifyJWT_token() {}', vec_f32('[0.1,0.95,0,0,0,0,0,0.1]'));
    CREATE TABLE auth_audit (id INTEGER PRIMARY KEY, actor TEXT);
    INSERT INTO auth_audit VALUES (1, 'agent-auth');

    USE BRANCH 'agent-perf';
    INSERT OR REPLACE INTO repo (id, path, lang, title, code, emb) VALUES (31, 'src/search/simd_quant.c', 'c', 'SIMD SQ8', 'int ivfQuantizeSQ8_simd128() { return 0; }', vec_f32('[0,0,0.2,0,0.95,0,0.2,0]'));
    ALTER TABLE repo ADD COLUMN reviewed INTEGER DEFAULT 0;
    UPDATE repo SET reviewed = 1 WHERE id = 31;

    USE BRANCH 'agent-conflict';
    UPDATE repo SET code = 'pub async fn dispatchHTTP3QuicStream() {}' WHERE id = 3;

    USE BRANCH main;
    UPDATE repo SET code = 'pub async fn dispatchHTTP2Stream_tls13() {}' WHERE id = 3;
  `,
});
assert.equal(r.ok, true, r.error);
console.log("  [PASS] 3-agent swarm forked (0 seg copies) & mutated independently");

// 5. AS OF time-travel + branch_diff + clean 3-way merges (including ALTER TABLE!) + conflict ABORT/THEIRS
const asofRes = await rpc("query", {
  sql: "SELECT COUNT(*) FROM repo AS OF BRANCH 'agent-auth'; SELECT COUNT(*) FROM repo AS OF SNAPSHOT 'v0';",
});
assert.equal(asofRes.ok, true, asofRes.error);
assert.equal(asofRes.results[0].rows[0][0], 7);
assert.equal(asofRes.results[1].rows[0][0], 6);

const diffRes = await rpc("query", { sql: "SELECT kind, table_name, rowid FROM branch_diff('main', 'agent-auth');" });
assert.equal(diffRes.ok, true, diffRes.error);
assert(diffRes.results[0].rows.length >= 2);

const m1 = await rpc("query", { sql: "MERGE BRANCH 'agent-auth' INTO main;" });
assert.equal(m1.ok, true, m1.error);
assert.equal(m1.results[0].rows[0][0], "merged");

const m2 = await rpc("query", { sql: "MERGE BRANCH 'agent-perf' INTO main;" });
assert.equal(m2.ok, true, m2.error);
assert.equal(m2.results[0].rows[0][0], "merged");

// Verify JWT FTS hit + ALTER TABLE reviewed column on main
const checkMain = await rpc("query", {
  sql: "SELECT id FROM repo WHERE fts_match('idx_code', 'jwt'); SELECT reviewed FROM repo WHERE id = 31;",
});
assert.equal(checkMain.ok, true, checkMain.error);
assert.equal(checkMain.results[0].rows[0][0], 30);
assert.equal(checkMain.results[1].rows[0][0], 1);

// Preview & resolve conflict on agent-conflict
const prevConf = await rpc("query", { sql: "SELECT status, rowid FROM branch_merge_preview('agent-conflict');" });
assert.equal(prevConf.ok, true, prevConf.error);
assert.equal(prevConf.results[0].rows[0][0], "conflict");
assert.equal(prevConf.results[0].rows[0][1], 3);

const mAbort = await rpc("query", { sql: "MERGE BRANCH 'agent-conflict' INTO main;" });
assert.equal(mAbort.ok, false, "default MERGE ABORT must fail on conflict");

const mTheirs = await rpc("query", { sql: "MERGE BRANCH 'agent-conflict' INTO main ON CONFLICT THEIRS;" });
assert.equal(mTheirs.ok, true, mTheirs.error);
const quicHit = await rpc("query", { sql: "SELECT id FROM repo WHERE fts_match('idx_code', 'quic');" });
assert.equal(quicHit.ok, true, quicHit.error);
assert.equal(quicHit.results[0].rows[0][0], 3);
console.log("  [PASS] AS OF, branch_diff, clean + ALTER TABLE 3-way merges, and conflict ABORT -> THEIRS");

// 6. Drop branches + PRAGMA branch_sweep(0) + integrity_check + reset
const swRes = await rpc("query", {
  sql: `
    DROP BRANCH 'agent-auth';
    DROP BRANCH 'agent-perf';
    DROP BRANCH 'agent-conflict';
    PRAGMA branch_sweep(0);
    PRAGMA integrity_check;
  `,
});
assert.equal(swRes.ok, true, swRes.error);
assert(swRes.objStore.metaDeletes >= 3, `expected >= 3 retired manifests GC'd, got ${swRes.objStore.metaDeletes}`);
assert.equal(swRes.results[swRes.results.length - 1].rows[0][0], "ok");
console.log(`  [PASS] DROP + PRAGMA branch_sweep(0) GC'd ${swRes.objStore.metaDeletes} manifests, integrity_check=ok`);

const rst = await rpc("reset", { wasmUrl: "./sqlite_mvcc.wasm" });
assert.equal(rst.ok, true, rst.error);
assert.equal(rst.objStore.totalObjects, 1, "fresh mem:// store starts with only 1 empty meta/head manifest");
assert.equal(rst.objStore.segCount, 0, "fresh mem:// store has 0 data segments");
assert.equal(rst.branches.length, 1, "fresh store reports [main] branch metadata");

// 7. Multi-hop CLI DAG workflow via execOnBranch: main -> b1 -> b2, merge b2 -> b1 -> main
let g = await rpc("execOnBranch", {
  branch: "main",
  sql: "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'root'); CREATE BRANCH 'b1' FROM 'main';",
});
assert.equal(g.ok, true, g.error);
assert.equal(g.branches.length, 2);

g = await rpc("execOnBranch", {
  branch: "b1",
  sql: "INSERT INTO t VALUES (2, 'from_b1'); CREATE BRANCH 'b2' FROM 'b1';",
});
assert.equal(g.ok, true, g.error);
assert.equal(g.branches.length, 3);
const b2Meta = g.branches.find((b) => b.name === "b2");
assert.equal(b2Meta.parent, "b1", "b2 lineage parent is b1");

g = await rpc("execOnBranch", { branch: "b2", sql: "INSERT INTO t VALUES (3, 'from_b2');" });
assert.equal(g.ok, true, g.error);

// Diverge b1 so b2 -> b1 is a true 3-way merge
g = await rpc("execOnBranch", { branch: "b1", sql: "INSERT INTO t VALUES (4, 'b1_concurrent');" });
assert.equal(g.ok, true, g.error);

// Merge b2 -> b1, snapshot main before merging b1 -> main, then verify historical read-only snapshot CLI!
g = await rpc("execOnBranch", { branch: "b1", sql: "MERGE BRANCH 'b2' INTO 'b1';" });
assert.equal(g.ok, true, g.error);
assert.equal(g.results[0].rows[0][0], "merged");

g = await rpc("execOnBranch", { branch: "main", sql: "CREATE SNAPSHOT 'main_s1';" });
assert.equal(g.ok, true, g.error);

g = await rpc("execOnBranch", { branch: "main", sql: "MERGE BRANCH 'b1' INTO 'main'; SELECT COUNT(*) FROM t;" });
assert.equal(g.ok, true, g.error);
assert.equal(g.results[1].rows[0][0], 4, "all 4 rows merged up main <- b1 <- b2");

// Historical pre-merge pane executes via execOnSnapshot('main_s1', ...) -> sees exact 1 pre-merge row & rejects writes!
const histRead = await rpc("execOnSnapshot", { snapshot: "main_s1", sql: "SELECT COUNT(*) FROM t;" });
assert.equal(histRead.ok, true, histRead.error);
assert.equal(histRead.results[0].rows[0][0], 1, "historical snapshot pane sees pre-merge state (1 row)");

const histWrite = await rpc("execOnSnapshot", { snapshot: "main_s1", sql: "INSERT INTO t VALUES (99, 'nope');" });
assert.equal(histWrite.ok, false, "historical snapshot pane rejects writes as read-only");

// Fork a brand-new writable branch straight from the historical snapshot!
const histFork = await rpc("execOnBranch", {
  branch: "main",
  sql: "CREATE BRANCH 'from_past' FROM SNAPSHOT 'main_s1';",
});
assert.equal(histFork.ok, true, histFork.error);
const pastRows = await rpc("execOnBranch", { branch: "from_past", sql: "SELECT COUNT(*) FROM t;" });
assert.equal(pastRows.ok, true, pastRows.error);
assert.equal(pastRows.results[0].rows[0][0], 1, "branch forked from historical snapshot starts with 1 row");
console.log("  [PASS] vertical DAG: multi-hop merge, read-only ?snapshot= time-travel pane & fork-from-history");

console.log("\nAll Agentic Search & Branching Studio wasm32 checks passed!");
