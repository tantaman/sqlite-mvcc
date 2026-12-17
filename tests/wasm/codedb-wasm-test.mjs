#!/usr/bin/env node
// End-to-end Node verification of `web/agents-worker.js` + `build/wasm/sqlite_mvcc.wasm`
// + `web/codedb-seed.json` (real #lang bedrock AST, callgraph, and Z3 QF_BV proof ledger).
// Exercises the exact worker RPCs used by `web/codedb.html` / `web/codedb.js`:
//   - boot wasm32 sqlite-mvcc on mem:// object store
//   - loadCodeDbSeed (18 real Bedrock modules, 667 defs, 1,501 Z3/T1 obligations)
//   - hybrid code FTS (`tokenizer='code'`) + 32-dim `vec_flat` RRF search
//   - recursive CTE transitive callers + cross-function shared Z3 lemma query
//   - zero-copy branch forks (`+0` .cow segments!)
//   - same-file disjoint edits + 3-way `MERGE BRANCH` + FTS sync
//   - cross-branch `AS OF BRANCH` semantic signature/caller race detection!

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const wasmPath = process.argv[2] || path.join(repoRoot, "build/wasm/sqlite_mvcc.wasm");
const seedPath = path.join(repoRoot, "web/codedb-seed.json");
const workerPath = path.join(repoRoot, "web/agents-worker.js");

assert.ok(fs.existsSync(wasmPath), `missing ${wasmPath}`);
assert.ok(fs.existsSync(seedPath), `missing ${seedPath}`);

// Minimal Web Worker + local fetch shim for Node
const pending = new Map();
let reqSeq = 1;
globalThis.self = {
  postMessage(msg) {
    const fn = pending.get(msg.id);
    if (fn) {
      pending.delete(msg.id);
      fn(msg);
    }
  },
  onmessage: null,
};
globalThis.fetch = async (url) => {
  const file = String(url).endsWith(".wasm") ? wasmPath : seedPath;
  const buf = fs.readFileSync(file);
  return {
    ok: true,
    status: 200,
    async arrayBuffer() {
      return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    },
    async json() {
      return JSON.parse(buf.toString("utf8"));
    },
  };
};

await import(pathToFileURL(workerPath).href);

function rpc(type, payload = {}) {
  const id = reqSeq++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    globalThis.self.onmessage({ data: { id, type, ...payload } });
  });
}

const boot = await rpc("init", { wasmUrl: "./sqlite_mvcc.wasm" });
assert.equal(boot.ok, true, `boot failed: ${boot.error}`);

const loaded = await rpc("loadCodeDbSeed", { seedUrl: "./codedb-seed.json" });
assert.equal(loaded.ok, true, `loadCodeDbSeed failed: ${loaded.error}`);
assert.ok(loaded.counts.modules >= 15, `expected >= 15 modules, got ${loaded.counts.modules}`);
assert.ok(loaded.counts.defs >= 500, `expected >= 500 defs, got ${loaded.counts.defs}`);
assert.ok(loaded.counts.obligations >= 1000, `expected >= 1000 obls, got ${loaded.counts.obligations}`);
console.log(
  `[1] Loaded real Bedrock seed into wasm32 Kvist ${boot.version} in ${loaded.elapsedMs.toFixed(0)} ms: ` +
  `${loaded.counts.modules} mods, ${loaded.counts.defs} defs, ${loaded.counts.calls} calls, ` +
  `${loaded.counts.obligations} obls (${loaded.objStore.segCount} .cow segs, ${(loaded.objStore.totalBytes / 1024).toFixed(1)} KiB)`
);

// 2. Hybrid FTS + 32-dim vector RRF search
const qvec = "[" + Array.from({ length: 32 }, (_, i) => (i === 16 ? "1.0" : "0.0")).join(",") + "]";
const hybrid = await rpc("execOnBranch", {
  branch: "main",
  sql: `WITH f AS (
          SELECT id, ROW_NUMBER() OVER (ORDER BY fts_bm25('idx_defs_fts', ?1) DESC) AS fr
          FROM defs WHERE fts_match('idx_defs_fts', ?1, 40)
        ),
        v AS (
          SELECT id, ROW_NUMBER() OVER (ORDER BY vec_distance('idx_defs_vec', vec_f32(?2)) ASC) AS vr
          FROM defs WHERE vec_match('idx_defs_vec', vec_f32(?2), 40)
        ),
        cands AS (SELECT id FROM f UNION SELECT id FROM v)
        SELECT d.qname, ROUND(COALESCE(1.0/(60.0+f.fr),0.0) + COALESCE(1.0/(60.0+v.vr),0.0), 5) AS rrf
        FROM cands JOIN defs d ON d.id = cands.id LEFT JOIN f ON f.id = cands.id LEFT JOIN v ON v.id = cands.id
        ORDER BY rrf DESC LIMIT 10;`,
  params: ["http OR header OR parse", qvec],
});
assert.equal(hybrid.ok, true, `hybrid search failed: ${hybrid.error}`);
assert.ok(hybrid.results[0].rows.length >= 5, "expected >= 5 hybrid hits");
console.log(`[2] Hybrid FTS+vector RRF search OK (${hybrid.results[0].rows.length} hits, top=${hybrid.results[0].rows[0][0]}, ${hybrid.elapsedMs.toFixed(1)} ms)`);

// 3. Global Z3/T1 lemma reuse & recursive CTE callgraph
const shared = await rpc("execOnBranch", {
  branch: "main",
  sql: `SELECT COUNT(*) FROM (SELECT canon_key FROM obligations GROUP BY canon_key HAVING COUNT(DISTINCT qname) > 1);`,
});
assert.equal(shared.ok, true, shared.error);
assert.ok(shared.results[0].rows[0][0] > 50, "expected > 50 cross-function reused lemmas");

const cte = await rpc("execOnBranch", {
  branch: "main",
  sql: `WITH RECURSIVE top_target AS (
          SELECT callee_qname AS tgt FROM calls GROUP BY callee_qname ORDER BY COUNT(*) DESC LIMIT 1
        ),
        impact(fn, depth) AS (
          SELECT tgt, 0 FROM top_target
          UNION
          SELECT c.caller_qname, i.depth + 1 FROM calls c JOIN impact i ON c.callee_qname = i.fn WHERE i.depth < 3
        )
        SELECT COUNT(DISTINCT fn) FROM impact;`,
});
assert.equal(cte.ok, true, cte.error);
assert.ok(cte.results[0].rows[0][0] >= 5, "expected recursive CTE blast radius >= 5");
console.log(`[3] Proof reuse (${shared.results[0].rows[0][0]} shared lemmas) & recursive CTE blast radius (${cte.results[0].rows[0][0]} fns) OK`);

// 4. Zero-copy branch forks -> 0 new .cow segments!
const segBefore = cte.objStore.segCount;
const fork = await rpc("execOnBranch", {
  branch: "main",
  sql: "CREATE BRANCH agent_a; CREATE BRANCH agent_b;",
});
assert.equal(fork.ok, true, fork.error);
assert.equal(fork.objStore.segCount, segBefore, "zero-copy fork must allocate 0 new .cow segments!");
console.log(`[4] Zero-copy forks agent_a & agent_b: +0 .cow segs (${fork.elapsedMs.toFixed(2)} ms)`);

// 5. Same-file disjoint edits + 3-way MERGE BRANCH + FTS index sync
const pick = await rpc("execOnBranch", {
  branch: "main",
  sql: `SELECT id, qname, mod_path, source FROM defs
        WHERE kind = 'fn' AND mod_path = (
          SELECT mod_path FROM defs WHERE kind = 'fn' GROUP BY mod_path HAVING COUNT(*) >= 4 ORDER BY SUM(obl_count) DESC LIMIT 1
        ) ORDER BY obl_count DESC LIMIT 2;`,
});
assert.equal(pick.ok, true, pick.error);
const [idA, qnA, modA, srcA] = pick.results[0].rows[0];
const [idB, qnB, modB, srcB] = pick.results[0].rows[1];
assert.equal(modA, modB);

let r = await rpc("execOnBranch", {
  branch: "agent_a",
  sql: "UPDATE defs SET body_hash = 'ha1', source = ?1 WHERE id = ?2;",
  params: [`;; wasmAgentA_marker\n${srcA}`, idA],
});
assert.equal(r.ok, true, r.error);
r = await rpc("execOnBranch", {
  branch: "agent_b",
  sql: "UPDATE defs SET body_hash = 'hb1', source = ?1 WHERE id = ?2;",
  params: [`;; wasmAgentB_marker\n${srcB}`, idB],
});
assert.equal(r.ok, true, r.error);

const m1 = await rpc("execOnBranch", { branch: "main", sql: "MERGE BRANCH agent_a INTO main;" });
assert.equal(m1.ok, true, m1.error);
assert.equal(m1.results[0].rows[0][0], "fast_forward");
const m2 = await rpc("execOnBranch", { branch: "main", sql: "MERGE BRANCH agent_b INTO main;" });
assert.equal(m2.ok, true, m2.error);
assert.equal(m2.results[0].rows[0][0], "merged");
const ftsAfter = await rpc("execOnBranch", {
  branch: "main",
  sql: "SELECT COUNT(*) FROM defs WHERE fts_match('idx_defs_fts', 'wasmAgentA_marker OR wasmAgentB_marker');",
});
assert.equal(ftsAfter.results[0].rows[0][0], 2, "both merged markers must be indexed in FTS on main!");
console.log(`[5] Same-file disjoint 3-way MERGE (${qnA} + ${qnB} in ${modA}) -> 0 conflicts, 2/2 FTS synced OK`);

// 6. Cross-branch AS OF BRANCH semantic race detection (0 row conflicts, 1 semantic race!)
const tgtRes = await rpc("execOnBranch", {
  branch: "main",
  sql: "SELECT d.id, d.qname, d.mod_path FROM defs d JOIN calls c ON c.callee_qname = d.qname WHERE d.kind='fn' GROUP BY d.id ORDER BY COUNT(*) DESC LIMIT 1;",
});
const [tid, tqn, tmod] = tgtRes.results[0].rows[0];
await rpc("execOnBranch", { branch: "main", sql: "CREATE BRANCH agent_c; CREATE BRANCH agent_d;" });
await rpc("execOnBranch", {
  branch: "agent_c",
  sql: "UPDATE ifaces SET sig_hash = 'tightened_sig_v2', sig_text = 'tightened' WHERE id = ?1;",
  params: [tid],
});
await rpc("execOnBranch", {
  branch: "agent_d",
  sql: `INSERT INTO defs (id, qname, mod_path, name, kind, decl_ord, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source, emb)
        VALUES (999991, 'other.rkt::new_caller', 'other.rkt', 'new_caller', 'fn', 999, 'sc', 'bc', '(new_caller) -> u64', '', 0, 1, 0, 0, 0.0, '(define-fn (new_caller) -> u64 0)', vec_f32(?1));`,
  params: [qvec],
});
await rpc("execOnBranch", {
  branch: "agent_d",
  sql: "INSERT INTO calls (id, caller_qname, callee_qname, mod_path) VALUES (999992, 'other.rkt::new_caller', ?1, 'other.rkt');",
  params: [tqn],
});

const prev = await rpc("execOnBranch", {
  branch: "agent_c",
  sql: "SELECT COUNT(*) FROM branch_merge_preview('agent_d', 'agent_c') WHERE status = 'conflict';",
});
assert.equal(prev.results[0].rows[0][0], 0, "disjoint rows must have 0 row-level conflicts");

const races = await rpc("execOnBranch", {
  branch: "main",
  sql: `SELECT a.qname, c.caller_qname
        FROM ifaces AS OF BRANCH 'agent_c' a
        JOIN ifaces AS OF BRANCH 'agent_d' b ON a.qname = b.qname
        JOIN calls AS OF BRANCH 'agent_d' c ON c.callee_qname = a.qname
        LEFT JOIN defs AS OF BRANCH 'agent_c' dc ON dc.qname = c.caller_qname
        WHERE a.sig_hash != b.sig_hash AND dc.qname IS NULL;`,
});
assert.equal(races.ok, true, races.error);
assert.equal(races.results[0].rows.length, 1, "cross-branch AS OF BRANCH must detect semantic signature/caller race!");
console.log(
  `[6] Cross-branch semantic race detected with 0 row conflicts: ${races.results[0].rows[0][1]} -> ${races.results[0].rows[0][0]} (mod=${tmod})`
);
console.log("ALL WASM CodeDB Studio checks PASSED!");
