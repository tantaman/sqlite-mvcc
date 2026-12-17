#!/usr/bin/env node
/**
 * Node.js synchronous driver test modeling better-sqlite3's exact API
 * (new Database, exec, prepare().run/get/all/iterate/columns, transaction,
 * function UDF callbacks, UPSERT/RETURNING, JSON1 ->/->>, streaming iterator
 * with early break, close & cold reopen) backed by build/drivers/mvcc_sqlite.node.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const ADDON_PATH =
  process.env.MVCC_NODE_ADDON ||
  path.join(REPO_ROOT, "build", "drivers", "mvcc_sqlite.node");

const require = createRequire(import.meta.url);
const addon = require(ADDON_PATH);

function normalizeBindArgs(args) {
  if (args.length === 0) return undefined;
  if (
    args.length === 1 &&
    args[0] !== null &&
    typeof args[0] === "object" &&
    !Array.isArray(args[0]) &&
    !Buffer.isBuffer(args[0]) &&
    !ArrayBuffer.isView(args[0])
  ) {
    return args[0];
  }
  if (args.length === 1 && Array.isArray(args[0])) {
    return args[0];
  }
  return args;
}

class Statement {
  constructor(db, sql) {
    this._db = db;
    this._h = addon.prepare(db._h, sql);
  }

  columns() {
    return addon.stmtColumns(this._h);
  }

  run(...args) {
    return addon.stmtRun(this._h, normalizeBindArgs(args));
  }

  get(...args) {
    return addon.stmtGet(this._h, normalizeBindArgs(args));
  }

  all(...args) {
    return addon.stmtAll(this._h, normalizeBindArgs(args));
  }

  *iterate(...args) {
    addon.stmtIterBegin(this._h, normalizeBindArgs(args));
    try {
      while (true) {
        const step = addon.stmtIterNext(this._h);
        if (step.done) return;
        yield step.value;
      }
    } finally {
      addon.stmtIterClose(this._h);
    }
  }

  finalize() {
    addon.stmtFinalize(this._h);
  }
}

class Database {
  constructor(filename) {
    this._h = addon.open(filename);
    this._txDepth = 0;
  }

  get inTransaction() {
    return addon.inTransaction(this._h);
  }

  exec(sql) {
    addon.exec(this._h, sql);
    return this;
  }

  prepare(sql) {
    return new Statement(this, sql);
  }

  function(name, optsOrFn, maybeFn) {
    let fn = optsOrFn;
    let nArg = -1;
    if (typeof optsOrFn === "object" && optsOrFn !== null) {
      fn = maybeFn;
      if (typeof optsOrFn.varargs === "boolean" && !optsOrFn.varargs) {
        nArg = fn.length;
      }
    } else if (typeof fn === "function") {
      nArg = fn.length;
    }
    addon.registerFunction(this._h, name, nArg, fn);
    return this;
  }

  transaction(fn) {
    const db = this;
    return function (...args) {
      const depth = db._txDepth;
      const spName = `better_tx_${depth}`;
      db.exec(depth === 0 ? "BEGIN;" : `SAVEPOINT ${spName};`);
      db._txDepth = depth + 1;
      try {
        const result = fn(...args);
        db._txDepth = depth;
        db.exec(depth === 0 ? "COMMIT;" : `RELEASE ${spName};`);
        return result;
      } catch (err) {
        db._txDepth = depth;
        if (depth === 0) {
          db.exec("ROLLBACK;");
        } else {
          db.exec(`ROLLBACK TO ${spName}; RELEASE ${spName};`);
        }
        throw err;
      }
    };
  }

  close() {
    addon.close(this._h);
  }
}

function cleanupDb(basePath) {
  const dir = path.dirname(basePath);
  const prefix = path.basename(basePath);
  for (const name of fs.readdirSync(dir)) {
    if (name.startsWith(prefix)) {
      try {
        fs.unlinkSync(path.join(dir, name));
      } catch {
        // ignore
      }
    }
  }
}

function runTests() {
  const dbPath = `/tmp/mvcc_drv_node_${process.pid}.db`;
  cleanupDb(dbPath);

  try {
    const db = new Database(dbPath);

    // 1. Schema via db.exec
    db.exec(`
      CREATE TABLE docs (
        id INTEGER PRIMARY KEY,
        title TEXT NOT NULL,
        score REAL NOT NULL,
        note TEXT,
        payload BLOB,
        meta TEXT
      );
      CREATE TABLE records (
        id INTEGER PRIMARY KEY,
        bucket TEXT NOT NULL,
        val INTEGER NOT NULL
      );
    `);

    // 2. prepare().run/get/all + positional & named params + all 5 types (Buffer w/ NUL)
    const nulBuf = Buffer.from([0x00, 0x41, 0x00, 0xFF, 0x10, 0x00]);
    const insPos = db.prepare(
      "INSERT INTO docs (id, title, score, note, payload, meta) VALUES (?, ?, ?, ?, ?, ?);"
    );
    const info1 = insPos.run(
      1,
      "Doc One",
      9.75,
      null,
      nulBuf,
      JSON.stringify({ kind: "spec", tags: ["mvcc", "node"] })
    );
    assert.equal(info1.changes, 1);
    assert.equal(info1.lastInsertRowid, 1);

    const insNamed = db.prepare(
      "INSERT INTO docs (id, title, score, note, payload, meta) " +
        "VALUES (:id, @title, $score, :note, @payload, $meta);"
    );
    const info2 = insNamed.run({
      id: 2,
      title: "Doc Two",
      score: 4.5,
      note: "named-param",
      payload: Buffer.from([0xCA, 0xFE]),
      meta: JSON.stringify({ kind: "guide", tags: ["js"] }),
    });
    assert.equal(info2.changes, 1);
    assert.equal(info2.lastInsertRowid, 2);

    // Column introspection
    const selDoc = db.prepare(
      "SELECT id AS doc_id, title, score, note, payload, meta ->> '$.kind' AS kind, meta -> '$.tags' AS tags FROM docs WHERE id = ?;"
    );
    const cols = selDoc.columns();
    assert.equal(cols[0].name, "doc_id");
    assert.equal(cols[0].column, "id");
    assert.equal(cols[0].table, "docs");
    assert.equal(cols[0].database, "main");
    assert.equal(cols[0].type, "INTEGER");

    const row1 = selDoc.get(1);
    assert.equal(row1.doc_id, 1);
    assert.equal(row1.title, "Doc One");
    assert.equal(row1.score, 9.75);
    assert.equal(row1.note, null);
    assert.ok(Buffer.isBuffer(row1.payload));
    assert.deepEqual(row1.payload, nulBuf);
    assert.equal(row1.kind, "spec");
    assert.equal(row1.tags, '["mvcc","node"]');

    const allDocs = db.prepare("SELECT id, title FROM docs ORDER BY id;").all();
    assert.deepEqual(allDocs, [
      { id: 1, title: "Doc One" },
      { id: 2, title: "Doc Two" },
    ]);

    // 3. UPSERT + RETURNING + JSON1
    const upsertStmt = db.prepare(`
      INSERT INTO docs (id, title, score, note, payload, meta)
      VALUES (:id, :title, :score, :note, :payload, :meta)
      ON CONFLICT(id) DO UPDATE SET
        title = excluded.title,
        score = docs.score + excluded.score,
        meta = excluded.meta
      RETURNING id, title, score, meta ->> '$.kind' AS kind;
    `);
    const up = upsertStmt.get({
      id: 1,
      title: "Doc One v2",
      score: 10.25,
      note: "upserted",
      payload: nulBuf,
      meta: JSON.stringify({ kind: "rfc", rev: 2 }),
    });
    assert.deepEqual(up, {
      id: 1,
      title: "Doc One v2",
      score: 20,
      kind: "rfc",
    });

    // 4. db.transaction(): commit, rollback on error, and nested savepoint rollback
    assert.equal(db.inTransaction, false);
    const insertRec = db.prepare(
      "INSERT INTO records (id, bucket, val) VALUES (?, ?, ?);"
    );

    const innerBad = db.transaction(() => {
      insertRec.run(9999, "bad", -1);
      throw new Error("abort inner savepoint");
    });

    const bulkInsert = db.transaction((n) => {
      assert.equal(db.inTransaction, true);
      const buckets = ["red", "green", "blue"];
      for (let i = 1; i <= n; i++) {
        insertRec.run(i, buckets[(i - 1) % 3], i * 3);
      }
      // Nested transaction fails and rolls back only its SAVEPOINT
      assert.throws(() => innerBad(), /abort inner savepoint/);
      return n;
    });
    assert.equal(bulkInsert(600), 600);
    assert.equal(db.inTransaction, false);

    // Top-level transaction rollback
    const failTop = db.transaction(() => {
      insertRec.run(8888, "rollback", 0);
      throw new Error("abort top tx");
    });
    assert.throws(() => failTop(), /abort top tx/);
    assert.equal(db.inTransaction, false);
    assert.equal(db.prepare("SELECT COUNT(*) AS c FROM records;").get().c, 600);

    // 5. Synchronous JS scalar UDF callbacks (including error propagation)
    db.function("js_slug", (title, n) => `${title.toLowerCase().replace(/\s+/g, "-")}-${n}`);
    db.function("js_fail", () => {
      throw new Error("boom-from-js-udf");
    });

    const slugRow = db
      .prepare("SELECT js_slug(title, id) AS slug FROM docs WHERE id = 1;")
      .get();
    assert.equal(slugRow.slug, "doc-one-v2-1");

    assert.throws(
      () => db.prepare("SELECT js_fail();").get(),
      /boom-from-js-udf/
    );

    // 6. Streaming iterator across 600 rows with early break
    const scanStmt = db.prepare("SELECT id, val FROM records ORDER BY id;");
    const first15 = [];
    for (const row of scanStmt.iterate()) {
      first15.push(row);
      if (first15.length === 15) {
        break; // triggers generator finally -> stmtIterClose (sqlite3_reset)
      }
    }
    assert.equal(first15.length, 15);
    assert.deepEqual(first15[0], { id: 1, val: 3 });
    assert.deepEqual(first15[14], { id: 15, val: 45 });

    // Full streaming iteration after early break
    let totalCount = 0;
    let totalSum = 0;
    for (const row of scanStmt.iterate()) {
      totalCount++;
      totalSum += row.val;
    }
    assert.equal(totalCount, 600);
    assert.equal(totalSum, (600 * 601) / 2 * 3);

    // Explicit finalize + close
    insPos.finalize();
    insNamed.finalize();
    selDoc.finalize();
    upsertStmt.finalize();
    insertRec.finalize();
    scanStmt.finalize();
    db.close();

    // 7. Cold reopen verification
    const db2 = new Database(dbPath);
    const reopenDoc = db2
      .prepare("SELECT title, score, payload, meta ->> '$.kind' AS kind FROM docs WHERE id = 1;")
      .get();
    assert.equal(reopenDoc.title, "Doc One v2");
    assert.equal(reopenDoc.score, 20);
    assert.deepEqual(reopenDoc.payload, nulBuf);
    assert.equal(reopenDoc.kind, "rfc");

    const reopenRecs = db2
      .prepare("SELECT COUNT(*) AS c, SUM(val) AS s FROM records;")
      .get();
    assert.deepEqual(reopenRecs, { c: 600, s: (600 * 601) / 2 * 3 });
    db2.close();

    console.log("[PASS] Node.js N-API better-sqlite3-style driver (all checks passed)");
  } finally {
    cleanupDb(dbPath);
  }
}

runTests();
