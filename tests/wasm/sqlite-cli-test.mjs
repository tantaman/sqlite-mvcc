#!/usr/bin/env node
// End-to-end Node test for `build/wasm/sqlite_mvcc.wasm`:
//   - exercises the freestanding wasm32 MVCC SQLite engine + CLI
//   - verifies DDL, DML, transactions, indexes, CTEs, window functions, JSON,
//     date/time, EXPLAIN QUERY PLAN, dot commands (.tables, .schema, .mode box,
//     .mode csv, .headers, .stats, .checkpoint), and multi-line SQL input
//   - verifies real CoW page persistence across complete WASM instance restarts.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { enforceRemoteR2Limit, isSqlBufferComplete, splitSqlStatements } from "../../web/worker.js";

const wasmPath = process.argv[2] || "build/wasm/sqlite_mvcc.wasm";
const wasmBytes = fs.readFileSync(wasmPath);
const wasmModule = new WebAssembly.Module(wasmBytes);

const td = new TextDecoder("utf-8");
const te = new TextEncoder();

function createMemoryObjHost() {
  const PAGE_SIZE = 4096;
  const objects = new Map(); // `${base}/${relKey}` -> { data: Uint8Array, etag: string }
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
      if (cur) return { status: -2 }; // If-None-Match: * conflict
    } else {
      if (!cur || cur.etag !== expEtag) return { status: -2 }; // If-Match CAS conflict
    }
    const etag = `"e${++etagSeq}"`;
    objects.set(key, { data: new Uint8Array(data), etag });
    return { status: etag.length, etag };
  }

  const host = {
    setHeadRelKeyCalls: 0,
    getMetaCalls: 0,
    casMetaCalls: 0,
    deleteMetaCalls: 0,
    segDeletes: 0,
    objects,

    liveKeys() {
      return Array.from(objects.keys()).sort();
    },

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
      host.setHeadRelKeyCalls++;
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
      // Create-only segment PUT (`If-None-Match: *`) prevents cross-branch overwrites
      if (objects.has(key)) return -2;
      objects.set(key, { data: new Uint8Array(data), etag: `"e${++etagSeq}"` });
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
      if (objects.delete(key)) {
        host.segDeletes++;
      }
      return 0;
    },

    getMeta(h, rel) {
      const entry = handles.get(h);
      if (!entry || !rel) return { status: -1 };
      host.getMetaCalls++;
      const cleanRel = rel.replace(/^\/+/, "");
      const cur = objects.get(`${entry.base}/${cleanRel}`);
      if (!cur) return { status: -3 };
      return { status: cur.data.length, data: new Uint8Array(cur.data), etag: cur.etag };
    },

    casMeta(h, rel, expEtag, data) {
      const entry = handles.get(h);
      if (!entry || !rel) return { status: -1 };
      host.casMetaCalls++;
      return casObject(entry.base, rel, expEtag, data);
    },

    deleteMeta(h, rel) {
      const entry = handles.get(h);
      if (!entry || !rel) return -1;
      host.deleteMetaCalls++;
      const cleanRel = rel.replace(/^\/+/, "");
      objects.delete(`${entry.base}/${cleanRel}`);
      return 0;
    },
  };

  return host;
}

function createSession(rootDir, objHost = null) {
  let memory = null;
  const fds = new Map();
  let nextFd = 3;
  let stdoutBuf = "";
  let stderrBuf = "";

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
  function resolveHostPath(vpath) {
    const clean = vpath.replace(/^\/+/, "").replace(/\.\./g, "_");
    return path.join(rootDir, clean || "default.db");
  }

  const imports = {
    env: {
      host_write(stream, ptr, len) {
        const s = readStr(ptr, len);
        if (stream === 1) stdoutBuf += s;
        else stderrBuf += s;
      },
      host_unix_millis() {
        return BigInt(Date.now());
      },
      host_local_offset_seconds(unixSec) {
        const d = new Date(Number(unixSec) * 1000);
        return BigInt(-d.getTimezoneOffset() * 60);
      },
      host_io_exists(ptr, len) {
        const hp = resolveHostPath(readStr(ptr, len));
        return fs.existsSync(hp) ? 1 : 0;
      },
      host_io_open(ptr, len, readOnly) {
        const hp = resolveHostPath(readStr(ptr, len));
        try {
          const flags = readOnly
            ? fs.constants.O_RDONLY
            : (fs.constants.O_RDWR | fs.constants.O_CREAT);
          const osFd = fs.openSync(hp, flags, 0o644);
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
        try {
          fs.closeSync(osFd);
          return 0;
        } catch {
          return -1;
        }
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
        } catch {
          return -1n;
        }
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
            if (n <= 0) return -1n;
            done += n;
            pos += n;
          }
          return BigInt(done);
        } catch {
          return -1n;
        }
      },
      host_io_sync(fd) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1;
        try {
          fs.fsyncSync(osFd);
          return 0;
        } catch {
          return -1;
        }
      },
      host_io_size(fd) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1n;
        try {
          return BigInt(fs.fstatSync(osFd).size);
        } catch {
          return -1n;
        }
      },
      host_io_truncate(fd, size) {
        const osFd = fds.get(fd);
        if (osFd === undefined) return -1;
        try {
          fs.ftruncateSync(osFd, Number(size));
          return 0;
        } catch {
          return -1;
        }
      },
      host_obj_open(uriPtr, uriLen) {
        if (!objHost) return 0;
        return objHost.open(readStr(uriPtr, uriLen));
      },
      host_obj_close(h) {
        if (objHost) objHost.close(h);
      },
      host_obj_get_head(h, inmPtr, inmLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        if (!objHost) return -1;
        const inm = inmLen > 0 ? readStr(inmPtr, inmLen) : "";
        const res = objHost.getHead(h, inm);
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
        if (!objHost) return -1;
        const dst = new Uint8Array(memory.buffer, bufPtr, cap);
        return objHost.readPage(h, segId, pageIdx, dst);
      },
      host_obj_put_seg(h, segId, dataPtr, len) {
        if (!objHost) return -1;
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        return objHost.putSeg(h, segId, new Uint8Array(src));
      },
      host_obj_cas_head(h, expPtr, expLen, dataPtr, len, outEtagPtr, ecap) {
        if (!objHost) return -1;
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        const res = objHost.casHead(h, expEtag, new Uint8Array(src));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_seg(h, segId) {
        if (!objHost) return -1;
        return objHost.deleteSeg(h, segId);
      },
      host_obj_set_head_rel_key(h, relPtr, relLen) {
        if (!objHost || typeof objHost.setHeadRelKey !== "function") return -1;
        return objHost.setHeadRelKey(h, readStr(relPtr, relLen));
      },
      host_obj_get_meta(h, relPtr, relLen, dataPtr, dcap, etagPtr, ecap, outEtagLenPtr) {
        if (!objHost || typeof objHost.getMeta !== "function") return -1;
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const res = objHost.getMeta(h, rel);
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
        if (!objHost || typeof objHost.casMeta !== "function") return -1;
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        const expEtag = expLen > 0 ? readStr(expPtr, expLen) : "";
        const src = new Uint8Array(memory.buffer, dataPtr, len);
        const res = objHost.casMeta(h, rel, expEtag, new Uint8Array(src));
        if (res.status < 0) return res.status;
        const etBytes = te.encode(res.etag || "");
        const en = Math.min(etBytes.length, ecap);
        new Uint8Array(memory.buffer, outEtagPtr, ecap).set(etBytes.subarray(0, en), 0);
        return en;
      },
      host_obj_delete_meta(h, relPtr, relLen) {
        if (!objHost || typeof objHost.deleteMeta !== "function") return -1;
        const rel = relLen > 0 ? readStr(relPtr, relLen) : "";
        return objHost.deleteMeta(h, rel);
      },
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
    try {
      return fn(ptr);
    } finally {
      exp.wasm_free(ptr);
    }
  }

  function takeOutput() {
    const res = { out: stdoutBuf, err: stderrBuf };
    stdoutBuf = "";
    stderrBuf = "";
    return res;
  }

  return {
    version: () => readCStr(exp.wasm_cli_version()),
    open(dbPath) {
      takeOutput();
      const rc = withCStr(dbPath, (p) => exp.wasm_cli_open(p));
      return { rc, ...takeOutput() };
    },
    close() {
      exp.wasm_cli_close();
      return takeOutput();
    },
    evalLine(line) {
      takeOutput();
      const status = withCStr(line, (p) => exp.wasm_cli_eval_line(p));
      return { status, ...takeOutput() };
    },
    exec(input) {
      takeOutput();
      const rc = withCStr(input, (p) => exp.wasm_cli_exec(p));
      return { rc, ...takeOutput() };
    },
    resetBuffer() {
      exp.wasm_cli_reset_buffer();
    },
    getStats() {
      const ptr = exp.wasm_alloc(11 * 8);
      try {
        const rc = exp.wasm_cli_get_stats(ptr);
        assert.equal(rc, 0);
        const dv = new BigUint64Array(memory.buffer, ptr, 11);
        return {
          commits: Number(dv[0]),
          groupCommits: Number(dv[1]),
          conflicts: Number(dv[2]),
          commitSeq: Number(dv[3]),
          activeSnapshots: Number(dv[4]),
          fsyncs: Number(dv[5]),
          checkpoints: Number(dv[6]),
          walBytes: Number(dv[7]),
        };
      } finally {
        exp.wasm_free(ptr);
      }
    },
    sessionCreate: () => exp.wasm_cli_session_create(),
    sessionSelect: (sid) => exp.wasm_cli_session_select(sid),
    sessionDestroy: (sid) => exp.wasm_cli_session_destroy(sid),
    setMaxRows: (n) => exp.wasm_cli_set_max_rows(n),
    setMaxColWidth: (n) => exp.wasm_cli_set_max_col_width(n),
    lastTruncated: () => exp.wasm_cli_last_truncated() !== 0,
    memoryPages: () => memory.buffer.byteLength / 65536,
    openFdCount: () => fds.size,
    exports: exp,
    memory: () => memory,
    withCStr,
    readCStr,
  };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqlite-mvcc-wasm-"));
let passed = 0;
function check(label, fn) {
  fn();
  passed++;
  console.log(`  [PASS] ${label}`);
}

try {
  console.log(`Testing ${wasmPath} in ${tmpDir}`);

  // ---- Session 1: Create schema, insert data, test SQL features & CLI modes ----
  const s1 = createSession(tmpDir);
  check("version & open persistent /demo.db", () => {
    assert.match(s1.version(), /^3\./);
    const r = s1.open("/demo.db");
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.err, "");
    assert(fs.existsSync(path.join(tmpDir, "demo.db")), "demo.db file created on disk");
  });

  check("CREATE TABLE, INDEX, INSERT, and SELECT", () => {
    const r = s1.exec(`
      CREATE TABLE notes (
        id INTEGER PRIMARY KEY,
        title TEXT NOT NULL,
        tags TEXT DEFAULT '[]',
        score REAL DEFAULT 0.0
      );
      CREATE INDEX idx_notes_title ON notes(title);
      INSERT INTO notes (id, title, tags, score) VALUES
        (1, 'Alpha', '["wasm","mvcc"]', 9.5),
        (2, 'Beta',  '["opfs","cow"]',  8.25),
        (3, 'Gamma', '["bedrock"]',     7.0);
      SELECT id, title, score FROM notes ORDER BY id;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.err, "");
    assert.equal(r.out.trim(), "1|Alpha|9.5\n2|Beta|8.25\n3|Gamma|7.0");
  });

  check("statement slices survive upsert, returning, CASE, CTE and USING", () => {
    const r = s1.exec(`
      BEGIN;
      INSERT INTO notes (id, title) VALUES (2, 'new')
        ON CONFLICT (id) DO UPDATE SET title = excluded.title, score = 10
        RETURNING id, title, score;
      WITH labels(id, tag) AS (VALUES(1,'a'), (2,'b'), (2,'c'))
      SELECT title, sum(CASE tag WHEN 'a' THEN 1 WHEN 'b' THEN 2 ELSE 4 END)
        FROM notes JOIN labels USING(id) GROUP BY title ORDER BY 2 DESC;
      ROLLBACK;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "2|new|10.0\nnew|6\nAlpha|1");
  });

  check("correlated EXISTS fast plans and multi-table join pushdowns on wasm32", () => {
    const r = s1.exec(`
      BEGIN;
      CREATE TABLE authors (aid INTEGER PRIMARY KEY, name TEXT);
      CREATE TABLE note_links (lid INTEGER PRIMARY KEY, nid INTEGER, aid INTEGER);
      CREATE INDEX idx_nl_nid ON note_links(nid);
      INSERT INTO authors VALUES (10, 'Ada'), (20, 'Grace');
      INSERT INTO note_links VALUES (1, 1, 10), (2, 3, 20);
      SELECT n.id, n.title FROM notes n
        WHERE EXISTS (SELECT 1 FROM note_links l WHERE l.nid = n.id)
        ORDER BY n.id;
      SELECT n.id, a.name FROM notes n
        JOIN note_links l ON l.nid = n.id
        JOIN authors a ON a.aid = l.aid
        WHERE n.score >= 7.0 AND a.aid > 0
        ORDER BY n.id;
      ROLLBACK;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.err, "");
    assert.equal(r.out.trim(), "1|Alpha\n3|Gamma\n1|Ada\n3|Grace");
  });

  check("transactions: ROLLBACK discards, COMMIT persists", () => {
    let r = s1.exec(`
      BEGIN;
      INSERT INTO notes (id, title, score) VALUES (99, 'Temp', 1.0);
      ROLLBACK;
      SELECT count(*) FROM notes;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "3");

    r = s1.exec(`
      BEGIN;
      UPDATE notes SET score = score + 1.0 WHERE id = 1;
      INSERT INTO notes (id, title, tags, score) VALUES (4, 'Delta', '["browser"]', 10.0);
      COMMIT;
      SELECT id, title, score FROM notes WHERE id IN (1, 4) ORDER BY id;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "1|Alpha|10.5\n4|Delta|10.0");
  });

  check("JSON, recursive CTE, window function, printf, date & EXPLAIN QUERY PLAN", () => {
    let r = s1.exec(`
      SELECT title, json_extract(tags, '$[0]') AS first_tag
      FROM notes WHERE id <= 2 ORDER BY id;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "Alpha|wasm\nBeta|opfs");

    r = s1.exec(`
      WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x < 5)
      SELECT sum(x) FROM cnt;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "15");

    r = s1.exec(`
      SELECT title, row_number() OVER (ORDER BY score DESC) AS rnk
      FROM notes ORDER BY rnk LIMIT 2;
    `);
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "Alpha|1\nDelta|2");

    r = s1.exec("SELECT printf('%s=%.1f', 'pi', 3.14159), unixepoch() > 1700000000;");
    assert.equal(r.rc, 0, r.err);
    assert.equal(r.out.trim(), "pi=3.1|1");

    r = s1.exec("EXPLAIN QUERY PLAN SELECT id FROM notes WHERE title = 'Beta';");
    assert.equal(r.rc, 0, r.err);
    assert.match(r.out, /SEARCH notes USING.*idx_notes_title/);
  });

  check("CLI dot commands (.tables, .schema, .mode box/csv/list, .headers, .stats)", () => {
    assert.equal(s1.exec(".tables").out.trim(), "notes");
    assert.match(s1.exec(".schema notes").out, /CREATE TABLE notes/);

    s1.exec(".mode box");
    const box = s1.exec("SELECT id, title FROM notes WHERE id = 1;");
    assert.equal(box.rc, 0, box.err);
    assert.match(box.out, /┌.*┐/);
    assert.match(box.out, /│ id │ title │/);
    assert.match(box.out, /│ 1  │ Alpha │/);

    s1.exec(".mode csv");
    s1.exec(".headers on");
    const csv = s1.exec("SELECT id, title FROM notes WHERE id = 2;");
    assert.equal(csv.out.trim(), "id,title\n2,Beta");

    s1.exec(".mode list");
    s1.exec(".headers off");

    const stats = s1.exec(".stats");
    assert.match(stats.out, /commits=\d+.*fsyncs=\d+/);
    const st = s1.getStats();
    assert(st.commits >= 2, `expected >= 2 commits, got ${st.commits}`);
    assert(st.commitSeq >= 4, `expected commit_seq >= 4, got ${st.commitSeq}`);
    assert(st.fsyncs >= 1, `expected >= 1 fsyncs, got ${st.fsyncs}`);
  });

  check("multi-line SQL buffering and Ctrl+C reset", () => {
    let r = s1.evalLine("SELECT");
    assert.equal(r.status, 1, "should wait for continuation");
    r = s1.evalLine("  count(*)");
    assert.equal(r.status, 1, "still waiting for semicolon");
    r = s1.evalLine("FROM notes;");
    assert.equal(r.status, 0, "completed");
    assert.equal(r.out.trim(), "4");

    r = s1.evalLine("SELECT 123");
    assert.equal(r.status, 1);
    s1.resetBuffer();
    r = s1.evalLine(".tables");
    assert.equal(r.status, 0);
    assert.equal(r.out.trim(), "notes");
  });

  const dbSizeBeforeClose = fs.statSync(path.join(tmpDir, "demo.db")).size;
  assert(dbSizeBeforeClose >= 8192, `expected CoW db >= 8192 bytes, got ${dbSizeBeforeClose}`);
  s1.close();
  assert.equal(s1.openFdCount(), 0, "all file descriptors closed cleanly");

  // ---- Session 2: Brand-new WASM instance against the SAME persisted file ----
  const s2 = createSession(tmpDir);
  check("persistence across complete WASM instance restart", () => {
    const r = s2.open("/demo.db");
    assert.equal(r.rc, 0, r.err);
    assert.equal(s2.exec(".tables").out.trim(), "notes");
    const rows = s2.exec("SELECT id, title, score FROM notes ORDER BY id;");
    assert.equal(rows.rc, 0, rows.err);
    assert.equal(rows.out.trim(), "1|Alpha|10.5\n2|Beta|8.25\n3|Gamma|7.0\n4|Delta|10.0");

    // Verify secondary index survived reload cleanly
    const byTitle = s2.exec("SELECT id FROM notes WHERE title = 'Gamma';");
    assert.equal(byTitle.rc, 0, byTitle.err);
    assert.equal(byTitle.out.trim(), "3");
  });

  check("write + .checkpoint + reopen in Session 3", () => {
    let r = s2.exec("DELETE FROM notes WHERE id = 3; INSERT INTO notes VALUES (5, 'Epsilon', '[]', 11.0);");
    assert.equal(r.rc, 0, r.err);
    const ck = s2.exec(".checkpoint");
    assert.equal(ck.err, "");
    assert.match(ck.out, /checkpoint ok:/);
    s2.close();
    assert.equal(s2.openFdCount(), 0);

    const s3 = createSession(tmpDir);
    assert.equal(s3.open("/demo.db").rc, 0);
    const rows = s3.exec("SELECT id, title FROM notes ORDER BY id;");
    assert.equal(rows.rc, 0, rows.err);
    assert.equal(rows.out.trim(), "1|Alpha\n2|Beta\n4|Delta\n5|Epsilon");

    // Also verify .open :memory: works without touching disk
    const mem = s3.exec(".open :memory:");
    assert.match(mem.out, /opened :memory:/);
    assert.equal(s3.exec(".tables").out.trim(), "");
    assert.equal(s3.exec("CREATE TABLE m(x); INSERT INTO m VALUES (42); SELECT * FROM m;").out.trim(), "42");
    s3.close();
    assert.equal(s3.openFdCount(), 0);
  });

  check("abrupt browser-tab reload (no close) recovers cleanly", () => {
    const s4 = createSession(tmpDir);
    assert.equal(s4.open("/demo.db").rc, 0);
    let r = s4.exec("PRAGMA synchronous = FULL; INSERT INTO notes VALUES (6, 'Zeta', '[\"crash-safe\"]', 12.5);");
    assert.equal(r.rc, 0, r.err);
    // Intentionally do NOT call s4.close() — simulate instant Cmd+R tab reload!

    const s5 = createSession(tmpDir);
    assert.equal(s5.open("/demo.db").rc, 0);
    const rows = s5.exec("SELECT id, title, json_extract(tags, '$[0]') FROM notes WHERE id = 6;");
    assert.equal(rows.rc, 0, rows.err);
    assert.equal(rows.out.trim(), "6|Zeta|crash-safe");
    s5.close();
    console.log(`  [INFO] wasm32 memory footprint: ${(s5.memoryPages() * 64 / 1024).toFixed(1)} MiB (${s5.memoryPages()} pages)`);
  });

  check("multi-session shared engine MVCC isolation (cross-tab)", () => {
    const host = createSession(tmpDir);
    const tab1 = host.sessionCreate();
    const tab2 = host.sessionCreate();
    assert(tab1 > 0 && tab2 > 0 && tab1 !== tab2);

    assert.equal(host.sessionSelect(tab1), 0);
    assert.equal(host.open("/demo.db").rc, 0);
    assert.equal(host.sessionSelect(tab2), 0);
    assert.equal(host.open("/demo.db").rc, 0);

    // Tab 1 opens a snapshot transaction
    host.sessionSelect(tab1);
    assert.equal(host.exec("BEGIN;").rc, 0);
    const before = host.exec("SELECT count(*) FROM notes;");
    assert.equal(before.rc, 0, before.err);
    const initialCount = Number(before.out.trim());
    assert(initialCount >= 5, `expected >= 5 rows, got ${initialCount}`);

    // Tab 2 inserts a row and commits on the same shared engine
    host.sessionSelect(tab2);
    const ins = host.exec("INSERT INTO notes VALUES (7, 'From Tab 2', '[\"shared\"]', 15.0);");
    assert.equal(ins.rc, 0, ins.err);
    assert.equal(Number(host.exec("SELECT count(*) FROM notes;").out.trim()), initialCount + 1);

    // Tab 1 still sees its MVCC snapshot while inside BEGIN
    host.sessionSelect(tab1);
    assert.equal(Number(host.exec("SELECT count(*) FROM notes;").out.trim()), initialCount);

    // After COMMIT, Tab 1 sees Tab 2's committed row
    assert.equal(host.exec("COMMIT;").rc, 0);
    assert.equal(Number(host.exec("SELECT count(*) FROM notes;").out.trim()), initialCount + 1);
    assert.equal(host.exec("SELECT title FROM notes WHERE id = 7;").out.trim(), "From Tab 2");

    // Closing Tab 2 keeps Tab 1 alive (refcounted engine); closing Tab 1 releases all fds
    host.sessionDestroy(tab2);
    host.sessionSelect(tab1);
    assert.equal(host.exec("SELECT title FROM notes WHERE id = 7;").out.trim(), "From Tab 2");
    host.sessionDestroy(tab1);
    assert.equal(host.openFdCount(), 0, "all file descriptors closed after last session destroyed");
  });

  check("direct sqlite3_* C-API exports (prepare, bind, step, reset, columns)", () => {
    const capi = createSession(tmpDir);
    const e = capi.exports;
    assert.equal(typeof e.sqlite3_open_v2, "function");
    assert.equal(typeof e.sqlite3_prepare_v2, "function");
    assert.equal(typeof e.sqlite3_bind_int64, "function");
    assert.equal(typeof e.sqlite3_step, "function");
    assert.match(capi.readCStr(e.sqlite3_libversion()), /^3\./);

    const pOut = e.wasm_alloc(16);
    const rcOpen = capi.withCStr(":memory:", (p) => e.sqlite3_open_v2(p, pOut, 6, 0));
    assert.equal(rcOpen, 0);
    const db = new DataView(capi.memory().buffer).getUint32(pOut, true);
    assert(db !== 0);

    const rcDDL = capi.withCStr(
      "CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT, r REAL, b BLOB);",
      (p) => e.sqlite3_exec(db, p, 0, 0, 0),
    );
    assert.equal(rcDDL, 0);

    // Prepare INSERT with typed bindings and execute twice via reset()
    const rcPrepIns = capi.withCStr(
      "INSERT INTO kv VALUES(?1, ?2, ?3, ?4);",
      (p) => e.sqlite3_prepare_v2(db, p, -1, pOut, 0),
    );
    assert.equal(rcPrepIns, 0);
    const ins = new DataView(capi.memory().buffer).getUint32(pOut, true);
    assert.equal(e.sqlite3_bind_parameter_count(ins), 4);

    const blobPtr = e.wasm_alloc(4);
    new Uint8Array(capi.memory().buffer, blobPtr, 4).set([0xde, 0xad, 0xbe, 0xef]);

    capi.withCStr("alpha", (pTxt) => {
      assert.equal(e.sqlite3_bind_int64(ins, 1, 1001n), 0);
      assert.equal(e.sqlite3_bind_text(ins, 2, pTxt, -1, 0), 0);
      assert.equal(e.sqlite3_bind_double(ins, 3, 3.25), 0);
      assert.equal(e.sqlite3_bind_blob(ins, 4, blobPtr, 4, 0), 0);
      assert.equal(e.sqlite3_step(ins), 101); // SQLITE_DONE
    });
    assert.equal(e.sqlite3_changes(db), 1);
    assert.equal(e.sqlite3_last_insert_rowid(db), 1001n);
    assert.equal(e.sqlite3_reset(ins), 0);

    capi.withCStr("beta", (pTxt) => {
      assert.equal(e.sqlite3_bind_int64(ins, 1, 1002n), 0);
      assert.equal(e.sqlite3_bind_text(ins, 2, pTxt, -1, 0), 0);
      assert.equal(e.sqlite3_bind_null(ins, 3), 0);
      assert.equal(e.sqlite3_bind_null(ins, 4), 0);
      assert.equal(e.sqlite3_step(ins), 101);
    });
    assert.equal(e.sqlite3_finalize(ins), 0);
    e.wasm_free(blobPtr);

    // Prepare SELECT and read back every column type
    const rcPrepSel = capi.withCStr(
      "SELECT k, v, r, b FROM kv WHERE k = ?1;",
      (p) => e.sqlite3_prepare_v2(db, p, -1, pOut, 0),
    );
    assert.equal(rcPrepSel, 0);
    const sel = new DataView(capi.memory().buffer).getUint32(pOut, true);
    assert.equal(e.sqlite3_bind_int64(sel, 1, 1001n), 0);
    assert.equal(e.sqlite3_step(sel), 100); // SQLITE_ROW
    assert.equal(e.sqlite3_column_count(sel), 4);
    assert.equal(e.sqlite3_column_int64(sel, 0), 1001n);
    assert.equal(capi.readCStr(e.sqlite3_column_text(sel, 1)), "alpha");
    assert.equal(e.sqlite3_column_double(sel, 2), 3.25);
    assert.equal(e.sqlite3_column_type(sel, 3), 4); // SQLITE_BLOB
    assert.equal(e.sqlite3_column_bytes(sel, 3), 4);
    const gotBlob = new Uint8Array(capi.memory().buffer, e.sqlite3_column_blob(sel, 3), 4);
    assert.deepEqual(Array.from(gotBlob), [0xde, 0xad, 0xbe, 0xef]);
    assert.equal(e.sqlite3_step(sel), 101); // SQLITE_DONE
    assert.equal(e.sqlite3_finalize(sel), 0);

    // Verify MVCC stats export and clean close
    const pStats = e.wasm_alloc(24);
    assert.equal(e.sqlite3_mvcc_stats(db, pStats, pStats + 8, pStats + 16), 0);
    const commits = new DataView(capi.memory().buffer).getBigUint64(pStats, true);
    assert(commits >= 2n, `expected >= 2 commits, got ${commits}`);
    e.wasm_free(pStats);
    e.wasm_free(pOut);
    assert.equal(e.sqlite3_close_v2(db), 0);
  });

  // ---- Persistent Object-Storage Branching, Snapshots, Diff, Promote, Reset & Sweep ----
  const objHost = createMemoryObjHost();
  const sA = createSession(tmpDir, objHost);
  const sB = createSession(tmpDir, objHost);
  const sC = createSession(tmpDir, objHost);

  check("object-storage branching: .snapshot, .branch, .branches, .snapshots, PRAGMA", () => {
    const rOpen = sA.open("mem://wasm_br/app");
    assert.equal(rOpen.rc, 0, rOpen.err);
    assert.equal(rOpen.err, "");

    // Verify .help lists all branching/snapshot/diff/gc/sweep/sync dot-commands
    const help = sA.exec(".help");
    assert.equal(help.err, "");
    for (const cmd of [".branches", ".branch", ".snapshots", ".snapshot", ".diff", ".gc", ".sweep", ".sync"]) {
      assert(help.out.includes(cmd), `.help missing ${cmd}`);
    }

    const rSeed = sA.exec(`
      CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER NOT NULL);
      INSERT INTO items VALUES
        (1, 'alpha', 10),
        (2, 'beta',  20),
        (3, 'gamma', 30);
    `);
    assert.equal(rSeed.rc, 0, rSeed.err);
    assert.equal(rSeed.err, "");

    const rSnap = sA.exec(".snapshot create v1");
    assert.equal(rSnap.err, "");
    assert.match(rSnap.out, /created snapshot v1/);

    const rBranch = sA.exec(".branch create feat");
    assert.equal(rBranch.err, "");
    assert.match(rBranch.out, /created branch feat/);

    // Also test forking a branch directly from a snapshot (`@v1`) and verify `@` lineage formatting
    const rFromSnap = sA.exec(".branch create hotfix @v1");
    assert.equal(rFromSnap.err, "");
    assert.match(rFromSnap.out, /created branch hotfix/);

    const rBranches = sA.exec(".branches");
    assert.equal(rBranches.err, "");
    assert.match(rBranches.out, /^main\nfeat\t\(from main @ txid=\d+\)\nhotfix\t\(from @v1 @ txid=\d+\)\n$/);

    const rDelHotfix = sA.exec(".branch delete hotfix");
    assert.equal(rDelHotfix.err, "");
    assert.match(rDelHotfix.out, /deleted branch hotfix/);

    const rSnapshots = sA.exec(".snapshots");
    assert.equal(rSnapshots.err, "");
    assert.match(rSnapshots.out, /^v1\t\(branch=main txid=\d+\)\n$/);

    const rPrBranches = sA.exec("PRAGMA branches;");
    assert.equal(rPrBranches.rc, 0, rPrBranches.err);
    const branchRows = rPrBranches.out.trim().split("\n");
    assert.equal(branchRows.length, 2, `expected 2 PRAGMA branches rows, got:\n${rPrBranches.out}`);
    assert.match(branchRows[0], /^main\|/);
    assert.match(branchRows[1], /^feat\|main\|/);

    const rPrSnaps = sA.exec("PRAGMA snapshots;");
    assert.equal(rPrSnaps.rc, 0, rPrSnaps.err);
    const snapRows = rPrSnaps.out.trim().split("\n");
    assert.equal(snapRows.length, 1, `expected 1 PRAGMA snapshots row, got:\n${rPrSnaps.out}`);
    assert.match(snapRows[0], /^v1\|main\|/);

    // Verify host putSeg enforces create-only (`If-None-Match: *`) conflict (-2)
    const scratchHost = createMemoryObjHost();
    const testH = scratchHost.open("mem://wasm_br/conflict_check");
    assert.equal(scratchHost.putSeg(testH, 42n, new Uint8Array([1, 2, 3])), 0);
    assert.equal(scratchHost.putSeg(testH, 42n, new Uint8Array([4, 5, 6])), -2);
    assert.equal(scratchHost.deleteSeg(testH, 42n), 0);
    scratchHost.close(testH);
  });

  check("object-storage URI routing (?branch=feat, ?snapshot=v1, ?branch=nonexistent) & isolation", () => {
    // Heavily mutate `main` across several transactions so multiple segments exist on main
    const bigPad = "x".repeat(2500);
    let r = sA.exec(`
      UPDATE items SET name = 'alpha_main', qty = 100 WHERE id = 1;
      DELETE FROM items WHERE id = 2;
      INSERT INTO items VALUES (4, 'delta_0_${bigPad}', 40);
    `);
    assert.equal(r.rc, 0, r.err);
    for (let round = 1; round <= 4; round++) {
      r = sA.exec(`UPDATE items SET name = 'delta_${round}_${bigPad}', qty = ${40 + round} WHERE id = 4;`);
      assert.equal(r.rc, 0, r.err);
    }
    r = sA.exec("UPDATE items SET name = 'delta_main', qty = 44 WHERE id = 4;");
    assert.equal(r.rc, 0, r.err);

    // Open session B on ?branch=feat (exercises URI routing + host_obj_set_head_rel_key + host_obj_get_meta)
    const rOpenB = sB.open("mem://wasm_br/app?branch=feat");
    assert.equal(rOpenB.rc, 0, rOpenB.err);
    assert.equal(rOpenB.err, "");
    assert(objHost.setHeadRelKeyCalls > 0, "expected host_obj_set_head_rel_key to be called");
    assert(objHost.getMetaCalls > 0, "expected host_obj_get_meta to be called");

    // Verify feat sees pre-mutation state
    const rFeatBefore = sB.exec("SELECT id, name, qty FROM items ORDER BY id;");
    assert.equal(rFeatBefore.rc, 0, rFeatBefore.err);
    assert.equal(rFeatBefore.out.trim(), "1|alpha|10\n2|beta|20\n3|gamma|30");

    // Write divergent rows on feat (also spill a segment on feat)
    const rFeatWrite = sB.exec(`
      UPDATE items SET name = 'beta_feat', qty = 222 WHERE id = 2;
      INSERT INTO items VALUES (5, 'epsilon_feat_${bigPad}', 50);
    `);
    assert.equal(rFeatWrite.rc, 0, rFeatWrite.err);
    assert.equal(sB.exec("UPDATE items SET name = 'epsilon_feat', qty = 50 WHERE id = 5;").rc, 0);

    // Verify strict isolation between main and feat
    assert.equal(
      sA.exec("SELECT id, name, qty FROM items ORDER BY id;").out.trim(),
      "1|alpha_main|100\n3|gamma|30\n4|delta_main|44",
    );
    assert.equal(
      sB.exec("SELECT id, name, qty FROM items ORDER BY id;").out.trim(),
      "1|alpha|10\n2|beta_feat|222\n3|gamma|30\n5|epsilon_feat|50",
    );

    // Open session C on ?snapshot=v1: immutable read-only snapshot
    const rOpenC = sC.open("mem://wasm_br/app?snapshot=v1");
    assert.equal(rOpenC.rc, 0, rOpenC.err);
    assert.equal(rOpenC.err, "");
    const rSnapRead = sC.exec("SELECT id, name, qty FROM items ORDER BY id;");
    assert.equal(rSnapRead.rc, 0, rSnapRead.err);
    assert.equal(rSnapRead.out.trim(), "1|alpha|10\n2|beta|20\n3|gamma|30");

    // Writes to immutable snapshot must fail with readonly error
    const rSnapWrite = sC.exec("INSERT INTO items VALUES (99, 'forbidden', 0);");
    assert.notEqual(rSnapWrite.rc, 0, "write to snapshot must fail");
    assert.match(rSnapWrite.err, /attempt to write a readonly database/i);
    assert.equal(sC.exec("SELECT count(*) FROM items;").out.trim(), "3");

    // Opening a nonexistent branch (or conflicting branch+snapshot) must fail cleanly
    const sBad = createSession(tmpDir, objHost);
    const rBadBranch = sBad.open("mem://wasm_br/app?branch=nonexistent");
    assert.notEqual(rBadBranch.rc, 0, "opening nonexistent branch must fail");
    assert.match(rBadBranch.err, /unable to open database/i);

    const rBadBoth = sBad.open("mem://wasm_br/app?branch=feat&snapshot=v1");
    assert.notEqual(rBadBoth.rc, 0, "opening branch+snapshot together must fail");
    sBad.close();
  });

  check("object-storage structural .diff (@v1 main and feat main)", () => {
    const d1 = sA.exec(".diff @v1 main");
    assert.equal(d1.err, "");
    assert.match(d1.out, /ROW_UPDATE\titems\trowid=1\told=[1-9]\d*B\tnew=[1-9]\d*B/);
    assert.match(d1.out, /ROW_DELETE\titems\trowid=2\told=[1-9]\d*B\tnew=0B/);
    assert.match(d1.out, /ROW_INSERT\titems\trowid=4\told=0B\tnew=[1-9]\d*B/);
    assert.match(d1.out, /diff ok: entries=3 /);

    const d2 = sA.exec(".diff feat main");
    assert.equal(d2.err, "");
    assert.match(d2.out, /ROW_UPDATE\titems\trowid=1\told=[1-9]\d*B\tnew=[1-9]\d*B/);
    assert.match(d2.out, /ROW_DELETE\titems\trowid=2\told=[1-9]\d*B\tnew=0B/);
    assert.match(d2.out, /ROW_INSERT\titems\trowid=4\told=0B\tnew=[1-9]\d*B/);
    assert.match(d2.out, /ROW_DELETE\titems\trowid=5\told=[1-9]\d*B\tnew=0B/);
    assert.match(d2.out, /diff ok: entries=4 /);
  });

  check("object-storage .branch promote (fast-forward conflict, --force) + .sync", () => {
    // Fast-forward promote MUST be rejected because main diverged since feat forked
    const rFf = sB.exec(".branch promote feat main");
    assert.match(rFf.err, /Error: branch promote failed \(code 103\)/);
    assert.equal(rFf.out, "");

    // Force promote MUST succeed
    const rForce = sB.exec(".branch promote feat main --force");
    assert.equal(rForce.err, "");
    assert.match(rForce.out, /promoted feat -> main/);

    // Session A on main pulls the promoted head via .sync and sees feat's rows
    const rSyncA = sA.exec(".sync");
    assert.equal(rSyncA.err, "");
    assert.match(rSyncA.out, /sync ok: updated=1 /);

    const rMainAfter = sA.exec("SELECT id, name, qty FROM items ORDER BY id;");
    assert.equal(rMainAfter.rc, 0, rMainAfter.err);
    assert.equal(
      rMainAfter.out.trim(),
      "1|alpha|10\n2|beta_feat|222\n3|gamma|30\n5|epsilon_feat|50",
    );
  });

  check("object-storage .branch reset feat @v1 + .sync on session B", () => {
    const rReset = sA.exec(".branch reset feat @v1");
    assert.equal(rReset.err, "");
    assert.match(rReset.out, /reset branch feat/);

    const rSyncB = sB.exec(".sync");
    assert.equal(rSyncB.err, "");
    assert.match(rSyncB.out, /sync ok: updated=1 /);

    const rFeatReset = sB.exec("SELECT id, name, qty FROM items ORDER BY id;");
    assert.equal(rFeatReset.rc, 0, rFeatReset.err);
    assert.equal(rFeatReset.out.trim(), "1|alpha|10\n2|beta|20\n3|gamma|30");
  });

  check("object-storage .branch delete, .snapshot delete, .gc 1, .sweep 0 & object cleanup", () => {
    sB.close();
    sC.close();

    const keysBefore = objHost.liveKeys();
    const headsBefore = keysBefore.filter((k) => k.includes("/meta/heads/"));
    const snapsBefore = keysBefore.filter((k) => k.includes("/meta/snaps/"));
    const segsBefore = keysBefore.filter((k) => k.includes("/seg/"));
    assert(headsBefore.length >= 1, `expected live meta/heads/* before delete, got ${headsBefore}`);
    assert(snapsBefore.length >= 1, `expected live meta/snaps/* before delete, got ${snapsBefore}`);
    assert(segsBefore.length >= 2, `expected >= 2 seg/* objects before gc/sweep, got ${segsBefore.length}`);

    const rDelBr = sA.exec(".branch delete feat");
    assert.equal(rDelBr.err, "");
    assert.match(rDelBr.out, /deleted branch feat/);

    const rDelSnap = sA.exec(".snapshot delete v1");
    assert.equal(rDelSnap.err, "");
    assert.match(rDelSnap.out, /deleted snapshot v1/);

    assert.equal(sA.exec(".branches").out.trim(), "main");
    assert.equal(sA.exec(".snapshots").out.trim(), "");

    const rGc = sA.exec(".gc 1");
    assert.equal(rGc.err, "");
    assert.match(rGc.out, /gc ok: deleted=\d+ compact=1/);

    // Long grace window keeps retired segments & heads untouched
    const rSweepGrace = sA.exec(".sweep 3600000");
    assert.equal(rSweepGrace.err, "");
    assert.match(
      rSweepGrace.out,
      /sweep ok: branches=1 snapshots=0 live_segs=[1-9]\d* segs_deleted=0 heads_deleted=0 kept_grace=[1-9]\d*/,
    );

    // Zero grace window immediately sweeps all unreachable segments & retired heads
    const rSweep = sA.exec(".sweep 0");
    assert.equal(rSweep.err, "");
    assert.match(
      rSweep.out,
      /sweep ok: branches=1 snapshots=0 live_segs=[1-9]\d* segs_deleted=[1-9]\d* heads_deleted=3 kept_grace=0/,
    );

    // Verify all host_obj_* branching imports were exercised and dead objects deleted
    assert(objHost.setHeadRelKeyCalls > 0, `expected setHeadRelKeyCalls > 0, got ${objHost.setHeadRelKeyCalls}`);
    assert(objHost.getMetaCalls > 0, `expected getMetaCalls > 0, got ${objHost.getMetaCalls}`);
    assert(objHost.casMetaCalls > 0, `expected casMetaCalls > 0, got ${objHost.casMetaCalls}`);
    assert(objHost.deleteMetaCalls >= 2, `expected deleteMetaCalls >= 2, got ${objHost.deleteMetaCalls}`);
    assert(objHost.segDeletes > 0, `expected segDeletes > 0, got ${objHost.segDeletes}`);

    const keysAfter = objHost.liveKeys();
    const headsAfter = keysAfter.filter((k) => k.includes("/meta/heads/"));
    const snapsAfter = keysAfter.filter((k) => k.includes("/meta/snaps/"));
    const segsAfter = keysAfter.filter((k) => k.includes("/seg/"));
    assert.equal(headsAfter.length, 0, `expected dead meta/heads/* deleted, remaining: ${headsAfter}`);
    assert.equal(snapsAfter.length, 0, `expected dead meta/snaps/* deleted, remaining: ${snapsAfter}`);
    assert(segsAfter.length > 0 && segsAfter.length < segsBefore.length,
      `expected old seg/* objects reclaimed (before=${segsBefore.length}, after=${segsAfter.length})`);

    // Verify main remains 100% intact after full compaction + sweep
    assert.equal(sA.exec("PRAGMA integrity_check;").out.trim(), "ok");
    assert.equal(
      sA.exec("SELECT id, name, qty FROM items ORDER BY id;").out.trim(),
      "1|alpha|10\n2|beta_feat|222\n3|gamma|30\n5|epsilon_feat|50",
    );
    sA.close();
  });

  // ── Test 18: Hybrid Search (FTS + IVF-SQ8 SIMD128 + RRF + Pre-Filter + WAND) in wasm32 ──
  check("hybrid search (FTS + IVF-SQ8 SIMD128 + RRF + pre-filter + WAND) in wasm32", () => {
    const hHost = createMemoryObjHost();
    const sH = createSession(tmpDir, hHost);
    assert.equal(sH.open("mem://hybrid-bucket/kb").rc, 0);
    const seed = [
      "CREATE TABLE kb (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, emb BLOB NOT NULL);",
      "INSERT INTO kb (id, tenant_id, title, body, emb) VALUES",
      "  (1, 1, 'MVCC Snapshot Isolation', 'Copy-on-write B-trees provide lock-free MVCC snapshots and serializable writers.', vec_f32('[0.92,0.35,0.12,0.05,0.02,0.01,0.01,0.00]')),",
      "  (2, 1, 'Zero-Copy Branching', 'Clone production snapshots instantaneously via immutable CoW roots on R2.', vec_f32('[0.85,0.48,0.15,0.08,0.02,0.01,0.00,0.01]')),",
      "  (3, 1, 'IVF-SQ8 Quantization', 'Scalar 8-bit SIMD128 quantization packs 4x more vectors per page.', vec_f32('[0.12,0.22,0.92,0.28,0.08,0.04,0.02,0.01]')),",
      "  (4, 42, 'Tenant 42 Edge Inference', 'Run freestanding WebAssembly SQLite hybrid search inside browser OPFS.', vec_f32('[0.04,0.05,0.08,0.12,0.91,0.36,0.12,0.04]')),",
      "  (5, 42, 'Tenant 42 Pre-Filter', 'Cost-based planner guarantees 100% recall on narrow relational filters.', vec_f32('[0.06,0.08,0.10,0.14,0.86,0.46,0.16,0.05]'));",
      "CREATE INDEX kb_tenant ON kb(tenant_id);",
      "CREATE INDEX kb_fts ON kb USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');",
      "CREATE INDEX kb_vec ON kb USING vec_ivf(emb) WITH (dims=8, metric='cosine', quant='sq8', lists=2, nprobe=2);",
    ].join("\n");
    const rSeed = sH.exec(seed);
    assert.equal(rSeed.err, "", `seed err: ${rSeed.err}`);

    // Hybrid RRF + snippet
    const rHyb = sH.exec(
      "SELECT id, fts_snippet(body, 'snapshot mvcc', '[', ']', '...', 6) FROM kb " +
      "WHERE kb_fts MATCH 'snapshot mvcc' OR vec_match('kb_vec', vec_f32('[0.9,0.4,0.1,0,0,0,0,0]'), 3) " +
      "ORDER BY hybrid_rrf(fts_rank('kb_fts', 'snapshot mvcc'), vec_rank('kb_vec', vec_f32('[0.9,0.4,0.1,0,0,0,0,0]'), 3), 60) DESC LIMIT 3;",
    );
    assert.equal(rHyb.err, "");
    const hybLines = rHyb.out.trim().split("\n");
    assert.equal(hybLines.length, 3);
    assert(hybLines[0].startsWith("1|") && hybLines[0].includes("[MVCC]"), `expected doc 1 with [MVCC] snippet, got: ${hybLines[0]}`);

    // Cost-based pre-filter on tenant_id = 42
    const rEqp = sH.exec(
      "EXPLAIN QUERY PLAN SELECT id FROM kb WHERE tenant_id = 42 AND vec_match('kb_vec', vec_f32('[0,0,0,0,1,0,0,0]'), 2);",
    );
    assert.equal(rEqp.err, "");
    assert.match(rEqp.out, /USING INDEX kb_tenant .* VECTOR PREFILTER kb_vec/);

    const rPre = sH.exec(
      "SELECT id FROM kb WHERE tenant_id = 42 AND vec_match('kb_vec', vec_f32('[0,0,0,0,1,0,0,0]'), 2) " +
      "ORDER BY vec_distance('kb_vec', vec_f32('[0,0,0,0,1,0,0,0]'), 2) ASC;",
    );
    assert.equal(rPre.err, "");
    assert.equal(rPre.out.trim(), "4\n5");

    // PRAGMA vec_info + PRAGMA fts_info + zero-copy branch isolation
    assert.match(sH.exec("PRAGMA vec_info('kb_vec');").out, /kb_vec\|vec_ivf\|8\|cosine\|sq8\|2\|2\|2\|5\|0/);
    assert.match(sH.exec("PRAGMA fts_info('kb_fts');").out, /kb_fts\|porter\|5\|0\|0/);
    assert.equal(sH.exec(".branch create exp").err, "");

    const sExp = createSession(tmpDir, hHost);
    assert.equal(sExp.open("mem://hybrid-bucket/kb?branch=exp").rc, 0);
    assert.equal(
      sExp.exec("INSERT INTO kb VALUES (6, 42, 'Branch Only Doc', 'Experimental hybrid branch entry.', vec_f32('[0,0,0,0,0.99,0.1,0,0]'));").err,
      "",
    );
    assert.equal(
      sExp.exec("SELECT id FROM kb WHERE tenant_id = 42 AND vec_match('kb_vec', vec_f32('[0,0,0,0,1,0,0,0]'), 1);").out.trim(),
      "6",
    );
    assert.equal(
      sH.exec("SELECT id FROM kb WHERE tenant_id = 42 AND vec_match('kb_vec', vec_f32('[0,0,0,0,1,0,0,0]'), 1);").out.trim(),
      "4",
    );
    assert.equal(sH.exec("PRAGMA integrity_check;").out.trim(), "ok");
    assert.equal(sExp.exec("PRAGMA integrity_check;").out.trim(), "ok");
    sExp.close();
    sH.close();
  });

  // ---- Test 19: Code-aware FTS tokenizer + SQL-native branching, AS OF, diff TVFs & 3-way MERGE in WASM ----
  check("code FTS tokenizer, SQL branching, AS OF time-travel, diff TVFs & 3-way MERGE in wasm32", () => {
    const sC = createSession(tmpDir);
    assert.equal(sC.open("/code_branch_demo.db").rc, 0);
    const rSetup = sC.exec(`
      CREATE TABLE code_files (id INTEGER PRIMARY KEY, path TEXT, body TEXT);
      CREATE INDEX idx_code ON code_files USING fts(path, body) WITH (tokenizer='code');
      INSERT INTO code_files VALUES
        (1, 'sqlite/engine/vec.brk', 'define-fn parseHTTPRequest_v2 kbtree_scan_range std::vec::Vec indexing'),
        (2, 'sqlite/fts.rkt', 'fts_code_emit_ident camelCase PascalCase index');
    `);
    assert.equal(rSetup.err, "", `setup err: ${rSetup.err}`);
    assert.equal(sC.exec("SELECT id FROM code_files WHERE fts_match('idx_code', 'http request');").out.trim(), "1");
    assert.equal(sC.exec("SELECT id FROM code_files WHERE fts_match('idx_code', 'std::vec::Vec');").out.trim(), "1");
    assert.equal(sC.exec("SELECT COUNT(*) FROM code_files WHERE fts_match('idx_code', 'indexing');").out.trim(), "1");
    assert.match(sC.exec("PRAGMA fts_info('idx_code');").out, /idx_code\|code\|2\|0\|0/);

    // SQL-native branching, AS OF, cross-branch JOIN, branch_diff, branch_merge_preview & 3-way MERGE
    const rBr = sC.exec(`
      CREATE SNAPSHOT v1;
      CREATE BRANCH agent_a;
      CREATE BRANCH agent_b;
      USE BRANCH agent_a;
      INSERT INTO code_files VALUES (3, 'src/auth.rs', 'verifyJWT_token');
      UPDATE code_files SET body = 'updated_by_a' WHERE id = 1;
      USE BRANCH agent_b;
      INSERT INTO code_files VALUES (4, 'src/router.rs', 'dispatchHTTP2Stream');
      USE BRANCH main;
    `);
    assert.equal(rBr.err, "", `branch ops err: ${rBr.err}`);
    assert.equal(sC.exec("SELECT COUNT(*) FROM db_branches();").out.trim(), "3");
    assert.equal(sC.exec("SELECT COUNT(*) FROM db_snapshots();").out.trim(), "1");
    assert.equal(sC.exec("SELECT COUNT(*) FROM code_files AS OF BRANCH 'agent_a';").out.trim(), "3");
    assert.equal(sC.exec("SELECT COUNT(*) FROM code_files AS OF SNAPSHOT v1;").out.trim(), "2");
    assert.match(
      sC.exec("SELECT kind, rowid, new_row FROM branch_diff('main', 'agent_a') WHERE kind = 'insert';").out,
      /insert\|3\|\{"id":3,"path":"src\/auth\.rs","body":"verifyJWT_token"\}/,
    );
    assert.match(sC.exec("MERGE BRANCH agent_a;").out, /fast_forward\|1\|1\|1\|0\|0\|0/);
    assert.match(sC.exec("SELECT status, rowid FROM branch_merge_preview('agent_b');").out, /clean\|4/);
    assert.match(sC.exec("MERGE BRANCH agent_b;").out, /merged\|0\|1\|0\|0\|0\|0/);
    assert.equal(sC.exec("SELECT id FROM code_files WHERE fts_match('idx_code', 'jwt OR http2') ORDER BY id;").out.trim(), "3\n4");
    assert.equal(sC.exec("PRAGMA integrity_check;").out.trim(), "ok");
    sC.close();
  });

  // ---- Test 20: Remote R2 web CLI query limit & box-mode cell truncation ----
  check("remote R2 query limit enforcement & box-mode cell width truncation", () => {
    const sL = createSession(tmpDir);
    assert.equal(sL.open("/limit_test.db").rc, 0);
    assert.equal(
      sL.exec(`
        CREATE TABLE issues (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
        CREATE INDEX idx_issues_id ON issues(id DESC);
        WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM seq WHERE n < 120)
        INSERT INTO issues SELECT n, 'Issue #' || n, 'Line 1\nLine 2\t' || printf('%0100d', n) FROM seq;
      `).err,
      "",
    );

    // Default (local OPFS): max_rows = 0 (unlimited) -> all 120 rows returned
    const rUnlim = sL.exec("SELECT id FROM issues ORDER BY id;");
    assert.equal(rUnlim.err, "");
    assert.equal(rUnlim.out.trim().split("\n").length, 120);
    assert.equal(sL.lastTruncated(), false);

    // Remote R2 mode: set max_rows = 50, max_col_width = 32, and rewrite SQL with enforceRemoteR2Limit
    sL.setMaxRows(50);
    sL.setMaxColWidth(32);

    // 1. Unbounded SELECT -> rewritten to LIMIT 51, capped at 50 rows, lastTruncated = true
    const lim1 = enforceRemoteR2Limit("SELECT id, title FROM issues ORDER BY id DESC;", 50);
    assert.equal(lim1.added, true);
    assert.equal(lim1.clampedFrom, null);
    assert.equal(lim1.sql, "SELECT id, title FROM issues ORDER BY id DESC LIMIT 51;");
    const r1 = sL.exec(lim1.sql);
    assert.equal(r1.err, "");
    assert.equal(r1.out.trim().split("\n").length, 50);
    assert.equal(sL.lastTruncated(), true);

    // 2. Small result without LIMIT -> planner gets LIMIT 51, returns 3 rows, NOT truncated
    const lim2 = enforceRemoteR2Limit("SELECT id FROM issues WHERE id <= 3 ORDER BY id;", 50);
    assert.equal(lim2.added, true);
    const r2 = sL.exec(lim2.sql);
    assert.equal(r2.err, "");
    assert.equal(r2.out.trim().split("\n").length, 3);
    assert.equal(sL.lastTruncated(), false);

    // 3. Explicit LIMIT > 50 or LIMIT -1 -> clamped to 51, renders 50, lastTruncated = true
    const lim3 = enforceRemoteR2Limit("SELECT id FROM issues LIMIT 500;", 50);
    assert.equal(lim3.clampedFrom, 500);
    const r3 = sL.exec(lim3.sql);
    assert.equal(r3.out.trim().split("\n").length, 50);
    assert.equal(sL.lastTruncated(), true);

    const limNeg = enforceRemoteR2Limit("SELECT id FROM issues LIMIT -1;", 50);
    assert.equal(limNeg.clampedFrom, -1);
    const rNeg = sL.exec(limNeg.sql);
    assert.equal(rNeg.out.trim().split("\n").length, 50);
    assert.equal(sL.lastTruncated(), true);

    // 4. Explicit LIMIT <= 50 -> untouched
    const lim4 = enforceRemoteR2Limit("SELECT id FROM issues LIMIT 7;", 50);
    assert.equal(lim4.added, false);
    assert.equal(lim4.clampedFrom, null);
    assert.equal(sL.exec(lim4.sql).out.trim().split("\n").length, 7);
    assert.equal(sL.lastTruncated(), false);

    // 5. Box mode sanitizes newlines/tabs and truncates long body cleanly with aligned borders
    sL.exec(".mode box");
    const rBox = sL.exec("SELECT id, body FROM issues WHERE id = 1;");
    assert.equal(rBox.err, "");
    const boxLines = rBox.out.trim().split("\n");
    // Top border, header, separator, 1 data row, bottom border = exactly 5 lines (no broken newlines!)
    assert.equal(boxLines.length, 5, `expected 5 box lines, got:\n${rBox.out}`);
    const widths = boxLines.map((ln) => Array.from(ln).length);
    assert.equal(new Set(widths).size, 1, `misaligned box borders: ${widths.join(",")}`);
    assert(boxLines[3].includes("…"), `expected truncated ellipsis in box cell: ${boxLines[3]}`);

    // 6. SQL edge cases: EXPLAIN, DML, CTEs, comma LIMIT, multi-statement split
    assert.equal(enforceRemoteR2Limit("EXPLAIN QUERY PLAN SELECT * FROM issues;", 50).added, false);
    assert.equal(enforceRemoteR2Limit("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x;", 50).added, false);
    assert.equal(enforceRemoteR2Limit("SELECT * FROM issues LIMIT 5, 200;", 50).sql, "SELECT * FROM issues LIMIT 5, 51;");
    assert.equal(splitSqlStatements("SELECT 'a;b'; SELECT 2;").length, 2);
    assert.equal(isSqlBufferComplete("SELECT 1"), false);
    assert.equal(isSqlBufferComplete("SELECT 1;"), true);

    // Reset limits back to 0 (local mode) -> full 120 rows restored
    sL.setMaxRows(0);
    sL.setMaxColWidth(0);
    sL.exec(".mode list");
    assert.equal(sL.exec("SELECT id FROM issues;").out.trim().split("\n").length, 120);
    assert.equal(sL.lastTruncated(), false);
    sL.close();
  });

  console.log(`\nAll ${passed} wasm32 MVCC SQLite CLI & persistence tests passed!`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
