#!/usr/bin/env node
// End-to-end multi-worker regression test for `web/worker.js` cross-tab
// leader/follower BroadcastChannel RPC coordination over slow synchronous R2 I/O:
//   1. Slow R2 writes (>250 ms) from a follower tab execute strictly once
//      (UPDATE counters +1, INSERT INTO guestbook, BEGIN/UPDATE accounts/COMMIT).
//   2. Leader `reqId` deduplication prevents double execution when duplicate
//      BroadcastChannel `rpc` messages arrive either while in-flight or after
//      completion (returning the cached `rpcRes` on replay).
//   3. Follower does not spam redundant retries on slow (>600 ms) R2 writes once
//      connected/acknowledged, and leader failover promotes cleanly.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker, BroadcastChannel, isMainThread, workerData, parentPort } from "node:worker_threads";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const DEFAULT_WASM = path.join(REPO_ROOT, "build/wasm/sqlite_mvcc.wasm");
const WORKER_JS_URL = new URL(`file://${path.join(REPO_ROOT, "web/worker.js")}`).href;

if (isMainThread) {
  const wasmPath = path.resolve(process.argv[2] || DEFAULT_WASM);
  assert.ok(fs.existsSync(wasmPath), `WASM binary not found at ${wasmPath}`);

  const R2_RW_URI = "s3://mock-r2/rw?rw=1";
  const RPC_CHANNEL = "lang-maker-sqlite-mvcc-rpc-v6";

  // Shared lock flag so failover test can release LEADER_LOCK from the leader.
  // lockState[0]: 0 = unlocked, 1 = held by leader1, 2 = held by follower (promoted)
  const lockSab = new SharedArrayBuffer(16);
  const lockState = new Int32Array(lockSab);

  function spawnPeer(peerRole, latencyMs) {
    return new Worker(new URL(import.meta.url), {
      workerData: { peerRole, latencyMs, wasmPath, lockSab },
    });
  }

  let nextId = 1;
  function rpc(w, type, payload = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const onMsg = (msg) => {
        if (!msg || msg.id !== id) return;
        w.off("message", onMsg);
        w.off("error", onErr);
        if (msg.ok) resolve(msg);
        else reject(new Error(msg.error || "worker error"));
      };
      const onErr = (err) => {
        w.off("message", onMsg);
        reject(err);
      };
      w.on("message", onMsg);
      w.on("error", onErr);
      w.postMessage({ id, type, ...payload });
    });
  }

  function control(w, cmd, payload = {}) {
    const ctrlId = `ctrl-${nextId++}`;
    return new Promise((resolve) => {
      const onMsg = (msg) => {
        if (!msg || msg.__ctrlAck !== ctrlId) return;
        w.off("message", onMsg);
        resolve(msg.value);
      };
      w.on("message", onMsg);
      w.postMessage({ __ctrl: cmd, __ctrlId: ctrlId, ...payload });
    });
  }

  function waitForEvent(w, eventName, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        w.off("message", onMsg);
        reject(new Error(`Timed out waiting for worker event '${eventName}'`));
      }, timeoutMs);
      const onMsg = (msg) => {
        if (msg && msg.type === "event" && msg.event === eventName) {
          clearTimeout(timer);
          w.off("message", onMsg);
          resolve(msg);
        }
      };
      w.on("message", onMsg);
    });
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const outText = (res) => (res.chunks || []).map((c) => c.text).join("").trim();

  let leader = null;
  let follower = null;
  let spyBc = null;

  try {
    console.log(`Testing web/worker.js cross-tab RPC against ${wasmPath}`);

    // Spy on BroadcastChannel to count `rpc` transmissions.
    const seenRpcIds = new Map(); // reqId -> count
    spyBc = new BroadcastChannel(RPC_CHANNEL);
    spyBc.onmessage = (ev) => {
      const m = ev.data;
      if (m && m.kind === "rpc" && m.reqId) {
        seenRpcIds.set(m.reqId, (seenRpcIds.get(m.reqId) || 0) + 1);
      }
    };

    // Boot leader (local OPFS/IDB) and follower (r2 live rw cas) with 180 ms/XHR latency
    // so a single write (GET meta/head + PUT meta/head = ~360 ms) exceeds the old 250 ms timer.
    leader = spawnPeer("leader", 180);
    follower = spawnPeer("follower", 180);

    await rpc(leader, "init", { wasmUrl: "mock://wasm", dbPath: "/demo.db", mode: "list" });
    await rpc(follower, "init", { wasmUrl: "mock://wasm", dbPath: R2_RW_URI, mode: "list" });

    // Enable simulated R2 latency after initial setup.
    await control(leader, "setLatency", { ms: 180 });

    // 1. UPDATE counters via evalLine and exec must increment by strictly +1 each time
    {
      const put0 = await control(leader, "getHeadPutCount");
      const upd =
        "UPDATE counters SET value = value + 1, updated_by = 'tab-3qz4', updated_at = datetime('now') WHERE name = 'global_clicks';";

      const r1 = await rpc(follower, "evalLine", { line: upd });
      assert.equal(r1.evalStatus, 0);
      assert.equal(r1.r2Query.casPuts, 1);
      // Wait well past any potential queued duplicate execution.
      await sleep(500);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 1, "evalLine UPDATE must issue exactly 1 head PUT");
      const s1 = await rpc(follower, "exec", { input: "SELECT value, updated_by FROM counters WHERE name = 'global_clicks';" });
      assert.equal(outText(s1), "1|tab-3qz4");

      const r2 = await rpc(follower, "exec", { input: upd });
      assert.equal(r2.rc, 0);
      assert.equal(r2.r2Query.casPuts, 1);
      await sleep(500);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 2, "exec UPDATE must issue exactly 1 head PUT");
      const s2 = await rpc(follower, "exec", { input: "SELECT value FROM counters WHERE name = 'global_clicks';" });
      assert.equal(outText(s2), "2");
      console.log("  [PASS] 1. Follower slow R2 UPDATE counters increments by strictly +1 (evalLine & exec)");
    }

    // 2. INSERT INTO guestbook must insert strictly 1 row (no double insert)
    {
      const put0 = await control(leader, "getHeadPutCount");
      const ins = "INSERT INTO guestbook (author, message) VALUES ('tasss', 'Hello from ssssssssss!');";
      const r = await rpc(follower, "evalLine", { line: ins });
      assert.equal(r.evalStatus, 0);
      assert.equal(r.r2Query.casPuts, 1);
      await sleep(500);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 1, "INSERT must issue exactly 1 head PUT");
      const rows = await rpc(follower, "exec", { input: "SELECT id, author, message FROM guestbook ORDER BY id;" });
      assert.equal(outText(rows), "1|tasss|Hello from ssssssssss!");
      console.log("  [PASS] 2. Follower slow R2 INSERT INTO guestbook inserts strictly 1 row");
    }

    // 3. Multi-statement BEGIN; UPDATE accounts ...; COMMIT; executes strictly once even at >600 ms
    {
      await control(leader, "setLatency", { ms: 320 }); // GET + PUT = 640 ms (>2.5x old 250 ms timer!)
      seenRpcIds.clear();
      const put0 = await control(leader, "getHeadPutCount");
      const xfer =
        "BEGIN; UPDATE accounts SET balance = balance - 10 WHERE name = 'Alice'; UPDATE accounts SET balance = balance + 10 WHERE name = 'Bob'; COMMIT;";
      const r = await rpc(follower, "evalLine", { line: xfer });
      assert.equal(r.evalStatus, 0);
      await sleep(800);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 1, "transfer must issue exactly 1 head PUT");
      for (const [rid, cnt] of seenRpcIds.entries()) {
        assert.equal(cnt, 1, `expected single BroadcastChannel rpc for ${rid}, saw ${cnt}`);
      }
      const acct = await rpc(follower, "exec", { input: "SELECT name, balance FROM accounts ORDER BY id;" });
      assert.equal(outText(acct), "Alice|90\nBob|110");
      await control(leader, "setLatency", { ms: 180 });
      console.log("  [PASS] 3. Follower >600 ms R2 transfer sends 1 RPC and applies delta strictly once");
    }

    // 4. Direct leader reqId deduplication: duplicate BroadcastChannel RPCs while pending AND after done
    {
      const put0 = await control(leader, "getHeadPutCount");
      const dupReqId = "synthetic-peer:dup-1";
      const dupPayload = {
        line: "UPDATE counters SET value = value + 1, updated_by = 'dup-test', updated_at = datetime('now') WHERE name = 'global_clicks';",
        dbPath: R2_RW_URI,
        mode: "list",
      };

      const responses = [];
      const acks = [];
      const probeBc = new BroadcastChannel(RPC_CHANNEL);
      probeBc.onmessage = (ev) => {
        const m = ev.data;
        if (!m || m.to !== "synthetic-peer" || m.reqId !== dupReqId) return;
        if (m.kind === "rpcAck") acks.push(m);
        if (m.kind === "rpcRes") responses.push(m);
      };

      // Send 3 identical RPCs with the same reqId back-to-back before the first finishes.
      for (let i = 0; i < 3; i++) {
        probeBc.postMessage({
          kind: "rpc",
          reqId: dupReqId,
          from: "synthetic-peer",
          type: "evalLine",
          payload: dupPayload,
        });
      }

      // Wait for first completion and ensure all queued duplicates were processed.
      const deadline = Date.now() + 5000;
      while (responses.length < 1 && Date.now() < deadline) await sleep(20);
      await sleep(500);

      assert.ok(acks.length >= 1, "leader must emit rpcAck");
      assert.equal(responses[0].ok, true);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 1, "in-flight duplicate reqIds must execute only once");

      // Now replay the SAME reqId again AFTER completion -> must return cached rpcRes without re-executing.
      const prevResCount = responses.length;
      probeBc.postMessage({
        kind: "rpc",
        reqId: dupReqId,
        from: "synthetic-peer",
        type: "evalLine",
        payload: dupPayload,
      });
      const deadline2 = Date.now() + 2000;
      while (responses.length <= prevResCount && Date.now() < deadline2) await sleep(10);
      await sleep(300);

      assert.ok(responses.length > prevResCount, "completed duplicate reqId must return cached rpcRes");
      assert.equal(responses[responses.length - 1].ok, true);
      assert.equal(await control(leader, "getHeadPutCount"), put0 + 1, "completed duplicate reqId must not re-execute");

      const val = await rpc(follower, "exec", { input: "SELECT value, updated_by FROM counters WHERE name = 'global_clicks';" });
      assert.equal(outText(val), "3|dup-test");

      probeBc.postMessage({ kind: "closeSession", from: "synthetic-peer" });
      await sleep(50);
      probeBc.close();
      console.log("  [PASS] 4. Leader reqId cache deduplicates both in-flight and completed duplicate RPCs");
    }

    // 5. Leader failover: when leader dies and releases LEADER_LOCK, follower promotes cleanly
    {
      const promotedP = waitForEvent(follower, "promoted", 5000);
      await leader.terminate();
      leader = null;
      // Release lock and wake follower's lock waiter.
      Atomics.store(lockState, 0, 0);
      Atomics.notify(lockState, 0, 1);

      const promo = await promotedP;
      assert.equal(promo.status.role, "leader");
      const post = await rpc(follower, "exec", { input: "SELECT 40 + 2;" });
      assert.equal(outText(post), "42");
      console.log("  [PASS] 5. Follower promotes to leader cleanly on failover");
    }

    console.log("\nAll 5 web/worker.js cross-tab RPC & slow-R2 regression tests passed!");
  } finally {
    if (spyBc) spyBc.close();
    if (leader) await leader.terminate();
    if (follower) await follower.terminate();
  }
  process.exit(0);
} else {
  // ==========================================================================
  // Worker thread host: runs unmodified `web/worker.js` with minimal browser shims
  // ==========================================================================
  const { peerRole, latencyMs, wasmPath, lockSab } = workerData;
  const lockState = new Int32Array(lockSab);
  const wasmBuf = fs.readFileSync(wasmPath);

  const bucket = new Map();
  let etagSeq = 1;
  let headPutCount = 0;
  let currentLatencyMs = 0;
  const sleepArr = new Int32Array(new SharedArrayBuffer(4));

  function syncSleep(ms) {
    if (ms > 0) Atomics.wait(sleepArr, 0, 0, ms);
  }

  globalThis.self = globalThis;
  globalThis.postMessage = (msg) => parentPort.postMessage(msg);
  globalThis.BroadcastChannel = BroadcastChannel;
  globalThis.fetch = async () => ({
    ok: true,
    status: 200,
    async arrayBuffer() {
      return wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength);
    },
  });

  // Minimal Web Locks API mock supporting leader acquisition + failover handoff.
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      locks: {
        request(_name, cb) {
          if (peerRole === "leader") {
            Atomics.store(lockState, 0, 1);
            return cb();
          }
          // Follower waits asynchronously until leader releases lockState[0] -> 0.
          return new Promise(() => {
            const poll = setInterval(() => {
              if (Atomics.compareExchange(lockState, 0, 0, 2) === 0) {
                clearInterval(poll);
                cb();
              }
            }, 25);
          });
        },
        async query() {
          const held = Atomics.load(lockState, 0) !== 0;
          return { held: held ? [{ name: "lang-maker-sqlite-mvcc-leader-v6" }] : [] };
        },
      },
    },
  });

  // Minimal IndexedDB mock so IdbVfs boots cleanly.
  globalThis.indexedDB = {
    open() {
      const req = {};
      queueMicrotask(() => {
        req.result = {
          objectStoreNames: { contains: () => true },
          transaction() {
            const tx = {};
            const store = {
              openCursor() {
                const creq = {};
                queueMicrotask(() => {
                  creq.result = null;
                  creq.onsuccess?.();
                  tx.oncomplete?.();
                });
                return creq;
              },
              put() { queueMicrotask(() => tx.oncomplete?.()); },
              delete() { queueMicrotask(() => tx.oncomplete?.()); },
            };
            return Object.assign(tx, { objectStore: () => store });
          },
        };
        req.onsuccess?.();
      });
      return req;
    },
  };

  // Synchronous XMLHttpRequest mock backed by in-memory R2 bucket + configurable latency.
  globalThis.XMLHttpRequest = class MockXHR {
    constructor() {
      this.headers = {};
      this.status = 0;
      this.response = null;
      this._etag = "";
    }
    open(method, url, _asyncFlag) {
      this.method = method;
      this.url = url;
    }
    setRequestHeader(k, v) {
      this.headers[k] = v;
    }
    getResponseHeader(k) {
      return k.toLowerCase() === "etag" ? this._etag : "";
    }
    send(body) {
      syncSleep(currentLatencyMs);
      const u = new URL(this.url);
      const key = u.pathname.replace(/^\/+/, "");
      if (this.method === "GET") {
        const obj = bucket.get(key);
        if (!obj) { this.status = 404; return; }
        const inm = this.headers["If-None-Match"];
        if (inm && inm === obj.etag) {
          this.status = 304;
          this._etag = obj.etag;
          return;
        }
        const range = this.headers["Range"];
        let slice = obj.data;
        if (range) {
          const m = range.match(/bytes=(\d+)-(\d+)/);
          const s = Number(m[1]);
          const e = Math.min(Number(m[2]), obj.data.length - 1);
          slice = obj.data.subarray(s, e + 1);
          this.status = 206;
        } else {
          this.status = 200;
        }
        this.response = slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
        this._etag = obj.etag;
      } else if (this.method === "PUT") {
        const bytes = new Uint8Array(body);
        if (key.endsWith("meta/head")) {
          const cur = bucket.get(key);
          const ifm = this.headers["If-Match"];
          const ifnm = this.headers["If-None-Match"];
          if (ifm && (!cur || cur.etag !== ifm)) { this.status = 412; return; }
          if (ifnm === "*" && cur) { this.status = 412; return; }
          headPutCount++;
        }
        const etag = `"e${etagSeq++}"`;
        bucket.set(key, { data: new Uint8Array(bytes), etag });
        this._etag = etag;
        this.status = 200;
      } else if (this.method === "DELETE") {
        bucket.delete(key);
        this.status = 204;
      }
    }
  };

  // Seed the R2 bucket (`counters`, `accounts`, `guestbook`) matching the live demo schema.
  {
    const mod = new WebAssembly.Module(wasmBuf);
    const te = new TextEncoder();
    let mem;
    const hex16 = (v) => BigInt(v).toString(16).padStart(16, "0");
    const inst = new WebAssembly.Instance(mod, {
      env: {
        host_write() {},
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
        host_obj_open() { return 1; },
        host_obj_close() {},
        host_obj_set_head_rel_key() { return 0; },
        host_obj_get_head(_h, _ip, _in, dp, dc, ep, ec, oep) {
          const obj = bucket.get("rw/meta/head");
          if (!obj) return -3;
          const n = Math.min(obj.data.length, dc);
          new Uint8Array(mem.buffer, dp, dc).set(obj.data.subarray(0, n));
          const eb = te.encode(obj.etag);
          new Uint8Array(mem.buffer, ep, ec).set(eb);
          new DataView(mem.buffer).setUint32(oep, eb.length, true);
          return n;
        },
        host_obj_read_page(_h, sid, pidx, bp, cap) {
          const obj = bucket.get(`rw/seg/${hex16(sid)}.cow`);
          if (!obj) return -3;
          const off = Number(pidx) * 4096;
          const av = Math.min(cap, 4096, Math.max(0, obj.data.length - off));
          if (av > 0) new Uint8Array(mem.buffer, bp, cap).set(obj.data.subarray(off, off + av));
          return av;
        },
        host_obj_put_seg(_h, sid, dp, len) {
          bucket.set(`rw/seg/${hex16(sid)}.cow`, {
            data: new Uint8Array(new Uint8Array(mem.buffer, dp, len)),
            etag: `"e${etagSeq++}"`,
          });
          return 0;
        },
        host_obj_cas_head(_h, _ep, _en, dp, len, oep, ec) {
          const ne = `"e${etagSeq++}"`;
          bucket.set("rw/meta/head", {
            data: new Uint8Array(new Uint8Array(mem.buffer, dp, len)),
            etag: ne,
          });
          const eb = te.encode(ne);
          new Uint8Array(mem.buffer, oep, ec).set(eb);
          return eb.length;
        },
        host_obj_delete_seg() { return 0; },
        host_obj_get_meta() { return -3; },
        host_obj_cas_meta() { return -1; },
        host_obj_delete_meta() { return 0; },
      },
    });
    const exp = inst.exports;
    mem = exp.memory;
    const run = (fn, s) => {
      const b = te.encode(s);
      const p = exp.wasm_alloc(b.length + 1);
      const v = new Uint8Array(mem.buffer, p, b.length + 1);
      v.set(b);
      v[b.length] = 0;
      try { return fn(p); } finally { exp.wasm_free(p); }
    };
    run((p) => exp.wasm_cli_open(p), "s3://mock-r2/rw?rw=1");
    run(
      (p) => exp.wasm_cli_exec(p),
      [
        "CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_by TEXT, updated_at TEXT);",
        "INSERT INTO counters VALUES ('global_clicks', 0, 'seed', datetime('now'));",
        "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT UNIQUE, balance INTEGER NOT NULL);",
        "INSERT INTO accounts VALUES (1, 'Alice', 100), (2, 'Bob', 100);",
        "CREATE TABLE guestbook (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT DEFAULT (datetime('now')));",
      ].join("\n")
    );
    exp.wasm_cli_close();
    headPutCount = 0;
  }

  await import(WORKER_JS_URL);

  parentPort.on("message", (data) => {
    if (data && data.__ctrl) {
      if (data.__ctrl === "setLatency") {
        currentLatencyMs = Number(data.ms) || 0;
        parentPort.postMessage({ __ctrlAck: data.__ctrlId, value: currentLatencyMs });
        return;
      }
      if (data.__ctrl === "getHeadPutCount") {
        parentPort.postMessage({ __ctrlAck: data.__ctrlId, value: headPutCount });
        return;
      }
    }
    self.onmessage({ data });
  });
}
