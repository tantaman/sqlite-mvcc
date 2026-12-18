// Start the private fixture, race two independently keyed learners, then restart one.
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import {
  mkdtempSync,
  openSync,
  closeSync,
  readFileSync,
  readdirSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
const dir = mkdtempSync(tmpdir() + "/join-"),
  socket = dir + "/store.sock",
  bin = process.env.BIN || "../build";
const ip = process.env.TEST_IP;
const processes = new Map();
function spawnOne(name, cmd, args) {
  if (ip && cmd === 'raft-node') {
    const port = 31000 + ({a: 7, b: 8, c: 9}[name] ?? Number(name));
    args.push('--ip', `${ip}:${port}`);
  }
  const fd = openSync(dir + "/" + name + ".log", "a");
  const p = spawn(bin + "/" + cmd, args, { stdio: ["ignore", fd, fd] });
  closeSync(fd);
  processes.set(name, p);
  return p;
}
async function stop(name, signal = "SIGTERM") {
  const p = processes.get(name);
  if (p?.exitCode === null && p.signalCode === null) {
    const done = once(p, "exit");
    p.kill(signal);
    await done;
  }
}
async function eventually(f) {
  for (let n = 0; n < 250; n++) {
    const result = await f();
    if (result) return result;
    await delay(60);
  }
  throw Error("timeout: " + f);
}
async function req(i, path, body) {
  try {
    const r = await fetch(`http://127.0.0.1:${22000 + i}/${path}`, {
      method: "POST",
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(1500),
    });
    if (r.ok) return await r.text();
  } catch {}
  return null;
}
async function leader() {
  return eventually(async () => {
    for (const n of [1, 2, 3])
      if ((await req(n, "status"))?.startsWith("Leader")) return n;
  });
}
const join = (name) =>
  spawnOne(name, "raft-node", ["join", dir + "/" + name, socket]);
try {
  spawnOne("bucket", "raft-bucket", [socket]);
  await eventually(async () => {
    try {
      return (await import("node:fs")).existsSync(socket);
    } catch {
      return false;
    }
  });
  for (const i of [1, 2, 3])
    spawnOne(i, "raft-node", ["found", dir + "/" + i, socket, String(i)]);
  let l = await leader();
  console.log("leader", l);
  assert.equal(
    await req(l, "op", { ID: "before", Ops: [{ F: "write", V: 42 }] }),
    "ok",
  );
  join("a");
  join("b");
  await eventually(
    async () => (await req(4, "status")) && (await req(5, "status")),
  );
  const id = (name) =>
    Number(readFileSync(dir + "/" + name + "/member", "utf8"));
  assert.deepEqual([id("a"), id("b")].sort(), [4, 5]);
  async function synced() {
    return eventually(async () => {
      const status = await Promise.all(
        [1, 2, 3, 4, 5].map((i) => req(i, "status")),
      );
      const indexes = status.map((v) => Number(v?.split(" ")[1]));
      if (indexes[0] >= 5 && new Set(indexes).size === 1) return status;
    });
  }
  console.log("concurrent join", await synced());
  const old = id("a");
  await stop("a");
  assert.equal(
    await req(l, "op", { ID: "during", Ops: [{ F: "write", V: 77 }] }),
    "ok",
  );
  join("a");
  console.log("restart", await synced());
  assert.equal(id("a"), old);
  assert.equal(await req(l, "op", { ID: "after", Ops: [{ F: "read" }] }), "77");
  const seed = readFileSync(`${dir}/${l}.log`, 'utf8').match(/Join ID: (\S+)/)[1];
  const pair = () => spawnOne('c','raft-node',['join',dir+'/c', seed]);
  pair();
  const peer=await eventually(async()=>readFileSync(dir+'/c.log','utf8').match(/Learner (?:iroh ID|IP identity): (\w+)/)?.[1]);
  await delay(1100);
  assert.equal(await req(6,'status'),null);
  execFileSync(bin+'/raft-node',['approve',dir+'/'+l,peer]);
  const caught=()=>eventually(async()=>{const v=await req(6,'status');return v&&v.split(' ')[1]===(await req(l,'status')).split(' ')[1]&&Number(v.split(' ')[1])>=8});
  await caught();assert.equal(id('c'),6);await stop('c');pair();await caught();
  console.log('printed ID: approval required, paired and restarted without a bucket socket');
  const promotion = await fetch(`http://127.0.0.1:${22000+l}/membership?id=6&action=promote`,{method:"POST"});
  assert.equal(promotion.status,403);
  const firstLeader = l;
  const append = { ID: "durable", Ops: [{ F: "append", V: 7 }, { F: "list" }] };
  assert.equal(await req(l, "op", append), "ok;[7]");
  await stop(l, "SIGKILL");
  l = await leader();
  assert.notEqual(l, firstLeader);
  assert.equal(await req(l, "op", { ID: "fresh", Ops: [{ F: "list" }] }), "[7]");
  assert.equal(await req(l, "op", append), "ok;[7]");
  const restart = (i) => spawnOne(i, "raft-node", ["found", dir + "/" + i, socket, String(i)]);
  restart(firstLeader);
  const voters = [1, 2, 3];
  const compact = process.env.RAFT_TEST_COMPACT === "1";
  if (compact) {
    for (let n = 0; n < 6; n++)
      assert.equal(await req(l, "op", { ID: `flush-${n}`, Ops: [{ F: "list" }] }), "[7]");
    await eventually(() => voters.every(i => readdirSync(`${dir}/${i}/snapshots`).some(name => {
      if (name.endsWith(".tmp")) return false;
      const data = readFileSync(`${dir}/${i}/snapshots/${name}/state.bin`, "utf8");
      return data.includes('"durable"');
    })));
  }
  assert.equal(await req(l, "op", { ID: "tail", Ops: [{ F: "append", V: 8 }] }), "ok");
  await Promise.all(voters.map(i => stop(i, "SIGKILL")));
  voters.forEach(restart);
  l = await leader();
  assert.equal(await req(l, "op", append), "ok;[7]");
  assert.equal(await req(l, "op", { ID: "durable", Ops: [{ F: "append", V: 9 }] }), "collision");
  assert.equal(await req(l, "op", { ID: "replayed", Ops: [{ F: "list" }, { F: "read" }] }), "[7,8];77");
  console.log("ACK, retry and collision survived leader kill and all-voter restart", { compact });
  await stop("bucket");
  assert.equal(await req(l,"op",{ID:"without-store",Ops:[{F:"write",V:88}]}),"ok");
  await caught();
  const log = readFileSync(dir + "/" + firstLeader + ".log", "utf8");
  assert(!log.includes('mailbox dial'));
  if (ip) {
    assert(seed.startsWith(`ip:${ip}:`));
    assert(!log.includes('iroh connected'));
  } else {
    for (const i of [4, 5, 6]) assert(log.includes(`iroh connected ${firstLeader} -> ${i}`));
  }
  console.log('verified stable identity and post-join read over', ip ?? 'iroh');
} catch (err) {
  for (const key of processes.keys())
    console.error(
      key,
      readFileSync(dir + "/" + key + ".log", "utf8")
        .split("\n")
        .slice(-9)
        .join("\n"),
    );
  throw err;
} finally {
  await Promise.all([...processes.keys()].map(stop));
  rmSync(dir, { recursive: true, force: true });
}
