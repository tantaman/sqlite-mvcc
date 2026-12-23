// Runs `bedrockc.wasm` (the Bedrock compiler built for wasm32-wasip1) over an
// in-memory filesystem. Used by ./bedrock-worker.js in the browser and by
// tests/wasm/bedrock-site-test.mjs in Node. Zero dependencies.
//
// Only the WASI preview1 calls that bedrockc imports are provided.

const te = new TextEncoder();
const td = new TextDecoder("utf-8");

const OK = 0;
const EBADF = 8;
const EEXIST = 20;
const EINVAL = 28;
const EISDIR = 31;
const ENOENT = 44;
const ENOTDIR = 54;
const ENOTEMPTY = 55;

const TYPE_CHAR_DEVICE = 2;
const TYPE_DIR = 3;
const TYPE_FILE = 4;

const O_CREAT = 1;
const O_DIRECTORY = 2;
const O_EXCL = 4;
const O_TRUNC = 8;

const ROOT_FD = 3;
const MAX_OUTPUT_BYTES = 8 * 1024 * 1024;

// The in-memory filesystem is thrown away after each run, so caches are no use.
const ENV = ["BEDROCK_PROOF_CACHE_DIR=off", "BEDROCK_BUILD_CACHE_DIR=off"];

class ProcExit {
  constructor(code) {
    this.code = code;
  }
}

function resolvePath(base, rel) {
  const parts = rel.startsWith("/") ? [] : base.split("/").filter(Boolean);
  for (const part of rel.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  return `/${parts.join("/")}`;
}

function parentDirs(path) {
  const parts = path.split("/").filter(Boolean);
  const dirs = ["/"];
  for (let i = 1; i < parts.length; i++) dirs.push(`/${parts.slice(0, i).join("/")}`);
  return dirs;
}

/**
 * Run one `bedrockc` command to completion.
 *
 * @param {WebAssembly.Module} module compiled bedrockc.wasm
 * @param {string[]} args arguments after the program name
 * @param {Record<string, string | Uint8Array>} files absolute path -> contents
 * @returns {{ code: number, stdout: string, stderr: string, files: Map<string, Uint8Array> }}
 *   `files` holds only what the command created or changed. A trap or stack
 *   overflow inside the compiler is thrown, not returned.
 */
export function runBedrockc(module, args, files) {
  const inodes = new Map();
  const dirs = new Set(["/"]);
  const written = new Set();
  for (const [path, data] of Object.entries(files)) {
    const bytes = typeof data === "string" ? te.encode(data) : data;
    inodes.set(path, { bytes, len: bytes.length });
    for (const d of parentDirs(path)) dirs.add(d);
  }

  const out = { 1: [], 2: [] };
  const outBytes = { 1: 0, 2: 0 };
  const fds = new Map([
    [0, { kind: "stdin" }],
    [1, { kind: "out" }],
    [2, { kind: "out" }],
    [ROOT_FD, { kind: "dir", path: "/" }],
  ]);
  let nextFd = ROOT_FD + 1;

  const cStrings = (list) => list.map((a) => te.encode(`${a}\0`));
  const argv = cStrings(["bedrockc", ...args]);
  const environ = cStrings(ENV);
  let memory;
  // Growing the memory detaches old views, so make them fresh for each call.
  const view = () => new DataView(memory.buffer);
  const u8 = () => new Uint8Array(memory.buffer);
  const readStr = (ptr, len) => td.decode(u8().slice(ptr, ptr + len));

  const listDir = (dir) => {
    const prefix = dir === "/" ? "/" : `${dir}/`;
    const names = new Map();
    const add = (path, type) => {
      if (path === dir || !path.startsWith(prefix)) return;
      const name = path.slice(prefix.length);
      if (name && !name.includes("/")) names.set(name, type);
    };
    for (const d of dirs) add(d, TYPE_DIR);
    for (const p of inodes.keys()) add(p, TYPE_FILE);
    return [...names].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  };

  const writeFilestat = (ptr, type, size) => {
    u8().fill(0, ptr, ptr + 64);
    const v = view();
    v.setUint8(ptr + 16, type);
    v.setBigUint64(ptr + 24, 1n, true);
    v.setBigUint64(ptr + 32, BigInt(size), true);
  };

  const appendFile = (fd, chunk) => {
    const node = inodes.get(fd.path);
    const end = fd.pos + chunk.length;
    if (end > node.bytes.length) {
      const grown = new Uint8Array(Math.max(end, node.bytes.length * 2, 4096));
      grown.set(node.bytes.subarray(0, node.len));
      node.bytes = grown;
    }
    node.bytes.set(chunk, fd.pos);
    fd.pos = end;
    node.len = Math.max(node.len, end);
    written.add(fd.path);
  };

  const writeSizes = (list, countPtr, sizePtr) => {
    view().setUint32(countPtr, list.length, true);
    view().setUint32(sizePtr, list.reduce((n, s) => n + s.length, 0), true);
    return OK;
  };
  const writeStrings = (list, ptrs, buf) => {
    for (const s of list) {
      view().setUint32(ptrs, buf, true);
      u8().set(s, buf);
      ptrs += 4;
      buf += s.length;
    }
    return OK;
  };

  const wasi = {
    args_sizes_get: (countPtr, sizePtr) => writeSizes(argv, countPtr, sizePtr),
    args_get: (ptrs, buf) => writeStrings(argv, ptrs, buf),
    environ_sizes_get: (countPtr, sizePtr) => writeSizes(environ, countPtr, sizePtr),
    environ_get: (ptrs, buf) => writeStrings(environ, ptrs, buf),
    random_get(ptr, len) {
      for (let i = 0; i < len; i += 65536) {
        crypto.getRandomValues(u8().subarray(ptr + i, ptr + Math.min(len, i + 65536)));
      }
      return OK;
    },
    clock_time_get(id, _precision, ptr) {
      const ms = id === 0 ? Date.now() : performance.now();
      view().setBigUint64(ptr, BigInt(Math.round(ms * 1e6)), true);
      return OK;
    },
    fd_close: (fd) => (fds.delete(fd) ? OK : EBADF),
    fd_fdstat_get(fd, ptr) {
      const f = fds.get(fd);
      if (!f) return EBADF;
      u8().fill(0, ptr, ptr + 24);
      const v = view();
      v.setUint8(ptr, f.kind === "dir" ? TYPE_DIR : f.kind === "file" ? TYPE_FILE : TYPE_CHAR_DEVICE);
      v.setBigUint64(ptr + 8, 0xffffffffffffffffn, true);
      v.setBigUint64(ptr + 16, 0xffffffffffffffffn, true);
      return OK;
    },
    fd_filestat_get(fd, ptr) {
      const f = fds.get(fd);
      if (!f) return EBADF;
      if (f.kind === "file") writeFilestat(ptr, TYPE_FILE, inodes.get(f.path).len);
      else writeFilestat(ptr, f.kind === "dir" ? TYPE_DIR : TYPE_CHAR_DEVICE, 0);
      return OK;
    },
    fd_prestat_get(fd, ptr) {
      if (fd !== ROOT_FD) return EBADF;
      view().setUint32(ptr, 0, true);
      view().setUint32(ptr + 4, 1, true);
      return OK;
    },
    fd_prestat_dir_name(fd, ptr, len) {
      if (fd !== ROOT_FD) return EBADF;
      if (len < 1) return EINVAL;
      u8()[ptr] = 0x2f; // "/"
      return OK;
    },
    fd_read(fd, iovs, iovsLen, nreadPtr) {
      const f = fds.get(fd);
      if (!f || f.kind === "out") return EBADF;
      if (f.kind === "dir") return EISDIR;
      let total = 0;
      if (f.kind === "file") {
        const node = inodes.get(f.path);
        for (let i = 0; i < iovsLen; i++) {
          const ptr = view().getUint32(iovs + i * 8, true);
          const len = view().getUint32(iovs + i * 8 + 4, true);
          const chunk = node.bytes.subarray(f.pos, Math.min(node.len, f.pos + len));
          u8().set(chunk, ptr);
          f.pos += chunk.length;
          total += chunk.length;
          if (chunk.length < len) break;
        }
      }
      view().setUint32(nreadPtr, total, true);
      return OK;
    },
    fd_write(fd, iovs, iovsLen, nwrittenPtr) {
      const f = fds.get(fd);
      if (!f || f.kind === "stdin") return EBADF;
      if (f.kind === "dir") return EISDIR;
      let total = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view().getUint32(iovs + i * 8, true);
        const len = view().getUint32(iovs + i * 8 + 4, true);
        const chunk = u8().slice(ptr, ptr + len);
        total += len;
        if (f.kind === "file") {
          appendFile(f, chunk);
        } else if (outBytes[fd] < MAX_OUTPUT_BYTES) {
          out[fd].push(chunk);
          outBytes[fd] += len;
        }
      }
      view().setUint32(nwrittenPtr, total, true);
      return OK;
    },
    fd_readdir(fd, buf, bufLen, cookie, usedPtr) {
      const f = fds.get(fd);
      if (!f) return EBADF;
      if (f.kind !== "dir") return ENOTDIR;
      const entries = listDir(f.path);
      let used = 0;
      for (let i = Number(cookie); i < entries.length && used < bufLen; i++) {
        const [name, type] = entries[i];
        const nameBytes = te.encode(name);
        const record = new Uint8Array(24 + nameBytes.length);
        const rv = new DataView(record.buffer);
        rv.setBigUint64(0, BigInt(i + 1), true);
        rv.setUint32(16, nameBytes.length, true);
        rv.setUint8(20, type);
        record.set(nameBytes, 24);
        // A record cut off by the end of the buffer tells the caller to ask again.
        const fit = record.subarray(0, bufLen - used);
        u8().set(fit, buf + used);
        used += fit.length;
      }
      view().setUint32(usedPtr, used, true);
      return OK;
    },
    path_create_directory(fd, ptr, len) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      if (dirs.has(path) || inodes.has(path)) return EEXIST;
      const up = parentDirs(path).at(-1);
      if (!dirs.has(up)) return ENOENT;
      dirs.add(path);
      return OK;
    },
    path_filestat_get(fd, _flags, ptr, len, statPtr) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      if (dirs.has(path)) writeFilestat(statPtr, TYPE_DIR, 0);
      else if (inodes.has(path)) writeFilestat(statPtr, TYPE_FILE, inodes.get(path).len);
      else return ENOENT;
      return OK;
    },
    path_open(fd, _dirflags, ptr, len, oflags, _rights, _inheriting, _fdflags, fdPtr) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      if (dirs.has(path)) {
        fds.set(nextFd, { kind: "dir", path });
      } else {
        if (oflags & O_DIRECTORY) return inodes.has(path) ? ENOTDIR : ENOENT;
        if (!inodes.has(path)) {
          if (!(oflags & O_CREAT)) return ENOENT;
          if (!dirs.has(parentDirs(path).at(-1))) return ENOENT;
          inodes.set(path, { bytes: new Uint8Array(0), len: 0 });
          written.add(path);
        } else if (oflags & O_EXCL) {
          return EEXIST;
        } else if (oflags & O_TRUNC) {
          inodes.set(path, { bytes: new Uint8Array(0), len: 0 });
          written.add(path);
        }
        fds.set(nextFd, { kind: "file", path, pos: 0 });
      }
      view().setUint32(fdPtr, nextFd++, true);
      return OK;
    },
    // There are no symbolic links, so EINVAL ("not a link") is the right answer.
    path_readlink(fd, ptr, len) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      return dirs.has(path) || inodes.has(path) ? EINVAL : ENOENT;
    },
    path_remove_directory(fd, ptr, len) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      if (inodes.has(path)) return ENOTDIR;
      if (!dirs.has(path)) return ENOENT;
      if (path === "/" || listDir(path).length > 0) return ENOTEMPTY;
      dirs.delete(path);
      return OK;
    },
    path_unlink_file(fd, ptr, len) {
      const f = fds.get(fd);
      if (!f || f.kind !== "dir") return EBADF;
      const path = resolvePath(f.path, readStr(ptr, len));
      if (dirs.has(path)) return EISDIR;
      if (!inodes.has(path)) return ENOENT;
      inodes.delete(path);
      written.delete(path);
      return OK;
    },
    proc_exit(code) {
      throw new ProcExit(code);
    },
  };

  const instance = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi });
  memory = instance.exports.memory;
  let code = 0;
  try {
    instance.exports._start();
  } catch (e) {
    if (!(e instanceof ProcExit)) {
      // A Rust panic prints its message and then traps. Keep the message.
      const text = decodeChunks(out[2]).trim();
      if (text) e.message = `${text}\n${e.message}`;
      throw e;
    }
    code = e.code;
  }

  const created = new Map();
  for (const path of written) {
    const node = inodes.get(path);
    created.set(path, node.bytes.slice(0, node.len));
  }
  return { code, stdout: decodeChunks(out[1]), stderr: decodeChunks(out[2]), files: created };
}

function decodeChunks(chunks) {
  const all = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.length;
  }
  return td.decode(all);
}
