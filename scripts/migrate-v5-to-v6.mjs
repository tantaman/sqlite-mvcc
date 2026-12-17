#!/usr/bin/env node
// Zero-dependency Format 5 -> Format 6 metadata-only migrator for MVCC SQLite.
//
// Between CoW Format v5 and Format v6, every B+Tree, KB+Tree, FTS, vector,
// freelist, and LMCP page frame is byte-for-byte identical. Only two things
// changed on disk:
//   1. CowMetaHdr format_ver (bytes [4..7]): 5 -> 6
//   2. CowCatalogIndex gained a 1-byte `flags` field (= 0 for non-WITHOUT-ROWID indexes)
//
// This tool migrates an object-store database (S3/R2, r2-proxy, or Cloudflare
// Wrangler R2) in just 2 PUTs per head (1 tiny new catalog/freelist segment +
// 1 updated 4 KiB meta/head), leaving multi-gigabyte data segments untouched.
// It also supports migrating local Format 5 `.db` files in-place.
//
// Usage:
//   # 1. Dry-run any public HTTP/R2 prefix (reads only ~12 KiB via Range GETs):
//   node scripts/migrate-v5-to-v6.mjs --dry-run https://pub-....r2.dev/issues5g
//
//   # 2. Migrate via r2-proxy directly (uses HTTP GET + PUT with If-Match CAS):
//   node scripts/migrate-v5-to-v6.mjs https://sqlite-mvcc-r2-proxy.tantaman.workers.dev/rw
//
//   # 3. Migrate a Cloudflare R2 bucket prefix via `wrangler r2 object put --remote`
//   #    (pass --read-base for instant 4 KiB Range GETs on multi-GiB DBs):
//   node scripts/migrate-v5-to-v6.mjs \
//     --r2-bucket lang-maker-sqlite-demo --prefix issues5g \
//     --read-base https://pub-7c3b7e7967da444b8134e8008fb63e8b.r2.dev/issues5g
//
//   # 4. Migrate via S3/R2 AWS SigV4 (uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY):
//   node scripts/migrate-v5-to-v6.mjs \
//     "s3://my-bucket/issues5g?endpoint=https://<acct>.r2.cloudflarestorage.com&path_style=1"
//
//   # 5. Migrate a local Format 5 `.db` file in-place:
//   node scripts/migrate-v5-to-v6.mjs --local ./my-v5.db

import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

export const COW_PAGE_SIZE = 4096;
export const COW_FRAME_HDR_SIZE = 28;
export const COW_FRAME_MAX_PAYLOAD = 4064;
export const COW_FRAME_MAGIC = 0x4c4d4350; // "LMCP"
export const COW_META_MAGIC = 0x4c4d434d;  // "LMCM"
export const BRANCH_REG_MAGIC = 0x4c4d5247; // "LMRG"
export const COW_PT_CATALOG = 5;
export const COW_PT_FREELIST = 6;
export const COW_PT_OVERFLOW = 7;

const td = new TextDecoder("utf-8");

// IEEE 802.3 CRC32 (matches sqlite/crc32.rkt, reflected polynomial 0xEDB88320).
const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf, start = 0, len = buf.length - start) {
  const slice = (start === 0 && len === buf.length) ? buf : buf.subarray(start, start + len);
  if (typeof zlib.crc32 === "function") {
    return zlib.crc32(slice) >>> 0;
  }
  let c = 0xffffffff;
  for (let i = 0; i < slice.length; i++) {
    c = CRC32_TABLE[(c ^ slice[i]) & 0xff] ^ (c >>> 8);
  }
  return (~c) >>> 0;
}

export function hex16(n) {
  return BigInt(n).toString(16).padStart(16, "0");
}

export function objMakePid(segId, pageIdx) {
  const s = BigInt(segId);
  const p = BigInt(pageIdx);
  if (s < 1n || s > 0xfffffffffn || p < 0n || p >= 65536n) {
    throw new Error(`Invalid object PID components: seg=${s}, page=${p}`);
  }
  return (s << 16n) | p;
}

export function objPidSeg(pid) {
  return (BigInt(pid) & 0x000fffffffffffffn) >> 16n;
}

export function objPidPage(pid) {
  return Number(BigInt(pid) & 0xffffn);
}

// ============================================================================
// Binary CoW Frame, Meta, Catalog, Freelist & Branch Registry Codecs
// ============================================================================

export function decodeFrameHeader(page) {
  if (page.length !== COW_PAGE_SIZE) {
    throw new Error(`Invalid frame size ${page.length} (expected ${COW_PAGE_SIZE})`);
  }
  const dv = new DataView(page.buffer, page.byteOffset, page.byteLength);
  const magic = dv.getUint32(0, false);
  if (magic !== COW_FRAME_MAGIC) {
    throw new Error(`Invalid frame magic 0x${magic.toString(16)} (expected LMCP)`);
  }
  const storedCrc = dv.getUint32(4092, false);
  const calcCrc = crc32(page, 0, 4092);
  if (storedCrc !== calcCrc) {
    throw new Error(`Frame CRC32 mismatch: stored=0x${storedCrc.toString(16)} calc=0x${calcCrc.toString(16)}`);
  }
  const pageType = dv.getUint8(4);
  const flags = dv.getUint8(5);
  const txid = dv.getBigUint64(8, false);
  const payloadLen = dv.getUint32(16, false);
  const nextPid = dv.getBigUint64(20, false);
  if (pageType > 7 || payloadLen > COW_FRAME_MAX_PAYLOAD) {
    throw new Error(`Corrupt frame header: pageType=${pageType}, payloadLen=${payloadLen}`);
  }
  return { pageType, flags, txid, payloadLen, nextPid };
}

export function packFramePages(pageType, txid, payload, allocPidFn) {
  const npages = payload.length === 0 ? 1 : Math.ceil(payload.length / COW_FRAME_MAX_PAYLOAD);
  const pids = [];
  for (let k = 0; k < npages; k++) pids.push(allocPidFn(k));
  const out = Buffer.alloc(npages * COW_PAGE_SIZE);
  for (let k = 0; k < npages; k++) {
    const off = k * COW_FRAME_MAX_PAYLOAD;
    const take = Math.min(COW_FRAME_MAX_PAYLOAD, Math.max(0, payload.length - off));
    const pageOff = k * COW_PAGE_SIZE;
    const pt = k === 0 ? pageType : COW_PT_OVERFLOW;
    const nextPid = (k + 1 < npages) ? pids[k + 1] : 0n;
    out.writeUInt32BE(COW_FRAME_MAGIC, pageOff + 0);
    out.writeUInt8(pt, pageOff + 4);
    out.writeUInt8(0, pageOff + 5);
    out.writeUInt16BE(0, pageOff + 6);
    out.writeBigUInt64BE(BigInt(txid), pageOff + 8);
    out.writeUInt32BE(take, pageOff + 16);
    out.writeBigUInt64BE(nextPid, pageOff + 20);
    if (take > 0) {
      payload.copy(out, pageOff + COW_FRAME_HDR_SIZE, off, off + take);
    }
    const pageCrc = crc32(out, pageOff, 4092);
    out.writeUInt32BE(pageCrc, pageOff + 4092);
  }
  return { headPid: pids[0], npages, pids, bytes: out };
}

export function decodeMetaPage(page) {
  if (page.length !== COW_PAGE_SIZE) {
    throw new Error(`Invalid meta page size ${page.length} (expected ${COW_PAGE_SIZE})`);
  }
  const dv = new DataView(page.buffer, page.byteOffset, page.byteLength);
  const magic = dv.getUint32(0, false);
  if (magic !== COW_META_MAGIC) {
    throw new Error(`Invalid meta magic 0x${magic.toString(16)} (expected LMCM)`);
  }
  const storedCrc = dv.getUint32(4092, false);
  const calcCrc = crc32(page, 0, 4092);
  if (storedCrc !== calcCrc) {
    throw new Error(`Meta CRC32 mismatch: stored=0x${storedCrc.toString(16)} calc=0x${calcCrc.toString(16)}`);
  }
  const formatVer = dv.getUint32(4, false);
  const txid = dv.getBigUint64(8, false);
  const prevTxid = dv.getBigUint64(16, false);
  const catalogPid = dv.getBigUint64(24, false);
  const catalogTxid = dv.getBigUint64(32, false);
  const freelistPid = dv.getBigUint64(40, false);
  const freelistTxid = dv.getBigUint64(48, false);
  const nextPageId = dv.getBigUint64(56, false);
  const nextRowid = dv.getBigUint64(64, false);
  const nextTableEpoch = dv.getBigUint64(72, false);
  const nextIndexEpoch = dv.getBigUint64(80, false);
  const deltaLen = dv.getUint16(168, false);
  if (deltaLen > 1960) {
    throw new Error(`Corrupt meta deltaLen=${deltaLen} (> 1960)`);
  }
  const delta = Buffer.from(page.subarray(172, 172 + deltaLen));
  validateInlineDeltas(delta, catalogTxid, txid);
  return {
    formatVer,
    txid,
    prevTxid,
    catalogPid,
    catalogTxid,
    freelistPid,
    freelistTxid,
    nextPageId,
    nextRowid,
    nextTableEpoch,
    nextIndexEpoch,
    delta,
  };
}

function validateInlineDeltas(delta, catalogTxid, txid) {
  let pos = 0;
  let prev = 0n;
  while (pos < delta.length) {
    if (pos + 24 > delta.length) throw new Error("Truncated inline delta header");
    const kind = delta.readUInt16BE(pos);
    const size = delta.readUInt16BE(pos + 2);
    const ver = delta.readBigUInt64BE(pos + 16);
    pos += 24;
    if (kind > 4 || ver <= catalogTxid || ver > txid || ver < prev || (prev !== 0n && ver - prev > 1n)) {
      throw new Error(`Invalid inline delta entry: kind=${kind}, ver=${ver}`);
    }
    if (pos + size > delta.length) throw new Error("Truncated inline delta payload");
    pos += size;
    prev = ver;
  }
  if (delta.length > 0 && prev !== txid) {
    throw new Error(`Inline delta final ver=${prev} != txid=${txid}`);
  }
}

export function encodeMetaPageV6(hdr) {
  if (hdr.delta.length > 1960) {
    throw new Error(`Delta exceeds 1960 bytes (${hdr.delta.length})`);
  }
  const out = Buffer.alloc(COW_PAGE_SIZE);
  out.writeUInt32BE(COW_META_MAGIC, 0);
  out.writeUInt32BE(6, 4);
  out.writeBigUInt64BE(BigInt(hdr.txid), 8);
  out.writeBigUInt64BE(BigInt(hdr.prevTxid), 16);
  out.writeBigUInt64BE(BigInt(hdr.catalogPid), 24);
  out.writeBigUInt64BE(BigInt(hdr.catalogTxid), 32);
  out.writeBigUInt64BE(BigInt(hdr.freelistPid), 40);
  out.writeBigUInt64BE(BigInt(hdr.freelistTxid), 48);
  out.writeBigUInt64BE(BigInt(hdr.nextPageId), 56);
  out.writeBigUInt64BE(BigInt(hdr.nextRowid), 64);
  out.writeBigUInt64BE(BigInt(hdr.nextTableEpoch), 72);
  out.writeBigUInt64BE(BigInt(hdr.nextIndexEpoch), 80);
  // Self-anchored: bytes [88..167], [170..171], and [2132..4091] remain 0.
  out.writeUInt16BE(hdr.delta.length, 168);
  if (hdr.delta.length > 0) {
    hdr.delta.copy(out, 172);
  }
  out.writeUInt32BE(crc32(out, 0, 4092), 4092);
  return out;
}

function readLenBytes(buf, cur) {
  if (cur.pos + 4 > buf.length) throw new Error("Truncated length-prefixed bytes");
  const len = buf.readUInt32BE(cur.pos);
  cur.pos += 4;
  if (cur.pos + len > buf.length) throw new Error(`Truncated payload of length ${len}`);
  const slice = Buffer.from(buf.subarray(cur.pos, cur.pos + len));
  cur.pos += len;
  return slice;
}

function writeLenBytes(parts, data) {
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(data.length, 0);
  parts.push(hdr, data);
}

export function decodeCatalog(buf, version) {
  if (buf.length < 8) throw new Error(`Truncated catalog (${buf.length} bytes)`);
  const cur = { pos: 0 };
  const tcnt = buf.readUInt32BE(cur.pos); cur.pos += 4;
  const icnt = buf.readUInt32BE(cur.pos); cur.pos += 4;
  const tables = [];
  for (let i = 0; i < tcnt; i++) {
    if (cur.pos + 44 > buf.length) throw new Error(`Truncated table[${i}] header`);
    const tableId = buf.readUInt32BE(cur.pos); cur.pos += 4;
    const tableEpoch = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootPid = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootTxid = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootCount = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootMaxVer = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const name = readLenBytes(buf, cur);
    const schemaBlob = readLenBytes(buf, cur);
    tables.push({ tableId, tableEpoch, rootPid, rootTxid, rootCount, rootMaxVer, name, schemaBlob });
  }
  const indexes = [];
  for (let j = 0; j < icnt; j++) {
    const fixedLen = version === 5 ? 48 : 49;
    if (cur.pos + fixedLen > buf.length) throw new Error(`Truncated index[${j}] header`);
    const indexId = buf.readUInt32BE(cur.pos); cur.pos += 4;
    const indexEpoch = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const tableId = buf.readUInt32BE(cur.pos); cur.pos += 4;
    const rootPid = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootTxid = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootCount = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const rootMaxVer = buf.readBigUInt64BE(cur.pos); cur.pos += 8;
    const flags = version === 5 ? 0 : buf.readUInt8(cur.pos++);
    const name = readLenBytes(buf, cur);
    const sql = readLenBytes(buf, cur);
    indexes.push({ indexId, indexEpoch, tableId, rootPid, rootTxid, rootCount, rootMaxVer, flags, name, sql });
  }
  if (cur.pos !== buf.length) {
    throw new Error(`Catalog trailing bytes: consumed=${cur.pos} total=${buf.length}`);
  }
  return { tables, indexes };
}

export function encodeCatalogV6(cat) {
  const parts = [];
  const counts = Buffer.alloc(8);
  counts.writeUInt32BE(cat.tables.length, 0);
  counts.writeUInt32BE(cat.indexes.length, 4);
  parts.push(counts);
  for (const t of cat.tables) {
    const h = Buffer.alloc(44);
    h.writeUInt32BE(t.tableId, 0);
    h.writeBigUInt64BE(t.tableEpoch, 4);
    h.writeBigUInt64BE(t.rootPid, 12);
    h.writeBigUInt64BE(t.rootTxid, 20);
    h.writeBigUInt64BE(t.rootCount, 28);
    h.writeBigUInt64BE(t.rootMaxVer, 36);
    parts.push(h);
    writeLenBytes(parts, t.name);
    writeLenBytes(parts, t.schemaBlob);
  }
  for (const idx of cat.indexes) {
    const h = Buffer.alloc(49);
    h.writeUInt32BE(idx.indexId, 0);
    h.writeBigUInt64BE(idx.indexEpoch, 4);
    h.writeUInt32BE(idx.tableId, 12);
    h.writeBigUInt64BE(idx.rootPid, 16);
    h.writeBigUInt64BE(idx.rootTxid, 24);
    h.writeBigUInt64BE(idx.rootCount, 32);
    h.writeBigUInt64BE(idx.rootMaxVer, 40);
    h.writeUInt8(idx.flags ?? 0, 48);
    parts.push(h);
    writeLenBytes(parts, idx.name);
    writeLenBytes(parts, idx.sql);
  }
  return Buffer.concat(parts);
}

export function decodeFreelist(buf) {
  if (buf.length < 4) throw new Error(`Truncated freelist (${buf.length} bytes)`);
  const cnt = buf.readUInt32BE(0);
  if (4 + cnt * 16 !== buf.length) {
    throw new Error(`Corrupt freelist length: cnt=${cnt} len=${buf.length}`);
  }
  const entries = [];
  for (let i = 0; i < cnt; i++) {
    const off = 4 + i * 16;
    entries.push({
      pid: buf.readBigUInt64BE(off),
      retiredAt: buf.readBigUInt64BE(off + 8),
    });
  }
  return entries;
}

export function encodeFreelist(entries) {
  const out = Buffer.alloc(4 + entries.length * 16);
  out.writeUInt32BE(entries.length, 0);
  for (let i = 0; i < entries.length; i++) {
    const off = 4 + i * 16;
    out.writeBigUInt64BE(BigInt(entries[i].pid), off);
    out.writeBigUInt64BE(BigInt(entries[i].retiredAt), off + 8);
  }
  return out;
}

function decodeBranchRegistryHeads(buf) {
  if (buf.length < 44) throw new Error(`Truncated branch registry (${buf.length} bytes)`);
  const bodyLen = buf.length - 4;
  const storedCrc = buf.readUInt32BE(bodyLen);
  const calcCrc = crc32(buf, 0, bodyLen);
  if (storedCrc !== calcCrc) throw new Error("Branch registry CRC32 mismatch");
  const magic = buf.readUInt32BE(0);
  if (magic !== BRANCH_REG_MAGIC) throw new Error("Invalid branch registry magic");
  const ver = buf.readUInt32BE(4);
  if (ver !== 1 && ver !== 2) throw new Error(`Unsupported branch registry version ${ver}`);
  const bcnt = buf.readUInt32BE(24);
  const scnt = buf.readUInt32BE(28);
  let pos = 40;
  const readShortStr = () => {
    const n = buf.readUInt16BE(pos); pos += 2;
    const s = td.decode(buf.subarray(pos, pos + n)); pos += n;
    return s;
  };
  const headRelKeys = [];
  for (let i = 0; i < bcnt; i++) {
    const name = readShortStr();
    const headUid = buf.readBigUInt64BE(pos); pos += 8;
    readShortStr(); // parent-name
    pos += 1 + 8 + 8; // parent-is-snap, fork-txid, created-at-ms
    let baseUid = 0n;
    if (ver >= 2) {
      baseUid = buf.readBigUInt64BE(pos); pos += 8;
      pos += 8; // expires-at-ms
    }
    if (headUid !== 0n) {
      headRelKeys.push({ label: `branch:${name}`, relKey: `meta/heads/${hex16(headUid)}` });
    }
    if (baseUid !== 0n) {
      headRelKeys.push({ label: `branch-base:${name}`, relKey: `meta/snaps/${hex16(baseUid)}` });
    }
  }
  for (let i = 0; i < scnt; i++) {
    const name = readShortStr();
    const snapUid = buf.readBigUInt64BE(pos); pos += 8;
    readShortStr(); // source-branch
    pos += 8 + 8; // txid, created-at-ms
    if (snapUid !== 0n) {
      headRelKeys.push({ label: `snapshot:${name}`, relKey: `meta/snaps/${hex16(snapUid)}` });
    }
  }
  return headRelKeys;
}

function allocFreshSegId(existingSegSet) {
  for (let attempt = 0; attempt < 64; attempt++) {
    const raw = crypto.randomBytes(8).readBigUInt64BE(0) & 0xfffffffffn;
    const cand = raw === 0n ? 1n : raw;
    if (!existingSegSet.has(cand)) return cand;
  }
  throw new Error("Unable to allocate collision-free 36-bit segment ID");
}

function checkNoWithoutRowid(cat, force) {
  const offending = [];
  for (const t of cat.tables) {
    const sql = td.decode(t.schemaBlob);
    if (/\bWITHOUT\s+ROWID\b/i.test(sql)) {
      offending.push(td.decode(t.name));
    }
  }
  if (offending.length > 0 && !force) {
    throw new Error(
      `Refusing to metadata-migrate legacy Format 5 WITHOUT ROWID table(s): ${offending.join(", ")}. ` +
      `Dump & reload SQL for WITHOUT ROWID tables (or pass --force to override).`
    );
  }
}

// ============================================================================
// Pure Object-Store Migration Logic (Works with Any Backend Adapter)
// ============================================================================

async function readObjectChain(backend, startPid, expectedTxid, expectedType) {
  const chunks = [];
  let pid = BigInt(startPid);
  let first = true;
  let hops = 0;
  while (pid !== 0n) {
    if (++hops > 4096) throw new Error("Cycle or excessive overflow chain length");
    const segId = objPidSeg(pid);
    const pageIdx = objPidPage(pid);
    const page = await backend.readSegPage(segId, pageIdx);
    const hdr = decodeFrameHeader(page);
    const wantType = first ? expectedType : COW_PT_OVERFLOW;
    if (hdr.pageType !== wantType) {
      throw new Error(`Unexpected page type ${hdr.pageType} at pid=0x${pid.toString(16)} (expected ${wantType})`);
    }
    if (hdr.txid !== BigInt(expectedTxid)) {
      throw new Error(`Frame txid mismatch at pid=0x${pid.toString(16)}: got ${hdr.txid}, expected ${expectedTxid}`);
    }
    chunks.push(Buffer.from(page.subarray(COW_FRAME_HDR_SIZE, COW_FRAME_HDR_SIZE + hdr.payloadLen)));
    pid = hdr.nextPid;
    first = false;
  }
  return Buffer.concat(chunks);
}

export async function migrateObjectHead(backend, relKey, { label = relKey, dryRun = false, force = false } = {}) {
  const headRes = await backend.getObject(relKey);
  if (!headRes) {
    return { status: "missing", label, relKey };
  }
  const hdr = decodeMetaPage(headRes.data);
  if (hdr.formatVer === 6) {
    return { status: "already-v6", label, relKey, txid: hdr.txid };
  }
  if (hdr.formatVer !== 5) {
    throw new Error(`${label} (${relKey}): unsupported format version ${hdr.formatVer} (expected 5 or 6)`);
  }

  let tables = [];
  let indexes = [];
  let catV6Bytes = null;
  if (hdr.catalogPid >= 2n) {
    const catV5Bytes = await readObjectChain(backend, hdr.catalogPid, hdr.catalogTxid, COW_PT_CATALOG);
    const cat = decodeCatalog(catV5Bytes, 5);
    checkNoWithoutRowid(cat, force);
    tables = cat.tables;
    indexes = cat.indexes;
    catV6Bytes = encodeCatalogV6(cat);
  }

  let existingSegs = [];
  if (hdr.freelistPid >= 2n) {
    const flRaw = await readObjectChain(backend, hdr.freelistPid, hdr.freelistTxid, COW_PT_FREELIST);
    existingSegs = decodeFreelist(flRaw);
  }

  let newSegId = null;
  let segBytes = null;
  let newCatalogPid = hdr.catalogPid;
  let newFreelistPid = hdr.freelistPid;
  let newNextPageId = hdr.nextPageId < 2n ? 2n : hdr.nextPageId;

  if (catV6Bytes !== null) {
    const existingSet = new Set(existingSegs.map((e) => e.pid));
    if (hdr.catalogPid >= 2n) existingSet.add(objPidSeg(hdr.catalogPid));
    if (hdr.freelistPid >= 2n) existingSet.add(objPidSeg(hdr.freelistPid));
    newSegId = allocFreshSegId(existingSet);

    const catPacked = packFramePages(COW_PT_CATALOG, hdr.catalogTxid, catV6Bytes, (k) => objMakePid(newSegId, k));
    newCatalogPid = catPacked.headPid;

    const segParts = [catPacked.bytes];
    if (hdr.freelistPid >= 2n) {
      const updatedSegs = [...existingSegs, { pid: newSegId, retiredAt: 0n }];
      const flV6Bytes = encodeFreelist(updatedSegs);
      const flBase = catPacked.npages;
      const flPacked = packFramePages(COW_PT_FREELIST, hdr.freelistTxid, flV6Bytes, (k) => objMakePid(newSegId, flBase + k));
      newFreelistPid = flPacked.headPid;
      segParts.push(flPacked.bytes);
    }
    segBytes = Buffer.concat(segParts);
    newNextPageId = newNextPageId + 1n;
  }

  const newMetaBytes = encodeMetaPageV6({
    ...hdr,
    catalogPid: newCatalogPid,
    freelistPid: newFreelistPid,
    nextPageId: newNextPageId,
  });

  // Self-verify the newly constructed head & catalog before uploading a single byte!
  const verifyMeta = decodeMetaPage(newMetaBytes);
  if (verifyMeta.formatVer !== 6) throw new Error("Internal verification failed: formatVer != 6");
  if (catV6Bytes !== null) {
    const verifyCat = decodeCatalog(catV6Bytes, 6);
    if (verifyCat.tables.length !== tables.length || verifyCat.indexes.length !== indexes.length) {
      throw new Error("Internal verification failed: catalog count mismatch");
    }
  }

  const summary = {
    status: dryRun ? "dry-run" : "migrated",
    label,
    relKey,
    txid: hdr.txid,
    deltaBytes: hdr.delta.length,
    tables: tables.map((t) => ({ name: td.decode(t.name), rows: t.rootCount })),
    indexes: indexes.map((idx) => ({ name: td.decode(idx.name), count: idx.rootCount })),
    newSegKey: newSegId !== null ? `seg/${hex16(newSegId)}.cow` : null,
    newSegBytes: segBytes ? segBytes.length : 0,
    oldEtag: headRes.etag || null,
  };

  if (!dryRun) {
    if (newSegId !== null && segBytes) {
      await backend.putObject(`seg/${hex16(newSegId)}.cow`, segBytes, { immutable: true });
    }
    await backend.putObject(relKey, newMetaBytes, { ifMatch: headRes.etag || null, immutable: false });
  }
  return summary;
}

export async function migrateObjectStore(backend, opts = {}) {
  const results = [];
  results.push(await migrateObjectHead(backend, "meta/head", { ...opts, label: "main" }));

  // Also migrate any branch/snapshot heads listed in meta/registry (if present).
  const regRes = await backend.getObject("meta/registry");
  if (regRes) {
    const seen = new Set(["meta/head"]);
    const extraHeads = decodeBranchRegistryHeads(regRes.data);
    for (const h of extraHeads) {
      if (seen.has(h.relKey)) continue;
      seen.add(h.relKey);
      results.push(await migrateObjectHead(backend, h.relKey, { ...opts, label: h.label }));
    }
  }
  return results;
}

// ============================================================================
// Local File In-Place Migrator (Format 5 -> Format 6)
// ============================================================================

export function migrateLocalFile(filePath, { dryRun = false, force = false } = {}) {
  const buf = fs.readFileSync(filePath);
  if (buf.length < COW_PAGE_SIZE) {
    throw new Error(`File too small (${buf.length} bytes)`);
  }
  const candidates = [];
  for (const slot of [0, 1]) {
    const off = slot * COW_PAGE_SIZE;
    if (off + COW_PAGE_SIZE > buf.length) continue;
    try {
      const hdr = decodeMetaPage(buf.subarray(off, off + COW_PAGE_SIZE));
      candidates.push({ slot, hdr });
    } catch {}
  }
  if (candidates.length === 0) {
    throw new Error(`${filePath}: no valid LMCM meta page in slots 0 or 1`);
  }
  candidates.sort((a, b) => (a.hdr.txid > b.hdr.txid ? -1 : a.hdr.txid < b.hdr.txid ? 1 : 0));
  const best = candidates[0].hdr;
  if (best.formatVer === 6) {
    return { status: "already-v6", filePath, txid: best.txid };
  }
  if (best.formatVer !== 5) {
    throw new Error(`${filePath}: unsupported format version ${best.formatVer}`);
  }

  let tables = [];
  let indexes = [];
  let newCatalogPid = best.catalogPid;
  let newNextPageId = best.nextPageId < 2n ? 2n : best.nextPageId;
  let catPacked = null;

  if (best.catalogPid >= 2n) {
    const chunks = [];
    let pid = best.catalogPid;
    let first = true;
    while (pid !== 0n) {
      const off = Number(pid) * COW_PAGE_SIZE;
      if (off + COW_PAGE_SIZE > buf.length) {
        throw new Error(`Catalog page pid=${pid} out of bounds (fileSize=${buf.length})`);
      }
      const page = buf.subarray(off, off + COW_PAGE_SIZE);
      const fh = decodeFrameHeader(page);
      const wantType = first ? COW_PT_CATALOG : COW_PT_OVERFLOW;
      if (fh.pageType !== wantType || fh.txid !== best.catalogTxid) {
        throw new Error(`Catalog page mismatch at pid=${pid}`);
      }
      chunks.push(Buffer.from(page.subarray(COW_FRAME_HDR_SIZE, COW_FRAME_HDR_SIZE + fh.payloadLen)));
      pid = fh.nextPid;
      first = false;
    }
    const cat = decodeCatalog(Buffer.concat(chunks), 5);
    checkNoWithoutRowid(cat, force);
    tables = cat.tables;
    indexes = cat.indexes;
    const catV6Bytes = encodeCatalogV6(cat);
    const startPid = newNextPageId;
    catPacked = packFramePages(COW_PT_CATALOG, best.catalogTxid, catV6Bytes, (k) => startPid + BigInt(k));
    newCatalogPid = catPacked.headPid;
    newNextPageId = startPid + BigInt(catPacked.npages);
  }

  const newMeta = encodeMetaPageV6({
    ...best,
    catalogPid: newCatalogPid,
    nextPageId: newNextPageId,
  });

  if (!dryRun) {
    const fd = fs.openSync(filePath, "r+");
    try {
      if (catPacked) {
        const writeOff = Number(catPacked.headPid) * COW_PAGE_SIZE;
        fs.writeSync(fd, catPacked.bytes, 0, catPacked.bytes.length, writeOff);
      }
      // Write both meta slots as self-anchored v6 headers so recovery never sees a v5 slot.
      fs.writeSync(fd, newMeta, 0, COW_PAGE_SIZE, 0);
      fs.writeSync(fd, newMeta, 0, COW_PAGE_SIZE, COW_PAGE_SIZE);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  return {
    status: dryRun ? "dry-run" : "migrated",
    filePath,
    txid: best.txid,
    tables: tables.map((t) => ({ name: td.decode(t.name), rows: t.rootCount })),
    indexes: indexes.map((idx) => ({ name: td.decode(idx.name), count: idx.rootCount })),
    newCatalogPid,
  };
}

// ============================================================================
// Transport Backends: HTTP/r2-proxy, AWS SigV4 (S3/R2), and Wrangler R2 CLI
// ============================================================================

function createHttpBackend(baseUrl) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return {
    async getObject(relKey) {
      const url = `${cleanBase}/${relKey}`;
      const res = await fetch(url, { cache: "no-store" });
      if (res.status === 404 || res.status === 403) return null;
      if (!res.ok) throw new Error(`GET ${url} failed: HTTP ${res.status}`);
      return {
        data: Buffer.from(await res.arrayBuffer()),
        etag: res.headers.get("etag") || "",
      };
    },
    async readSegPage(segId, pageIdx) {
      const url = `${cleanBase}/seg/${hex16(segId)}.cow`;
      const start = pageIdx * COW_PAGE_SIZE;
      const end = start + COW_PAGE_SIZE - 1;
      const res = await fetch(url, { headers: { Range: `bytes=${start}-${end}` } });
      if (!res.ok) throw new Error(`Range GET ${url} [${start}-${end}] failed: HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (res.status === 200 && buf.length > COW_PAGE_SIZE) {
        return Buffer.from(buf.subarray(start, start + COW_PAGE_SIZE));
      }
      return buf;
    },
    async putObject(relKey, bytes, { ifMatch = null } = {}) {
      const url = `${cleanBase}/${relKey}`;
      const headers = { "Content-Type": "application/octet-stream" };
      if (ifMatch) headers["If-Match"] = ifMatch;
      const res = await fetch(url, { method: "PUT", headers, body: bytes });
      if (!res.ok) {
        const txt = await res.text().catch(() => "");
        throw new Error(`PUT ${url} failed: HTTP ${res.status} ${txt.trim()}`);
      }
    },
  };
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function hmac(key, msg) {
  return crypto.createHmac("sha256", key).update(msg).digest();
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

function createS3SigV4Backend(s3Uri, opts = {}) {
  const m = s3Uri.match(/^s3:\/\/([^/?#]+)(?:\/([^?#]*))?(?:\?(.*))?$/i);
  if (!m) throw new Error(`Invalid s3:// URI: ${s3Uri}`);
  const bucket = m[1];
  const prefix = (m[2] || "").replace(/^\/+|\/+$/g, "");
  const params = new URLSearchParams(m[3] || "");
  const endpoint = (opts.endpoint || params.get("endpoint") || process.env.AWS_ENDPOINT_URL || process.env.S3_ENDPOINT || "").replace(/\/+$/, "");
  const region = opts.region || params.get("region") || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "auto";
  const pathStyle = params.get("path_style") === "1" || Boolean(endpoint);
  const accessKey = process.env.AWS_ACCESS_KEY_ID || process.env.R2_ACCESS_KEY_ID || "";
  const secretKey = process.env.AWS_SECRET_ACCESS_KEY || process.env.R2_SECRET_ACCESS_KEY || "";
  const sessionToken = process.env.AWS_SESSION_TOKEN || "";

  if (!endpoint && !bucket) throw new Error("Missing S3/R2 endpoint");
  const baseOrigin = endpoint || `https://${bucket}.s3.${region}.amazonaws.com`;

  function buildUrl(relKey) {
    const key = prefix ? `${prefix}/${relKey}` : relKey;
    const encodedKey = key.split("/").map(encodeRfc3986).join("/");
    return pathStyle ? `${baseOrigin}/${encodeRfc3986(bucket)}/${encodedKey}` : `${baseOrigin}/${encodedKey}`;
  }

  async function signedFetch(method, urlStr, { body = Buffer.alloc(0), extraHeaders = {} } = {}) {
    const u = new URL(urlStr);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = sha256Hex(body);
    const hdrMap = new Map();
    hdrMap.set("host", u.host);
    hdrMap.set("x-amz-content-sha256", payloadHash);
    hdrMap.set("x-amz-date", amzDate);
    if (sessionToken) hdrMap.set("x-amz-security-token", sessionToken);
    for (const [k, v] of Object.entries(extraHeaders)) {
      hdrMap.set(k.toLowerCase(), String(v).trim());
    }
    const sortedKeys = Array.from(hdrMap.keys()).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${hdrMap.get(k)}\n`).join("");
    const signedHeaders = sortedKeys.join(";");
    const canonicalReq = [method, u.pathname, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const scope = `${dateStamp}/${region}/s3/aws4_request`;
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(Buffer.from(canonicalReq, "utf8"))].join("\n");
    const kDate = hmac(`AWS4${secretKey}`, dateStamp);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, "s3");
    const kSigning = hmac(kService, "aws4_request");
    const sig = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");
    const auth = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`;

    const fetchHeaders = { ...extraHeaders, "x-amz-content-sha256": payloadHash, "x-amz-date": amzDate };
    if (accessKey && secretKey) fetchHeaders.Authorization = auth;
    if (sessionToken) fetchHeaders["x-amz-security-token"] = sessionToken;

    return fetch(urlStr, {
      method,
      headers: fetchHeaders,
      body: (method === "PUT" || method === "POST") ? body : undefined,
    });
  }

  return {
    async getObject(relKey) {
      const url = buildUrl(relKey);
      const res = await signedFetch("GET", url);
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`S3 GET ${url} failed: HTTP ${res.status}`);
      return { data: Buffer.from(await res.arrayBuffer()), etag: res.headers.get("etag") || "" };
    },
    async readSegPage(segId, pageIdx) {
      const url = buildUrl(`seg/${hex16(segId)}.cow`);
      const start = pageIdx * COW_PAGE_SIZE;
      const end = start + COW_PAGE_SIZE - 1;
      const res = await signedFetch("GET", url, { extraHeaders: { Range: `bytes=${start}-${end}` } });
      if (!res.ok) throw new Error(`S3 Range GET ${url} [${start}-${end}] failed: HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (res.status === 200 && buf.length > COW_PAGE_SIZE) {
        return Buffer.from(buf.subarray(start, start + COW_PAGE_SIZE));
      }
      return buf;
    },
    async putObject(relKey, bytes, { ifMatch = null, immutable = false } = {}) {
      if (!accessKey || !secretKey) {
        throw new Error("Missing AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY for S3 PUT");
      }
      const url = buildUrl(relKey);
      const extraHeaders = {
        "Content-Type": "application/octet-stream",
        "Cache-Control": immutable ? "public, max-age=31536000, immutable" : "no-store",
      };
      if (ifMatch) extraHeaders["If-Match"] = ifMatch;
      const res = await signedFetch("PUT", url, { body: bytes, extraHeaders });
      if (!res.ok) {
        const txt = await res.text().catch(() => "");
        throw new Error(`S3 PUT ${url} failed: HTTP ${res.status} ${txt.trim()}`);
      }
    },
  };
}

function createWranglerR2Backend(bucket, prefix, readBaseUrl) {
  const cleanPrefix = (prefix || "").replace(/^\/+|\/+$/g, "");
  const httpReader = readBaseUrl ? createHttpBackend(readBaseUrl) : null;
  const fullKey = (relKey) => (cleanPrefix ? `${bucket}/${cleanPrefix}/${relKey}` : `${bucket}/${relKey}`);

  function wranglerGet(relKey) {
    const tmpFile = path.join(os.tmpdir(), `mvcc-r2-get-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.bin`);
    try {
      const r = spawnSync("wrangler", ["r2", "object", "get", fullKey(relKey), "--remote", "--file", tmpFile], {
        encoding: "utf8",
      });
      if (r.status !== 0) {
        const msg = `${r.stdout || ""}\n${r.stderr || ""}`;
        if (/not found|404|NoSuchKey|specified key does not exist/i.test(msg)) return null;
        throw new Error(`wrangler r2 object get ${fullKey(relKey)} failed: ${msg.trim()}`);
      }
      return { data: fs.readFileSync(tmpFile), etag: "" };
    } finally {
      try { fs.unlinkSync(tmpFile); } catch {}
    }
  }

  return {
    async getObject(relKey) {
      if (httpReader) return httpReader.getObject(relKey);
      return wranglerGet(relKey);
    },
    async readSegPage(segId, pageIdx) {
      if (httpReader) return httpReader.readSegPage(segId, pageIdx);
      const seg = wranglerGet(`seg/${hex16(segId)}.cow`);
      if (!seg) throw new Error(`Missing segment seg/${hex16(segId)}.cow`);
      const off = pageIdx * COW_PAGE_SIZE;
      return Buffer.from(seg.data.subarray(off, off + COW_PAGE_SIZE));
    },
    async putObject(relKey, bytes, { immutable = false } = {}) {
      const tmpFile = path.join(os.tmpdir(), `mvcc-r2-put-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.bin`);
      fs.writeFileSync(tmpFile, bytes);
      try {
        const args = [
          "r2", "object", "put", fullKey(relKey),
          "--remote",
          "--file", tmpFile,
          "--content-type", "application/octet-stream",
          "--cache-control", immutable ? "public, max-age=31536000, immutable" : "no-store",
        ];
        const r = spawnSync("wrangler", args, { encoding: "utf8" });
        if (r.status !== 0) {
          throw new Error(`wrangler r2 object put ${fullKey(relKey)} failed:\n${r.stdout || ""}\n${r.stderr || ""}`);
        }
      } finally {
        try { fs.unlinkSync(tmpFile); } catch {}
      }
    },
  };
}

// ============================================================================
// CLI Entrypoint
// ============================================================================

function printUsage() {
  console.log(`Usage:
  node scripts/migrate-v5-to-v6.mjs [options] <http(s)://... | s3://...>
  node scripts/migrate-v5-to-v6.mjs --r2-bucket <bucket> --prefix <prefix> [--read-base <https://...>] [options]
  node scripts/migrate-v5-to-v6.mjs --local <path/to/file.db> [options]

Options:
  --dry-run             Decode & verify v5 -> v6 plan without writing anything
  --force               Override WITHOUT ROWID safety check
  --r2-bucket <name>    Write via \`wrangler r2 object put --remote\`
  --prefix <path>       Key prefix inside the R2 bucket (e.g. issues5g, demo, rw)
  --read-base <url>     Optional public HTTP base URL for fast 4 KiB Range GET reads
  --endpoint <url>      Optional S3/R2 endpoint URL (for s3:// URIs)
  --region <name>       Optional S3 region (default: auto)
  --local <file>        Migrate a local Format 5 .db file in-place
  -h, --help            Show this help`);
}

function formatSummary(r) {
  if (r.status === "missing") return `[${r.label}] ${r.relKey}: not found (skipped)`;
  if (r.status === "already-v6") return `[${r.label || r.filePath}] already Format v6 (txid=${r.txid})`;
  const tbls = (r.tables || []).map((t) => `${t.name}(${t.rows})`).join(", ") || "(none)";
  const idxs = (r.indexes || []).map((i) => `${i.name}(${i.count})`).join(", ") || "(none)";
  const segInfo = r.newSegKey ? ` -> new seg ${r.newSegKey} (${r.newSegBytes} B)` : " -> head-only";
  return (
    `[${r.label || r.filePath}] ${r.status.toUpperCase()} v5 -> v6 (txid=${r.txid}, delta=${r.deltaBytes || 0} B)${segInfo}\n` +
    `  tables:  ${tbls}\n` +
    `  indexes: ${idxs}`
  );
}

async function main() {
  const args = process.argv.slice(2);
  let dryRun = false;
  let force = false;
  let r2Bucket = null;
  let prefix = "";
  let readBase = null;
  let endpoint = null;
  let region = null;
  let localFile = null;
  let target = null;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") { printUsage(); return; }
    else if (a === "--dry-run") dryRun = true;
    else if (a === "--force") force = true;
    else if (a === "--r2-bucket") r2Bucket = args[++i];
    else if (a === "--prefix") prefix = args[++i] || "";
    else if (a === "--read-base") readBase = args[++i];
    else if (a === "--endpoint") endpoint = args[++i];
    else if (a === "--region") region = args[++i];
    else if (a === "--local") localFile = args[++i];
    else if (!a.startsWith("-") && !target) target = a;
    else { throw new Error(`Unknown argument: ${a}`); }
  }

  if (localFile) {
    const res = migrateLocalFile(localFile, { dryRun, force });
    console.log(formatSummary(res));
    return;
  }

  let backend;
  if (r2Bucket) {
    backend = createWranglerR2Backend(r2Bucket, prefix, readBase);
  } else if (target && /^https?:\/\//i.test(target)) {
    backend = createHttpBackend(target);
  } else if (target && /^s3:\/\//i.test(target)) {
    backend = createS3SigV4Backend(target, { endpoint, region });
  } else {
    printUsage();
    process.exit(1);
  }

  const results = await migrateObjectStore(backend, { dryRun, force });
  for (const r of results) {
    console.log(formatSummary(r));
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    console.error(`Error: ${err instanceof Error ? err.message : err}`);
    process.exit(1);
  });
}
