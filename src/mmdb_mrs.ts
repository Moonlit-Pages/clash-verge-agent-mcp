import { constants as fsConstants } from "node:fs";
import { access, readFile, stat } from "node:fs/promises";
import path from "node:path";
import zlib from "node:zlib";
import { ipToBytes } from "./geodata.js";

// ============================================================================
// 1. Pure TypeScript MaxMind DB (.mmdb) Reader (Country.mmdb & ASN.mmdb)
// ============================================================================

const MMDB_METADATA_MARKER = Buffer.from([0xab, 0xcd, 0xef, ...Buffer.from("MaxMind.com", "ascii")]);

export interface MmdbDatabase {
  file: string;
  mtimeMs: number;
  size: number;
  buf: Buffer;
  nodeCount: number;
  recordSize: number;
  ipVersion: number;
  databaseType: string;
  nodeByteSize: number;
  treeSize: number;
  dataSectionStart: number;
  ipv4StartNode: number;
}

const mmdbCache = new Map<string, MmdbDatabase>();

function readUintBE(buf: Buffer, offset: number, byteLen: number): number {
  let v = 0;
  for (let i = 0; i < byteLen; i++) v = (v * 256) + buf[offset + i];
  return v;
}

function decodeMmdbPayloadSize(buf: Buffer, offset: number, rawSize: number): [number, number] {
  if (rawSize < 29) return [rawSize, offset];
  if (rawSize === 29) return [29 + buf[offset], offset + 1];
  if (rawSize === 30) return [285 + readUintBE(buf, offset, 2), offset + 2];
  return [65821 + readUintBE(buf, offset, 3), offset + 3];
}

function decodeMmdbData(buf: Buffer, sectionStart: number, offset: number, depth = 0): [any, number] {
  if (depth > 32 || offset >= buf.length) throw new Error("MMDB data recursion or bounds exceeded.");
  const ctrl = buf[offset++];
  let type = ctrl >> 5;
  if (type === 1) {
    // Pointer
    const pSize = (ctrl >> 3) & 0x3;
    const low3 = ctrl & 0x7;
    let ptr = 0;
    let next = offset;
    if (pSize === 0) {
      ptr = ((low3 << 8) | buf[next]) + 0;
      next += 1;
    } else if (pSize === 1) {
      ptr = ((low3 << 16) | readUintBE(buf, next, 2)) + 2048;
      next += 2;
    } else if (pSize === 2) {
      ptr = ((low3 << 24) | readUintBE(buf, next, 3)) + 526336;
      next += 3;
    } else {
      ptr = readUintBE(buf, next, 4);
      next += 4;
    }
    const [val] = decodeMmdbData(buf, sectionStart, sectionStart + ptr, depth + 1);
    return [val, next];
  }
  if (type === 0) {
    type = buf[offset++] + 7;
  }
  const [size, payloadStart] = decodeMmdbPayloadSize(buf, offset, ctrl & 0x1f);
  switch (type) {
    case 2: // UTF-8 string
      return [buf.subarray(payloadStart, payloadStart + size).toString("utf8"), payloadStart + size];
    case 3: // IEEE-754 double (8 bytes)
      return [buf.readDoubleBE(payloadStart), payloadStart + 8];
    case 4: // bytes
      return [buf.subarray(payloadStart, payloadStart + size), payloadStart + size];
    case 5: // uint16
    case 6: // uint32
      return [size === 0 ? 0 : readUintBE(buf, payloadStart, size), payloadStart + size];
    case 7: { // map
      const obj: Record<string, any> = {};
      let cur = payloadStart;
      for (let i = 0; i < size; i++) {
        const [k, afterKey] = decodeMmdbData(buf, sectionStart, cur, depth + 1);
        const [v, afterVal] = decodeMmdbData(buf, sectionStart, afterKey, depth + 1);
        obj[String(k)] = v;
        cur = afterVal;
      }
      return [obj, cur];
    }
    case 8: { // int32
      if (size === 0) return [0, payloadStart];
      let val = readUintBE(buf, payloadStart, size);
      if (size === 4 && val >= 0x80000000) val -= 0x100000000;
      return [val, payloadStart + size];
    }
    case 9: // uint64
    case 10: { // uint128
      if (size === 0) return [0, payloadStart];
      if (size <= 6) return [readUintBE(buf, payloadStart, size), payloadStart + size];
      let big = 0n;
      for (let i = 0; i < size; i++) big = (big << 8n) | BigInt(buf[payloadStart + i]);
      return [big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big.toString(), payloadStart + size];
    }
    case 11: { // array
      const arr: any[] = [];
      let cur = payloadStart;
      for (let i = 0; i < size; i++) {
        const [v, afterVal] = decodeMmdbData(buf, sectionStart, cur, depth + 1);
        arr.push(v);
        cur = afterVal;
      }
      return [arr, cur];
    }
    case 14: // boolean
      return [size !== 0, payloadStart];
    case 15: // float (4 bytes)
      return [buf.readFloatBE(payloadStart), payloadStart + 4];
    default:
      return [null, payloadStart + size];
  }
}

function readMmdbNodeRecord(db: MmdbDatabase, nodeNum: number, bit: number): number {
  const base = nodeNum * db.nodeByteSize;
  if (db.recordSize === 24) {
    return bit === 0
      ? ((db.buf[base] << 16) | (db.buf[base + 1] << 8) | db.buf[base + 2])
      : ((db.buf[base + 3] << 16) | (db.buf[base + 4] << 8) | db.buf[base + 5]);
  }
  if (db.recordSize === 28) {
    const mid = db.buf[base + 3];
    return bit === 0
      ? (((mid & 0xf0) << 20) | (db.buf[base] << 16) | (db.buf[base + 1] << 8) | db.buf[base + 2])
      : (((mid & 0x0f) << 24) | (db.buf[base + 4] << 16) | (db.buf[base + 5] << 8) | db.buf[base + 6]);
  }
  if (db.recordSize === 32) {
    return bit === 0 ? db.buf.readUInt32BE(base) : db.buf.readUInt32BE(base + 4);
  }
  throw new Error(`Unsupported MMDB record size ${db.recordSize}.`);
}

export function parseMmdbBuffer(buf: Buffer, file = "<memory>", mtimeMs = 0): MmdbDatabase {
  if (buf.length > 64 * 1024 * 1024) throw new Error("MMDB file exceeds 64 MiB safety limit.");
  const searchStart = Math.max(0, buf.length - 131072);
  const relIdx = buf.subarray(searchStart).lastIndexOf(MMDB_METADATA_MARKER);
  if (relIdx < 0) throw new Error("Invalid MMDB file: MaxMind metadata marker not found.");
  const metaStart = searchStart + relIdx + MMDB_METADATA_MARKER.length;
  const [meta] = decodeMmdbData(buf, metaStart, metaStart);
  const nodeCount = Number(meta?.node_count);
  const recordSize = Number(meta?.record_size);
  const ipVersion = Number(meta?.ip_version || 6);
  if (!Number.isInteger(nodeCount) || nodeCount <= 0 || ![24, 28, 32].includes(recordSize)) {
    throw new Error("Invalid MMDB metadata fields.");
  }
  const nodeByteSize = (recordSize * 2) / 8;
  const treeSize = nodeCount * nodeByteSize;
  const dataSectionStart = treeSize + 16;
  if (dataSectionStart > buf.length) throw new Error("Corrupted MMDB tree size.");

  let ipv4StartNode = 0;
  if (ipVersion === 6) {
    let node = 0;
    for (let i = 0; i < 96 && node < nodeCount; i++) {
      node = readMmdbNodeRecord(dbStub(buf, nodeCount, recordSize, nodeByteSize), node, 0);
    }
    ipv4StartNode = node;
  }
  return {
    file,
    mtimeMs,
    size: buf.length,
    buf,
    nodeCount,
    recordSize,
    ipVersion,
    databaseType: String(meta?.database_type ?? "unknown"),
    nodeByteSize,
    treeSize,
    dataSectionStart,
    ipv4StartNode,
  };
}

function dbStub(buf: Buffer, nodeCount: number, recordSize: number, nodeByteSize: number): MmdbDatabase {
  return { file: "", mtimeMs: 0, size: buf.length, buf, nodeCount, recordSize, ipVersion: 6, databaseType: "", nodeByteSize, treeSize: 0, dataSectionStart: 0, ipv4StartNode: 0 };
}

export function lookupMmdbIp(db: MmdbDatabase, ipStr: string): any | null {
  const ipBytes = ipToBytes(ipStr);
  if (!ipBytes) throw new Error("Invalid IPv4 or IPv6 literal.");
  if (ipBytes.length === 16 && db.ipVersion === 4) return null;
  let node = ipBytes.length === 4 && db.ipVersion === 6 ? db.ipv4StartNode : 0;
  const totalBits = ipBytes.length * 8;
  for (let b = 0; b < totalBits; b++) {
    if (node >= db.nodeCount) break;
    const bit = (ipBytes[b >> 3] >> (7 - (b & 7))) & 1;
    node = readMmdbNodeRecord(db, node, bit);
  }
  if (node === db.nodeCount) return null;
  if (node > db.nodeCount) {
    const dataOffset = (node - db.nodeCount) - 16 + db.dataSectionStart;
    if (dataOffset < db.dataSectionStart || dataOffset >= db.buf.length) return null;
    const [record] = decodeMmdbData(db.buf, db.dataSectionStart, dataOffset);
    return record;
  }
  return null;
}

async function resolveMmdbFile(rootDir: string, names: string[]): Promise<string | undefined> {
  const candidates: string[] = [];
  for (const n of names) {
    candidates.push(path.join(rootDir, n));
    candidates.push(path.join(rootDir, "agent-mcp-core", n));
  }
  for (const c of candidates) {
    try {
      await access(c, fsConstants.R_OK);
      const st = await stat(c);
      if (st.isFile()) return c;
    } catch { /* try next */ }
  }
  return undefined;
}

export async function loadMmdb(rootDir: string, kind: "country" | "asn"): Promise<MmdbDatabase | undefined> {
  const names = kind === "asn"
    ? ["ASN.mmdb", "asn.mmdb", "GeoLite2-ASN.mmdb", "geoip-asn.mmdb"]
    : ["Country.mmdb", "country.mmdb", "GeoLite2-Country.mmdb"];
  const file = await resolveMmdbFile(rootDir, names);
  if (!file) return undefined;
  const st = await stat(file);
  const hit = mmdbCache.get(file);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit;
  const parsed = parseMmdbBuffer(await readFile(file), file, st.mtimeMs);
  mmdbCache.set(file, parsed);
  return parsed;
}

export function extractMmdbSummary(countryRec: any, asnRec: any): {
  countryCode: string | null;
  countryName: string | null;
  asn: number | null;
  asnOrg: string | null;
} {
  const countryCode = typeof countryRec?.country?.iso_code === "string"
    ? countryRec.country.iso_code
    : (typeof countryRec?.registered_country?.iso_code === "string" ? countryRec.registered_country.iso_code : (typeof countryRec?.country_code === "string" ? countryRec.country_code : null));
  const countryName = countryRec?.country?.names?.en ?? countryRec?.country?.names?.["zh-CN"] ?? null;
  const rawAsn = asnRec?.autonomous_system_number ?? countryRec?.autonomous_system_number ?? asnRec?.asn;
  const asn = typeof rawAsn === "number" && Number.isFinite(rawAsn) ? rawAsn : (typeof rawAsn === "string" && /^\d+$/.test(rawAsn) ? Number(rawAsn) : null);
  const asnOrg = asnRec?.autonomous_system_organization ?? countryRec?.autonomous_system_organization ?? asnRec?.as_org ?? null;
  return { countryCode, countryName, asn, asnOrg };
}

// ============================================================================
// 2. Pure TypeScript mihomo Binary Rule-Set (.mrs v1) Reader (Zstd + Succinct)
// ============================================================================

export interface MrsDomainSet {
  behavior: "domain";
  count: number;
  leaves: BigUint64Array;
  labelBitmap: BigUint64Array;
  labels: Buffer;
  onePositions: Int32Array;
}

export interface MrsIpCidrSet {
  behavior: "ipcidr";
  count: number;
  ranges: Array<{ from: Uint8Array; to: Uint8Array }>;
}

export type MrsRuleSet = MrsDomainSet | MrsIpCidrSet;

const mrsCache = new Map<string, { mtimeMs: number; size: number; data: MrsRuleSet }>();

function readInt64BEAsNumber(buf: Buffer, offset: number): number {
  const hi = buf.readInt32BE(offset);
  const lo = buf.readUInt32BE(offset + 4);
  const val = hi * 4294967296 + lo;
  if (!Number.isSafeInteger(val) || val < 0) throw new Error("Invalid int64 length in MRS payload.");
  return val;
}

function getBit64(arr: BigUint64Array, i: number): boolean {
  const wordIdx = i >>> 6;
  if (wordIdx >= arr.length) return false;
  return ((arr[wordIdx] >> BigInt(i & 63)) & 1n) !== 0n;
}

function countOnesBefore(onePositions: Int32Array, idx: number): number {
  // Binary search count of elements < idx
  let lo = 0;
  let hi = onePositions.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (onePositions[mid] < idx) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function buildOnePositions(bm: BigUint64Array): Int32Array {
  const pos: number[] = [];
  for (let w = 0; w < bm.length; w++) {
    let word = bm[w];
    const base = w * 64;
    while (word !== 0n) {
      // Find lowest set bit
      let tz = 0;
      let tmp = word & -word;
      while (tmp > 1n) { tmp >>= 1n; tz++; }
      pos.push(base + tz);
      word &= word - 1n;
    }
  }
  return Int32Array.from(pos);
}

export function parseMrsBuffer(compressed: Buffer): MrsRuleSet {
  if (compressed.length > 32 * 1024 * 1024) throw new Error("MRS file exceeds 32 MiB safety limit.");
  if (typeof (zlib as any).zstdDecompressSync !== "function") {
    throw new Error("Node runtime lacks zstdDecompressSync (requires Node >= 22.15).");
  }
  const raw: Buffer = (zlib as any).zstdDecompressSync(compressed, { maxOutputLength: 64 * 1024 * 1024 });
  if (raw.length < 22 || raw[0] !== 0x4d || raw[1] !== 0x52 || raw[2] !== 0x53 || raw[3] !== 1) {
    throw new Error("Invalid MRS v1 magic header.");
  }
  const behaviorByte = raw[4];
  const count = readInt64BEAsNumber(raw, 5);
  const extraLen = readInt64BEAsNumber(raw, 13);
  let pos = 21 + extraLen;
  if (pos >= raw.length) throw new Error("Truncated MRS header.");

  if (behaviorByte === 0) {
    // Domain succinct trie (DomainSet v1)
    if (raw[pos++] !== 1) throw new Error("Unsupported MRS DomainSet version.");
    const leavesLen = readInt64BEAsNumber(raw, pos); pos += 8;
    if (pos + leavesLen * 8 > raw.length) throw new Error("Truncated MRS leaves.");
    const leaves = new BigUint64Array(leavesLen);
    for (let i = 0; i < leavesLen; i++) { leaves[i] = raw.readBigUInt64BE(pos); pos += 8; }

    const bmLen = readInt64BEAsNumber(raw, pos); pos += 8;
    if (pos + bmLen * 8 > raw.length) throw new Error("Truncated MRS labelBitmap.");
    const labelBitmap = new BigUint64Array(bmLen);
    for (let i = 0; i < bmLen; i++) { labelBitmap[i] = raw.readBigUInt64BE(pos); pos += 8; }

    const labelsLen = readInt64BEAsNumber(raw, pos); pos += 8;
    if (pos + labelsLen > raw.length) throw new Error("Truncated MRS labels.");
    const labels = raw.subarray(pos, pos + labelsLen);

    return {
      behavior: "domain",
      count,
      leaves,
      labelBitmap,
      labels,
      onePositions: buildOnePositions(labelBitmap),
    };
  }

  if (behaviorByte === 1) {
    // IPCIDR range set (IpCidrSet v1)
    if (raw[pos++] !== 1) throw new Error("Unsupported MRS IpCidrSet version.");
    const rrLen = readInt64BEAsNumber(raw, pos); pos += 8;
    if (pos + rrLen * 32 > raw.length) throw new Error("Truncated MRS IP ranges.");
    const ranges: Array<{ from: Uint8Array; to: Uint8Array }> = [];
    for (let i = 0; i < rrLen; i++) {
      const from = Uint8Array.from(raw.subarray(pos, pos + 16));
      const to = Uint8Array.from(raw.subarray(pos + 16, pos + 32));
      ranges.push({ from, to });
      pos += 32;
    }
    return { behavior: "ipcidr", count, ranges };
  }

  throw new Error(`Unsupported MRS behavior byte ${behaviorByte}.`);
}

export async function loadMrsFile(file: string): Promise<MrsRuleSet | undefined> {
  try {
    const st = await stat(file);
    if (!st.isFile()) return undefined;
    const hit = mrsCache.get(file);
    if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) return hit.data;
    const data = parseMrsBuffer(await readFile(file));
    mrsCache.set(file, { mtimeMs: st.mtimeMs, size: st.size, data });
    return data;
  } catch {
    return undefined;
  }
}

function selectIthOnePos(onePositions: Int32Array, ith: number): number {
  if (ith < 0) return -1;
  return ith < onePositions.length ? onePositions[ith] : -1;
}

function countZerosBefore(onePositions: Int32Array, idx: number): number {
  return idx - countOnesBefore(onePositions, idx);
}

/** Exact port of mihomo component/trie/DomainSet.Has */
export function mrsDomainSetMatches(ds: MrsDomainSet, rawDomain: string): boolean {
  let key = rawDomain.trim().toLowerCase().replace(/\.$/, "");
  if (!key) return false;
  // Non-ASCII normalization matching mihomo rune-wise reversal
  if (/[^\x00-\x7f]/.test(key)) {
    const runeReversed = [...key].reverse().join("");
    key = Buffer.from(runeReversed, "utf8").reverse().toString("latin1");
  }
  const keyBuf = Buffer.from(key, "utf8");
  const revAt = (idx: number): number => {
    const c = keyBuf[keyBuf.length - 1 - idx];
    return c >= 65 && c <= 90 ? c + 32 : c;
  };

  let nodeId = 0;
  let bmIdx = 0;
  const stack: Array<{ bmIdx: number; index: number }> = [];

  for (let i = 0; i < keyBuf.length; i++) {
    let restart = true;
    while (restart) {
      restart = false;
      const c = revAt(i);
      for (; ; bmIdx++) {
        if (getBit64(ds.labelBitmap, bmIdx)) {
          let backtracked = false;
          while (stack.length > 0) {
            const cursor = stack.pop()!;
            const nextNodeId = countZerosBefore(ds.onePositions, cursor.bmIdx + 1);
            let j = cursor.index;
            for (; j < keyBuf.length && revAt(j) !== 0x2e; j++) { /* advance to '.' */ }
            if (j === keyBuf.length) {
              if (getBit64(ds.leaves, nextNodeId)) return true;
              continue;
            }
            let nextBmIdx = selectIthOnePos(ds.onePositions, nextNodeId - 1) + 1;
            for (; !getBit64(ds.labelBitmap, nextBmIdx); nextBmIdx++) {
              if (ds.labels[nextBmIdx - nextNodeId] === 0x2e) {
                bmIdx = nextBmIdx;
                nodeId = nextNodeId;
                i = j;
                backtracked = true;
                break;
              }
            }
            if (backtracked) break;
          }
          if (backtracked) {
            restart = true;
            break;
          }
          return false;
        }
        const edge = ds.labels[bmIdx - nodeId];
        if (edge === 0x2b) return true; // '+' complexWildcard
        if (edge === 0x2a) { // '*' wildcard
          stack.push({ bmIdx, index: i });
        } else if (edge === c) {
          break;
        }
      }
      if (restart) continue;

      nodeId = bmIdx - nodeId + 1;
      if (i === keyBuf.length - 1) {
        if (getBit64(ds.leaves, nodeId)) return true;
        if (stack.length === 0) return false;
        bmIdx = selectIthOnePos(ds.onePositions, nodeId);
        restart = true;
        continue;
      }
      bmIdx = selectIthOnePos(ds.onePositions, nodeId - 1) + 1;
    }
  }
  return getBit64(ds.leaves, nodeId);
}

function to16ByteMapped(ipStr: string): Uint8Array | null {
  const b = ipToBytes(ipStr);
  if (!b) return null;
  if (b.length === 16) return b;
  const out = new Uint8Array(16);
  out[10] = 0xff;
  out[11] = 0xff;
  out.set(b, 12);
  return out;
}

function cmp16(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 16; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

export function mrsIpCidrSetMatches(is: MrsIpCidrSet, ipStr: string): boolean {
  const target = to16ByteMapped(ipStr);
  if (!target) return false;
  // Binary search or linear scan over sorted IPRanges
  let lo = 0;
  let hi = is.ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const r = is.ranges[mid];
    if (cmp16(target, r.from) < 0) hi = mid - 1;
    else if (cmp16(target, r.to) > 0) lo = mid + 1;
    else return true;
  }
  return false;
}
