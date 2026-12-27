import { constants as fsConstants } from "node:fs";
import { access, readFile, stat } from "node:fs/promises";
import path from "node:path";

export type GeoDomainType = "plain" | "regexp" | "rootDomain" | "full";
export interface GeoDomainEntry { type: GeoDomainType; value: string; attrs?: string[]; }
export interface GeoSiteIndex {
  file: string;
  mtimeMs: number;
  size: number;
  categories: Map<string, { code: string; entries: GeoDomainEntry[] }>;
}

const DOMAIN_TYPES: Record<number, GeoDomainType> = {
  0: "plain",
  1: "regexp",
  2: "rootDomain",
  3: "full",
};

let cached: GeoSiteIndex | null = null;

function readVarint(buf: Buffer, offset: number): [number, number] {
  let result = 0;
  let shift = 0;
  let i = offset;
  while (i < buf.length) {
    const byte = buf[i++];
    result += (byte & 0x7f) * (2 ** shift);
    if ((byte & 0x80) === 0) return [result, i];
    shift += 7;
    if (shift > 53) throw new Error("Malformed protobuf varint in geosite database.");
  }
  throw new Error("Truncated protobuf varint in geosite database.");
}

function skipField(buf: Buffer, offset: number, wireType: number): number {
  if (wireType === 0) return readVarint(buf, offset)[1];
  if (wireType === 1) {
    if (offset + 8 > buf.length) throw new Error("Truncated fixed64 field in geosite database.");
    return offset + 8;
  }
  if (wireType === 2) {
    const [len, next] = readVarint(buf, offset);
    if (len < 0 || next + len > buf.length) throw new Error("Truncated length-delimited field in geosite database.");
    return next + len;
  }
  if (wireType === 5) {
    if (offset + 4 > buf.length) throw new Error("Truncated fixed32 field in geosite database.");
    return offset + 4;
  }
  throw new Error(`Unsupported protobuf wire type ${wireType} in geosite database.`);
}

function parseAttrKey(buf: Buffer, start: number, end: number): string | undefined {
  let i = start;
  while (i < end) {
    const [tag, afterTag] = readVarint(buf, i);
    const fieldNo = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (fieldNo === 1 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > end) throw new Error("Truncated geosite attribute key.");
      return buf.subarray(next, next + len).toString("utf8").toLowerCase();
    }
    i = skipField(buf, afterTag, wireType);
  }
  return undefined;
}

function parseDomainEntry(buf: Buffer, start: number, end: number): GeoDomainEntry | undefined {
  let i = start;
  let dtype = 0;
  let value: string | undefined;
  let attrs: string[] | undefined;
  while (i < end) {
    const [tag, afterTag] = readVarint(buf, i);
    const fieldNo = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (fieldNo === 1 && wireType === 0) {
      const [v, next] = readVarint(buf, afterTag);
      dtype = v;
      i = next;
    } else if (fieldNo === 2 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > end) throw new Error("Truncated geosite domain value.");
      value = buf.subarray(next, next + len).toString("utf8");
      i = next + len;
    } else if (fieldNo === 3 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > end) throw new Error("Truncated geosite domain attribute.");
      const key = parseAttrKey(buf, next, next + len);
      if (key) {
        if (!attrs) attrs = [];
        attrs.push(key);
      }
      i = next + len;
    } else {
      i = skipField(buf, afterTag, wireType);
    }
  }
  if (value === undefined) return undefined;
  return { type: DOMAIN_TYPES[dtype] ?? "plain", value, ...(attrs ? { attrs } : {}) };
}

function parseGeoSiteEntry(buf: Buffer, start: number, end: number): { code: string; entries: GeoDomainEntry[] } | undefined {
  let i = start;
  let code: string | undefined;
  const entries: GeoDomainEntry[] = [];
  while (i < end) {
    const [tag, afterTag] = readVarint(buf, i);
    const fieldNo = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (fieldNo === 1 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > end) throw new Error("Truncated geosite category code.");
      code = buf.subarray(next, next + len).toString("utf8");
      i = next + len;
    } else if (fieldNo === 2 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > end) throw new Error("Truncated geosite domain entry.");
      const d = parseDomainEntry(buf, next, next + len);
      if (d) entries.push(d);
      i = next + len;
    } else {
      i = skipField(buf, afterTag, wireType);
    }
  }
  if (!code) return undefined;
  return { code, entries };
}

export function parseGeoSiteBuffer(buf: Buffer, file = "<memory>", mtimeMs = 0): GeoSiteIndex {
  if (buf.length > 64 * 1024 * 1024) throw new Error("geosite database exceeds the 64 MiB safety limit.");
  const categories = new Map<string, { code: string; entries: GeoDomainEntry[] }>();
  let i = 0;
  while (i < buf.length) {
    const [tag, afterTag] = readVarint(buf, i);
    const fieldNo = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (fieldNo === 1 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > buf.length) throw new Error("Truncated geosite category block.");
      const entry = parseGeoSiteEntry(buf, next, next + len);
      if (entry) categories.set(entry.code.toLowerCase(), entry);
      i = next + len;
    } else {
      i = skipField(buf, afterTag, wireType);
    }
  }
  return { file, mtimeMs, size: buf.length, categories };
}

export async function resolveGeoSitePath(rootDir: string): Promise<string | undefined> {
  const candidates = [
    path.join(rootDir, "geosite.dat"),
    path.join(rootDir, "GeoSite.dat"),
    path.join(rootDir, "agent-mcp-core", "geosite.dat"),
    path.join(rootDir, "agent-mcp-core", "GeoSite.dat"),
  ];
  for (const candidate of candidates) {
    try {
      await access(candidate, fsConstants.R_OK);
      const st = await stat(candidate);
      if (st.isFile()) return candidate;
    } catch { /* try next */ }
  }
  return undefined;
}

export async function loadGeoSite(rootDir: string): Promise<GeoSiteIndex | undefined> {
  const file = await resolveGeoSitePath(rootDir);
  if (!file) return undefined;
  const st = await stat(file);
  if (cached && cached.file === file && cached.mtimeMs === st.mtimeMs && cached.size === st.size) return cached;
  const buf = await readFile(file);
  cached = parseGeoSiteBuffer(buf, file, st.mtimeMs);
  return cached;
}

/** Supports mihomo attribute filter syntax such as `google@cn` or `category-ai-!cn@!cn`. */
export function parseGeoSiteSelector(raw: string): { category: string; attr?: string; negateAttr?: boolean } {
  const trimmed = raw.trim().toLowerCase();
  const at = trimmed.indexOf("@");
  if (at === -1) return { category: trimmed };
  const category = trimmed.slice(0, at);
  const rest = trimmed.slice(at + 1);
  if (rest.startsWith("!") && rest.length > 1) return { category, attr: rest.slice(1), negateAttr: true };
  return { category, attr: rest || undefined, negateAttr: false };
}

export function geoEntryMatchesDomain(entry: GeoDomainEntry, domain: string): boolean {
  const d = domain.toLowerCase().replace(/\.$/, "");
  const v = entry.value.toLowerCase().replace(/\.$/, "");
  if (entry.type === "full") return d === v;
  if (entry.type === "rootDomain") return d === v || d.endsWith(`.${v}`);
  if (entry.type === "plain") return d.includes(v);
  if (entry.type === "regexp") {
    if (entry.value.length > 512) return false;
    try { return new RegExp(entry.value, "i").test(d); } catch { return false; }
  }
  return false;
}

export function geoSiteMatchesDomain(index: GeoSiteIndex, selector: string, domain: string): boolean {
  const { category, attr, negateAttr } = parseGeoSiteSelector(selector);
  const cat = index.categories.get(category);
  if (!cat) return false;
  for (const entry of cat.entries) {
    if (attr) {
      const hasAttr = Boolean(entry.attrs?.includes(attr));
      if (negateAttr ? hasAttr : !hasAttr) continue;
    }
    if (geoEntryMatchesDomain(entry, domain)) return true;
  }
  return false;
}

export function findMatchingGeoCategories(index: GeoSiteIndex, domain: string, limit = 50): Array<{ category: string; count: number; matchedBy: GeoDomainEntry }> {
  const matches: Array<{ category: string; count: number; matchedBy: GeoDomainEntry }> = [];
  for (const [, cat] of index.categories) {
    for (const entry of cat.entries) {
      if (geoEntryMatchesDomain(entry, domain)) {
        matches.push({ category: cat.code.toLowerCase(), count: cat.entries.length, matchedBy: entry });
        break;
      }
    }
    if (matches.length >= limit) break;
  }
  return matches;
}

// ============================================================================
// GeoIP (geoip.dat protobuf) + CIDR / Local Rule-Set / Proxy-Provider Parsers
// ============================================================================

export interface GeoIpCategoryMeta {
  code: string;
  count: number;
  startOffset: number;
  endOffset: number;
}

export interface GeoIpIndex {
  file: string;
  mtimeMs: number;
  size: number;
  buf: Buffer;
  categories: Map<string, GeoIpCategoryMeta>;
}

let cachedGeoIp: GeoIpIndex | null = null;

export function ipToBytes(ipStr: string): Uint8Array | null {
  const s = ipStr.trim();
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) {
    const parts = s.split(".").map(Number);
    if (parts.some((n) => n < 0 || n > 255 || !Number.isInteger(n))) return null;
    return Uint8Array.from(parts);
  }
  if (!s.includes(":")) return null;
  let working = s.toLowerCase();
  const zoneIdx = working.indexOf("%");
  if (zoneIdx >= 0) working = working.slice(0, zoneIdx);
  let v4Tail: Uint8Array | null = null;
  if (working.includes(".")) {
    const lastColon = working.lastIndexOf(":");
    if (lastColon < 0) return null;
    v4Tail = ipToBytes(working.slice(lastColon + 1));
    if (!v4Tail || v4Tail.length !== 4) return null;
    working = `${working.slice(0, lastColon)}:${((v4Tail[0] << 8) | v4Tail[1]).toString(16)}:${((v4Tail[2] << 8) | v4Tail[3]).toString(16)}`;
  }
  const halves = working.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 && missing < 1) return null;
  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let idx = 0; idx < 8; idx++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[idx])) return null;
    const val = parseInt(groups[idx], 16);
    out[idx * 2] = (val >> 8) & 0xff;
    out[idx * 2 + 1] = val & 0xff;
  }
  return out;
}

export function bytesToIp(bytes: Uint8Array): string {
  if (bytes.length === 4) return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  if (bytes.length === 16) {
    const parts: string[] = [];
    for (let i = 0; i < 16; i += 2) parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
    return parts.join(":");
  }
  return "<invalid-ip>";
}

export function ipBytesMatchCidr(target: Uint8Array, network: Uint8Array, prefix: number): boolean {
  if (target.length !== network.length) return false;
  const maxBits = target.length * 8;
  if (prefix < 0 || prefix > maxBits) return false;
  const fullBytes = Math.floor(prefix / 8);
  const remBits = prefix % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (target[i] !== network[i]) return false;
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((target[fullBytes] & mask) !== (network[fullBytes] & mask)) return false;
  }
  return true;
}

export function ipMatchesCidrString(ipStr: string, cidrStr: string): boolean {
  const target = ipToBytes(ipStr);
  if (!target) return false;
  const [netPart, prefixPart] = cidrStr.trim().split("/");
  const net = ipToBytes(netPart);
  const prefix = Number(prefixPart);
  if (!net || !Number.isInteger(prefix)) return false;
  return ipBytesMatchCidr(target, net, prefix);
}

export function parseGeoIpBuffer(buf: Buffer, file = "<memory>", mtimeMs = 0): GeoIpIndex {
  if (buf.length > 64 * 1024 * 1024) throw new Error("geoip database exceeds the 64 MiB safety limit.");
  const categories = new Map<string, GeoIpCategoryMeta>();
  let i = 0;
  while (i < buf.length) {
    const [tag, afterTag] = readVarint(buf, i);
    const fieldNo = Math.floor(tag / 8);
    const wireType = tag & 7;
    if (fieldNo === 1 && wireType === 2) {
      const [len, next] = readVarint(buf, afterTag);
      if (next + len > buf.length) throw new Error("Truncated geoip category block.");
      const end = next + len;
      let j = next;
      let code: string | undefined;
      let count = 0;
      while (j < end) {
        const [t2, a2] = readVarint(buf, j);
        const f2 = Math.floor(t2 / 8);
        const w2 = t2 & 7;
        if (f2 === 1 && w2 === 2) {
          const [l2, n2] = readVarint(buf, a2);
          if (n2 + l2 > end) throw new Error("Truncated geoip country code.");
          code = buf.subarray(n2, n2 + l2).toString("utf8");
          j = n2 + l2;
        } else if (f2 === 2 && w2 === 2) {
          const [l2, n2] = readVarint(buf, a2);
          if (n2 + l2 > end) throw new Error("Truncated geoip CIDR entry.");
          count++;
          j = n2 + l2;
        } else {
          j = skipField(buf, a2, w2);
        }
      }
      if (code) categories.set(code.toLowerCase(), { code, count, startOffset: next, endOffset: end });
      i = end;
    } else {
      i = skipField(buf, afterTag, wireType);
    }
  }
  return { file, mtimeMs, size: buf.length, buf, categories };
}

export async function resolveGeoIpPath(rootDir: string): Promise<string | undefined> {
  const candidates = [
    path.join(rootDir, "geoip.dat"),
    path.join(rootDir, "GeoIP.dat"),
    path.join(rootDir, "agent-mcp-core", "geoip.dat"),
    path.join(rootDir, "agent-mcp-core", "GeoIP.dat"),
  ];
  for (const candidate of candidates) {
    try {
      await access(candidate, fsConstants.R_OK);
      const st = await stat(candidate);
      if (st.isFile()) return candidate;
    } catch { /* try next */ }
  }
  return undefined;
}

export async function loadGeoIp(rootDir: string): Promise<GeoIpIndex | undefined> {
  const file = await resolveGeoIpPath(rootDir);
  if (!file) return undefined;
  const st = await stat(file);
  if (cachedGeoIp && cachedGeoIp.file === file && cachedGeoIp.mtimeMs === st.mtimeMs && cachedGeoIp.size === st.size) return cachedGeoIp;
  const buf = await readFile(file);
  cachedGeoIp = parseGeoIpBuffer(buf, file, st.mtimeMs);
  return cachedGeoIp;
}

export function listGeoIpCidrs(index: GeoIpIndex, code: string, offset = 0, limit = 50): string[] {
  const meta = index.categories.get(code.toLowerCase());
  if (!meta) return [];
  const out: string[] = [];
  let seen = 0;
  let j = meta.startOffset;
  while (j < meta.endOffset) {
    const [t2, a2] = readVarint(index.buf, j);
    const f2 = Math.floor(t2 / 8);
    const w2 = t2 & 7;
    if (f2 === 2 && w2 === 2) {
      const [l2, n2] = readVarint(index.buf, a2);
      if (seen >= offset && out.length < limit) {
        let k = n2;
        let ipBytes: Uint8Array | null = null;
        let prefix = 0;
        while (k < n2 + l2) {
          const [t3, a3] = readVarint(index.buf, k);
          const f3 = Math.floor(t3 / 8);
          const w3 = t3 & 7;
          if (f3 === 1 && w3 === 2) {
            const [l3, n3] = readVarint(index.buf, a3);
            ipBytes = index.buf.subarray(n3, n3 + l3);
            k = n3 + l3;
          } else if (f3 === 2 && w3 === 0) {
            const [v3, n3] = readVarint(index.buf, a3);
            prefix = v3;
            k = n3;
          } else {
            k = skipField(index.buf, a3, w3);
          }
        }
        if (ipBytes) out.push(`${bytesToIp(ipBytes)}/${prefix}`);
      }
      seen++;
      if (out.length >= limit) break;
      j = n2 + l2;
    } else {
      j = skipField(index.buf, a2, w2);
    }
  }
  return out;
}

export function geoIpCategoryMatchesIp(index: GeoIpIndex, code: string, targetBytes: Uint8Array): string | null {
  const lower = code.trim().toLowerCase();
  const normalized = lower === "lan" && !index.categories.has("lan") && index.categories.has("private") ? "private" : lower;
  const meta = index.categories.get(normalized);
  if (!meta) return null;
  let j = meta.startOffset;
  while (j < meta.endOffset) {
    const [t2, a2] = readVarint(index.buf, j);
    const f2 = Math.floor(t2 / 8);
    const w2 = t2 & 7;
    if (f2 === 2 && w2 === 2) {
      const [l2, n2] = readVarint(index.buf, a2);
      let k = n2;
      let ipBytes: Uint8Array | null = null;
      let prefix = 0;
      while (k < n2 + l2) {
        const [t3, a3] = readVarint(index.buf, k);
        const f3 = Math.floor(t3 / 8);
        const w3 = t3 & 7;
        if (f3 === 1 && w3 === 2) {
          const [l3, n3] = readVarint(index.buf, a3);
          ipBytes = index.buf.subarray(n3, n3 + l3);
          k = n3 + l3;
        } else if (f3 === 2 && w3 === 0) {
          const [v3, n3] = readVarint(index.buf, a3);
          prefix = v3;
          k = n3;
        } else {
          k = skipField(index.buf, a3, w3);
        }
      }
      if (ipBytes && ipBytes.length === targetBytes.length && ipBytesMatchCidr(targetBytes, ipBytes, prefix)) {
        return `${bytesToIp(ipBytes)}/${prefix}`;
      }
      j = n2 + l2;
    } else {
      j = skipField(index.buf, a2, w2);
    }
  }
  return null;
}

export function findMatchingGeoIpCategories(index: GeoIpIndex, ipStr: string, limit = 20): Array<{ category: string; count: number; matchedCidr: string }> {
  const targetBytes = ipToBytes(ipStr);
  if (!targetBytes) throw new Error("Invalid IPv4 or IPv6 literal.");
  const matches: Array<{ category: string; count: number; matchedCidr: string }> = [];
  for (const [, meta] of index.categories) {
    const hit = geoIpCategoryMatchesIp(index, meta.code, targetBytes);
    if (hit) {
      matches.push({ category: meta.code.toLowerCase(), count: meta.count, matchedCidr: hit });
      if (matches.length >= limit) break;
    }
  }
  return matches;
}

export function resolveSafeSubpath(rootDir: string, relativePath: string): string | null {
  if (!relativePath || typeof relativePath !== "string" || relativePath.includes("\0")) return null;
  const resolvedRoot = path.resolve(rootDir);
  const resolved = path.resolve(resolvedRoot, relativePath);
  if (resolved !== resolvedRoot && !resolved.startsWith(resolvedRoot + path.sep)) return null;
  return resolved;
}

export function ruleSetEntryMatchesDomain(behavior: string, entry: string, domain: string): boolean {
  const b = behavior.toLowerCase();
  const raw = entry.trim();
  if (!raw || raw.startsWith("#")) return false;
  if (b === "domain") {
    const pat = raw.toLowerCase().replace(/\.$/, "");
    if (pat.startsWith("+.")) {
      const root = pat.slice(2);
      return domain === root || domain.endsWith(`.${root}`);
    }
    if (pat.startsWith(".")) {
      const root = pat.slice(1);
      return domain.endsWith(`.${root}`);
    }
    if (pat.includes("*")) {
      const re = new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^.]*") + "$");
      return re.test(domain);
    }
    return domain === pat;
  }
  if (b === "classical") {
    const parts = raw.split(/\s*,\s*/);
    if (parts.length < 2) return false;
    const t = parts[0].toUpperCase();
    const p = parts[1].toLowerCase().replace(/\.$/, "");
    if (t === "DOMAIN") return domain === p;
    if (t === "DOMAIN-SUFFIX") return domain === p || domain.endsWith(`.${p}`);
    if (t === "DOMAIN-KEYWORD") return domain.includes(p);
    if (t === "DOMAIN-WILDCARD") return new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$").test(domain);
    if (t === "DOMAIN-REGEX") { try { return new RegExp(parts[1], "i").test(domain); } catch { return false; } }
  }
  return false;
}

export function ruleSetEntryMatchesIp(behavior: string, entry: string, ipStr: string): boolean {
  const b = behavior.toLowerCase();
  const raw = entry.trim();
  if (!raw || raw.startsWith("#")) return false;
  if (b === "ipcidr") {
    return ipMatchesCidrString(ipStr, raw);
  }
  if (b === "classical") {
    const parts = raw.split(/\s*,\s*/);
    if (parts.length < 2) return false;
    const t = parts[0].toUpperCase();
    if (t === "IP-CIDR" || t === "IP-CIDR6") return ipMatchesCidrString(ipStr, parts[1]);
  }
  return false;
}

