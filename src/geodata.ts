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
