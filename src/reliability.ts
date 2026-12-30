import { readFile } from "node:fs/promises";
import path from "node:path";
import { isLoopback } from "./redact.js";
import type { Vault } from "./safety.js";
import { object } from "./schema.js";
import type { SecurityGrade } from "./security_stall.js";

export interface NodeReliabilityRecord {
  name: string;
  profile: string;
  totalProbes: number;
  successCount: number;
  timeoutCount: number;
  consecutiveTimeouts: number;
  lastDelayMs: number | null;
  lastProbedAt: number;
  recentDelaysMs: number[];
}

export interface NodeReliabilityMetrics {
  totalProbes: number;
  successRate: number;
  consecutiveTimeouts: number;
  p50DelayMs: number | null;
  p95DelayMs: number | null;
  jitterMs: number | null;
  isFlapping: boolean;
  stabilityBonus: number;
}

const MAX_TRACKED_NODES = 300;
const MAX_RECENT_SAMPLES = 30;
const WEAK_CIPHER_QUICK_RE = /^(?:none|plain|table|rc4|rc4-md5|rc4-md5-6|des-cfb|bf-cfb|cast5-cfb|salsa20|chacha20|seed-cfb|idea-cfb|rc2-cfb|camellia-\d+-cfb|aes-\d+-cfb|aes-\d+-ctr)$/i;

function ledgerFilePath(out: Vault): string {
  return path.join(out.paths.root, "agent-reliability.json");
}

async function readLedgerMap(out: Vault): Promise<Record<string, NodeReliabilityRecord>> {
  const raw = await readFile(ledgerFilePath(out), "utf8").catch(() => "");
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    return object(parsed?.records);
  } catch {
    return {};
  }
}

async function writeLedgerMap(out: Vault, records: Record<string, NodeReliabilityRecord>) {
  const entries = Object.entries(records)
    .sort(([, a], [, b]) => (b.lastProbedAt ?? 0) - (a.lastProbedAt ?? 0))
    .slice(0, MAX_TRACKED_NODES);
  const trimmed = Object.fromEntries(entries);
  await out.atomic(
    ledgerFilePath(out),
    JSON.stringify({ version: 1, updatedAt: Date.now(), records: trimmed }, null, 2) + "\n",
  );
}

function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

export function computeReliabilityMetrics(rec: NodeReliabilityRecord | undefined): NodeReliabilityMetrics {
  if (!rec || rec.totalProbes <= 0) {
    return {
      totalProbes: 0,
      successRate: 1,
      consecutiveTimeouts: 0,
      p50DelayMs: null,
      p95DelayMs: null,
      jitterMs: null,
      isFlapping: false,
      stabilityBonus: 0,
    };
  }
  const successRate = Math.round((rec.successCount / rec.totalProbes) * 1000) / 1000;
  const samples = Array.isArray(rec.recentDelaysMs)
    ? rec.recentDelaysMs.filter((x) => typeof x === "number" && x > 0)
    : [];
  const sorted = [...samples].sort((a, b) => a - b);
  const p50 = sorted.length > 0 ? percentile(sorted, 0.5) : null;
  const p95 = sorted.length > 0 ? percentile(sorted, 0.95) : null;
  const jitter = p50 !== null && p95 !== null ? Math.max(0, p95 - p50) : null;

  const isFlapping = (rec.totalProbes >= 3 && successRate < 0.75)
    || rec.consecutiveTimeouts >= 2
    || (sorted.length >= 3 && jitter !== null && jitter > 180);

  let stabilityBonus = 0;
  if (isFlapping) {
    stabilityBonus = -110;
  } else if (rec.totalProbes >= 2 && successRate >= 0.95 && (jitter === null || jitter <= 60)) {
    stabilityBonus = 35;
  } else if (rec.totalProbes >= 2 && successRate >= 0.8) {
    stabilityBonus = 10;
  }

  return {
    totalProbes: rec.totalProbes,
    successRate,
    consecutiveTimeouts: rec.consecutiveTimeouts,
    p50DelayMs: p50,
    p95DelayMs: p95,
    jitterMs: jitter,
    isFlapping,
    stabilityBonus,
  };
}

/**
 * Redacted passive reliability recorder: stores only node name, timestamps, and latency numbers
 * (never server hostnames, IPs, ports, or credentials).
 */
export async function recordProbeSamples(
  out: Vault,
  profileUid: string | undefined,
  delayByNode: Record<string, number>,
): Promise<Map<string, NodeReliabilityMetrics>> {
  const prof = profileUid || "default";
  const now = Date.now();
  const entries = Object.entries(delayByNode).filter(
    ([name]) => name && !["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].includes(name),
  );
  const resultMap = new Map<string, NodeReliabilityMetrics>();
  if (!entries.length) return resultMap;

  try {
    const records = await readLedgerMap(out);
    for (const [name, rawDelay] of entries) {
      const key = `${prof}::${name}`;
      const prev: NodeReliabilityRecord = records[key] ?? {
        name,
        profile: prof,
        totalProbes: 0,
        successCount: 0,
        timeoutCount: 0,
        consecutiveTimeouts: 0,
        lastDelayMs: null,
        lastProbedAt: now,
        recentDelaysMs: [],
      };
      const alive = typeof rawDelay === "number" && Number.isFinite(rawDelay) && rawDelay > 0;
      const nextRecent = alive
        ? [...(Array.isArray(prev.recentDelaysMs) ? prev.recentDelaysMs : []), Math.round(rawDelay)].slice(-MAX_RECENT_SAMPLES)
        : (Array.isArray(prev.recentDelaysMs) ? prev.recentDelaysMs : []);

      const updated: NodeReliabilityRecord = {
        name,
        profile: prof,
        totalProbes: (prev.totalProbes ?? 0) + 1,
        successCount: (prev.successCount ?? 0) + (alive ? 1 : 0),
        timeoutCount: (prev.timeoutCount ?? 0) + (alive ? 0 : 1),
        consecutiveTimeouts: alive ? 0 : (prev.consecutiveTimeouts ?? 0) + 1,
        lastDelayMs: alive ? Math.round(rawDelay) : null,
        lastProbedAt: now,
        recentDelaysMs: nextRecent,
      };
      records[key] = updated;
      resultMap.set(name, computeReliabilityMetrics(updated));
    }
    await writeLedgerMap(out, records);
  } catch {
    // Non-fatal if directory is read-only (e.g. immutable container mount)
  }
  return resultMap;
}

export async function loadProfileReliabilityMap(
  out: Vault,
  profileUid: string | undefined,
): Promise<Map<string, NodeReliabilityMetrics>> {
  const prof = profileUid || "default";
  const records = await readLedgerMap(out);
  const map = new Map<string, NodeReliabilityMetrics>();
  for (const rec of Object.values(records)) {
    if (rec && rec.profile === prof && typeof rec.name === "string") {
      map.set(rec.name, computeReliabilityMetrics(rec));
    }
  }
  return map;
}

/**
 * Lightweight in-memory security grade evaluator for 4D `select_optimal_proxy`
 * so Grade-F (MITM skip-cert-verify / weak cipher / plaintext) nodes are penalized or excluded.
 */
export function evaluateQuickProxySecurityGrade(
  p: Record<string, any> | undefined,
  globalFingerprint: string | null,
): SecurityGrade {
  if (!p) return "A";
  const type = String(p.type ?? "").toLowerCase();
  const cipher = typeof p.cipher === "string" ? p.cipher.trim() : "";
  const realityEnabled = Boolean(p["reality-opts"] && typeof p["reality-opts"] === "object" && Object.keys(p["reality-opts"]).length > 0);
  const tlsEnabled = ["trojan", "anytls", "hysteria", "hysteria2", "tuic"].includes(type) || realityEnabled || p.tls === true;
  const serverStr = typeof p.server === "string" ? p.server.trim() : "";
  const isLocal = Boolean(serverStr && (isLoopback(serverStr) || serverStr === "localhost"));

  const hasDialerProxy = typeof p["dialer-proxy"] === "string" && p["dialer-proxy"].trim().length > 0;
  if (p["skip-cert-verify"] === true && tlsEnabled && !realityEnabled) return "F";
  if ((type === "http" || type === "socks5") && !tlsEnabled && !isLocal) return hasDialerProxy ? "B" : "F";
  if ((type === "ss" || type === "ssr") && (!cipher || WEAK_CIPHER_QUICK_RE.test(cipher))) return "F";
  if (type === "vmess" && cipher && (WEAK_CIPHER_QUICK_RE.test(cipher) || (cipher.toLowerCase() === "none" && !tlsEnabled))) return "F";
  if (type === "vmess" && Number(p.alterId ?? 0) > 0) return "C";
  const effectiveFp = (typeof p["client-fingerprint"] === "string" && p["client-fingerprint"].trim()) || globalFingerprint;
  if ((["vless", "trojan", "anytls"].includes(type) || (type === "vmess" && tlsEnabled)) && !effectiveFp) return "B";
  return "A";
}

export async function handleInspectNodeReliability(out: Vault, v: Record<string, any>) {
  const action = String(v.action ?? "inspect");
  if (!["inspect", "reset"].includes(action)) {
    throw new Error("inspect_node_reliability action must be 'inspect' or 'reset'.");
  }
  const idx = await out.profileIndex().catch(() => ({ current: undefined as string | undefined }));
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;

  if (action === "reset") {
    if (!v.confirm) {
      throw new Error("CONFIRMATION_REQUIRED: resetting reliability telemetry requires confirm.");
    }
    let removedCount = 0;
    await out.withState(async () => {
      const records = await readLedgerMap(out);
      const next: Record<string, NodeReliabilityRecord> = {};
      for (const [k, rec] of Object.entries(records)) {
        if (sel && !v.all_profiles && rec?.profile !== sel) {
          next[k] = rec;
        } else {
          removedCount++;
        }
      }
      await writeLedgerMap(out, next);
    });
    return { ok: true, reset: true, profile: v.all_profiles ? "all" : (sel ?? null), removedCount };
  }

  const records = await readLedgerMap(out);
  const filtered = Object.values(records)
    .filter((r) => r && typeof r.name === "string" && (!sel || v.all_profiles === true || r.profile === sel))
    .map((r) => {
      const metrics = computeReliabilityMetrics(r);
      return {
        name: r.name,
        profile: r.profile,
        lastDelayMs: r.lastDelayMs,
        lastProbedAt: new Date(r.lastProbedAt).toISOString(),
        ...metrics,
      };
    });

  filtered.sort((a, b) => b.successRate - a.successRate || (a.p95DelayMs ?? 99999) - (b.p95DelayMs ?? 99999) || a.name.localeCompare(b.name));
  const flappingNodes = filtered.filter((n) => n.isFlapping);
  const topStableNodes = filtered.filter((n) => !n.isFlapping && n.totalProbes >= 1 && n.lastDelayMs !== null).slice(0, 10);

  return {
    profile: sel ?? null,
    trackedNodeCount: filtered.length,
    flappingNodeCount: flappingNodes.length,
    flappingNodes,
    topStableNodes,
    nodes: filtered,
    privacyNote: "Ledger stores only node names, probe counts, and millisecond latencies (zero endpoints or credentials).",
  };
}
