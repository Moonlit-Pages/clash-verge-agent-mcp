import http from "node:http";
import tls from "node:tls";
import path from "node:path";
import { readdir, readFile, stat } from "node:fs/promises";
import { isIP } from "node:net";
import { clip, hash, type Vault } from "./safety.js";
import { parseConfig, serializeConfig, object } from "./schema.js";
import { MihomoClient } from "./client.js";
import { isAllowedDrainSuffix, isLoopback, redact, redactText } from "./redact.js";
import { classifyNodeReputation, RESIDENTIAL_NODE_RE, type ReputationTier } from "./recipes.js";
import { extractMmdbSummary, loadMmdb, lookupMmdbIp } from "./mmdb_mrs.js";
import { readClientRuntimeConfigs, resolveItemAbsolutePath } from "./drivers.js";
import { evaluateQuickProxySecurityGrade, recordProbeSamples } from "./reliability.js";

export interface ControllerTarget {
  controller?: string;
  unix_socket?: string;
  named_pipe?: string;
}

function isSafeLoopbackController(raw: unknown): raw is string {
  if (typeof raw !== "string" || !raw.trim()) return false;
  try {
    const u = new URL(raw.startsWith("http://") || raw.startsWith("https://") ? raw : `http://${raw}`);
    return isLoopback(u.hostname) && !u.username && !u.password && Number(u.port) > 0;
  } catch {
    return false;
  }
}

/**
 * Resolve local controller endpoint and secret without ever exposing the secret in outputs.
 * Precedence:
 * 1. Explicit call arguments (controller / named_pipe / unix_socket)
 * 2. Environment variables (CLASH_VERGE_CONTROLLER / CLASH_VERGE_NAMED_PIPE / CLASH_VERGE_UNIX_SOCKET)
 * 3. Safe read-only auto-discovery from CLASH_VERGE_DIR/clash-verge.yaml or config.yaml (only loopback, Unix socket, or Windows named pipe)
 * 4. Fallback 127.0.0.1:9097
 */
export async function resolveControllerClient(
  out: Vault,
  target: ControllerTarget,
  signal?: AbortSignal,
  timeout = 5000,
): Promise<{ client: MihomoClient; transport: "http" | "unix" | "pipe"; autoDiscovered: boolean }> {
  const explicitEndpoint = target.controller
    || (target.named_pipe ? `pipe:${target.named_pipe}` : undefined)
    || (target.unix_socket ? `unix:${target.unix_socket}` : undefined)
    || process.env.CLASH_VERGE_CONTROLLER
    || (process.env.CLASH_VERGE_NAMED_PIPE ? `pipe:${process.env.CLASH_VERGE_NAMED_PIPE}` : undefined)
    || (process.env.CLASH_VERGE_UNIX_SOCKET ? `unix:${process.env.CLASH_VERGE_UNIX_SOCKET}` : undefined);

  const discoveredCandidates: string[] = [];
  let discoveredSecret: string | undefined;
  if (!explicitEndpoint || !process.env.CLASH_VERGE_SECRET) {
    const rtConfigs = await readClientRuntimeConfigs(out.paths.root);
    for (const data of rtConfigs) {
      if (!discoveredSecret && typeof data.secret === "string" && data.secret.length > 0) {
        discoveredSecret = data.secret;
      }
      if (!explicitEndpoint) {
        if (
          process.platform === "win32"
          && typeof data["external-controller-pipe"] === "string"
          && /^\\\\\.\\pipe\\[A-Za-z0-9._-]+(?:\\[A-Za-z0-9._-]+)?$/.test(data["external-controller-pipe"])
          && !data["external-controller-pipe"].includes("..")
        ) {
          const ep = `pipe:${data["external-controller-pipe"]}`;
          if (!discoveredCandidates.includes(ep)) discoveredCandidates.push(ep);
        }
        if (process.platform !== "win32" && typeof data["external-controller-unix"] === "string" && data["external-controller-unix"].startsWith("/")) {
          const ep = `unix:${data["external-controller-unix"]}`;
          if (!discoveredCandidates.includes(ep)) discoveredCandidates.push(ep);
        }
        if (isSafeLoopbackController(data["external-controller"])) {
          const ep = data["external-controller"];
          if (!discoveredCandidates.includes(ep)) discoveredCandidates.push(ep);
        }
      }
    }
  }

  const secret = process.env.CLASH_VERGE_SECRET || discoveredSecret;
  if (!explicitEndpoint && discoveredCandidates.length > 1) {
    for (let i = 0; i < discoveredCandidates.length; i++) {
      const ep = discoveredCandidates[i];
      const candidateClient = new MihomoClient({ endpoint: ep, secret, timeout: Math.min(timeout, 2500), signal });
      const transport = candidateClient.namedPipe ? "pipe" : candidateClient.unixSocket ? "unix" : "http";
      if (i === discoveredCandidates.length - 1) {
        return { client: new MihomoClient({ endpoint: ep, secret, timeout, signal }), transport, autoDiscovered: true };
      }
      try {
        await candidateClient.get("/version");
        return { client: new MihomoClient({ endpoint: ep, secret, timeout, signal }), transport, autoDiscovered: true };
      } catch {
        // EACCES on SYSTEM-owned pipe or offline primary IPC -> fall back to loopback HTTP candidate
      }
    }
  }

  const allowLanReadOnly = process.env.CLASH_VERGE_ALLOW_LAN_READONLY === "1";
  const finalEndpoint = explicitEndpoint || discoveredCandidates[0] || "127.0.0.1:9097";
  const c = new MihomoClient({ endpoint: finalEndpoint, secret, allowLanReadOnly, timeout, signal });
  const transport = c.namedPipe ? "pipe" : c.unixSocket ? "unix" : "http";
  return { client: c, transport, autoDiscovered: !explicitEndpoint && discoveredCandidates.length > 0 };
}

export function ensurePublicHostname(value: string): string {
  const trimmed = value.trim().replace(/\.$/, "").toLowerCase();
  if (!trimmed || trimmed.length > 253 || trimmed.includes("*") || trimmed.includes("/") || trimmed.includes(":")) {
    throw new Error("Invalid domain.");
  }
  if (trimmed === "localhost" || trimmed.endsWith(".localhost") || isIP(trimmed) > 0) {
    throw new Error("Refusing loopback or literal IP in diagnostic domain probe.");
  }
  let parsed: URL;
  try { parsed = new URL(`http://${trimmed}`); } catch { throw new Error("Invalid domain."); }
  if (parsed.hostname.toLowerCase() !== trimmed) throw new Error("Invalid domain.");
  return trimmed;
}

export async function handleQueryDns(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const name = ensurePublicHostname(String(v.name ?? ""));
  const qtype = String(v.type ?? "A").toUpperCase();
  if (!["A", "AAAA", "CNAME", "TXT", "HTTPS", "MX", "NS"].includes(qtype)) throw new Error("Unsupported DNS record type.");
  const { client } = await resolveControllerClient(out, v, signal);
  const res = await client.get(`/dns/query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(qtype)}`);
  const answers = Array.isArray(res?.Answer)
    ? res.Answer.slice(0, 32).map((a: any) => ({ name: a?.name ?? name, type: a?.type ?? null, ttl: a?.TTL ?? null, data: typeof a?.data === "string" ? a.data : String(a?.data ?? "") }))
    : [];
  return {
    name,
    type: qtype,
    status: res?.Status ?? 0,
    authenticatedData: Boolean(res?.AD),
    answerCount: answers.length,
    answers,
    authorityCount: Array.isArray(res?.Authority) ? res.Authority.length : 0,
  };
}

export async function handleTestDelay(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const target = String(v.target ?? "").trim();
  if (!target) throw new Error("target is required.");
  const testUrl = typeof v.url === "string" && v.url.trim() ? v.url.trim() : "https://www.gstatic.com/generate_204";
  let parsedUrl: URL;
  try { parsedUrl = new URL(testUrl); } catch { throw new Error("Invalid healthcheck URL."); }
  if (!["http:", "https:"].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password || isLoopback(parsedUrl.hostname)) {
    throw new Error("Healthcheck URL must be an unauthenticated public http(s) endpoint.");
  }
  const timeout = Math.max(200, Math.min(15000, Math.trunc(v.timeout ?? 5000)));
  const { client } = await resolveControllerClient(out, v, signal, timeout + 3000);
  const proxiesResp = await client.get("/proxies");
  const entry = object(proxiesResp?.proxies)[target];
  if (!entry) throw new Error(`Target '${target}' not found in live controller.`);
  const isGroup = Array.isArray(entry.all);
  const kind = v.kind && v.kind !== "auto" ? v.kind : (isGroup ? "group" : "proxy");
  const qs = `url=${encodeURIComponent(testUrl)}&timeout=${timeout}`;
  const idxForLedger = await out.profileIndex().catch(() => ({ current: undefined as string | undefined }));
  const profUid = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idxForLedger.current;
  if (kind === "group") {
    const delays = object(await client.get(`/group/${encodeURIComponent(target)}/delay?${qs}`));
    const recordSamples: Record<string, number> = {};
    for (const m of (Array.isArray(entry.all) ? entry.all : Object.keys(delays))) {
      if (typeof m === "string") recordSamples[m] = typeof delays[m] === "number" ? delays[m] : 0;
    }
    await recordProbeSamples(out, profUid, recordSamples);
    return { target, kind: "group", groupType: entry.type ?? null, now: entry.now ?? null, url: testUrl, timeout, delays };
  }
  const single = await client.get(`/proxies/${encodeURIComponent(target)}/delay?${qs}`);
  await recordProbeSamples(out, profUid, { [target]: typeof single?.delay === "number" ? single.delay : 0 });
  return { target, kind: "proxy", proxyType: entry.type ?? null, url: testUrl, timeout, delay: single?.delay ?? null };
}

export async function handleVerifyRoute(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  let targetUrl: URL;
  if (typeof v.url === "string" && v.url.trim()) {
    try { targetUrl = new URL(v.url.trim()); } catch { throw new Error("Invalid probe URL."); }
  } else if (typeof v.domain === "string" && v.domain.trim()) {
    const host = ensurePublicHostname(v.domain);
    const reqPath = typeof v.path === "string" && v.path.startsWith("/") ? v.path : "/";
    targetUrl = new URL(`https://${host}${reqPath}`);
  } else {
    throw new Error("Provide url or domain for verify_route.");
  }
  if (!["http:", "https:"].includes(targetUrl.protocol) || targetUrl.username || targetUrl.password) {
    throw new Error("verify_route only accepts unauthenticated http(s) URLs.");
  }
  const host = ensurePublicHostname(targetUrl.hostname);
  const method = v.method === "GET" ? "GET" : "HEAD";
  const timeout = Math.max(500, Math.min(20000, Math.trunc(v.timeout ?? 8000)));
  const { client } = await resolveControllerClient(out, v, signal, Math.max(5000, timeout));
  const configs = await client.get("/configs");
  const mixedPort = Number(configs?.["mixed-port"]);
  if (!Number.isInteger(mixedPort) || mixedPort < 1 || mixedPort > 65535) {
    throw new Error("Live controller does not expose a valid mixed-port for loopback probing.");
  }

  const beforeSnap = await client.get("/connections").catch(() => ({ connections: [] }));
  const beforeIds = new Set<string>((beforeSnap?.connections ?? []).map((c: any) => String(c?.id)));
  const reqPath = `${targetUrl.pathname || "/"}${targetUrl.search || ""}`;
  const targetPort = Number(targetUrl.port) || (targetUrl.protocol === "https:" ? 443 : 80);

  const probeResult = await new Promise<{ statusCode: number | null; statusLine: string | null; matchedConnections: any[]; probeError?: string }>((resolve) => {
    let settled = false;
    const finish = (res: { statusCode: number | null; statusLine: string | null; matchedConnections: any[]; probeError?: string }) => {
      if (!settled) { settled = true; resolve(res); }
    };
    const captureConnections = async () => {
      const snap = await client.get("/connections").catch(() => ({ connections: [] }));
      const list: any[] = Array.isArray(snap?.connections) ? snap.connections : [];
      const matching = list.filter((c) => {
        const h = String(c?.metadata?.host || c?.metadata?.sniffHost || "").toLowerCase();
        return h === host;
      });
      const fresh = matching.filter((c) => !beforeIds.has(String(c?.id)));
      const chosen = fresh.length ? fresh : matching;
      return chosen.slice(0, 5).map((c) => ({
        id: String(c.id),
        host: c.metadata?.host || c.metadata?.sniffHost || host,
        destination: c.metadata?.destinationIP || null,
        destinationPort: c.metadata?.destinationPort || null,
        network: c.metadata?.network || null,
        rule: c.rule || null,
        rulePayload: c.rulePayload || null,
        chains: Array.isArray(c.chains) ? c.chains : [],
      }));
    };

    if (targetUrl.protocol === "http:") {
      const req = http.request({
        host: "127.0.0.1",
        port: mixedPort,
        method,
        path: targetUrl.toString(),
        headers: { Host: targetUrl.host, "User-Agent": "clash-verge-agent-mcp/0.3.0", Connection: "keep-alive" },
        signal,
      }, async (res) => {
        const conns = await captureConnections();
        res.destroy();
        finish({ statusCode: res.statusCode ?? null, statusLine: `HTTP/${res.httpVersion} ${res.statusCode ?? ""}`.trim(), matchedConnections: conns });
      });
      req.setTimeout(timeout, async () => {
        const conns = await captureConnections();
        req.destroy();
        finish({ statusCode: null, statusLine: null, matchedConnections: conns, probeError: "timeout" });
      });
      req.on("error", async (e) => {
        const conns = await captureConnections();
        finish({ statusCode: null, statusLine: null, matchedConnections: conns, probeError: redactText(e.message, 200) });
      });
      req.end();
      return;
    }

    const connectReq = http.request({
      host: "127.0.0.1",
      port: mixedPort,
      method: "CONNECT",
      path: `${host}:${targetPort}`,
      headers: { Host: `${host}:${targetPort}` },
      signal,
    });
    connectReq.setTimeout(timeout, () => {
      connectReq.destroy();
      finish({ statusCode: null, statusLine: null, matchedConnections: [], probeError: "connect_timeout" });
    });
    connectReq.on("error", (e) => finish({ statusCode: null, statusLine: null, matchedConnections: [], probeError: redactText(e.message, 200) }));
    connectReq.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return finish({ statusCode: res.statusCode ?? null, statusLine: `CONNECT ${res.statusCode}`, matchedConnections: [], probeError: `CONNECT returned ${res.statusCode}` });
      }
      const tlsSock = tls.connect({ socket, servername: host, rejectUnauthorized: true }, () => {
        tlsSock.write(`${method} ${reqPath} HTTP/1.1\r\nHost: ${targetUrl.host}\r\nUser-Agent: clash-verge-agent-mcp/0.3.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`);
      });
      let buf = "";
      let captured = false;
      const doneTls = async (errNote?: string) => {
        if (captured) return;
        captured = true;
        const conns = await captureConnections();
        const firstLine = buf.split("\r\n")[0] || null;
        const codeMatch = firstLine?.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
        try { tlsSock.destroy(); } catch { /* ignore */ }
        finish({
          statusCode: codeMatch ? Number(codeMatch[1]) : null,
          statusLine: firstLine,
          matchedConnections: conns,
          ...(errNote ? { probeError: errNote } : {}),
        });
      };
      tlsSock.setTimeout(timeout, () => { void doneTls("tls_timeout"); });
      tlsSock.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        if (buf.includes("\r\n\r\n") || buf.length >= 4096) void doneTls();
      });
      tlsSock.on("error", (e) => { void doneTls(redactText(e.message, 200)); });
      tlsSock.on("end", () => { void doneTls(); });
    });
    connectReq.end();
  });

  const primary = probeResult.matchedConnections[0] ?? null;
  return {
    url: targetUrl.toString(),
    host,
    method,
    mixedPort,
    statusCode: probeResult.statusCode,
    statusLine: probeResult.statusLine,
    rule: primary?.rule ?? null,
    rulePayload: primary?.rulePayload ?? null,
    chains: primary?.chains ?? [],
    matchedConnections: probeResult.matchedConnections,
    ...(probeResult.probeError ? { probeError: probeResult.probeError } : {}),
    note: "Stateless loopback mixed-port probe; never sends cookies or follows redirects.",
  };
}

const LOG_LEVEL_RANK: Record<string, number> = { debug: 0, info: 1, warn: 2, warning: 2, error: 3, fatal: 4 };

export async function handleReadLogs(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const maxLines = Math.max(1, Math.min(300, Math.trunc(v.lines ?? 80)));
  const kw = typeof v.keyword === "string" && v.keyword.trim() ? v.keyword.trim().toLowerCase() : "";

  if (v.source === "stream") {
    const level = typeof v.level === "string" && ["debug", "info", "warning", "error"].includes(v.level.toLowerCase())
      ? v.level.toLowerCase()
      : "info";
    const durationMs = Math.max(300, Math.min(8000, Math.trunc(v.duration_ms ?? 2000)));
    const { client, transport } = await resolveControllerClient(out, v, signal, durationMs + 3000);
    const events = await client.sampleStream(`/logs?level=${encodeURIComponent(level)}`, durationMs, maxLines);
    let formatted = events.map((ev) => {
      if (typeof ev?.payload === "string") return `[${String(ev.type ?? level).toUpperCase()}] ${redactText(ev.payload, 500)}`;
      return redactText(typeof ev?.raw === "string" ? ev.raw : JSON.stringify(ev), 500);
    });
    if (kw) formatted = formatted.filter((l) => l.toLowerCase().includes(kw));
    return {
      available: true,
      source: "stream",
      transport,
      durationMs,
      level,
      returnedLines: formatted.length,
      lines: formatted.slice(-maxLines),
    };
  }

  const logsDir = path.join(out.paths.root, "logs");
  const dirEntries = await readdir(logsDir).catch(() => [] as string[]);
  const safeFiles: Array<{ name: string; mtimeMs: number; size: number }> = [];
  for (const name of dirEntries) {
    if (!/^[A-Za-z0-9._-]+\.log$/i.test(name) || name.includes("..")) continue;
    const st = await stat(path.join(logsDir, name)).catch(() => null);
    if (st?.isFile()) safeFiles.push({ name, mtimeMs: st.mtimeMs, size: st.size });
  }
  safeFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);
  if (!safeFiles.length) return { available: false, files: [], lines: [], note: "No .log files found under CLASH_VERGE_DIR/logs." };

  let chosen = safeFiles[0];
  if (typeof v.file === "string" && v.file.trim()) {
    const reqName = v.file.trim();
    if (/[\\/]/.test(reqName) || reqName.includes("..")) throw new Error("Log filename must be a basename inside logs/.");
    const found = safeFiles.find((f) => f.name === reqName);
    if (!found) throw new Error(`Log file '${reqName}' not found.`);
    chosen = found;
  }

  const minRank = typeof v.level === "string" ? (LOG_LEVEL_RANK[v.level.toLowerCase()] ?? 0) : 0;

  const fullPath = path.join(logsDir, chosen.name);
  const raw = await readFile(fullPath, "utf8");
  const tailSlice = raw.length > 512 * 1024 ? raw.slice(-512 * 1024) : raw;
  let rows = tailSlice.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (minRank > 0) {
    rows = rows.filter((l) => {
      const m = l.match(/\blevel=(debug|info|warn|warning|error|fatal)\b/i) || l.match(/\[(DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\]/i);
      if (!m) return minRank <= 1;
      return (LOG_LEVEL_RANK[m[1].toLowerCase()] ?? 0) >= minRank;
    });
  }
  if (kw) rows = rows.filter((l) => l.toLowerCase().includes(kw));
  const selected = rows.slice(-maxLines).map((l) => redactText(l, 500));
  return {
    available: true,
    file: chosen.name,
    availableFiles: clip(safeFiles.map((f) => ({ name: f.name, bytes: f.size })), 15),
    matchedLines: rows.length,
    returnedLines: selected.length,
    lines: selected,
  };
}

export async function handleListBackups(out: Vault, v: Record<string, any>) {
  await out.gcPreviews().catch(() => 0);
  const j = await out.readJournal();
  const includePreviews = v.include_previews !== false;
  const limit = Math.max(1, Math.min(40, Math.trunc(v.limit ?? 20)));
  const manifest = await out.profileIndex().catch(() => ({ items: [] as any[] }));
  const manifestItems: any[] = Array.isArray(manifest.items) ? manifest.items : [];
  const diskHashCache = new Map<string, string | null>();
  const currentDiskSha = async (uid: string): Promise<string | null> => {
    if (diskHashCache.has(uid)) return diskHashCache.get(uid)!;
    const item = manifestItems.find((i) => i?.uid === uid);
    if (!item || typeof item.file !== "string" || /[\\/]/.test(item.file)) {
      diskHashCache.set(uid, null);
      return null;
    }
    let fullPath: string;
    try { fullPath = resolveItemAbsolutePath(out.paths.root, item); } catch { diskHashCache.set(uid, null); return null; }
    const bytes = await readFile(fullPath).catch(() => null);
    const h = bytes ? hash(bytes) : null;
    diskHashCache.set(uid, h);
    return h;
  };

  const rows: any[] = [];
  for (const b of (Array.isArray(j.backups) ? j.backups : [])) {
    if (!includePreviews && b?.previewOnly) continue;
    if (rows.length >= limit) break;
    const isActive = j.active === b.id;
    let drifted: boolean | null = null;
    if (!b.previewOnly) {
      if (b.kind === "bundle" && Array.isArray(b.bundle)) {
        const appliedBundle: any[] = j.applied?.backupId === b.id && Array.isArray(j.applied?.bundle) ? j.applied.bundle : b.bundle;
        let anyDrift = false;
        for (const it of appliedBundle) {
          const disk = await currentDiskSha(String(it.targetId));
          if (!disk || disk !== it.sha) { anyDrift = true; break; }
        }
        drifted = anyDrift;
      } else if (b.appliedSha) {
        const tid = String(b.targetId || b.pid);
        const disk = await currentDiskSha(tid);
        drifted = !disk || disk !== b.appliedSha;
      }
    }
    rows.push({
      id: b.id,
      label: b.label ?? null,
      kind: b.kind === "bundle" ? "bundle" : (b.kind ?? (b.wholeProfile === false ? "companion" : "profile")),
      profile: b.pid ?? null,
      targetId: b.kind === "bundle" ? (b.bundle ?? []).map((x: any) => x.targetId) : (b.targetId ?? b.pid ?? null),
      at: b.at ?? null,
      validated: Boolean(b.validated),
      previewOnly: Boolean(b.previewOnly),
      state: b.state ?? (b.previewOnly ? "preview" : "recorded"),
      activeForRollback: isActive && drifted === false,
      drifted,
    });
  }

  const workspaceIntegrity = await out.workspaceIntegrityDigest().catch(() => null);
  return {
    activeBackupId: j.active ?? null,
    hasPendingInterruptedTx: Boolean(j.pending),
    ...(workspaceIntegrity ? { workspaceIntegrity } : {}),
    totalRecorded: Array.isArray(j.backups) ? j.backups.length : 0,
    returned: rows.length,
    backups: rows,
  };
}

function samplePercentile(values: number[], p: number): number {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

export async function handleInspectRuntimeMetrics(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const sampleMs = Math.max(300, Math.min(5000, Math.trunc(v.sample_ms ?? 1200)));
  const { client, transport } = await resolveControllerClient(out, v, signal, sampleMs + 4000);
  const [trafficFrames, memoryFrames, connSnap] = await Promise.all([
    client.sampleStream("/traffic", sampleMs, 10).catch(() => []),
    client.sampleStream("/memory", Math.min(sampleMs, 1500), 3).catch(() => []),
    client.get("/connections").catch(() => ({ connections: [], uploadTotal: 0, downloadTotal: 0 })),
  ]);

  const validTraffic = trafficFrames.filter((f) => typeof f?.up === "number" && typeof f?.down === "number");
  const upSamples = validTraffic.map((f) => Number(f.up));
  const downSamples = validTraffic.map((f) => Number(f.down));
  const avg = (arr: number[]) => (arr.length ? Math.round(arr.reduce((a, b) => a + b, 0) / arr.length) : 0);

  const memFrame = memoryFrames.find((f) => typeof f?.inuse === "number") ?? null;
  const conns: any[] = Array.isArray(connSnap?.connections) ? connSnap.connections : [];
  const byProcess = new Map<string, { process: string; connections: number; uploadBytes: number; downloadBytes: number }>();
  const byChain = new Map<string, { egress: string; connections: number; uploadBytes: number; downloadBytes: number }>();

  for (const c of conns) {
    const rawCandidate = String(c?.metadata?.process || c?.metadata?.processPath || "unknown");
    const rawParts = rawCandidate.split(/[\\/]+/).filter(Boolean);
    const rawProc = rawParts.length > 0 ? rawParts[rawParts.length - 1] : "unknown";
    const up = Number(c?.upload || 0);
    const down = Number(c?.download || 0);
    const pRec = byProcess.get(rawProc) ?? { process: rawProc, connections: 0, uploadBytes: 0, downloadBytes: 0 };
    pRec.connections += 1;
    pRec.uploadBytes += up;
    pRec.downloadBytes += down;
    byProcess.set(rawProc, pRec);

    const egress = Array.isArray(c?.chains) && c.chains.length > 0 ? String(c.chains[0]) : "DIRECT";
    const eRec = byChain.get(egress) ?? { egress, connections: 0, uploadBytes: 0, downloadBytes: 0 };
    eRec.connections += 1;
    eRec.uploadBytes += up;
    eRec.downloadBytes += down;
    byChain.set(egress, eRec);
  }

  return {
    transport,
    traffic: {
      sampleCount: validTraffic.length,
      upAvgBps: avg(upSamples),
      downAvgBps: avg(downSamples),
      upP50Bps: samplePercentile(upSamples, 0.5),
      upP95Bps: samplePercentile(upSamples, 0.95),
      downP50Bps: samplePercentile(downSamples, 0.5),
      downP95Bps: samplePercentile(downSamples, 0.95),
      upPeakBps: upSamples.length ? Math.max(...upSamples) : 0,
      downPeakBps: downSamples.length ? Math.max(...downSamples) : 0,
    },
    memory: memFrame
      ? {
          inuseBytes: memFrame.inuse,
          inuseMB: Math.round((memFrame.inuse / (1024 * 1024)) * 10) / 10,
          oslimitBytes: memFrame.oslimit ?? null,
        }
      : null,
    connectionsSummary: {
      activeCount: conns.length,
      cumulativeUploadBytes: Number(connSnap?.uploadTotal || 0),
      cumulativeDownloadBytes: Number(connSnap?.downloadTotal || 0),
      topProcesses: [...byProcess.values()].sort((a, b) => (b.uploadBytes + b.downloadBytes) - (a.uploadBytes + a.downloadBytes)).slice(0, 8),
      topOutbounds: [...byChain.values()].sort((a, b) => (b.uploadBytes + b.downloadBytes) - (a.uploadBytes + a.downloadBytes)).slice(0, 8),
    },
  };
}

export async function handleSubscriptionQuota(out: Vault, requestedProfile?: string) {
  const idx = await out.profileIndex();
  const targetUid = requestedProfile || idx.current;
  const items = idx.items.filter((i: any) => i.type === "remote" && (!requestedProfile || i.uid === targetUid));
  if (requestedProfile && items.length === 0) {
    const anyItem = idx.items.find((i: any) => i.uid === requestedProfile);
    if (!anyItem) throw new Error(`Unknown profile '${requestedProfile}'.`);
    return { profile: requestedProfile, type: anyItem.type, hasQuotaInfo: false, note: "Profile is local (not a remote subscription)." };
  }

  const formatItem = (item: any) => {
    const extra = object(item.extra);
    const upload = typeof extra.upload === "number" ? extra.upload : null;
    const download = typeof extra.download === "number" ? extra.download : null;
    const total = typeof extra.total === "number" ? extra.total : null;
    const expire = typeof extra.expire === "number" ? extra.expire : null;
    const hasQuota = upload !== null || download !== null || total !== null || expire !== null;
    const used = (upload ?? 0) + (download ?? 0);
    const toGB = (b: number) => Math.round((b / (1024 ** 3)) * 100) / 100;
    const nowSec = Math.floor(Date.now() / 1000);
    return {
      uid: item.uid,
      name: item.name ?? null,
      current: item.uid === idx.current,
      updatedAt: typeof item.updated === "number" ? new Date(item.updated * 1000).toISOString() : null,
      hasQuotaInfo: hasQuota,
      ...(hasQuota
        ? {
            uploadBytes: upload,
            downloadBytes: download,
            totalBytes: total,
            usedGB: toGB(used),
            totalGB: total && total > 0 ? toGB(total) : null,
            remainingGB: total && total > 0 ? toGB(Math.max(0, total - used)) : null,
            usagePercent: total && total > 0 ? Math.round((used / total) * 1000) / 10 : null,
            expireTimestamp: expire,
            expireDate: expire ? new Date(expire * 1000).toISOString().slice(0, 10) : null,
            daysRemaining: expire ? Math.max(0, Math.round(((expire - nowSec) / 86400) * 10) / 10) : null,
          }
        : { note: "No subscription-userinfo cached in profiles.yaml for this subscription." }),
    };
  };

  return {
    clientKind: idx.clientKind,
    current: idx.current ?? null,
    subscriptions: items.map(formatItem),
    privacyNote: "Subscription URLs and tokens are intentionally omitted.",
  };
}

export async function handleFlushDnsCache(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  if (!v.confirm) throw new Error("CONFIRMATION_REQUIRED: pass confirm to flush fake-ip or DNS cache.");
  const target = v.cache ?? "fakeip";
  if (!["fakeip", "dns", "both"].includes(target)) throw new Error("cache must be 'fakeip', 'dns', or 'both'.");
  const { client } = await resolveControllerClient(out, v, signal);
  const flushed: string[] = [];
  const unsupported: string[] = [];
  if (target === "fakeip" || target === "both") {
    try {
      await client.post("/cache/fakeip/flush");
      flushed.push("fakeip");
    } catch (e: any) {
      if (e?.code === "CONTROLLER_404") unsupported.push("fakeip");
      else throw e;
    }
  }
  if (target === "dns" || target === "both") {
    try {
      await client.post("/cache/dns/flush");
      flushed.push("dns");
    } catch (e: any) {
      if (e?.code === "CONTROLLER_404") unsupported.push("dns");
      else throw e;
    }
  }
  return {
    ok: true,
    requested: target,
    flushed,
    ...(unsupported.length ? { unsupported } : {}),
    liveApplied: flushed.length > 0,
  };
}

interface StoredSelectorSnapshot {
  name: string;
  description: string;
  createdAt: number;
  profile: string | null;
  mode: "rule" | "direct";
  selections: Record<string, string>;
}

async function readSnapshotsMap(out: Vault): Promise<Record<string, StoredSelectorSnapshot>> {
  const file = path.join(out.paths.root, "agent-scenes.json");
  try {
    const parsed = JSON.parse(await readFile(file, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

async function writeSnapshotsMap(out: Vault, scenes: Record<string, StoredSelectorSnapshot>): Promise<void> {
  const file = path.join(out.paths.root, "agent-scenes.json");
  await out.atomic(file, JSON.stringify(scenes, null, 2) + "\n");
}

export async function handleSelectorSnapshot(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const action = String(v.action ?? "list");
  if (!["list", "save", "restore", "delete"].includes(action)) {
    throw new Error("selector_snapshot action must be 'list', 'save', 'restore', or 'delete'.");
  }

  if (action === "list") {
    const scenes = await readSnapshotsMap(out);
    const items = Object.values(scenes)
      .sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0))
      .map((s) => ({
        name: s.name,
        description: s.description || null,
        createdAt: s.createdAt,
        profile: s.profile ?? null,
        mode: s.mode,
        groupCount: Object.keys(object(s.selections)).length,
      }));
    return { count: items.length, snapshots: items };
  }

  const rawName = String(v.name ?? "").trim();
  if (!rawName || !/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,64}$/.test(rawName)) {
    throw new Error("selector_snapshot requires a valid snapshot name (1..64 alphanumeric/CJK/dash/underscore chars).");
  }

  if (action === "delete") {
    return await out.withState(async () => {
      const scenes = await readSnapshotsMap(out);
      if (!(rawName in scenes)) throw new Error(`Snapshot '${rawName}' does not exist.`);
      delete scenes[rawName];
      await writeSnapshotsMap(out, scenes);
      return { ok: true, deleted: rawName, remaining: Object.keys(scenes).length };
    });
  }

  const { client } = await resolveControllerClient(out, v, signal);

  if (action === "save") {
    const [configs, proxiesResp, idx] = await Promise.all([
      client.get("/configs"),
      client.get("/proxies"),
      out.profileIndex().catch(() => ({ current: undefined })),
    ]);
    const liveMode = String(configs?.mode ?? "rule").toLowerCase();
    if (liveMode === "global") {
      throw new Error("POLICY_REJECTED: global mode cannot be saved into a daily-use selector snapshot; switch to rule mode first.");
    }
    const mode: "rule" | "direct" = liveMode === "direct" ? "direct" : "rule";
    const proxiesMap = object(proxiesResp?.proxies);
    const selections: Record<string, string> = {};
    for (const [gName, gVal] of Object.entries(proxiesMap)) {
      if (gName === "GLOBAL") continue;
      if (gVal?.type === "Selector" && typeof gVal.now === "string" && gVal.now.length > 0) {
        selections[gName] = gVal.now;
      }
    }
    const entry: StoredSelectorSnapshot = {
      name: rawName,
      description: typeof v.description === "string" ? v.description.trim().slice(0, 160) : "",
      createdAt: Date.now(),
      profile: idx.current ?? null,
      mode,
      selections,
    };
    await out.withState(async () => {
      const scenes = await readSnapshotsMap(out);
      const keys = Object.keys(scenes);
      if (!(rawName in scenes) && keys.length >= 30) {
        throw new Error("Snapshot limit (30) reached; delete an unused snapshot first.");
      }
      scenes[rawName] = entry;
      await writeSnapshotsMap(out, scenes);
    });
    return {
      ok: true,
      saved: rawName,
      mode,
      groupCount: Object.keys(selections).length,
      selections,
    };
  }

  // action === "restore"
  if (!v.confirm) {
    throw new Error("CONFIRMATION_REQUIRED: restoring a selector snapshot changes live routing across groups; pass confirm.");
  }
  const scenes = await readSnapshotsMap(out);
  const scene = scenes[rawName];
  if (!scene) throw new Error(`Snapshot '${rawName}' does not exist; call selector_snapshot({ action: 'list' }).`);
  if (!["rule", "direct"].includes(String(scene.mode))) {
    throw new Error("POLICY_REJECTED: stored snapshot contains an unsupported mode.");
  }

  const restoreMode = v.restore_mode !== false;
  let modeChanged = false;
  if (restoreMode) {
    const beforeCfg = await client.get("/configs");
    if (String(beforeCfg?.mode ?? "").toLowerCase() !== scene.mode) {
      await client.patch("/configs", { mode: scene.mode });
      modeChanged = true;
    }
  }

  const proxiesResp = await client.get("/proxies");
  const liveProxies = object(proxiesResp?.proxies);
  const restored: Record<string, string> = {};
  const unchanged: string[] = [];
  const skipped: Record<string, string> = {};

  for (const [groupName, targetNode] of Object.entries(object(scene.selections))) {
    if (groupName === "GLOBAL") continue;
    const g = liveProxies[groupName];
    if (!g || g.type !== "Selector" || !Array.isArray(g.all)) {
      skipped[groupName] = "Selector group not present in current runtime";
      continue;
    }
    if (!g.all.includes(targetNode)) {
      skipped[groupName] = `Target '${targetNode}' is no longer a member of '${groupName}'`;
      continue;
    }
    if (g.now === targetNode) {
      unchanged.push(groupName);
      continue;
    }
    await client.put(`/proxies/${encodeURIComponent(groupName)}`, { name: targetNode });
    restored[groupName] = targetNode;
  }

  return {
    ok: true,
    restoredSnapshot: rawName,
    mode: scene.mode,
    modeChanged,
    restoredCount: Object.keys(restored).length,
    unchangedCount: unchanged.length,
    skippedCount: Object.keys(skipped).length,
    restored,
    ...(Object.keys(skipped).length ? { skipped } : {}),
    closedConnections: false,
    liveApplied: true,
  };
}

export async function handleSelectFastestProxy(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const groupName = String(v.group ?? "").trim();
  if (!groupName || groupName === "GLOBAL") {
    throw new Error("POLICY_REJECTED: select_fastest_proxy requires a named non-GLOBAL Selector group.");
  }
  const dryRun = v.dry_run !== false && !v.confirm;
  if (!dryRun && !v.confirm) {
    throw new Error("CONFIRMATION_REQUIRED: switching to the fastest node requires confirm (or pass dry_run:true to preview top candidates).");
  }
  const testUrl = typeof v.url === "string" && v.url.trim() ? v.url.trim() : "https://www.gstatic.com/generate_204";
  let parsedUrl: URL;
  try { parsedUrl = new URL(testUrl); } catch { throw new Error("Invalid healthcheck URL."); }
  if (!["http:", "https:"].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password || isLoopback(parsedUrl.hostname)) {
    throw new Error("Healthcheck URL must be an unauthenticated public http(s) endpoint.");
  }
  const timeout = Math.max(300, Math.min(15000, Math.trunc(v.timeout ?? 4000)));
  let filterRe: RegExp | null = null;
  if (typeof v.filter_regex === "string" && v.filter_regex.trim()) {
    try { filterRe = new RegExp(v.filter_regex); } catch { throw new Error("Invalid filter_regex."); }
  }

  const { client } = await resolveControllerClient(out, v, signal, timeout + 4000);
  const proxiesResp = await client.get("/proxies");
  const proxiesMap = object(proxiesResp?.proxies);
  const grp = proxiesMap[groupName];
  if (!grp || grp.type !== "Selector" || !Array.isArray(grp.all)) {
    throw new Error(`Group '${groupName}' is not an explicit Selector group in the live controller.`);
  }

  const rawDelays = object(await client.get(`/group/${encodeURIComponent(groupName)}/delay?url=${encodeURIComponent(testUrl)}&timeout=${timeout}`));
  const candidatePool: string[] = grp.all.filter((n: string) => {
    if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(n)) return false;
    return filterRe ? filterRe.test(n) : true;
  });
  if (candidatePool.length === 0) {
    throw new Error("select_fastest_proxy matched zero candidate members in this Selector (check filter_regex).");
  }

  const alive: Array<{ name: string; delayMs: number; isResidential: boolean }> = [];
  const deadNodes: string[] = [];
  const fastSampleRecord: Record<string, number> = {};
  for (const n of candidatePool) {
    const d = rawDelays[n];
    fastSampleRecord[n] = typeof d === "number" && Number.isFinite(d) && d > 0 ? d : 0;
    if (typeof d === "number" && Number.isFinite(d) && d > 0) {
      alive.push({ name: n, delayMs: d, isResidential: RESIDENTIAL_NODE_RE.test(n) });
    } else {
      deadNodes.push(n);
    }
  }
  const fastIdx = await out.profileIndex().catch(() => ({ current: undefined as string | undefined }));
  await recordProbeSamples(out, (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : fastIdx.current, fastSampleRecord);
  alive.sort((a, b) => a.delayMs - b.delayMs || a.name.localeCompare(b.name));

  if (alive.length === 0) {
    return {
      ok: false,
      dryRun,
      group: groupName,
      previous: grp.now ?? null,
      testedCount: candidatePool.length,
      top5: [],
      deadNodes,
      liveApplied: false,
      note: "All candidate nodes timed out or failed latency probe; selector was left unchanged.",
    };
  }

  const best = alive[0];
  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      group: groupName,
      current: grp.now ?? null,
      recommended: best,
      testedCount: candidatePool.length,
      top5: alive.slice(0, 5),
      deadNodes,
      liveApplied: false,
      note: "Dry-run latency ranking complete. Call again with dry_run:false and confirm to switch.",
    };
  }

  const previous = grp.now ?? null;
  if (previous !== best.name) {
    await client.put(`/proxies/${encodeURIComponent(groupName)}`, { name: best.name });
  }
  const verifyNow = (await client.get(`/proxies/${encodeURIComponent(groupName)}`))?.now;
  if (verifyNow !== best.name) throw new Error("Controller did not confirm selector switch.");

  let drained: { domains: string[]; closedCount: number } | undefined;
  if (Array.isArray(v.drain_domains) && v.drain_domains.length > 0) {
    if (v.drain_domains.length > 5) throw new Error("SCOPED_DRAIN_LIMIT: drain_domains accepts at most 5 concrete domain suffixes.");
    const suffixes = v.drain_domains.map((d: unknown) => {
      const clean = ensurePublicHostname(String(d ?? "").replace(/^\+\./, "").replace(/^\./, ""));
      if (!isAllowedDrainSuffix(clean)) throw new Error(`Invalid drain domain '${String(d)}'.`);
      return clean;
    });
    const maxClose = Math.max(1, Math.min(50, Math.trunc(v.max_close ?? 25)));
    const snap = await client.get("/connections").catch(() => ({ connections: [] }));
    const matching = (Array.isArray(snap?.connections) ? snap.connections : []).filter((c: any) => {
      const h = String(c?.metadata?.host || c?.metadata?.sniffHost || "").toLowerCase().replace(/\.$/, "");
      return Boolean(h) && suffixes.some((suf) => h === suf || h.endsWith(`.${suf}`));
    }).slice(0, maxClose);
    let closedCount = 0;
    for (const conn of matching) {
      if (typeof conn?.id === "string" && /^[a-zA-Z0-9_-]{4,160}$/.test(conn.id)) {
        await client.delete(`/connections/${encodeURIComponent(conn.id)}`).catch(() => null);
        closedCount++;
      }
    }
    drained = { domains: suffixes, closedCount };
  }

  return {
    ok: true,
    dryRun: false,
    group: groupName,
    previous,
    selected: best.name,
    delayMs: best.delayMs,
    testedCount: candidatePool.length,
    top5: alive.slice(0, 5),
    deadNodes,
    ...(drained ? { drainedConnections: drained } : { closedConnections: false }),
    liveApplied: true,
  };
}

const OVERSEAS_LABEL_RE = /🇭🇰|香港|\bHK\b|🇺🇸|美国|\bUS\b|🇹🇼|台湾|\bTW\b|🇯🇵|日本|\bJP\b|🇸🇬|新加坡|狮城|\bSG\b|🇬🇧|英国|\bUK\b|🇩🇪|德国|\bDE\b|🇰🇷|韩国|\bKR\b/i;

function extractPublicIpFromProbeBody(body: string): string | null {
  const traceMatch = body.match(/(?:^|\n)ip=([0-9a-fA-F:.]+)(?:\r|\n|$)/);
  if (traceMatch && isIP(traceMatch[1]) > 0 && !isLoopback(traceMatch[1])) return traceMatch[1];
  const trimmed = body.trim();
  if (isIP(trimmed) > 0 && !isLoopback(trimmed)) return trimmed;
  return null;
}

async function probeExitIpViaMixedPort(
  mixedPort: number,
  rawUrl: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<string | null> {
  let u: URL;
  try { u = new URL(rawUrl); } catch { return null; }
  if (!["http:", "https:"].includes(u.protocol) || u.username || u.password || isLoopback(u.hostname)) return null;
  const host = u.hostname;
  const targetPort = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
  const reqPath = `${u.pathname || "/"}${u.search || ""}`;

  return await new Promise<string | null>((resolve) => {
    let settled = false;
    const finish = (ip: string | null) => { if (!settled) { settled = true; resolve(ip); } };

    if (u.protocol === "http:") {
      const req = http.request({
        host: "127.0.0.1",
        port: mixedPort,
        method: "GET",
        path: u.toString(),
        headers: { Host: u.host, "User-Agent": "clash-verge-agent-mcp/1.5.0", Connection: "close" },
        signal,
      }, (res) => {
        const chunks: Buffer[] = [];
        let len = 0;
        res.on("data", (c: Buffer) => {
          if (len < 4096) { chunks.push(c); len += c.length; }
        });
        res.on("end", () => finish(extractPublicIpFromProbeBody(Buffer.concat(chunks).toString("utf8"))));
        res.on("error", () => finish(null));
      });
      req.setTimeout(timeoutMs, () => { req.destroy(); finish(null); });
      req.on("error", () => finish(null));
      req.end();
      return;
    }

    const connectReq = http.request({
      host: "127.0.0.1",
      port: mixedPort,
      method: "CONNECT",
      path: `${host}:${targetPort}`,
      headers: { Host: `${host}:${targetPort}` },
      signal,
    });
    connectReq.setTimeout(timeoutMs, () => { connectReq.destroy(); finish(null); });
    connectReq.on("error", () => finish(null));
    connectReq.on("connect", (res, socket) => {
      if (res.statusCode !== 200) { socket.destroy(); finish(null); return; }
      const tlsSock = tls.connect({ socket, servername: host, timeout: timeoutMs }, () => {
        tlsSock.write(`GET ${reqPath} HTTP/1.1\r\nHost: ${u.host}\r\nUser-Agent: clash-verge-agent-mcp/1.5.0\r\nConnection: close\r\n\r\n`);
      });
      const chunks: Buffer[] = [];
      let len = 0;
      tlsSock.on("data", (c: Buffer) => {
        if (len < 8192) { chunks.push(c); len += c.length; }
      });
      tlsSock.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const bodyIdx = raw.indexOf("\r\n\r\n");
        const body = bodyIdx >= 0 ? raw.slice(bodyIdx + 4) : raw;
        finish(extractPublicIpFromProbeBody(body));
      });
      tlsSock.on("timeout", () => { tlsSock.destroy(); finish(null); });
      tlsSock.on("error", () => { tlsSock.destroy(); finish(null); });
    });
    connectReq.end();
  });
}

export async function handleSelectOptimalProxy(out: Vault, v: Record<string, any>, signal?: AbortSignal) {
  const groupName = String(v.group ?? "").trim();
  if (!groupName || groupName === "GLOBAL") {
    throw new Error("POLICY_REJECTED: select_optimal_proxy requires a named non-GLOBAL Selector group.");
  }
  const prefer = String(v.prefer ?? "balanced");
  if (!["balanced", "residential", "lowest_latency"].includes(prefer)) {
    throw new Error("select_optimal_proxy prefer must be 'balanced', 'residential', or 'lowest_latency'.");
  }
  const dryRun = v.dry_run !== false && !v.confirm;
  if (!dryRun && !v.confirm) {
    throw new Error("CONFIRMATION_REQUIRED: switching to the optimal node requires confirm (or pass dry_run:true to preview scored candidates).");
  }
  const testUrl = typeof v.url === "string" && v.url.trim() ? v.url.trim() : "https://www.gstatic.com/generate_204";
  let parsedUrl: URL;
  try { parsedUrl = new URL(testUrl); } catch { throw new Error("Invalid healthcheck URL."); }
  if (!["http:", "https:"].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password || isLoopback(parsedUrl.hostname)) {
    throw new Error("Healthcheck URL must be an unauthenticated public http(s) endpoint.");
  }
  const timeout = Math.max(300, Math.min(15000, Math.trunc(v.timeout ?? 4000)));
  let filterRe: RegExp | null = null;
  if (typeof v.filter_regex === "string" && v.filter_regex.trim()) {
    try { filterRe = new RegExp(v.filter_regex); } catch { throw new Error("Invalid filter_regex."); }
  }

  const [{ client }, asnMmdb, countryMmdb, idx] = await Promise.all([
    resolveControllerClient(out, v, signal, timeout + 4000),
    loadMmdb(out.paths.root, "asn"),
    loadMmdb(out.paths.root, "country"),
    out.profileIndex().catch(() => ({ items: [] as any[], current: undefined })),
  ]);

  // Build in-memory nodeName -> serverHost & proxyObj map from active profile (never emitted in response)
  const serverByNode = new Map<string, string>();
  const proxyObjByNode = new Map<string, Record<string, any>>();
  let globalClientFingerprint: string | null = null;
  const activeUid = (typeof v.profile === "string" && /^[A-Za-z0-9_-]{1,96}$/.test(v.profile) ? v.profile : idx.current);
  if (activeUid) {
    const hostProj = await out.readProject(activeUid).catch(() => undefined);
    const hostItem = idx.items.find((i: any) => i.uid === activeUid);
    const [proxiesComp, mergeComp] = await Promise.all([
      hostItem?.option?.proxies ? out.relatedProfile(hostItem.option.proxies).catch(() => undefined) : Promise.resolve(undefined),
      hostItem?.option?.merge ? out.relatedProfile(hostItem.option.merge).catch(() => undefined) : Promise.resolve(undefined),
    ]);
    const gFp = mergeComp?.data?.["global-client-fingerprint"] ?? hostProj?.data?.["global-client-fingerprint"];
    if (typeof gFp === "string" && gFp.trim()) globalClientFingerprint = gFp.trim();
    const allProxyObjs = [
      ...(Array.isArray(hostProj?.data?.proxies) ? hostProj!.data.proxies : []),
      ...(Array.isArray(proxiesComp?.data?.prepend) ? proxiesComp!.data.prepend : []),
      ...(Array.isArray(proxiesComp?.data?.append) ? proxiesComp!.data.append : []),
    ];
    for (const p of allProxyObjs) {
      if (typeof p?.name === "string") {
        proxyObjByNode.set(p.name, p);
        if (typeof p?.server === "string" && p.server.trim()) {
          serverByNode.set(p.name, p.server.trim());
        }
      }
    }
  }

  const proxiesResp = await client.get("/proxies");
  const proxiesMap = object(proxiesResp?.proxies);
  const grp = proxiesMap[groupName];
  if (!grp || grp.type !== "Selector" || !Array.isArray(grp.all)) {
    throw new Error(`Group '${groupName}' is not an explicit Selector group in the live controller.`);
  }

  const rawDelays = object(await client.get(`/group/${encodeURIComponent(groupName)}/delay?url=${encodeURIComponent(testUrl)}&timeout=${timeout}`));
  const candidatePool: string[] = grp.all.filter((n: string) => {
    if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(n)) return false;
    return filterRe ? filterRe.test(n) : true;
  });
  if (candidatePool.length === 0) {
    throw new Error("select_optimal_proxy matched zero candidate members in this Selector (check filter_regex).");
  }

  const exitIpsInput: Record<string, any> = { ...object(v.exit_ips) };
  let activeExitProbed = false;
  if (v.probe_active_exit === true && typeof grp.now === "string" && grp.now) {
    let activeLeaf = grp.now;
    for (let depth = 0; depth < 8; depth++) {
      const nextNow = proxiesMap[activeLeaf]?.now;
      if (typeof nextNow === "string" && nextNow) activeLeaf = nextNow;
      else break;
    }
    if (!exitIpsInput[activeLeaf] && !["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(activeLeaf)) {
      const liveCfg = await client.get("/configs").catch(() => null);
      const mixedPort = Number(liveCfg?.["mixed-port"]);
      if (Number.isInteger(mixedPort) && mixedPort >= 1 && mixedPort <= 65535) {
        const probeUrl = typeof v.exit_probe_url === "string" && v.exit_probe_url.trim()
          ? v.exit_probe_url.trim()
          : "https://www.cloudflare.com/cdn-cgi/trace";
        const probedIp = await probeExitIpViaMixedPort(mixedPort, probeUrl, Math.min(timeout, 3500), signal);
        if (probedIp) {
          exitIpsInput[activeLeaf] = probedIp;
          activeExitProbed = true;
        }
      }
    }
  }
  const aliveRaw: Array<{ name: string; delayMs: number }> = [];
  const deadNodes: string[] = [];
  const optSampleRecord: Record<string, number> = {};
  for (const n of candidatePool) {
    const d = rawDelays[n];
    optSampleRecord[n] = typeof d === "number" && Number.isFinite(d) && d > 0 ? d : 0;
    if (typeof d === "number" && Number.isFinite(d) && d > 0) aliveRaw.push({ name: n, delayMs: d });
    else deadNodes.push(n);
  }
  const reliabilityMap = await recordProbeSamples(out, activeUid, optSampleRecord);

  if (aliveRaw.length === 0) {
    return {
      ok: false,
      dryRun,
      prefer,
      group: groupName,
      previous: grp.now ?? null,
      testedCount: candidatePool.length,
      activeExitProbed,
      mmdbAvailable: { asn: Boolean(asnMmdb), country: Boolean(countryMmdb) },
      top5: [],
      deadNodes,
      liveApplied: false,
      note: "All candidate nodes timed out or failed latency probe; selector was left unchanged.",
    };
  }

  // Deduplicated DNS resolution for non-IP server hosts when ASN.mmdb is present
  const resolvedHostIps = new Map<string, string | null>();
  if ((asnMmdb || countryMmdb) && v.resolve_server_dns !== false) {
    const uniqueDomains = new Set<string>();
    for (const item of aliveRaw) {
      if (typeof exitIpsInput[item.name] === "string" && isIP(exitIpsInput[item.name]) > 0) continue;
      const srv = serverByNode.get(item.name);
      if (srv && isIP(srv) === 0 && !isLoopback(srv)) uniqueDomains.add(srv.toLowerCase());
    }
    for (const dom of [...uniqueDomains].slice(0, 20)) {
      try {
        const r = await client.get(`/dns/query?name=${encodeURIComponent(dom)}&type=A`);
        const firstA = (Array.isArray(r?.Answer) ? r.Answer : []).find((a: any) => a?.type === 1 && typeof a?.data === "string" && isIP(a.data) === 4);
        resolvedHostIps.set(dom, firstA ? firstA.data : null);
      } catch {
        resolvedHostIps.set(dom, null);
      }
    }
  }

  const bonusTable: Record<string, Record<ReputationTier, number>> = {
    lowest_latency: { residential_isp: 0, standard_isp: 0, unknown: 0, datacenter_hosting: 0 },
    balanced: { residential_isp: 90, standard_isp: 35, unknown: 0, datacenter_hosting: -60 },
    residential: { residential_isp: 220, standard_isp: 80, unknown: 0, datacenter_hosting: -150 },
  };
  const securityBonusTable: Record<string, Record<string, number>> = {
    lowest_latency: { A: 0, B: 0, C: 0, F: 0 },
    balanced: { A: 20, B: 0, C: -40, F: -300 },
    residential: { A: 25, B: 0, C: -50, F: -320 },
  };

  const allScored = aliveRaw.map((item) => {
    const explicitExit = typeof exitIpsInput[item.name] === "string" && isIP(exitIpsInput[item.name]) > 0
      ? exitIpsInput[item.name].trim()
      : null;
    const srv = serverByNode.get(item.name);
    const lookupIp = explicitExit
      || (srv && isIP(srv) > 0 ? srv : (srv ? resolvedHostIps.get(srv.toLowerCase()) ?? null : null));
    const countryRec = lookupIp && countryMmdb ? lookupMmdbIp(countryMmdb, lookupIp) : null;
    const asnRec = lookupIp && asnMmdb ? lookupMmdbIp(asnMmdb, lookupIp) : null;
    const mmdbInfo = extractMmdbSummary(countryRec, asnRec);

    const isTransitRelay = !explicitExit
      && mmdbInfo.countryCode === "CN"
      && OVERSEAS_LABEL_RE.test(item.name);

    const effectiveAsn = isTransitRelay ? null : mmdbInfo.asn;
    const effectiveOrg = isTransitRelay ? null : mmdbInfo.asnOrg;
    const effectiveCountry = isTransitRelay ? null : mmdbInfo.countryCode;

    const rep = classifyNodeReputation(item.name, effectiveAsn, effectiveOrg);
    const tierBonus = bonusTable[prefer][rep.reputationTier];
    const secGrade = evaluateQuickProxySecurityGrade(proxyObjByNode.get(item.name), globalClientFingerprint);
    const secBonus = securityBonusTable[prefer][secGrade] ?? 0;
    const rel = reliabilityMap.get(item.name);
    const relBonus = prefer === "lowest_latency" ? 0 : (rel?.stabilityBonus ?? 0);
    const score = Math.round(1000 - item.delayMs + tierBonus + secBonus + relBonus);

    return {
      name: item.name,
      delayMs: item.delayMs,
      score,
      reputationTier: rep.reputationTier,
      reputationReason: isTransitRelay ? `${rep.reason} (CN transit/IEPL entry detected)` : rep.reason,
      securityGrade: secGrade,
      reliability: rel
        ? {
            totalProbes: rel.totalProbes,
            successRate: rel.successRate,
            p95DelayMs: rel.p95DelayMs,
            jitterMs: rel.jitterMs,
            isFlapping: rel.isFlapping,
          }
        : null,
      asn: effectiveAsn,
      asnOrg: effectiveOrg,
      countryCode: effectiveCountry,
      transitRelayEntry: isTransitRelay,
    };
  });

  const excludeInsecure = v.exclude_insecure_grade_f !== false && prefer !== "lowest_latency";
  const safePool = excludeInsecure ? allScored.filter((s) => s.securityGrade !== "F") : allScored;
  const excludedInsecureNodes = excludeInsecure && safePool.length > 0
    ? allScored.filter((s) => s.securityGrade === "F").map((s) => s.name)
    : [];
  const scored = safePool.length > 0 ? safePool : allScored;

  scored.sort((a, b) => b.score - a.score || a.delayMs - b.delayMs || a.name.localeCompare(b.name));
  const best = scored[0];

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      prefer,
      group: groupName,
      current: grp.now ?? null,
      recommended: best,
      testedCount: candidatePool.length,
      activeExitProbed,
      ...(excludedInsecureNodes.length ? { excludedInsecureNodes } : {}),
      mmdbAvailable: { asn: Boolean(asnMmdb), country: Boolean(countryMmdb) },
      top5: scored.slice(0, 5),
      deadNodes,
      liveApplied: false,
      note: "Dry-run 4D scoring (latency + ASN reputation + security grade + historical reliability) complete. Call again with dry_run:false and confirm to switch.",
    };
  }

  const previous = grp.now ?? null;
  if (previous !== best.name) {
    await client.put(`/proxies/${encodeURIComponent(groupName)}`, { name: best.name });
  }
  const verifyNow = (await client.get(`/proxies/${encodeURIComponent(groupName)}`))?.now;
  if (verifyNow !== best.name) throw new Error("Controller did not confirm selector switch.");

  let drained: { domains: string[]; closedCount: number } | undefined;
  if (Array.isArray(v.drain_domains) && v.drain_domains.length > 0) {
    if (v.drain_domains.length > 5) throw new Error("SCOPED_DRAIN_LIMIT: drain_domains accepts at most 5 concrete domain suffixes.");
    const suffixes = v.drain_domains.map((d: unknown) => {
      const clean = ensurePublicHostname(String(d ?? "").replace(/^\+\./, "").replace(/^\./, ""));
      if (!isAllowedDrainSuffix(clean)) throw new Error(`Invalid drain domain '${String(d)}'.`);
      return clean;
    });
    const maxClose = Math.max(1, Math.min(50, Math.trunc(v.max_close ?? 25)));
    const snap = await client.get("/connections").catch(() => ({ connections: [] }));
    const matching = (Array.isArray(snap?.connections) ? snap.connections : []).filter((c: any) => {
      const h = String(c?.metadata?.host || c?.metadata?.sniffHost || "").toLowerCase().replace(/\.$/, "");
      return Boolean(h) && suffixes.some((suf) => h === suf || h.endsWith(`.${suf}`));
    }).slice(0, maxClose);
    let closedCount = 0;
    for (const conn of matching) {
      if (typeof conn?.id === "string" && /^[a-zA-Z0-9_-]{4,160}$/.test(conn.id)) {
        await client.delete(`/connections/${encodeURIComponent(conn.id)}`).catch(() => null);
        closedCount++;
      }
    }
    drained = { domains: suffixes, closedCount };
  }

  return {
    ok: true,
    dryRun: false,
    prefer,
    group: groupName,
    previous,
    selected: best.name,
    delayMs: best.delayMs,
    score: best.score,
    reputationTier: best.reputationTier,
    asn: best.asn,
    asnOrg: best.asnOrg,
    testedCount: candidatePool.length,
    mmdbAvailable: { asn: Boolean(asnMmdb), country: Boolean(countryMmdb) },
    top5: scored.slice(0, 5),
    deadNodes,
    ...(drained ? { drainedConnections: drained } : { closedConnections: false }),
    liveApplied: true,
  };
}

const ALLOWED_TUN_STACKS = new Set(["system", "gvisor", "mixed", "mips"]);

function isValidCidr(cidr: string): boolean {
  const parts = cidr.trim().split("/");
  if (parts.length !== 2) return false;
  const fam = isIP(parts[0]);
  const bits = Number(parts[1]);
  if (!Number.isInteger(bits) || bits < 0) return false;
  if (fam === 4) return bits <= 32;
  if (fam === 6) return bits <= 128;
  return false;
}

export async function handleConfigureTunPosture(out: Vault, v: Record<string, any>) {
  const action = String(v.action ?? "inspect");
  if (!["inspect", "preview", "apply", "rollback"].includes(action)) {
    throw new Error("configure_tun_posture action must be 'inspect', 'preview', 'apply', or 'rollback'.");
  }
  const cfgPath = out.paths.config;
  const rawCurrent = await readFile(cfgPath, "utf8").catch(() => "{}");
  const currentData = parseConfig(rawCurrent).data;
  const currentTun = object(currentData.tun);
  const vergeData = parseConfig(await readFile(out.paths.verge, "utf8").catch(() => "{}")).data;

  if (action === "inspect") {
    return {
      tunSwitchEnabledInVerge: Boolean(vergeData.enable_tun_mode),
      configDigest: hash(rawCurrent),
      tun: {
        stack: currentTun.stack ?? null,
        autoRoute: currentTun["auto-route"] ?? null,
        strictRoute: currentTun["strict-route"] ?? false,
        autoDetectInterface: currentTun["auto-detect-interface"] ?? null,
        dnsHijack: currentTun["dns-hijack"] ?? [],
        mtu: currentTun.mtu ?? null,
        routeExcludeAddress: currentTun["route-exclude-address"] ?? [],
      },
    };
  }

  return await out.withState(async () => {
    await out.ensureDir();

    if (action === "preview") {
      const nextTun: Record<string, any> = { ...currentTun };
      let mutated = false;
      if (typeof v.strict_route === "boolean") { nextTun["strict-route"] = v.strict_route; mutated = true; }
      if (typeof v.auto_route === "boolean") { nextTun["auto-route"] = v.auto_route; mutated = true; }
      if (typeof v.auto_detect_interface === "boolean") { nextTun["auto-detect-interface"] = v.auto_detect_interface; mutated = true; }
      if (typeof v.stack === "string") {
        const st = v.stack.toLowerCase();
        if (!ALLOWED_TUN_STACKS.has(st)) throw new Error("Invalid TUN stack; allowed: system, gvisor, mixed, mips.");
        nextTun.stack = st;
        mutated = true;
      }
      if (v.mtu !== undefined) {
        const mtu = Number(v.mtu);
        if (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000) throw new Error("Invalid TUN mtu (576..9000).");
        nextTun.mtu = mtu;
        mutated = true;
      }
      if (Array.isArray(v.dns_hijack)) {
        if (!v.dns_hijack.length || v.dns_hijack.some((h: unknown) => typeof h !== "string" || !/^(?:any|[0-9a-fA-F:.]+):53$/.test(h))) {
          throw new Error("dns_hijack entries must match 'any:53' or '<ip>:53'.");
        }
        nextTun["dns-hijack"] = v.dns_hijack;
        mutated = true;
      }
      if (Array.isArray(v.route_exclude_address)) {
        for (const cidr of v.route_exclude_address) {
          if (typeof cidr !== "string" || !isValidCidr(cidr)) throw new Error(`Invalid CIDR '${String(cidr)}' in route_exclude_address.`);
        }
        nextTun["route-exclude-address"] = v.route_exclude_address;
        mutated = true;
      }
      if (!mutated) throw new Error("Specify at least one TUN field to preview (e.g., strict_route, stack, route_exclude_address, mtu).");

      const nextData = { ...currentData, tun: nextTun };
      const nextText = serializeConfig(nextData);
      const baseSha = hash(rawCurrent);
      const newSha = hash(nextText);
      const id = `b-tun-${Date.now()}-${hash(`${baseSha}:${newSha}`).slice(0, 6)}`;
      const txn = `${Buffer.from(id).toString("hex").slice(-24)}${hash(`${id}:${baseSha}:${newSha}`).slice(0, 24)}`;
      await out.atomic(path.join(out.paths.backups, `${id}.yaml`), nextText);
      await out.writeJournal((j) => {
        j.backups = [{
          id,
          label: "configure_tun_posture preview",
          pid: "app-config-tun",
          kind: "tun-posture",
          sha: newSha,
          baseSha,
          txn,
          at: Date.now(),
          validated: true,
          previewOnly: true,
          state: "preview",
        }, ...(j.backups ?? [])].slice(0, 40);
      });

      return {
        dryRun: true,
        preview_id: id,
        confirm_preview: txn,
        beforeTun: redact(currentTun),
        afterTun: redact(nextTun),
        note: "Dry-run only. Call configure_tun_posture({ action:'apply', preview_id, confirm_preview, confirm }) after user approval.",
      };
    }

    if (action === "apply") {
      if (!v.confirm || !v.preview_id || !v.confirm_preview) {
        throw new Error("APPLY_REQUIRES_CONFIRMATION: pass preview_id, confirm_preview, and confirm.");
      }
      const j = await out.readJournal();
      const entry = (j.backups ?? []).find((b: any) => b.id === v.preview_id && b.kind === "tun-posture");
      const ticket = `${entry?.id}:${String(v.confirm_preview).slice(0, 80)}`;
      if (!entry || !entry.previewOnly || entry.txn !== v.confirm_preview || j.previewUsed?.includes(ticket)) {
        throw new Error("PREVIEW_INVALID: TUN preview token is invalid, expired, or already used.");
      }
      if (hash(rawCurrent) !== entry.baseSha) {
        throw new Error("PREVIEW_CHANGED: config.yaml changed since preview; run preview again.");
      }
      await out.writeJournal((state) => {
        state.previewUsed = [...(Array.isArray(state.previewUsed) ? state.previewUsed : []), ticket];
      });
      await out.atomic(path.join(out.paths.backups, `${entry.id}.original`), rawCurrent);
      const candidateText = await readFile(path.join(out.paths.backups, `${entry.id}.yaml`), "utf8");
      await out.atomic(cfgPath, candidateText);
      const appliedSha = hash(await readFile(cfgPath, "utf8"));
      await out.writeJournal((state) => {
        const b = state.backups.find((x: any) => x.id === entry.id);
        Object.assign(b, { previewOnly: false, state: "applied", appliedSha });
      });
      return {
        ok: true,
        backup_id: entry.id,
        rollback_ticket: entry.txn,
        appliedSha,
        reloadRequired: true,
        note: "Saved authoritative TUN posture to config.yaml with backup. Reload or restart Clash Verge Rev for the new TUN stack/strict-route settings to take effect.",
      };
    }

    // action === "rollback"
    if (!v.confirm || !v.backup_id || !v.txn) {
      throw new Error("CONFIRMATION_REQUIRED: pass backup_id, txn, and confirm to roll back TUN posture.");
    }
    const j = await out.readJournal();
    const entry = (j.backups ?? []).find((b: any) => b.id === v.backup_id && b.kind === "tun-posture");
    if (!entry || entry.previewOnly || entry.txn !== v.txn) {
      throw new Error("Invalid TUN rollback ticket.");
    }
    if (hash(rawCurrent) !== entry.appliedSha) {
      throw new Error("Rollback_CONFLICT: config.yaml was modified after TUN posture apply.");
    }
    const orig = await readFile(path.join(out.paths.backups, `${entry.id}.original`), "utf8");
    await out.atomic(cfgPath, orig);
    await out.writeJournal((state) => {
      const b = state.backups.find((x: any) => x.id === entry.id);
      if (b) { b.state = "rolled-back"; b.rolledBackAt = Date.now(); }
    });
    return {
      ok: true,
      rolledBack: true,
      backup_id: entry.id,
      reloadRequired: true,
    };
  });
}
