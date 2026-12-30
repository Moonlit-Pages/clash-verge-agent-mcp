import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import { ensurePublicHostname, handleReadLogs, resolveControllerClient } from "./diagnostics.js";
import { resolveSafeSubpath } from "./geodata.js";
import { isLoopback, redactText } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, parseConfig } from "./schema.js";

export type SecurityGrade = "A" | "B" | "C" | "F";

const WEAK_CIPHER_RE = /^(?:none|plain|table|rc4|rc4-md5|rc4-md5-6|des-cfb|bf-cfb|cast5-cfb|salsa20|chacha20|seed-cfb|idea-cfb|rc2-cfb|camellia-\d+-cfb|aes-\d+-cfb|aes-\d+-ctr)$/i;
const STRONG_SS2022_RE = /^2022-blake3-/i;
const STRONG_AEAD_RE = /^(?:aes-(?:128|192|256)-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305|2022-blake3-aes-(?:128|256)-gcm|2022-blake3-chacha20-poly1305)$/i;
const TLS_CAPABLE_TYPES = new Set(["vless", "trojan", "anytls", "vmess", "http", "socks5", "hysteria", "hysteria2", "tuic"]);
const TCP_TLS_TYPES_NEEDING_UTLS = new Set(["vless", "trojan", "anytls"]);

export interface RedactedNodeSecurityReport {
  name: string;
  type: string;
  transport: string;
  cipherSummary: string | null;
  tlsEnabled: boolean;
  realityEnabled: boolean;
  skipCertVerify: boolean;
  utlsFingerprint: string | null;
  securityGrade: SecurityGrade;
  riskCodes: string[];
}

async function loadRawProviderProxyObjects(rootDir: string, rawProviders: unknown): Promise<any[]> {
  const providers = object(rawProviders);
  const out: any[] = [];
  for (const [provName, spec] of Object.entries(providers)) {
    const p = object(spec);
    const candidates: string[] = [];
    if (typeof p.path === "string" && p.path.trim()) {
      const s1 = resolveSafeSubpath(rootDir, p.path.trim());
      const s2 = resolveSafeSubpath(path.join(rootDir, "agent-mcp-core"), p.path.trim());
      if (s1) candidates.push(s1);
      if (s2) candidates.push(s2);
    }
    for (const ext of [".yaml", ".yml"]) {
      const fb1 = resolveSafeSubpath(rootDir, path.join("proxies", `${provName}${ext}`));
      const fb2 = resolveSafeSubpath(rootDir, path.join("proxy_providers", `${provName}${ext}`));
      if (fb1) candidates.push(fb1);
      if (fb2) candidates.push(fb2);
    }
    for (const file of candidates) {
      const raw = await readFile(file, "utf8").catch(() => "");
      if (!raw) continue;
      try {
        const parsed = parseConfig(raw).data;
        if (Array.isArray(parsed.proxies)) {
          out.push(...parsed.proxies);
          break;
        }
      } catch { /* ignore uncached/invalid */ }
    }
  }
  return out;
}

function evaluateSingleProxySecurity(p: any, globalFingerprint: string | null): RedactedNodeSecurityReport {
  const name = String(p?.name ?? "unnamed");
  const type = String(p?.type ?? "unknown").toLowerCase();
  const network = typeof p?.network === "string" ? p.network.toLowerCase() : (["hysteria", "hysteria2", "tuic", "wireguard"].includes(type) ? "udp" : "tcp");
  const cipher = typeof p?.cipher === "string" ? p.cipher.trim() : null;
  const realityOpts = p?.["reality-opts"] && typeof p["reality-opts"] === "object" ? object(p["reality-opts"]) : null;
  const realityEnabled = Boolean(realityOpts && Object.keys(realityOpts).length > 0);
  const tlsImplicit = ["trojan", "anytls", "hysteria", "hysteria2", "tuic"].includes(type) || realityEnabled;
  const tlsEnabled = tlsImplicit || p?.tls === true;
  const skipCertVerify = p?.["skip-cert-verify"] === true;
  const nodeFp = typeof p?.["client-fingerprint"] === "string" && p["client-fingerprint"].trim()
    ? p["client-fingerprint"].trim()
    : (typeof p?.fingerprint === "string" && p.fingerprint.trim() && TLS_CAPABLE_TYPES.has(type) && type !== "hysteria2" ? null : null);
  const effectiveUtls = (typeof p?.["client-fingerprint"] === "string" && p["client-fingerprint"].trim())
    ? p["client-fingerprint"].trim()
    : (tlsEnabled ? globalFingerprint : null);
  const serverStr = typeof p?.server === "string" ? p.server.trim() : "";
  const serverIsLoopback = Boolean(serverStr && (isLoopback(serverStr) || serverStr === "localhost"));

  const riskCodes: string[] = [];
  let gradeRank = 0; // 0=A, 1=B, 2=C, 3=F
  const bump = (rank: number) => { if (rank > gradeRank) gradeRank = rank; };

  // 1. MITM Certificate Verification Bypass
  if (skipCertVerify && tlsEnabled && !realityEnabled) {
    riskCodes.push("TLS_SKIP_CERT_VERIFY_MITM");
    bump(3);
  }

  // 2. Plaintext / Weak Cipher Checks
  const hasDialerProxy = typeof p?.["dialer-proxy"] === "string" && p["dialer-proxy"].trim().length > 0;
  if ((type === "http" || type === "socks5") && !tlsEnabled && !serverIsLoopback) {
    if (hasDialerProxy) {
      riskCodes.push("TUNNELED_LANDING_SOCKS_HTTP");
      bump(1);
    } else {
      riskCodes.push("PLAINTEXT_PROXY_PROTOCOL");
      bump(3);
    }
  }
  if (type === "ss" || type === "ssr") {
    if (!cipher || WEAK_CIPHER_RE.test(cipher)) {
      riskCodes.push("DEPRECATED_WEAK_CIPHER");
      bump(3);
    } else if (!STRONG_AEAD_RE.test(cipher) && !STRONG_SS2022_RE.test(cipher)) {
      riskCodes.push("UNVERIFIED_CIPHER_SUITE");
      bump(2);
    }
  }
  if (type === "vmess") {
    if (cipher && (WEAK_CIPHER_RE.test(cipher) || (cipher.toLowerCase() === "none" && !tlsEnabled))) {
      riskCodes.push("DEPRECATED_WEAK_CIPHER");
      bump(3);
    }
    const alterId = Number(p?.alterId ?? 0);
    if (Number.isFinite(alterId) && alterId > 0) {
      riskCodes.push("VMESS_LEGACY_MD5_ALTERID");
      bump(2);
    }
  }

  // 3. REALITY completeness & uTLS JA3/JA4 fingerprint hygiene
  if (realityEnabled) {
    const pubKey = realityOpts?.["public-key"];
    const sni = p?.servername || p?.sni;
    if (typeof pubKey !== "string" || !pubKey.trim() || typeof sni !== "string" || !sni.trim()) {
      riskCodes.push("REALITY_INCOMPLETE_SPEC");
      bump(2);
    }
  }
  if ((TCP_TLS_TYPES_NEEDING_UTLS.has(type) || (type === "vmess" && tlsEnabled)) && !effectiveUtls) {
    riskCodes.push("MISSING_UTLS_CLIENT_FINGERPRINT");
    bump(1);
  }

  // 4. Protocol handshake signature awareness (informational)
  if (type === "wireguard") {
    riskCodes.push("FIXED_148B_WIREGUARD_HANDSHAKE");
    bump(1);
  } else if (["hysteria", "hysteria2", "tuic"].includes(type)) {
    riskCodes.push("QUIC_INITIAL_SNI_AND_UDP_THROTTLE_SENSITIVE");
  }

  const gradeMap: SecurityGrade[] = ["A", "B", "C", "F"];
  void nodeFp;
  return {
    name,
    type,
    transport: realityEnabled ? `${network}+reality` : (tlsEnabled ? `${network}+tls` : network),
    cipherSummary: cipher ? (STRONG_SS2022_RE.test(cipher) ? `${cipher} (SS-2022)` : cipher) : (realityEnabled ? "tls1.3-reality" : (tlsEnabled ? "tls-aead" : null)),
    tlsEnabled,
    realityEnabled,
    skipCertVerify,
    utlsFingerprint: effectiveUtls,
    securityGrade: gradeMap[gradeRank],
    riskCodes,
  };
}

export async function handleAuditProxySecurity(
  out: Vault,
  v: Record<string, any>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Profile '${sel}' is not a local or remote host profile.`);

  const hostProj = await out.readProject(sel);
  const hostData = hostProj.data;
  const loadComp = async (kind: "proxies" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };
  const [proxiesComp, mergeComp, providerProxyObjs] = await Promise.all([
    loadComp("proxies"),
    loadComp("merge"),
    loadRawProviderProxyObjects(out.paths.root, hostData["proxy-providers"]),
  ]);

  const globalFpRaw = mergeComp?.["global-client-fingerprint"] ?? hostData["global-client-fingerprint"];
  const globalFingerprint = typeof globalFpRaw === "string" && globalFpRaw.trim() ? globalFpRaw.trim() : null;

  const allProxiesRaw: any[] = [
    ...(Array.isArray(proxiesComp?.prepend) ? proxiesComp!.prepend : []),
    ...(Array.isArray(hostData.proxies) ? hostData.proxies : []),
    ...(Array.isArray(proxiesComp?.append) ? proxiesComp!.append : []),
    ...providerProxyObjs,
  ].filter((p) => p && typeof p === "object" && typeof p.name === "string");

  const seen = new Set<string>();
  const reports: RedactedNodeSecurityReport[] = [];
  for (const p of allProxiesRaw) {
    if (seen.has(p.name)) continue;
    seen.add(p.name);
    reports.push(evaluateSingleProxySecurity(p, globalFingerprint));
  }

  const gradeCounts: Record<SecurityGrade, number> = { A: 0, B: 0, C: 0, F: 0 };
  const byRisk: Record<string, string[]> = {};
  for (const r of reports) {
    gradeCounts[r.securityGrade]++;
    for (const code of r.riskCodes) {
      if (!byRisk[code]) byRisk[code] = [];
      byRisk[code].push(r.name);
    }
  }

  // Optional live controller check: see if any currently active group leaf is Grade F!
  let activeExposure: {
    controllerChecked: boolean;
    exposedGroups: Array<{ group: string; activeLeaf: string; securityGrade: SecurityGrade; riskCodes: string[] }>;
  } = { controllerChecked: false, exposedGroups: [] };
  try {
    const { client } = await resolveControllerClient(out, v, signal, 2500);
    const liveProxies = object((await client.get("/proxies"))?.proxies);
    const reportByName = new Map<string, RedactedNodeSecurityReport>(reports.map((r) => [r.name, r]));
    activeExposure.controllerChecked = true;
    for (const [gName, gVal] of Object.entries(liveProxies)) {
      if (!gVal || gName === "GLOBAL" || !["Selector", "Fallback", "URLTest", "LoadBalance"].includes(String((gVal as any).type))) continue;
      let leaf = String((gVal as any).now ?? "");
      for (let d = 0; d < 8 && leaf; d++) {
        const next = liveProxies[leaf]?.now;
        if (typeof next === "string" && next) leaf = next;
        else break;
      }
      const rep = reportByName.get(leaf);
      if (rep && rep.securityGrade === "F") {
        activeExposure.exposedGroups.push({
          group: gName,
          activeLeaf: leaf,
          securityGrade: rep.securityGrade,
          riskCodes: rep.riskCodes,
        });
      }
    }
  } catch { /* controller offline is fine for static security audit */ }

  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; affectedCount: number; sampleNodes: string[]; detail: string; remediation: string }> = [];
  if (byRisk.TLS_SKIP_CERT_VERIFY_MITM?.length) {
    vectors.push({
      code: "TLS_SKIP_CERT_VERIFY_MITM",
      severity: "high",
      affectedCount: byRisk.TLS_SKIP_CERT_VERIFY_MITM.length,
      sampleNodes: byRisk.TLS_SKIP_CERT_VERIFY_MITM.slice(0, 6),
      detail: `${byRisk.TLS_SKIP_CERT_VERIFY_MITM.length} TLS proxy node(s) set 'skip-cert-verify: true', allowing any active network middlebox or untrusted transit relay to present a forged certificate and MITM-decrypt tunnel traffic.`,
      remediation: "Avoid selecting 'skip-cert-verify: true' nodes for sensitive traffic, or ask your provider to deploy valid TLS certificates / VLESS+REALITY.",
    });
  }
  if (byRisk.PLAINTEXT_PROXY_PROTOCOL?.length) {
    vectors.push({
      code: "PLAINTEXT_PROXY_PROTOCOL",
      severity: "high",
      affectedCount: byRisk.PLAINTEXT_PROXY_PROTOCOL.length,
      sampleNodes: byRisk.PLAINTEXT_PROXY_PROTOCOL.slice(0, 6),
      detail: `${byRisk.PLAINTEXT_PROXY_PROTOCOL.length} node(s) use unencrypted HTTP/SOCKS5 over non-loopback endpoints.`,
      remediation: "Remove plaintext remote proxies and use AEAD/TLS-encrypted protocols (VLESS+REALITY, Trojan, AnyTLS, SS-2022, SS-GCM).",
    });
  }
  if (byRisk.DEPRECATED_WEAK_CIPHER?.length) {
    vectors.push({
      code: "DEPRECATED_WEAK_CIPHER",
      severity: "high",
      affectedCount: byRisk.DEPRECATED_WEAK_CIPHER.length,
      sampleNodes: byRisk.DEPRECATED_WEAK_CIPHER.slice(0, 6),
      detail: `${byRisk.DEPRECATED_WEAK_CIPHER.length} node(s) use legacy stream or non-AEAD ciphers (e.g. rc4-md5, aes-*-cfb, chacha20 stream), which are vulnerable to active probing and bit-flipping.`,
      remediation: "Upgrade to Shadowsocks-2022 (2022-blake3-aes-256-gcm), AEAD ciphers (aes-256-gcm / chacha20-ietf-poly1305), or VLESS/Trojan.",
    });
  }
  if (byRisk.VMESS_LEGACY_MD5_ALTERID?.length) {
    vectors.push({
      code: "VMESS_LEGACY_MD5_ALTERID",
      severity: "medium",
      affectedCount: byRisk.VMESS_LEGACY_MD5_ALTERID.length,
      sampleNodes: byRisk.VMESS_LEGACY_MD5_ALTERID.slice(0, 6),
      detail: `${byRisk.VMESS_LEGACY_MD5_ALTERID.length} VMess node(s) use legacy non-zero alterId (MD5 header auth) instead of VMess AEAD (alterId: 0).`,
      remediation: "Set alterId: 0 on VMess nodes so VMess AEAD authentication is enforced.",
    });
  }
  if (byRisk.MISSING_UTLS_CLIENT_FINGERPRINT?.length) {
    vectors.push({
      code: "MISSING_UTLS_CLIENT_FINGERPRINT",
      severity: "medium",
      affectedCount: byRisk.MISSING_UTLS_CLIENT_FINGERPRINT.length,
      sampleNodes: byRisk.MISSING_UTLS_CLIENT_FINGERPRINT.slice(0, 6),
      detail: `${byRisk.MISSING_UTLS_CLIENT_FINGERPRINT.length} TLS node(s) lack uTLS 'client-fingerprint' (and 'global-client-fingerprint' is unset), exposing Go crypto/tls JA3/JA4 handshake signatures.`,
      remediation: "Set 'global-client-fingerprint: chrome' in merge companion so all TLS outbounds emulate Chrome's TLS ClientHello.",
    });
  }
  if (byRisk.FIXED_148B_WIREGUARD_HANDSHAKE?.length || byRisk.QUIC_INITIAL_SNI_AND_UDP_THROTTLE_SENSITIVE?.length) {
    const udpNodes = [...(byRisk.FIXED_148B_WIREGUARD_HANDSHAKE ?? []), ...(byRisk.QUIC_INITIAL_SNI_AND_UDP_THROTTLE_SENSITIVE ?? [])];
    vectors.push({
      code: "UDP_OR_FIXED_HANDSHAKE_SIGNATURE",
      severity: "info",
      affectedCount: udpNodes.length,
      sampleNodes: udpNodes.slice(0, 6),
      detail: `${udpNodes.length} node(s) use WireGuard (fixed 148B handshake) or QUIC-based Hysteria/TUIC (high throughput, but sensitive to ISP UDP QoS throttling and QUIC Initial SNI inspection).`,
      remediation: "Keep TCP+TLS/REALITY fallback nodes alongside QUIC/WireGuard nodes in automatic fallback groups.",
    });
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    totalNodesAudited: reports.length,
    globalClientFingerprint: globalFingerprint,
    highRiskDetected: gradeCounts.F > 0,
    gradeSummary: gradeCounts,
    activeExposure,
    vectors,
    nodes: v.include_all_nodes === true ? reports : reports.filter((r) => r.securityGrade !== "A").concat(reports.filter((r) => r.securityGrade === "A").slice(0, 10)),
    suggestedGlobalUtlsPreviewArgs: (!globalFingerprint && (byRisk.MISSING_UTLS_CLIENT_FINGERPRINT?.length ?? 0) > 0)
      ? {
          profile: sel,
          companion: "merge",
          label: "Set global-client-fingerprint: chrome in merge companion to mask Go TLS JA3/JA4",
          raw_yaml_hint: "Add `global-client-fingerprint: chrome` to merge companion (preserving existing dns/rule-providers).",
        }
      : null,
    privacyNote: "Server hostnames, IPs, ports, UUIDs, public keys, and passwords are never emitted.",
  };
}

export async function handleDiagnoseConnectionStall(
  out: Vault,
  v: Record<string, any>,
  findMatchingRuleForDomain: (
    rules: any[],
    domain: string,
    profileUid: string | undefined,
  ) => Promise<{ index: number; type: string; payload: string; proxy: string } | null>,
  signal?: AbortSignal,
) {
  const targetDomain = typeof v.domain === "string" && v.domain.trim()
    ? ensurePublicHostname(v.domain.trim())
    : null;
  const sampleLogsMs = Math.max(250, Math.min(4000, Math.trunc(v.sample_logs_ms ?? 600)));
  const delayTimeout = Math.max(500, Math.min(8000, Math.trunc(v.delay_timeout ?? 3000)));

  const { client, transport } = await resolveControllerClient(out, v, signal, Math.max(5000, delayTimeout + 2000));
  const [liveConfigs, liveProxiesResp, liveRulesResp, liveConnsResp, diskLogs, streamLogs] = await Promise.all([
    client.get("/configs"),
    client.get("/proxies"),
    client.get("/rules").catch(() => ({ rules: [] })),
    client.get("/connections").catch(() => ({ connections: [] })),
    handleReadLogs(out, { ...v, source: "file", lines: 100, level: "warning" }, signal).catch(() => ({ lines: [] as string[] })),
    handleReadLogs(out, { ...v, source: "stream", duration_ms: sampleLogsMs, lines: 60, level: "warning" }, signal).catch(() => ({ lines: [] as string[] })),
  ]);

  const proxiesMap = object(liveProxiesResp?.proxies);
  const rules: any[] = Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [];
  const conns: any[] = Array.isArray(liveConnsResp?.connections) ? liveConnsResp.connections : [];

  // 1. Determine target group & active leaf node
  let matchedRule: { index: number; type: string; payload: string; proxy: string } | null = null;
  if (targetDomain) {
    matchedRule = await findMatchingRuleForDomain(rules, targetDomain, v.profile);
  }
  const matchFallbackRule = [...rules].reverse().find((r) => String(r?.type ?? "").toUpperCase() === "MATCH" && !r.extra?.disabled);
  const defaultGroup = typeof v.browsing_group === "string" && v.browsing_group.trim()
    ? v.browsing_group.trim()
    : (matchedRule?.proxy || (proxiesMap["Proxy"] ? "Proxy" : (matchFallbackRule?.proxy || "Proxy")));

  const chain: string[] = [defaultGroup];
  let cur = defaultGroup;
  let parentAutomaticGroup: { name: string; type: string; all: string[] } | null = null;
  for (let d = 0; d < 8; d++) {
    if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(cur)) break;
    const g = proxiesMap[cur];
    if (!g) break;
    if (["Fallback", "URLTest"].includes(String(g.type)) && Array.isArray(g.all)) {
      parentAutomaticGroup = { name: cur, type: String(g.type), all: g.all };
    }
    if (typeof g.now === "string" && g.now) {
      chain.push(g.now);
      cur = g.now;
    } else {
      break;
    }
  }
  const activeLeaf = cur;

  // 2. Probe live latency on activeLeaf (and group if dead!)
  let activeLeafDelayMs: number | null = null;
  let activeLeafAlive = ["DIRECT"].includes(activeLeaf);
  let healthyAlternatives: Array<{ name: string; delayMs: number }> = [];
  if (!["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(activeLeaf)) {
    const dRes = await client.get(`/proxies/${encodeURIComponent(activeLeaf)}/delay?url=${encodeURIComponent("https://www.gstatic.com/generate_204")}&timeout=${delayTimeout}`).catch(() => null);
    if (typeof dRes?.delay === "number" && dRes.delay > 0) {
      activeLeafDelayMs = dRes.delay;
      activeLeafAlive = true;
    } else {
      activeLeafAlive = false;
      const probeGrp = proxiesMap[defaultGroup]?.all ? defaultGroup : parentAutomaticGroup?.name;
      if (probeGrp) {
        const gDelays = object(await client.get(`/group/${encodeURIComponent(probeGrp)}/delay?url=${encodeURIComponent("https://www.gstatic.com/generate_204")}&timeout=${delayTimeout}`).catch(() => ({})));
        healthyAlternatives = Object.entries(gDelays)
          .filter(([n, d]) => n !== activeLeaf && typeof d === "number" && d > 0)
          .map(([name, d]) => ({ name, delayMs: d as number }))
          .sort((a, b) => a.delayMs - b.delayMs)
          .slice(0, 5);
      }
    }
  }

  // 3. Analyze active connection pool for QUIC UDP 443 blackholes, TCP stalls & stale outbound drift
  const nowMs = Date.now();
  const domainConns = targetDomain
    ? conns.filter((c) => {
        const h = String(c?.metadata?.host || c?.metadata?.sniffHost || "").toLowerCase().replace(/\.$/, "");
        return h === targetDomain || h.endsWith(`.${targetDomain}`);
      })
    : conns;

  let quicUdp443BlackholedCount = 0;
  let tcpBlackholedCount = 0;
  let staleOutboundCount = 0;
  const stalledDomains = new Set<string>();

  for (const c of domainConns) {
    const net = String(c?.metadata?.network ?? "").toLowerCase();
    const dstPort = String(c?.metadata?.destinationPort ?? "");
    const down = Number(c?.download ?? 0);
    const up = Number(c?.upload ?? 0);
    const startedMs = typeof c?.start === "string" ? Date.parse(c.start) : NaN;
    const ageMs = Number.isFinite(startedMs) ? Math.max(0, nowMs - startedMs) : 0;
    const hostLabel = String(c?.metadata?.host || c?.metadata?.sniffHost || "").toLowerCase();
    const connLeaf = Array.isArray(c?.chains) && c.chains.length > 0 ? String(c.chains[0]) : "";

    if (net === "udp" && dstPort === "443" && down === 0 && (up > 0 || ageMs >= 1200)) {
      quicUdp443BlackholedCount++;
      if (hostLabel) stalledDomains.add(hostLabel);
    } else if (net === "tcp" && down === 0 && ageMs >= 4000) {
      tcpBlackholedCount++;
      if (hostLabel) stalledDomains.add(hostLabel);
    }
    if (connLeaf && !["DIRECT", "REJECT"].includes(activeLeaf) && connLeaf !== activeLeaf) {
      if (targetDomain || (Array.isArray(c?.chains) && c.chains.includes(defaultGroup))) {
        staleOutboundCount++;
      }
    }
  }

  // 4. Classify recent warning/error log lines
  const combinedLogs = [...new Set([...(diskLogs.lines ?? []), ...(streamLogs.lines ?? [])])];
  const relevantLogs = targetDomain
    ? combinedLogs.filter((l) => l.toLowerCase().includes(targetDomain) || l.toLowerCase().includes(activeLeaf.toLowerCase()) || /dns|tls|x509|quic|timeout|reset|eof/i.test(l))
    : combinedLogs;

  const logBuckets = {
    dialTimeoutOrReset: [] as string[],
    tlsHandshakeOrCert: [] as string[],
    quicOrUdpError: [] as string[],
    dnsResolveFailure: [] as string[],
  };
  for (const line of relevantLogs) {
    const clean = redactText(line, 320);
    if (/\b(?:x509:|tls:|certificate|handshake failure|bad record mac|ech)\b/i.test(clean)) {
      logBuckets.tlsHandshakeOrCert.push(clean);
    } else if (/\b(?:dns.*(?:fail|err|timeout)|no such host|server misbehaving)\b/i.test(clean)) {
      logBuckets.dnsResolveFailure.push(clean);
    } else if (/\b(?:quic|hysteria|tuic|udp.*443)\b/i.test(clean) && /\b(?:err|fail|timeout|drop|close|reject)\b/i.test(clean)) {
      logBuckets.quicOrUdpError.push(clean);
    } else if (/\b(?:i\/o timeout|context deadline exceeded|connection reset|connection refused|connectex|unexpected eof|eof)\b/i.test(clean)) {
      logBuckets.dialTimeoutOrReset.push(clean);
    }
  }

  // 5. Synthesize prioritized root causes + minimal safe remediation actions
  const rootCauses: Array<{
    code: string;
    severity: "high" | "medium" | "info";
    evidence: string;
    recommendedTool: string;
    recommendedArgs: Record<string, any>;
  }> = [];

  if (!["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(activeLeaf) && !activeLeafAlive) {
    const isSelector = proxiesMap[defaultGroup]?.type === "Selector";
    rootCauses.push({
      code: "ACTIVE_NODE_DEAD_OR_BLOCKED",
      severity: "high",
      evidence: `Active outbound '${activeLeaf}' (via ${chain.join(" -> ")}) timed out during real-time latency probe${logBuckets.dialTimeoutOrReset.length ? ` (${logBuckets.dialTimeoutOrReset.length} dial timeout/reset log entries)` : ""}.${healthyAlternatives.length ? ` ${healthyAlternatives.length} healthy sibling node(s) are available (fastest: '${healthyAlternatives[0].name}' at ${healthyAlternatives[0].delayMs}ms).` : ""}`,
      recommendedTool: isSelector ? "select_optimal_proxy" : "test_delay",
      recommendedArgs: isSelector
        ? { group: defaultGroup, prefer: "balanced", dry_run: true }
        : { target: parentAutomaticGroup?.name || defaultGroup, kind: "group" },
    });
  }

  if (quicUdp443BlackholedCount > 0 || logBuckets.quicOrUdpError.length > 0) {
    const sampleHosts = [...stalledDomains].slice(0, 4);
    rootCauses.push({
      code: "QUIC_UDP_443_BLACKHOLE",
      severity: quicUdp443BlackholedCount > 0 ? "high" : "medium",
      evidence: `${quicUdp443BlackholedCount} active UDP:443 (HTTP/3 QUIC) connection(s) show 0 bytes downloaded${sampleHosts.length ? ` (${sampleHosts.join(", ")})` : ""}, and ${logBuckets.quicOrUdpError.length} QUIC/UDP error log(s) were observed. Browsers stall 5-15s waiting on blackholed QUIC before falling back to TCP.`,
      recommendedTool: "preview_change",
      recommendedArgs: {
        recipe: "browser_privacy_shield",
        recipe_spec: targetDomain
          ? { quic_policy: "reject_domains", quic_domains: [targetDomain], block_webrtc_stun: true }
          : { quic_policy: "reject_all", block_webrtc_stun: true },
      },
    });
  }

  if (logBuckets.tlsHandshakeOrCert.length > 0) {
    rootCauses.push({
      code: "TLS_HANDSHAKE_OR_CERT_FAILURE",
      severity: "high",
      evidence: `${logBuckets.tlsHandshakeOrCert.length} TLS handshake / x509 certificate error(s) detected in recent logs (sample: ${logBuckets.tlsHandshakeOrCert[0]}). This indicates SNI interference, an expired node certificate, or MITM interception — never enable skip-cert-verify:true to mask it.`,
      recommendedTool: "audit_proxy_security",
      recommendedArgs: v.profile ? { profile: v.profile } : {},
    });
  }

  if (logBuckets.dnsResolveFailure.length > 0) {
    rootCauses.push({
      code: "DNS_OR_PROVIDER_RESOLVE_FAILURE",
      severity: "medium",
      evidence: `${logBuckets.dnsResolveFailure.length} DNS resolution failure(s) observed in kernel logs (sample: ${logBuckets.dnsResolveFailure[0]}). Stale DNS or missing provider nameserver-policy can stall outbound dialing.`,
      recommendedTool: "audit_companions",
      recommendedArgs: v.profile ? { profile: v.profile } : {},
    });
  }

  if (staleOutboundCount > 0 || (tcpBlackholedCount > 0 && activeLeafAlive)) {
    rootCauses.push({
      code: "STALE_CONNECTION_POOL_OR_FAKEIP_DRIFT",
      severity: "medium",
      evidence: `${staleOutboundCount} pooled connection(s) are still pinned to a previous outbound other than '${activeLeaf}', and ${tcpBlackholedCount} long-lived TCP connection(s) have 0 bytes downloaded while '${activeLeaf}' itself is healthy (${activeLeafDelayMs}ms).`,
      recommendedTool: targetDomain ? "inspect_connections" : "flush_dns_cache",
      recommendedArgs: targetDomain
        ? { drain_domains: [targetDomain], note: "Pass confirm after user approval to drain only this domain's stale sockets." }
        : { cache: "both", note: "Pass confirm after user approval to flush stale Fake-IP/DNS cache." },
    });
  }

  return {
    healthy: rootCauses.length === 0,
    transport,
    mode: liveConfigs?.mode ?? null,
    targetDomain,
    activeRoute: {
      matchedRule,
      group: defaultGroup,
      chain,
      activeLeaf,
      activeLeafAlive,
      activeLeafDelayMs,
      healthyAlternatives,
    },
    connectionStats: {
      totalActive: conns.length,
      evaluatedCount: domainConns.length,
      quicUdp443BlackholedCount,
      tcpBlackholedCount,
      staleOutboundCount,
    },
    logErrorSummary: {
      dialTimeoutOrResetCount: logBuckets.dialTimeoutOrReset.length,
      tlsHandshakeOrCertCount: logBuckets.tlsHandshakeOrCert.length,
      quicOrUdpErrorCount: logBuckets.quicOrUdpError.length,
      dnsResolveFailureCount: logBuckets.dnsResolveFailure.length,
      recentSamples: [
        ...logBuckets.tlsHandshakeOrCert.slice(-2),
        ...logBuckets.quicOrUdpError.slice(-2),
        ...logBuckets.dnsResolveFailure.slice(-2),
        ...logBuckets.dialTimeoutOrReset.slice(-2),
      ].slice(0, 6),
    },
    rootCauses,
  };
}
