import { isIP } from "node:net";
import path from "node:path";
import { resolveControllerClient } from "./diagnostics.js";
import { extractMmdbSummary, loadMmdb, lookupMmdbIp } from "./mmdb_mrs.js";
import { classifyNodeReputation, RESIDENTIAL_NODE_RE } from "./recipes.js";
import { isLoopback, isPrivateLanHost } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, splitTopLevelRule } from "./schema.js";
import { buildNodeEntry } from "./sub_diff.js";

export const META_AI_CORE_SUFFIXES = [
  "meta.ai",
  "metaaiusercontent.com",
  "metaaivm.com",
  "llama.com",
];

/**
 * Stateless Meta static asset CDNs (15–25 MB of React/Relay JS bundles, CSS, fonts & public static sprites;
 * zero session/datr cookies). Offloading these to a high-speed US IEPL group prevents saturating low-bandwidth
 * residential SOCKS5 modems (~3–30 KB/s) and speeds up meta.ai initial load by 10x–30x.
 */
export const META_STATIC_CDN_SUFFIXES = [
  "fbcdn.net",
  "fbsbx.com",
  "cdninstagram.com",
  "tfbnw.net",
  "oculuscdn.com",
];

export const META_AI_PROBE_DOMAINS = [
  "www.meta.ai",
  "meta.ai",
  "metaaiusercontent.com",
  "metaaivm.com",
  "llama.com",
  "imagine.meta.com",
];

export const META_AI_HATCH_REDIRECT_DOMAINS = [
  "www.facebook.com",
  "www.instagram.com",
];

/** Representative Meta global AS32934 edge IP used to verify browser Secure-DNS / pure-IP catch-all */
export const META_AI_PURE_IP_PROBE = "57.144.220.154";

export const WINDOWS_UPDATE_DIRECT_SUFFIXES = [
  "windowsupdate.com",
  "update.microsoft.com",
  "delivery.mp.microsoft.com",
  "do.dsp.mp.microsoft.com",
  "msftconnecttest.com",
  "msftncsi.com",
];

export const WINDOWS_UPDATE_PROBES = [
  "download.windowsupdate.com",
  "update.microsoft.com",
  "delivery.mp.microsoft.com",
  "do.dsp.mp.microsoft.com",
  "www.msftconnecttest.com",
];

export const COPILOT_M365_UNIFIED_SUFFIXES = [
  "microsoft",
  "microsoft.com",
  "office.com",
  "office.net",
  "office365.com",
  "microsoft365.com",
  "microsoftonline.com",
  "live.com",
  "live.net",
  "msauth.net",
  "msftauth.net",
  "msauthimages.net",
  "msidentity.com",
  "sfx.ms",
  "sharepoint.com",
  "1drv.com",
  "msedge.net",
];

export const COPILOT_PROBES = {
  brandTldFrontend: [
    "copilot.cloud.microsoft",
    "m365.cloud.microsoft",
    "augloop.svc.cloud.microsoft",
    "res.public.onecdn.static.microsoft",
  ],
  chatAndGraphBackend: [
    "teams.microsoft.com",
    "go.trouter.teams.microsoft.com",
    "graph.microsoft.com",
    "admin.microsoft.com",
  ],
  bingAndConsumerCopilot: [
    "copilot.microsoft.com",
    "sydney.bing.com",
    "www.bing.com",
    "th.bing.com",
  ],
  officeSubstrateAndCdn: [
    "substrate.office.com",
    "www.office.com",
    "res.cdn.office.net",
  ],
  entraAndLiveAuth: [
    "login.microsoftonline.com",
    "login.live.com",
    "aadcdn.msauth.net",
    "aadcdn.msftauth.net",
  ],
};

export const META_COPILOT_BLOCKED_REGIONS = new Set([
  "CN",
  "HK",
  "MO",
  "RU",
  "BY",
  "IR",
  "CN_OR_LOCAL_DIRECT",
  "REJECTED",
]);

const COLD_META_AI_OPEN_REGION_RE = /🇨🇦|加拿大|\bCA\b|Canada|🇦🇺|澳大利亚|澳洲|\bAU\b|Australia|🇬🇧|英国|\bUK\b|\bGB\b|Britain|London|🇸🇬|新加坡|狮城|\bSG\b|Singapore|🇲🇽|墨西哥|\bMX\b|Mexico|🇮🇸|冰岛|\bIS\b|Iceland|🇳🇿|新西兰|\bNZ\b/i;
const META_BLOCKED_NODE_NAME_RE = /🇭🇰|香港|\bHK\b|Hong\s*Kong|🇲🇴|澳门|\bMO\b|Macau|🇷🇺|俄罗斯|\bRU\b|Russia|Moscow|官网|到期|剩余|流量/i;

export interface ParsedResidentialIspProxy {
  server: string;
  port: number;
  username?: string;
  password?: string;
  protocol: "socks5" | "http" | "both";
  mode: "direct_and_chain" | "chain_only" | "direct_only";
  transitDialer?: string;
  namePrefix: string;
  registrableDomain: string | null;
}

function extractRegistrableDomain(host: string): string | null {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isIP(clean) > 0 || !clean.includes(".")) return null;
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  // Handle common two-part public suffixes like .co.uk / .com.au / .com.tw
  const last2 = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (/^(?:co|com|net|org)\.[a-z]{2}$/.test(last2) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${last2}`;
  }
  return last2;
}

export function parseResidentialIspProxyInput(raw: unknown): ParsedResidentialIspProxy {
  let server = "";
  let port = 0;
  let username: string | undefined;
  let password: string | undefined;
  let protocol: "socks5" | "http" | "both" = "both";
  let mode: "direct_and_chain" | "chain_only" | "direct_only" = "direct_and_chain";
  let transitDialer: string | undefined;
  let namePrefix = "US-ISP";
  let allowLoopback = false;

  if (typeof raw === "string") {
    const trimmed = raw.trim();
    // Support compact "host:port:username:password" or "host:port"
    const parts = trimmed.split(":");
    if (parts.length < 2) {
      throw new Error("INVALID_INPUT: residential_isp_proxy string must be 'host:port:username:password' or 'host:port'.");
    }
    server = parts[0].trim();
    port = Number(parts[1].trim());
    if (parts.length >= 4) {
      username = parts[2];
      password = parts.slice(3).join(":");
    } else if (parts.length === 3) {
      throw new Error("INVALID_INPUT: residential_isp_proxy string has 3 colon segments; expected 'host:port:username:password' or 'host:port'.");
    }
  } else if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const obj = raw as Record<string, any>;
    server = String(obj.server ?? "").trim();
    port = Number(obj.port);
    if (typeof obj.username === "string" && obj.username.length > 0) username = obj.username;
    if (typeof obj.password === "string" && obj.password.length > 0) password = obj.password;
    if (["socks5", "http", "both"].includes(String(obj.protocol ?? "").toLowerCase())) {
      protocol = String(obj.protocol).toLowerCase() as "socks5" | "http" | "both";
    }
    if (["direct_and_chain", "chain_only", "direct_only"].includes(String(obj.mode ?? "").toLowerCase())) {
      mode = String(obj.mode).toLowerCase() as "direct_and_chain" | "chain_only" | "direct_only";
    }
    if (typeof obj.transit_dialer === "string" && obj.transit_dialer.trim()) {
      transitDialer = obj.transit_dialer.trim();
    }
    if (typeof obj.name_prefix === "string" && obj.name_prefix.trim()) {
      const p = obj.name_prefix.trim();
      if (!/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,36}$/.test(p)) {
        throw new Error("INVALID_INPUT: residential_isp_proxy.name_prefix contains unsafe characters.");
      }
      namePrefix = p;
    }
    allowLoopback = obj.allow_loopback_landing === true;
  } else {
    throw new Error("INVALID_INPUT: residential_isp_proxy must be an object or 'host:port:user:pass' string.");
  }

  if (!server || /[\s\/\\,@]/.test(server) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("INVALID_INPUT: residential_isp_proxy requires a valid server host/IP and port in 1..65535.");
  }
  if (!allowLoopback && (isLoopback(server) || server.toLowerCase() === "localhost" || isPrivateLanHost(server))) {
    throw new Error("SECURITY_SANDBOX: residential_isp_proxy.server cannot target loopback or RFC1918 private LAN unless allow_loopback_landing:true is explicitly set.");
  }

  return {
    server,
    port,
    ...(username !== undefined ? { username } : {}),
    ...(password !== undefined ? { password } : {}),
    protocol,
    mode,
    ...(transitDialer ? { transitDialer } : {}),
    namePrefix,
    registrableDomain: extractRegistrableDomain(server),
  };
}

export function discoverMetaAiCandidateNodes(nodeNames: string[]): {
  openRegionResidentialNodes: string[];
  coldOpenRegionNodes: string[];
  secondaryUsNodes: string[];
} {
  const openRegionResidentialNodes: string[] = [];
  const coldOpenRegionNodes: string[] = [];
  const secondaryUsNodes: string[] = [];

  for (const name of nodeNames) {
    if (!name || META_BLOCKED_NODE_NAME_RE.test(name)) continue;
    const isRes = RESIDENTIAL_NODE_RE.test(name);
    if (isRes) {
      openRegionResidentialNodes.push(name);
      continue;
    }
    if (COLD_META_AI_OPEN_REGION_RE.test(name)) {
      coldOpenRegionNodes.push(name);
      continue;
    }
    if (/🇺🇸|\bUS\b|美国|America/i.test(name) && !/(?:^|\D)0?1(?:\D|$)/.test(name)) {
      secondaryUsNodes.push(name);
    }
  }

  return {
    openRegionResidentialNodes,
    coldOpenRegionNodes,
    secondaryUsNodes,
  };
}

function inferExitRegion(leafName: string): string {
  const upper = leafName.toUpperCase();
  if (upper === "DIRECT") return "CN_OR_LOCAL_DIRECT";
  if (upper === "REJECT" || upper === "REJECT-DROP") return "REJECTED";
  if (/🇲🇴|澳门|\bMO\b|Macau/i.test(leafName)) return "MO";
  if (/🇮🇳|印度|\bIN\b|India/i.test(leafName)) return "IN";
  if (/🇷🇺|俄罗斯|\bRU\b|Russia|Moscow/i.test(leafName)) return "RU";
  if (/🇲🇽|墨西哥|\bMX\b|Mexico/i.test(leafName)) return "MX";
  if (/🇮🇸|冰岛|\bIS\b|Iceland/i.test(leafName)) return "IS";
  return buildNodeEntry(leafName).region;
}

function normalizeStaticRulesToRuntimeShape(rawRules: unknown): any[] {
  if (!Array.isArray(rawRules)) return [];
  const out: any[] = [];
  for (let i = 0; i < rawRules.length; i++) {
    const line = rawRules[i];
    if (typeof line !== "string" || !line.trim()) continue;
    const parts = splitTopLevelRule(line);
    if (parts.length < 2) continue;
    const rawType = parts[0].trim();
    const upper = rawType.toUpperCase();
    if (upper === "MATCH") {
      out.push({ index: i, type: "Match", payload: "", proxy: parts[1].trim(), extra: { disabled: false } });
    } else if (upper === "AND" || upper === "OR" || upper === "NOT") {
      const target = parts[parts.length - 1].trim();
      const payload = parts.slice(1, -1).join(",");
      out.push({ index: i, type: upper, payload, proxy: target, extra: { disabled: false } });
    } else if (parts.length >= 3) {
      out.push({ index: i, type: rawType, payload: parts[1].trim(), proxy: parts[2].trim(), extra: { disabled: false } });
    }
  }
  return out;
}

export async function handleAuditMetaCopilotAccess(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffectiveData: (profileUid: string) => Promise<Record<string, any>>,
  matchRule: (
    rules: any[],
    domain: string | undefined,
    ipStr: string | undefined,
    profileUid: string | undefined,
    dims?: { network?: "tcp" | "udp"; dstPort?: number },
  ) => Promise<{ index: number; type: string; payload: string; proxy: string } | null>,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");

  const synthData = await synthesizeEffectiveData(sel);
  const dnsObj = object(synthData.dns);
  const nsPolicy = object(dnsObj["nameserver-policy"]);

  const ctrlCtx = await resolveControllerClient(out, v, signal).catch(() => null);
  let transport: string = "offline-static";
  let rules: any[] = normalizeStaticRulesToRuntimeShape(synthData.rules);
  let proxiesMap: Record<string, any> = {};

  if (ctrlCtx) {
    transport = ctrlCtx.transport;
    const [rulesResp, proxiesResp] = await Promise.all([
      ctrlCtx.client.get("/rules").catch(() => null),
      ctrlCtx.client.get("/proxies").catch(() => null),
    ]);
    if (Array.isArray(rulesResp?.rules) && rulesResp.rules.length > 0) rules = rulesResp.rules;
    if (proxiesResp?.proxies) proxiesMap = object(proxiesResp.proxies);
  }

  // Fallback static group resolution when offline
  const staticGroupMap = new Map<string, string>();
  for (const g of (Array.isArray(synthData["proxy-groups"]) ? synthData["proxy-groups"] : [])) {
    if (g && typeof g.name === "string" && Array.isArray(g.proxies) && typeof g.proxies[0] === "string") {
      staticGroupMap.set(g.name, g.proxies[0]);
    }
  }

  const resolveChainLeaf = (startTarget: string): { finalOutbound: string; chain: string[] } => {
    const chain = [startTarget];
    let cur = startTarget;
    for (let d = 0; d < 8; d++) {
      if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(cur)) break;
      const liveG = proxiesMap[cur];
      if (liveG && typeof liveG.now === "string" && liveG.now) {
        chain.push(liveG.now);
        cur = liveG.now;
        continue;
      }
      const staticNext = staticGroupMap.get(cur);
      if (staticNext && staticNext !== cur) {
        chain.push(staticNext);
        cur = staticNext;
        continue;
      }
      break;
    }
    return { finalOutbound: cur, chain };
  };

  // Collect all concrete node names + map inline proxy server IPs for ASN reputation lookup
  const inlineProxies: any[] = Array.isArray(synthData.proxies) ? synthData.proxies : [];
  const allNodeNames = new Set<string>(
    inlineProxies.map((p) => p?.name).filter((n: unknown): n is string => typeof n === "string"),
  );
  if (cachedProviderCatalogLoader && synthData["proxy-providers"]) {
    const cat = await cachedProviderCatalogLoader(out.paths.root, synthData["proxy-providers"]).catch(() => new Map());
    for (const arr of cat.values()) for (const n of arr) allNodeNames.add(n);
  }
  const candidates = discoverMetaAiCandidateNodes([...allNodeNames]);

  const asnMmdb = await loadMmdb(out.paths.root, "asn").catch(() => undefined);

  const evaluateExitNodeQuality = (leafName: string) => {
    const inline = inlineProxies.find((p) => p?.name === leafName);
    let asn: number | null = null;
    let asnOrg: string | null = null;
    const srv = typeof inline?.server === "string" ? inline.server.trim() : "";
    if (asnMmdb && srv && isIP(srv) > 0) {
      const rec = lookupMmdbIp(asnMmdb, srv);
      const sum = extractMmdbSummary(null, rec);
      asn = sum.asn ?? null;
      asnOrg = sum.asnOrg ?? null;
    }
    const rep = classifyNodeReputation(leafName, asn, asnOrg);
    const isDedicatedCustomIsp = Boolean(
      inline && ["socks5", "http"].includes(String(inline.type ?? "").toLowerCase()) && RESIDENTIAL_NODE_RE.test(leafName),
    );
    return {
      leafName,
      exitRegion: inferExitRegion(leafName),
      isResidentialIsp: rep.reputationTier === "residential_isp" || isDedicatedCustomIsp,
      isDedicatedCustomIsp,
      reputationTier: rep.reputationTier,
      reputationReason: rep.reason,
      isFirstSharedUs01: /🇺🇸.*01\b|美国\s*0?1\b|\bUS[-_ ]?0?1\b/i.test(leafName),
    };
  };

  const traceDomain = async (dom: string, dims?: { network?: "tcp" | "udp"; dstPort?: number }) => {
    const hit = await matchRule(rules, dom, undefined, sel, dims);
    const target = hit?.proxy ?? "DIRECT";
    const resolved = resolveChainLeaf(target);
    return {
      domain: dom,
      ruleIndex: hit?.index ?? null,
      ruleType: hit?.type ?? null,
      rulePayload: hit?.payload ?? null,
      target,
      activeLeaf: resolved.finalOutbound,
      exitRegion: inferExitRegion(resolved.finalOutbound),
    };
  };

  // ==================== 1. META AI 5-LAYER AUDIT ====================
  const [metaCoreRows, metaHatchRows, whatsappRow, staticCdnRow, metaQuicHit, metaPureIpHit] = await Promise.all([
    Promise.all(META_AI_PROBE_DOMAINS.map((d) => traceDomain(d))),
    Promise.all(META_AI_HATCH_REDIRECT_DOMAINS.map((d) => traceDomain(d))),
    traceDomain("web.whatsapp.com"),
    traceDomain("static.xx.fbcdn.net"),
    matchRule(rules, "www.meta.ai", undefined, sel, { network: "udp", dstPort: 443 }),
    matchRule(rules, undefined, META_AI_PURE_IP_PROBE, sel),
  ]);

  const metaPrimary = metaCoreRows[0];
  const metaExitQuality = evaluateExitNodeQuality(metaPrimary.activeLeaf);
  const metaQuicSuppressed = metaQuicHit?.proxy === "REJECT" || metaQuicHit?.proxy === "REJECT-DROP";

  const pureIpTarget = metaPureIpHit?.proxy ?? "DIRECT";
  const pureIpResolved = resolveChainLeaf(pureIpTarget);
  const pureIpRegion = inferExitRegion(pureIpResolved.finalOutbound);
  const pureIpCaughtByExplicitRule = Boolean(
    metaPureIpHit && String(metaPureIpHit.type).toUpperCase() !== "MATCH",
  );
  const pureIpProtected = pureIpCaughtByExplicitRule && !META_COPILOT_BLOCKED_REGIONS.has(pureIpRegion);

  const metaBlockedDomains = [...metaCoreRows, ...metaHatchRows].filter(
    (r) => META_COPILOT_BLOCKED_REGIONS.has(r.exitRegion),
  );
  const metaHatchSplit = metaHatchRows.some((r) => r.exitRegion !== metaPrimary.exitRegion);
  const whatsappSharingDedicatedIsp = metaExitQuality.isDedicatedCustomIsp
    && whatsappRow.activeLeaf === metaPrimary.activeLeaf;
  const staticCdnChokingDedicatedIsp = metaExitQuality.isDedicatedCustomIsp
    && staticCdnRow.activeLeaf === metaPrimary.activeLeaf;

  // ==================== 2. MICROSOFT COPILOT 4-LAYER AUDIT ====================
  const allCopilotDomains = [
    ...COPILOT_PROBES.brandTldFrontend,
    ...COPILOT_PROBES.chatAndGraphBackend,
    ...COPILOT_PROBES.bingAndConsumerCopilot,
    ...COPILOT_PROBES.officeSubstrateAndCdn,
    ...COPILOT_PROBES.entraAndLiveAuth,
  ];
  const [copilotRows, winUpdateRows] = await Promise.all([
    Promise.all(allCopilotDomains.map((d) => traceDomain(d))),
    Promise.all(WINDOWS_UPDATE_PROBES.map((d) => traceDomain(d))),
  ]);

  const copilotBlockedOrDirect = copilotRows.filter(
    (r) => META_COPILOT_BLOCKED_REGIONS.has(r.exitRegion),
  );
  const copilotDistinctRegions = [...new Set(copilotRows.map((r) => r.exitRegion))];
  const copilotSplitEgress = copilotDistinctRegions.length > 1;
  const winUpdateProxied = winUpdateRows.filter((r) => r.activeLeaf !== "DIRECT");

  // DNS anti-poisoning checks
  const hasTunneledPolicy = (key: string) => {
    const val = nsPolicy[key];
    if (!val) return false;
    const arr = Array.isArray(val) ? val : [val];
    return arr.some((x) => typeof x === "string" && x.includes("#"));
  };
  const metaDnsProtected = hasTunneledPolicy("+.meta.ai") || hasTunneledPolicy("geosite:meta-ai") || hasTunneledPolicy("geosite:category-ai-!cn");
  const copilotBrandTldDnsProtected = hasTunneledPolicy("+.microsoft") || hasTunneledPolicy("geosite:geolocation-!cn");
  const copilotMicrosoftComDnsProtected = hasTunneledPolicy("+.microsoft.com");

  // ==================== 3. PRIORITIZED VECTORS ====================
  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];

  if (metaBlockedDomains.length > 0) {
    vectors.push({
      code: "META_AI_GEO_BLOCKED_OR_DIRECT",
      severity: "high",
      detail: `Meta AI / hatch_aymh domain(s) route to a geo-blocked or DIRECT exit (Meta AI strictly blocks CN/HK/MO/RU): ${metaBlockedDomains.map((r) => `${r.domain} -> ${r.target} (${r.exitRegion})`).join("; ")}.`,
      remediation: "Apply preview_change({ recipe: 'meta_copilot_unlock', ... }) to isolate Meta AI onto an open-region Residential ISP or clean US/CA/AU/GB/SG group.",
    });
  }

  if (!pureIpProtected) {
    vectors.push({
      code: "META_AI_PURE_IP_DOH_BYPASS_UNPROTECTED",
      severity: "high",
      detail: `Pure Meta IP probe (${META_AI_PURE_IP_PROBE}, AS32934) matched '${metaPureIpHit?.type ?? "NONE"}' -> ${pureIpTarget} (${pureIpRegion}). When Chrome/Edge built-in Secure DNS resolves meta.ai directly to its real IP without Fake-IP, pure-IP or mvfst requests leak into MATCH/HK and trigger '你所在的国家/地区目前无法使用 Meta AI'.`,
      remediation: "Add 'GEOIP,facebook,<MetaGroup>,no-resolve' and 'IP-ASN,32934,<MetaGroup>,no-resolve' via recipe='meta_copilot_unlock'.",
    });
  }

  if (!metaQuicSuppressed) {
    vectors.push({
      code: "META_MVFST_QUIC_NOT_SUPPRESSED",
      severity: "medium",
      detail: `UDP:443 on www.meta.ai matched '${metaQuicHit?.proxy ?? "DIRECT"}' instead of REJECT. Meta's custom mvfst QUIC protocol frequently bypasses domain sniffing or drops to fallback rules.`,
      remediation: "Prepend 'AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,meta)),REJECT' via recipe='meta_copilot_unlock'.",
    });
  }

  if (metaHatchSplit && metaBlockedDomains.length === 0) {
    vectors.push({
      code: "META_AI_HATCH_AUTH_REDIRECT_SPLIT_EGRESS",
      severity: "medium",
      detail: `meta.ai (${metaPrimary.exitRegion}) exits in a different country from facebook.com/instagram.com (${metaHatchRows.map((r) => `${r.domain}:${r.exitRegion}`).join(", ")}), which causes session/region mismatch during the 'meta.ai/?hatch_aymh_complete=1' handshake.`,
      remediation: "Unify meta.ai and GEOSITE,meta (while offloading GEOSITE,whatsapp separately) onto the same Meta-AI group.",
    });
  }

  if (
    metaBlockedDomains.length === 0
    && !metaExitQuality.isResidentialIsp
    && (metaExitQuality.reputationTier === "datacenter_hosting" || metaExitQuality.isFirstSharedUs01)
  ) {
    vectors.push({
      code: "META_AI_DATACENTER_OR_CROWDED_SHARED_EXIT_RISK",
      severity: "medium",
      detail: `Meta AI currently exits via '${metaPrimary.activeLeaf}' (${metaExitQuality.reputationReason}${metaExitQuality.isFirstSharedUs01 ? "; default #1 US node is heavily crowded and prone to CN/HK crowdsourced GPS '送中' poisoning" : ""}). Meta AI often rejects datacenter hosting ASNs (GTHost/Linode/Vultr) after '?hatch_aymh_complete=1'.`,
      remediation: candidates.openRegionResidentialNodes.length > 0
        ? `Switch Meta-AI to open-region residential node (${candidates.openRegionResidentialNodes.slice(0, 3).join(" / ")}), or mount a static US Residential ISP SOCKS5 via recipe='meta_copilot_unlock' with residential_isp_proxy.`
        : "Select a less-crowded open-region node (CA/AU/GB/SG/US-04) in Meta-AI, or pass residential_isp_proxy ('host:port:user:pass') to recipe='meta_copilot_unlock' for dual Direct+Chain residential ISP landing.",
    });
  }

  if (staticCdnChokingDedicatedIsp) {
    vectors.push({
      code: "META_STATIC_CDN_CHOKING_RESIDENTIAL_ISP",
      severity: "medium",
      detail: `Stateless Meta static bundle CDN (static.xx.fbcdn.net -> ${staticCdnRow.target}) is routed through your custom Residential ISP SOCKS5/HTTP tunnel ('${metaPrimary.activeLeaf}'). Downloading 15–25 MB of React/WASM JS bundles over a low-bandwidth residential modem (~3–30 KB/s, 1.4s–4s per-socket SOCKS5+TLS RTT) severely slows down meta.ai page loads.`,
      remediation: "Hoist 'DOMAIN-SUFFIX,fbcdn.net,<US-IEPL-Group>' (+ fbsbx.com / cdninstagram.com / tfbnw.net / oculuscdn.com) above GEOSITE,meta via recipe='meta_copilot_unlock' (offload_meta_static_cdn:true) so 95% of static bundle bytes fly over your fast US dedicated line while meta.ai HTML/GraphQL stays on your clean US Residential IP.",
    });
  }

  if (whatsappSharingDedicatedIsp) {
    vectors.push({
      code: "WHATSAPP_BURNING_DEDICATED_META_ISP",
      severity: "info",
      detail: "Background WhatsApp traffic is currently sharing your dedicated Residential ISP node with Meta AI.",
      remediation: "Place 'GEOSITE,whatsapp,US-Fallback' immediately above 'GEOSITE,meta,Meta-AI' so WhatsApp calls/media do not consume residential proxy quota.",
    });
  }

  if (copilotBlockedOrDirect.length > 0) {
    vectors.push({
      code: "COPILOT_MICROSOFT_DIRECT_OR_GEO_BLOCKED",
      severity: "high",
      detail: `Microsoft 365 / Bing Copilot domain(s) hit DIRECT or geo-blocked region (commonly caused by subscription 'DOMAIN-SUFFIX,microsoft.com,DIRECT' exposing raw China IP on Teams/Graph Copilot WebSockets): ${copilotBlockedOrDirect.map((r) => `${r.domain} -> ${r.target} (${r.exitRegion})`).join("; ")}.`,
      remediation: "Apply recipe='meta_copilot_unlock' to hoist Windows Update DIRECT first, then unify '.microsoft' brand TLD + microsoft.com + bing + office + microsoftonline/msauth onto US-Fallback.",
    });
  } else if (copilotSplitEgress) {
    vectors.push({
      code: "COPILOT_M365_BACKEND_AUTH_SPLIT_EGRESS",
      severity: "medium",
      detail: `Microsoft Copilot frontend, Teams/Graph chat backend, and Entra login span multiple exit regions (${copilotDistinctRegions.join(" vs ")}), risking token rejection or WebSocket disconnects.`,
      remediation: "Unify all Copilot, .microsoft, microsoft.com, office, bing, and msauth/microsoftonline domains onto the same US group.",
    });
  }

  if (winUpdateProxied.length > 0) {
    vectors.push({
      code: "WINDOWS_UPDATE_BURNING_PROXY_QUOTA",
      severity: "medium",
      detail: `Windows Update / NCSI domain(s) are routed through proxy instead of DIRECT: ${winUpdateProxied.map((r) => `${r.domain} -> ${r.target}`).join(", ")}.`,
      remediation: "Hoist windowsupdate.com, update.microsoft.com, delivery.mp.microsoft.com, do.dsp.mp.microsoft.com, msftconnecttest.com, and msftncsi.com as DIRECT above DOMAIN-SUFFIX,microsoft.com.",
    });
  }

  if (!copilotMicrosoftComDnsProtected || !copilotBrandTldDnsProtected || !metaDnsProtected) {
    vectors.push({
      code: "META_OR_COPILOT_TUNNELED_DNS_INCOMPLETE",
      severity: "info",
      detail: `Tunneled DoH nameserver-policy coverage: meta.ai=${metaDnsProtected}, +.microsoft=${copilotBrandTldDnsProtected}, +.microsoft.com=${copilotMicrosoftComDnsProtected}. Explicit tunneled DoH prevents domestic DNS poisoning or CN CDN steering on Microsoft/Meta endpoints.`,
      remediation: "Enable configure_dns:true in recipe='meta_copilot_unlock' to bind +.meta.ai, +.microsoft, +.microsoft.com, +.office.com, and +.microsoftonline.com to tunneled DoH while keeping +.windowsupdate.com on domestic DoH.",
    });
  }

  const availableGroups: string[] = (Array.isArray(synthData["proxy-groups"]) ? synthData["proxy-groups"] : [])
    .map((g: any) => g?.name)
    .filter((n: unknown): n is string => typeof n === "string");
  const preferredUsGroup = (typeof v.us_group === "string" && v.us_group.trim())
    ? v.us_group.trim()
    : (availableGroups.find((g) => /^US[-_ ]?(?:Fallback|Auto)$/i.test(g))
      || availableGroups.find((g) => /US|美国/i.test(g))
      || "US-Fallback");
  const createUsGroup = !availableGroups.includes(preferredUsGroup);

  const metaAiReady = metaBlockedDomains.length === 0 && pureIpProtected && metaQuicSuppressed && !metaHatchSplit;
  const copilotReady = copilotBlockedOrDirect.length === 0 && !copilotSplitEgress && winUpdateProxied.length === 0;
  const hasHighOrMedium = vectors.some((x) => x.severity === "high" || x.severity === "medium");

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    allHealthy: !hasHighOrMedium,
    metaAiReady,
    copilotReady,
    metaAi: {
      primaryTarget: metaPrimary.target,
      activeLeaf: metaPrimary.activeLeaf,
      exitRegion: metaExitQuality.exitRegion,
      isResidentialIsp: metaExitQuality.isResidentialIsp,
      isDedicatedCustomIsp: metaExitQuality.isDedicatedCustomIsp,
      reputationTier: metaExitQuality.reputationTier,
      quicUdp443Suppressed: metaQuicSuppressed,
      pureIpDoHBypassProtected: pureIpProtected,
      pureIpProbe: {
        ip: META_AI_PURE_IP_PROBE,
        matchedRuleType: metaPureIpHit?.type ?? null,
        matchedPayload: metaPureIpHit?.payload ?? null,
        target: pureIpTarget,
        exitRegion: pureIpRegion,
      },
      whatsappOffloaded: whatsappRow.target !== metaPrimary.target || !metaExitQuality.isDedicatedCustomIsp,
      whatsappTarget: whatsappRow.target,
      staticCdnAccelerated: !staticCdnChokingDedicatedIsp,
      staticCdnTarget: staticCdnRow.target,
      availableOpenRegionResidentialNodes: candidates.openRegionResidentialNodes.slice(0, 10),
      availableColdOpenRegionNodes: candidates.coldOpenRegionNodes.slice(0, 10),
      domains: [...metaCoreRows, ...metaHatchRows],
    },
    microsoftCopilot: {
      primaryTarget: copilotRows[0]?.target ?? null,
      activeLeaf: copilotRows[0]?.activeLeaf ?? null,
      exitRegion: copilotRows[0]?.exitRegion ?? null,
      distinctExitRegions: copilotDistinctRegions,
      windowsUpdateDirectProtected: winUpdateProxied.length === 0,
      tunneledDnsProtected: copilotBrandTldDnsProtected && copilotMicrosoftComDnsProtected,
      blockedOrDirectCount: copilotBlockedOrDirect.length,
      planes: {
        brandTldFrontend: copilotRows.slice(0, 4),
        chatAndGraphBackend: copilotRows.slice(4, 8),
        bingAndConsumerCopilot: copilotRows.slice(8, 12),
        officeSubstrateAndCdn: copilotRows.slice(12, 15),
        entraAndLiveAuth: copilotRows.slice(15),
        windowsUpdateDirect: winUpdateRows,
      },
    },
    vectors,
    suggestedPreviewArgs: hasHighOrMedium
      ? {
          profile: sel,
          recipe: "meta_copilot_unlock",
          recipe_spec: {
            us_group: preferredUsGroup,
            create_us_group: createUsGroup,
            isolate_meta_ai_group: true,
            meta_ai_group: "Meta-AI",
            offload_whatsapp: true,
            offload_meta_static_cdn: true,
            block_meta_quic: true,
            configure_dns: true,
          },
        }
      : null,
    suggestedDrainDomains: ["microsoft", "microsoft.com", "office.com", "bing.com", "meta.ai"],
    chinaUserChecklist: [
      "Meta AI 浏览器防串号：切换节点后必须将所有已打开的无痕窗口「全部关闭」再重开 Ctrl+Shift+N（只要留有一个旧无痕窗口，Chrome/Edge 就会继续共享失败时种下的 datr 锁区 Cookie）。",
      "Meta 账号归属地边界：若无痕未登录可正常对话、登录旧 Facebook/Instagram 账号后提示地区不可用，说明该旧账号被硬锁在 CN/HK 归属地；请在美区环境下注册新邮箱账号使用。",
      "独享美国家宽兜底：若共享机场全网段均被 Meta 标记机房/送中（?hatch_aymh_complete=1 后仍受限），无需更换机场，直接向 preview_change({ recipe: 'meta_copilot_unlock', recipe_spec: { residential_isp_proxy: 'host:port:user:pass' } }) 传入独享美国家宽即可自动生成「直连 + 中转双通道」防高端口阻断。",
      "Microsoft Copilot 刷新：应用规则并排空 microsoft / microsoft.com 旧直连连接池后，在浏览器按 Ctrl+F5 强刷 https://copilot.cloud.microsoft/（若此前用国内 IP 签发过错误会话可退出重登一次）。",
    ],
  };
}
