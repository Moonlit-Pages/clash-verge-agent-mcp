import { ensurePublicHostname, resolveControllerClient } from "./diagnostics.js";
import { RESIDENTIAL_NODE_RE } from "./recipes.js";
import type { Vault } from "./safety.js";
import { object } from "./schema.js";
import { buildNodeEntry } from "./sub_diff.js";

export interface MatrixServiceSpec {
  id: string;
  title: string;
  probes: string[];
  blockedRegions: string[];
}

export const SERVICE_UNLOCK_MATRIX_SPECS: MatrixServiceSpec[] = [
  {
    id: "openai_chatgpt",
    title: "OpenAI / ChatGPT",
    probes: ["chatgpt.com", "api.openai.com", "oaistatic.com"],
    blockedRegions: ["CN", "HK", "MO", "RU", "BY", "IR"],
  },
  {
    id: "anthropic_claude",
    title: "Anthropic / Claude",
    probes: ["claude.ai", "api.anthropic.com"],
    blockedRegions: ["CN", "HK", "MO", "RU", "BY", "IR"],
  },
  {
    id: "google_gemini",
    title: "Google / Gemini AI",
    probes: ["gemini.google.com", "aistudio.google.com", "www.google.com"],
    blockedRegions: ["CN", "HK", "MO", "RU"],
  },
  {
    id: "youtube",
    title: "YouTube",
    probes: ["www.youtube.com", "googlevideo.com", "ytimg.com"],
    blockedRegions: ["CN", "IR"],
  },
  {
    id: "tiktok",
    title: "TikTok (Web & TTNet)",
    probes: ["www.tiktok.com", "api16-normal-c-useast1a.tiktokv.com", "ttoversea.net", "bytegecko-i18n.com"],
    blockedRegions: ["CN", "HK", "MO", "IN"],
  },
  {
    id: "netflix",
    title: "Netflix",
    probes: ["www.netflix.com", "nflxvideo.net", "nflxso.net"],
    blockedRegions: ["CN", "RU"],
  },
  {
    id: "disney_plus",
    title: "Disney+",
    probes: ["www.disneyplus.com", "bamgrid.com", "dssott.com"],
    blockedRegions: ["CN", "RU"],
  },
  {
    id: "spotify",
    title: "Spotify",
    probes: ["open.spotify.com", "scdn.co", "spotifycdn.com"],
    blockedRegions: ["CN", "RU"],
  },
  {
    id: "meta_ai",
    title: "Meta AI (meta.ai & Llama)",
    probes: ["www.meta.ai", "metaaiusercontent.com", "llama.com", "imagine.meta.com"],
    blockedRegions: ["CN", "HK", "MO", "RU", "BY", "IR"],
  },
  {
    id: "microsoft_copilot",
    title: "Microsoft 365 & Bing Copilot",
    probes: ["copilot.cloud.microsoft", "copilot.microsoft.com", "teams.microsoft.com", "graph.microsoft.com", "login.microsoftonline.com", "sydney.bing.com"],
    blockedRegions: ["CN", "HK", "MO", "RU", "BY", "IR"],
  },
  {
    id: "meta_social",
    title: "Meta (Instagram / WhatsApp / FB)",
    probes: ["www.instagram.com", "www.facebook.com", "web.whatsapp.com"],
    blockedRegions: ["CN", "RU", "IR"],
  },
  {
    id: "github_copilot",
    title: "GitHub & Copilot",
    probes: ["github.com", "api.githubcopilot.com", "githubusercontent.com"],
    blockedRegions: ["CN", "IR"],
  },
];

function inferExitRegionFromLeaf(leafName: string): string {
  const upper = leafName.toUpperCase();
  if (upper === "DIRECT") return "CN_OR_LOCAL_DIRECT";
  if (upper === "REJECT" || upper === "REJECT-DROP") return "REJECTED";
  if (/🇲🇴|澳门|\bMO\b|Macau/i.test(leafName)) return "MO";
  if (/🇮🇳|印度|\bIN\b|India/i.test(leafName)) return "IN";
  if (/🇷🇺|俄罗斯|\bRU\b|Russia|Moscow/i.test(leafName)) return "RU";
  const entry = buildNodeEntry(leafName);
  return entry.region;
}

export async function handleAuditServiceMatrix(
  out: Vault,
  v: Record<string, any>,
  matchDomainRule: (
    rules: any[],
    domain: string,
    profileUid: string | undefined,
    dims?: { network?: "tcp" | "udp"; dstPort?: number },
  ) => Promise<{ index: number; type: string; payload: string; proxy: string } | null>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");

  const { client, transport } = await resolveControllerClient(out, v, signal);
  const [liveRulesResp, liveProxiesResp] = await Promise.all([
    client.get("/rules"),
    client.get("/proxies"),
  ]);
  const rules: any[] = Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [];
  const proxiesMap = object(liveProxiesResp?.proxies);

  const resolveChainLeaf = (startTarget: string) => {
    const chain = [startTarget];
    let cur = startTarget;
    for (let d = 0; d < 8; d++) {
      if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(cur)) break;
      const g = proxiesMap[cur];
      if (!g || typeof g.now !== "string" || !g.now) break;
      chain.push(g.now);
      cur = g.now;
    }
    return { finalOutbound: cur, chain };
  };

  const requestedIds: string[] | null = Array.isArray(v.services) && v.services.length > 0
    ? v.services.map((s: unknown) => String(s ?? "").trim().toLowerCase())
    : null;
  const specs = requestedIds
    ? SERVICE_UNLOCK_MATRIX_SPECS.filter((s) => requestedIds.some((req) => s.id.includes(req) || req.includes(s.id.split("_")[0])))
    : SERVICE_UNLOCK_MATRIX_SPECS;

  const matrix = [];
  let optimalOrUnlockedCount = 0;
  let regionBlockedCount = 0;
  let splitEgressCount = 0;
  let directExposedCount = 0;

  for (const svc of specs) {
    const domainRows = [];
    for (const dom of svc.probes) {
      const hit = await matchDomainRule(rules, dom, sel);
      const target = hit?.proxy ?? "DIRECT";
      const resolved = resolveChainLeaf(target);
      const region = inferExitRegionFromLeaf(resolved.finalOutbound);
      domainRows.push({
        domain: dom,
        ruleIndex: hit?.index ?? null,
        ruleType: hit?.type ?? null,
        target,
        activeLeaf: resolved.finalOutbound,
        exitRegion: region,
        isResidentialIsp: RESIDENTIAL_NODE_RE.test(resolved.finalOutbound),
      });
    }

    const quicHit = await matchDomainRule(rules, svc.probes[0], sel, { network: "udp", dstPort: 443 });
    const quicSuppressed = quicHit?.proxy === "REJECT" || quicHit?.proxy === "REJECT-DROP";

    const distinctLeaves = [...new Set(domainRows.map((d) => d.activeLeaf))];
    const distinctRegions = [...new Set(domainRows.map((d) => d.exitRegion))];
    const anyDirect = domainRows.some((d) => d.activeLeaf === "DIRECT");
    const anyRegionBlocked = domainRows.some(
      (d) => d.activeLeaf === "DIRECT" || svc.blockedRegions.includes(d.exitRegion),
    );
    const splitRegionOrDirect = (distinctRegions.length > 1 && svc.id !== "github_copilot")
      || (anyDirect && distinctLeaves.length > 1);
    const primary = domainRows[0];

    let status: "optimal" | "unlocked" | "degraded_split_egress" | "region_blocked" | "direct_exposed";
    if (domainRows.every((d) => d.activeLeaf === "DIRECT")) {
      status = "direct_exposed";
      directExposedCount++;
    } else if (anyRegionBlocked) {
      status = "region_blocked";
      regionBlockedCount++;
    } else if (splitRegionOrDirect) {
      status = "degraded_split_egress";
      splitEgressCount++;
    } else if (primary?.isResidentialIsp) {
      status = "optimal";
      optimalOrUnlockedCount++;
    } else {
      status = "unlocked";
      optimalOrUnlockedCount++;
    }

    matrix.push({
      id: svc.id,
      title: svc.title,
      status,
      primaryTarget: primary?.target ?? null,
      primaryActiveLeaf: primary?.activeLeaf ?? null,
      primaryExitRegion: primary?.exitRegion ?? null,
      isResidentialIsp: Boolean(primary?.isResidentialIsp),
      quicUdp443Suppressed: quicSuppressed,
      distinctExitLeaves: distinctLeaves,
      blockedRegionsForService: svc.blockedRegions,
      domains: domainRows,
    });
  }

  const remediations: Array<{ service: string; status: string; suggestion: string }> = [];
  for (const row of matrix) {
    if (row.status === "region_blocked" || row.status === "direct_exposed") {
      remediations.push({
        service: row.id,
        status: row.status,
        suggestion: row.id === "tiktok"
          ? "Apply preview_change({ recipe: 'tiktok_multiplatform', recipe_spec: { target_group: 'US-Fallback' } }) to route all TikTok & TTNet domains away from HK/CN."
          : (row.id === "meta_ai" || row.id === "microsoft_copilot")
            ? "Apply preview_change({ recipe: 'meta_copilot_unlock', recipe_spec: { us_group: 'US-Fallback', isolate_meta_ai_group: true } }) to unlock Meta AI (4-layer QUIC/AS32934/residential lock) & Microsoft Copilot (.microsoft + Teams/Graph + Windows Update DIRECT)."
            : `Route '${row.title}' away from ${row.distinctExitLeaves.join("/")} (blocked in ${row.blockedRegionsForService.join(",")}) to a US/TW/SG/JP group via recipe='service_egress'.`,
      });
    } else if (row.status === "degraded_split_egress") {
      remediations.push({
        service: row.id,
        status: row.status,
        suggestion: `Unify '${row.title}' main site and CDN/API domains onto a single target group (currently split across ${row.distinctExitLeaves.join(" vs ")}).`,
      });
    }
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    allServicesHealthy: regionBlockedCount === 0 && directExposedCount === 0 && splitEgressCount === 0,
    summary: {
      totalEvaluated: matrix.length,
      unlockedOrOptimalCount: optimalOrUnlockedCount,
      regionBlockedCount,
      splitEgressCount,
      directExposedCount,
    },
    matrix,
    remediations,
  };
}

export async function handleAuditSniPrivacy(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffectiveData: (profileUid: string) => Promise<Record<string, any>>,
  matchDomainRule: (
    rules: any[],
    domain: string,
    profileUid: string | undefined,
    dims?: { network?: "tcp" | "udp"; dstPort?: number },
  ) => Promise<{ index: number; type: string; payload: string; proxy: string } | null>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const probeDomain = typeof v.probe_domain === "string" && v.probe_domain.trim()
    ? ensurePublicHostname(v.probe_domain.trim())
    : "cloudflare.com";

  const synthData = await synthesizeEffectiveData(sel);
  const { client, transport } = await resolveControllerClient(out, v, signal);
  const [httpsDnsResp, liveRulesResp] = await Promise.all([
    client.get(`/dns/query?name=${encodeURIComponent(probeDomain)}&type=HTTPS`).catch(() => null),
    client.get("/rules").catch(() => ({ rules: [] })),
  ]);

  const dnsObj = object(synthData.dns);
  const snifferObj = object(synthData.sniffer);
  const rules: any[] = Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [];

  // 1. Inspect live DNS Type 65 (HTTPS / SVCB) passthrough & ECH config availability
  const answers: any[] = Array.isArray(httpsDnsResp?.Answer) ? httpsDnsResp.Answer : [];
  const type65Answers = answers.filter((a) => a?.type === 65 || String(a?.type ?? "").toUpperCase() === "HTTPS");
  const echParamObserved = type65Answers.some((a) => /\bech[=:]/i.test(String(a?.data ?? "")));

  // 2. Inspect DNS upstream encryption (DoH/DoT/DoQ vs plaintext UDP:53)
  const isEncryptedResolver = (u: string) => /^(?:https|tls|quic|h3|doh|dot):\/\//i.test(u.trim());
  const nameservers: string[] = Array.isArray(dnsObj.nameserver)
    ? dnsObj.nameserver.filter((x: unknown): x is string => typeof x === "string")
    : [];
  const fallbacks: string[] = Array.isArray(dnsObj.fallback)
    ? dnsObj.fallback.filter((x: unknown): x is string => typeof x === "string")
    : [];
  const hasEncryptedPrimaryDoH = nameservers.some(isEncryptedResolver);
  const hasEncryptedTunneledFallback = fallbacks.some((u) => isEncryptedResolver(u) && u.includes("#"));
  const allPrimaryPlaintext = nameservers.length > 0 && !hasEncryptedPrimaryDoH;

  // 3. Inspect Sniffer override-destination interaction with ECH outer SNI (cloudflare-ech.com)
  const snifferEnabled = snifferObj.enable === true;
  const snifferOverrideDestGlobal = snifferObj["override-destination"] === true
    || object(snifferObj.sniff?.TLS)["override-destination"] === true;

  // 4. Inspect QUIC UDP:443 exposure (USENIX'25: QUIC Initial packet SNI is cleartext-derivable without ECH!)
  const quicProbe = await matchDomainRule(rules, probeDomain, sel, { network: "udp", dstPort: 443 });
  const quicProtectedOrRejected = quicProbe?.proxy === "REJECT"
    || quicProbe?.proxy === "REJECT-DROP"
    || (Boolean(quicProbe?.proxy) && quicProbe!.proxy !== "DIRECT");
  const quicExplicitlyRejected = quicProbe?.proxy === "REJECT" || quicProbe?.proxy === "REJECT-DROP";

  // 5. Inspect outer proxy uTLS client-fingerprint posture
  const globalUtls = typeof synthData["global-client-fingerprint"] === "string" && synthData["global-client-fingerprint"].trim()
    ? synthData["global-client-fingerprint"].trim()
    : null;
  const tlsProxies: any[] = (Array.isArray(synthData.proxies) ? synthData.proxies : []).filter(
    (p: any) => p && (p.tls === true || ["vless", "trojan", "anytls"].includes(String(p.type ?? "").toLowerCase())),
  );
  const tlsNodesMissingUtls = globalUtls
    ? 0
    : tlsProxies.filter((p) => !p["client-fingerprint"]).length;

  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];

  if (allPrimaryPlaintext) {
    vectors.push({
      code: "PLAINTEXT_DNS_STRIPS_ECH_AND_LEAKS_SNI_INTENT",
      severity: "high",
      detail: `Primary dns.nameserver (${JSON.stringify(nameservers)}) uses only plaintext UDP/TCP DNS. Network middleboxes can inspect every queried domain and strip DNS Type-65 'ech=' parameters, forcing browsers to downgrade silently to cleartext SNI.`,
      remediation: "Configure encrypted DoH resolvers in dns.nameserver (e.g. https://doh.pub/dns-query) and tunneled DoH in dns.fallback (e.g. https://1.1.1.1/dns-query#US-Fallback).",
    });
  }

  if (!hasEncryptedTunneledFallback) {
    vectors.push({
      code: "OVERSEAS_DOH_FALLBACK_NOT_TUNNELED",
      severity: "medium",
      detail: "dns.fallback does not include an encrypted DoH resolver bound to a '#ProxyGroup' tunnel, risking Type-65 HTTPS/ECH record tampering or blocked overseas DoH handshakes.",
      remediation: "Set dns.fallback to ['https://1.1.1.1/dns-query#<ProxyGroup>', 'https://8.8.8.8/dns-query#<ProxyGroup>'].",
    });
  }

  if (snifferEnabled && snifferOverrideDestGlobal) {
    vectors.push({
      code: "SNIFFER_OVERRIDE_DESTINATION_BREAKS_ECH_ROUTING",
      severity: "medium",
      detail: "sniffer.override-destination is set to true on TLS traffic. When a browser uses ECH, the outer cleartext SNI is a generic public name (such as 'cloudflare-ech.com'); overriding the socket destination with the outer fronting SNI can misroute connections or break origin certificate matching.",
      remediation: "Keep sniffer.enable: true and parse-pure-ip: true, but set top-level sniffer['override-destination']: false.",
    });
  }

  if (type65Answers.length === 0) {
    vectors.push({
      code: "HTTPS_TYPE65_RECORD_NOT_RETURNED",
      severity: "info",
      detail: `Live /dns/query for '${probeDomain}' (TYPE=HTTPS / RR 65) returned 0 Type-65 answers. Note: for proxied traffic, your local ISP link is already protected inside the encrypted proxy tunnel; to enable end-to-end browser ECH to the target site, ensure overseas domains match tunneled DoH in nameserver-policy or browser Secure DNS over proxy.`,
      remediation: "Bind overseas domains to tunneled DoH ('https://1.1.1.1/dns-query#<Group>') in dns.nameserver-policy.",
    });
  }

  if (!quicExplicitlyRejected && !echParamObserved) {
    vectors.push({
      code: "QUIC_INITIAL_SNI_WITHOUT_VERIFIED_ECH",
      severity: "info",
      detail: "QUIC UDP:443 is not rejected and DNS Type-65 ECH parameters were not observed on the probe domain. Remember QUIC Initial packets derive keys from a public salt, making non-ECH QUIC SNI readable on untunneled/exit links.",
      remediation: "Optionally apply recipe='browser_privacy_shield' to force TCP/TLS HTTP/2 over the proxy tunnel.",
    });
  }

  if (tlsNodesMissingUtls > 0) {
    vectors.push({
      code: "OUTER_TUNNEL_TLS_MISSING_UTLS",
      severity: "info",
      detail: `${tlsNodesMissingUtls} TLS proxy outbound(s) lack uTLS client-fingerprint (and global-client-fingerprint is unset), exposing Go crypto/tls JA3/JA4 on the outer proxy handshake.`,
      remediation: "Add 'global-client-fingerprint: chrome' to merge companion.",
    });
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    probeDomain,
    sniPrivacyHealthy: !vectors.some((x) => x.severity === "high" || x.severity === "medium"),
    posture: {
      httpsType65AnswerCount: type65Answers.length,
      echConfigObservedInDns: echParamObserved,
      encryptedPrimaryDoH: hasEncryptedPrimaryDoH,
      tunneledOverseasDoHFallback: hasEncryptedTunneledFallback,
      dnsEnhancedMode: dnsObj["enhanced-mode"] ?? null,
      snifferEnabled,
      snifferOverrideDestinationSafe: !snifferEnabled || !snifferOverrideDestGlobal,
      quicUdp443ProtectedOrRejected: quicProtectedOrRejected,
      quicUdp443ExplicitlyRejected: quicExplicitlyRejected,
      globalUtlsFingerprint: globalUtls,
      tlsNodesMissingUtls,
    },
    vectors,
  };
}
