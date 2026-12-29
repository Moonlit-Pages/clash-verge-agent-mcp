import { isIP } from "node:net";
import { resolveControllerClient } from "./diagnostics.js";
import { loadGeoIp, loadGeoSite } from "./geodata.js";
import { extractMmdbSummary, loadMmdb, lookupMmdbIp } from "./mmdb_mrs.js";
import { RESIDENTIAL_NODE_RE, TIKTOK_BLOCKED_REGION_RE, TIKTOK_EXTRA_OVERSEAS_SUFFIXES } from "./recipes.js";
import { isLoopback } from "./redact.js";
import type { Vault } from "./safety.js";
import { object } from "./schema.js";

export const TIKTOK_MULTIPLATFORM_PROBES = [
  "www.tiktok.com",
  "m.tiktok.com",
  "api16-normal-c-useast1a.tiktokv.com",
  "v16-webapp-prime.us.tiktok.com",
  "sf16-website-login.neutral.ttwstatic.com",
  "p16-sign-va.tiktokcdn.com",
  "p16-pu-sign-useast8.tiktokcdn-us.com",
  "www.musical.ly",
  "musically.com",
  "byteoversea.com",
  "ibytedtos.com",
  "ibyteimg.com",
  "isnssdk.com",
  "sgsnssdk.com",
  "ipstatp.com",
  "sgpstatp.com",
  "ttwebview.com",
  "ttoversea.net",
  "ttdns2.com",
  "bytegecko-i18n.com",
  "bytefcdn-oversea.com",
  "capcut.com",
];

export async function handleAuditTiktokAccess(
  out: Vault,
  v: Record<string, any>,
  matchDomainAndIp: (
    rules: any[],
    domain: string,
    ip: string | undefined,
    profileUid: string | undefined,
    dims?: { network?: "tcp" | "udp"; dstPort?: number },
  ) => Promise<{ index: number; type: string; payload: string; proxy: string } | null>,
  synthesizeEffectiveData: (profileUid: string) => Promise<Record<string, any>>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");

  const synthData = await synthesizeEffectiveData(sel);
  const { client } = await resolveControllerClient(out, v, signal);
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

  // Probe DNS for active TikTok subdomains (www.tiktok.com & www.musical.ly; note bare apex musical.ly/ttoversea.net intentionally park 127.0.0.1 in authoritative Route53)
  const poisonedLoopbackDomains: string[] = [];
  for (const dnsProbeDom of ["www.tiktok.com", "www.musical.ly"]) {
    try {
      const r = await client.get(`/dns/query?name=${encodeURIComponent(dnsProbeDom)}&type=A`);
      const firstA = (Array.isArray(r?.Answer) ? r.Answer : []).find((a: any) => a?.type === 1 && typeof a?.data === "string");
      if (firstA && /^(?:127\.|0\.0\.0\.0)/.test(firstA.data)) {
        poisonedLoopbackDomains.push(`${dnsProbeDom}->${firstA.data}`);
      }
    } catch { /* ignore */ }
  }

  // Evaluate all 22 TikTok PC + Android TTNet domains (both pure domain AND with simulated 127.0.0.1 loopback check for rule-order vulnerability!)
  const probeResults = [];
  for (const dom of TIKTOK_MULTIPLATFORM_PROBES) {
    const hitDomainOnly = await matchDomainAndIp(rules, dom, undefined, sel);
    const hitWithLoopbackPoison = await matchDomainAndIp(rules, dom, "127.0.0.1", sel);
    const target = hitDomainOnly?.proxy ?? "DIRECT";
    const resolved = resolveChainLeaf(target);
    const hijackedByTopIpCidr = hitWithLoopbackPoison?.proxy === "DIRECT" && target !== "DIRECT";
    const hitsBlockedRegion = resolved.finalOutbound === "DIRECT" || TIKTOK_BLOCKED_REGION_RE.test(resolved.finalOutbound);

    probeResults.push({
      domain: dom,
      ruleIndex: hitDomainOnly?.index ?? null,
      ruleType: hitDomainOnly?.type ?? null,
      target,
      finalOutbound: resolved.finalOutbound,
      hitsBlockedRegion,
      vulnerableToLoopbackIpCidrHijack: hijackedByTopIpCidr,
    });
  }

  // Verify domestic Douyin remains DIRECT
  const douyinHit = await matchDomainAndIp(rules, "www.douyin.com", undefined, sel);
  const douyinResolved = resolveChainLeaf(douyinHit?.proxy ?? "DIRECT");
  const douyinStaysDirect = douyinResolved.finalOutbound === "DIRECT";

  // Check QUIC UDP:443 handling for TikTok
  const quicHit = await matchDomainAndIp(rules, "api16-normal-c-useast1a.tiktokv.com", undefined, sel, { network: "udp", dstPort: 443 });
  const tiktokQuicSuppressed = quicHit?.proxy === "REJECT" || quicHit?.proxy === "REJECT-DROP";

  // Check Sniffer posture for Android/PC TTNet raw-IP HTTP-DNS connections
  const snifferObj = object(synthData.sniffer);
  const snifferEnabled = snifferObj.enable === true;

  const blockedDomains = probeResults.filter((r) => r.hitsBlockedRegion);
  const distinctTargets = [...new Set(probeResults.map((r) => r.target))];
  const distinctLeaves = [...new Set(probeResults.map((r) => r.finalOutbound))];
  const loopbackVulnerableDomains = probeResults.filter((r) => r.vulnerableToLoopbackIpCidrHijack);

  // Check available non-HK/non-IN residential ISP nodes (e.g. TW HiNet / US ISP)
  const allProxyNames: string[] = (Array.isArray(synthData.proxies) ? synthData.proxies : [])
    .map((p: any) => p?.name)
    .filter((n: unknown): n is string => typeof n === "string" && n.length > 0);
  const cleanNonHkResidentialNodes = allProxyNames.filter(
    (n) => RESIDENTIAL_NODE_RE.test(n) && !TIKTOK_BLOCKED_REGION_RE.test(n),
  );

  const primaryTiktokTarget = probeResults[0]?.target && probeResults[0].target !== "DIRECT" && !TIKTOK_BLOCKED_REGION_RE.test(probeResults[0].finalOutbound)
    ? probeResults[0].target
    : (proxiesMap["US-Fallback"] ? "US-Fallback" : "TikTok-Clean");

  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];

  if (blockedDomains.length > 0) {
    vectors.push({
      code: "TIKTOK_BLOCKED_REGION_OR_DIRECT_LEAK",
      severity: "high",
      detail: `${blockedDomains.length} TikTok / ByteDance TTNet domains (including ${blockedDomains.slice(0, 5).map((x) => `${x.domain}->${x.finalOutbound}`).join(", ")}) exit via DIRECT or a TikTok-banned region (Hong Kong / Macau / India). On Android & Web, even a single TTNet HTTP-DNS or Gecko domain hitting a Hong Kong IP triggers TikTok's regional kill-switch ('No internet connection' / blank feed).`,
      remediation: `Apply recipe='tiktok_multiplatform' targeting '${primaryTiktokTarget}' to route all ${TIKTOK_EXTRA_OVERSEAS_SUFFIXES.length + 1} TikTok + TTNet HTTP-DNS + Gecko domains away from HK/CN.`,
    });
  }

  if (distinctLeaves.length > 1 || loopbackVulnerableDomains.length > 0) {
    vectors.push({
      code: "TIKTOK_SPLIT_EGRESS_OR_LOOPBACK_POISON_HIJACK",
      severity: (distinctLeaves.length > 1 || poisonedLoopbackDomains.length > 0) ? "high" : "medium",
      detail: `${distinctLeaves.length > 1 ? `TikTok suite is split across multiple exit IPs (${distinctLeaves.join(" vs ")}). ` : ""}${loopbackVulnerableDomains.length > 0 ? `IP-CIDR,127.0.0.0/8,DIRECT sits above TikTok domain rules, allowing domestic DNS 127.0.0.1 poisoning (${poisonedLoopbackDomains.join(", ") || "musical.ly / ttoversea.net"}) to hijack connections to DIRECT.` : ""}`.trim(),
      remediation: `Prepend TikTok & TTNet domain rules at the top of the rules companion (above IP-CIDR,127.0.0.0/8,DIRECT) and bind tunneled DoH nameserver-policy via recipe='tiktok_multiplatform'.`,
    });
  }

  if (!snifferEnabled) {
    vectors.push({
      code: "TTNET_TLS_SNIFFER_DISABLED",
      severity: "medium",
      detail: "Mihomo TLS/QUIC sniffer (sniffer.enable) is disabled. TikTok's Android TTNet SDK often connects directly to raw IPs returned by HTTP-DNS, bypassing domain rules unless SNI sniffing is active.",
      remediation: "Enable sniffer (TLS/HTTP/QUIC port 443) in merge companion.",
    });
  }

  if (!tiktokQuicSuppressed) {
    vectors.push({
      code: "TTNET_QUIC_UDP443_BUFFERING_RISK",
      severity: "info",
      detail: "QUIC UDP:443 is not rejected for TikTok domains. TikTok's Cronet/TTNet engine prefers QUIC UDP:443, which frequently suffers ISP UDP QoS drops or separate NAT exits, causing infinite buffering after 2-3 videos.",
      remediation: "Reject UDP:443 on GEOSITE,tiktok and byteoversea.com (enabled by default in recipe='tiktok_multiplatform') so TTNet uses fast multiplexed TCP/TLS HTTP/2.",
    });
  }

  if (!douyinStaysDirect) {
    vectors.push({
      code: "DOUYIN_DOMESTIC_ROUTED_TO_PROXY",
      severity: "medium",
      detail: `Domestic Douyin (www.douyin.com) is currently exiting via '${douyinResolved.finalOutbound}' instead of DIRECT, slowing down domestic video playback.`,
      remediation: "Keep GEOSITE,cn,DIRECT active and avoid broad 'bytedance' keyword rules that capture douyin.com / snssdk.com.",
    });
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    tiktokReadyOnPcNetwork: blockedDomains.length === 0 && distinctLeaves.length === 1 && poisonedLoopbackDomains.length === 0,
    posture: {
      primaryTargetGroup: primaryTiktokTarget,
      distinctTargets,
      distinctActiveLeaves: distinctLeaves,
      blockedOrDirectDomainCount: blockedDomains.length,
      poisonedLoopbackDnsObserved: poisonedLoopbackDomains,
      loopbackIpCidrOrderVulnerable: loopbackVulnerableDomains.length > 0,
      snifferEnabled,
      tiktokQuicUdp443Suppressed: tiktokQuicSuppressed,
      douyinStaysDirect,
      cleanNonHkResidentialNodes,
    },
    vectors,
    probeResults,
    suggestedPreviewArgs: {
      profile: sel,
      recipe: "tiktok_multiplatform",
      recipe_spec: {
        target_group: primaryTiktokTarget,
        block_tiktok_quic: true,
        configure_dns: true,
      },
    },
    androidGuide: {
      simMccLockWarning: "TikTok Android App reads SIM card MCC via TelephonyManager (460=Mainland China, 454=Hong Kong) and hard-blocks feeds even when VPN IP is US.",
      nonRootAndroidSolutions: [
        "1. [Zero-SIM-Removal / Instant] Open https://www.tiktok.com in Android Chrome/Edge -> 'Add to Home Screen (Install PWA)': browsers disallow web pages from reading SIM MCC 460, giving smooth 1080p full-screen swipe with your CN SIM active.",
        "2. [Native Android App on Wi-Fi] Temporarily toggle off the CN SIM slot in Android Settings -> SIM Manager, clear TikTok App Storage once, and connect via FlClash (TUN mode) or PC Clash Verge LAN Gateway.",
        "3. [Native Android App on Cellular/Wi-Fi] Keep an overseas eSIM/roaming SIM (US/UK/TW/JP) as the active data SIM.",
      ],
      androidSystemSettings: [
        "Set Android Settings -> Network -> Private DNS (私人 DNS) to 'Off (关闭)' so Android does not bypass TUN DNS hijack via TCP:853 DoT.",
        "Use export_policy_bundle -> import_policy_bundle on Android FlClash (or enable Allow-LAN on PC Clash Verge port 7897 for same-Wi-Fi sharing).",
      ],
    },
  };
}

export async function handleAuditTravelReadiness(out: Vault, v: Record<string, any>) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Profile '${sel}' is not a local or remote host profile.`);

  const [hostProj, countryMmdb, asnMmdb, geosite, geoip] = await Promise.all([
    out.readProject(sel),
    loadMmdb(out.paths.root, "country"),
    loadMmdb(out.paths.root, "asn"),
    loadGeoSite(out.paths.root),
    loadGeoIp(out.paths.root),
  ]);

  const hostData = hostProj.data;
  const loadComp = async (kind: "groups" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };
  const [groupsComp, mergeComp] = await Promise.all([loadComp("groups"), loadComp("merge")]);

  const rawProxies: any[] = Array.isArray(hostData.proxies) ? hostData.proxies : [];
  const uniqueEntryServers = [...new Set(
    rawProxies
      .map((p) => (typeof p?.server === "string" ? p.server.trim().toLowerCase() : ""))
      .filter((s) => s.length > 0 && !isLoopback(s) && s !== "localhost"),
  )];

  let cnIpEntryCount = 0;
  let ipEntryCount = 0;
  for (const srv of uniqueEntryServers) {
    if (isIP(srv) > 0) {
      ipEntryCount++;
      if (countryMmdb) {
        const iso = extractMmdbSummary(lookupMmdbIp(countryMmdb, srv), null).countryCode;
        if (iso === "CN") cnIpEntryCount++;
      }
    }
  }

  const singleEntryDomainSpof = uniqueEntryServers.length === 1;
  const allIpEntriesInCn = ipEntryCount > 0 && cnIpEntryCount === ipEntryCount;

  const otherHostProfiles = idx.items.filter((i: any) => i.uid !== sel && ["local", "remote"].includes(i.type));
  const compGroups: any[] = [
    ...(Array.isArray(groupsComp?.prepend) ? groupsComp!.prepend : []),
    ...(Array.isArray(groupsComp?.append) ? groupsComp!.append : []),
  ];
  const hasFederationGroup = compGroups.some((g) => /federat|backup/i.test(String(g?.name ?? "")));

  const dnsObj = { ...object(hostData.dns), ...object(mergeComp?.dns) };
  const bootstrapList: string[] = Array.isArray(dnsObj["default-nameserver"])
    ? dnsObj["default-nameserver"].filter((x: unknown): x is string => typeof x === "string")
    : [];
  const domesticBootstrapOnly = bootstrapList.length > 0 && bootstrapList.every(
    (ip) => /^(?:223\.5\.|223\.6\.|119\.29\.|114\.114\.|180\.76\.|1\.2\.4\.)/.test(ip.trim()),
  );

  const offlineGeodataReady = Boolean(countryMmdb && geosite && geoip);

  const risks: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];
  if (singleEntryDomainSpof || allIpEntriesInCn) {
    risks.push({
      code: "SINGLE_OR_CN_TRANSIT_ENTRY_SPOF",
      severity: "high",
      detail: `${singleEntryDomainSpof ? "All subscription nodes share a single entry server hostname" : "All IP-based proxy entries geolocate to Mainland China"}. Many China-transit (IEPL/BGP) airports block non-CN source IPs at their firewall, causing 100% node timeout immediately upon landing abroad (e.g. in Russia/Europe).`,
      remediation: "Before departure, add a direct-entry global backup subscription/VPS and bind it via preview_change({ recipe: 'multi_provider_federation', recipe_spec: { backup_profile: '<backup_uid>' } }).",
    });
  }
  if (!hasFederationGroup && otherHostProfiles.length === 0) {
    risks.push({
      code: "NO_BACKUP_PROFILE_OR_FEDERATION",
      severity: "medium",
      detail: "Only one host subscription profile is registered and no cross-provider Federated-HA fallback group is configured.",
      remediation: "Register at least one global/non-IEPL backup profile and configure multi_provider_federation before international travel.",
    });
  }
  if (domesticBootstrapOnly) {
    risks.push({
      code: "DOMESTIC_ONLY_BOOTSTRAP_DNS",
      severity: "medium",
      detail: `default-nameserver (${JSON.stringify(bootstrapList)}) contains only Mainland China DNS IPs, which add 200ms+ RTT or fail abroad.`,
      remediation: "Upon arrival abroad, apply preview_change({ recipe: 'travel_region_mode', recipe_spec: { host_country: 'ru' } }) to switch local bootstrap DNS while preserving provider policies.",
    });
  }
  if (!offlineGeodataReady) {
    risks.push({
      code: "OFFLINE_GEODATA_INCOMPLETE",
      severity: "medium",
      detail: "One or more local geodata files (Country.mmdb / geosite.dat / geoip.dat) are missing; offline mihomo -t validation at an airport without internet could fail.",
      remediation: "Ensure Country.mmdb, geosite.dat, and geoip.dat exist in the client data directory before traveling.",
    });
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    travelReady: !risks.some((r) => r.severity === "high"),
    posture: {
      totalNodes: rawProxies.length,
      uniqueEntryServerCount: uniqueEntryServers.length,
      singleEntrySpof: singleEntryDomainSpof,
      allIpEntriesInCn,
      backupProfileCount: otherHostProfiles.length,
      hasFederationGroup,
      domesticBootstrapOnly,
      offlineGeodata: {
        countryMmdb: Boolean(countryMmdb),
        asnMmdb: Boolean(asnMmdb),
        geositeDat: Boolean(geosite),
        geoipDat: Boolean(geoip),
      },
    },
    risks,
  };
}
