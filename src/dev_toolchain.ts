import { ensurePublicHostname, resolveControllerClient } from "./diagnostics.js";
import type { Vault } from "./safety.js";
import { object, splitTopLevelRule } from "./schema.js";
import { buildNodeEntry } from "./sub_diff.js";

export const DEV_REQUIRED_FAKE_IP_FILTERS = [
  "*.lan",
  "*.local",
  "*.localdomain",
  "host.docker.internal",
  "*.docker.internal",
  "*.wsl.local",
  "localhost.ptlogin2.qq.com",
  "+.msftconnecttest.com",
  "+.msftncsi.com",
  "time.*.com",
  "ntp.*.com",
];

export const DEV_DOMESTIC_MIRROR_DOMAINS = [
  "registry.npmmirror.com",
  "mirrors.tuna.tsinghua.edu.cn",
  "mirrors.aliyun.com",
  "mirrors.ustc.edu.cn",
];

export const DEV_OVERSEAS_REGISTRIES = [
  "github.com",
  "api.github.com",
  "ssh.github.com",
  "raw.githubusercontent.com",
  "api.githubcopilot.com",
  "registry.npmjs.org",
  "pypi.org",
  "registry-1.docker.io",
  "crates.io",
  "proxy.golang.org",
];

export const DEV_AI_CODING_APIS = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
];

export const DEV_PRIVATE_LOOPBACK_CIDRS = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
];

const AI_API_BLOCKED_REGIONS = new Set(["CN", "HK", "MO", "RU", "BY", "IR", "CN_OR_LOCAL_DIRECT"]);

const DEV_PROCESS_RE = /^(?:git|ssh|node|npm|pnpm|yarn|bun|python3?|pip3?|uv|cargo|rustc|go|docker|dockerd|com\.docker\.backend|wsl|wslhost|vmmem|code|cursor|opencode|claude|windsurf|idea64|goland64|pycharm64)(?:\.exe)?$/i;

function normalizeFilterEntry(entry: string): string {
  return entry.trim().toLowerCase().replace(/^\+\./, "*.");
}

function isFakeIpFilterCovered(existingNormalized: Set<string>, required: string): boolean {
  const norm = normalizeFilterEntry(required);
  if (existingNormalized.has(norm)) return true;
  if (norm === "host.docker.internal" && existingNormalized.has("*.docker.internal")) return true;
  if (norm === "*.docker.internal" && existingNormalized.has("*.internal")) return true;
  if (norm === "*.wsl.local" && existingNormalized.has("*.local")) return true;
  return false;
}

function inferExitRegion(leaf: string): string {
  const u = leaf.toUpperCase();
  if (u === "DIRECT") return "CN_OR_LOCAL_DIRECT";
  if (u === "REJECT" || u === "REJECT-DROP") return "REJECTED";
  if (/🇲🇴|澳门|\bMO\b|Macau/i.test(leaf)) return "MO";
  if (/🇷🇺|俄罗斯|\bRU\b|Russia|Moscow/i.test(leaf)) return "RU";
  return buildNodeEntry(leaf).region;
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

function ruleHasDirectCidr(rules: any[], cidr: string): boolean {
  const target = cidr.toLowerCase();
  return rules.some((r) => {
    const t = String(r?.type ?? "").toUpperCase().replace(/[\s-]+/g, "");
    return (t === "IPCIDR" || t === "IPCIDR6")
      && String(r?.payload ?? "").trim().toLowerCase() === target
      && String(r?.proxy ?? "").trim().toUpperCase() === "DIRECT";
  });
}

function snifferTouchesPort22(snifferObj: Record<string, any>): boolean {
  if (snifferObj.enable !== true) return false;
  const sniff = object(snifferObj.sniff);
  for (const proto of ["TLS", "HTTP", "QUIC"]) {
    const ports = object(sniff[proto]).ports;
    if (!Array.isArray(ports)) continue;
    for (const p of ports) {
      const s = String(p).trim();
      if (s === "22") return true;
      const range = s.match(/^(\d+)-(\d+)$/);
      if (range) {
        const lo = Number(range[1]);
        const hi = Number(range[2]);
        if (lo <= 22 && hi >= 22) return true;
      }
    }
  }
  return false;
}

function isPrivateOrLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (!h) return false;
  if (h === "localhost" || h === "::1" || h.endsWith(".local") || h.endsWith(".lan") || h.endsWith(".docker.internal")) return true;
  if (/^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(?:1[6-9]|2\d|3[01])\./.test(h)) return true;
  return false;
}

export async function handleAuditDevToolchainProxy(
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

  const synthData = await synthesizeEffectiveData(sel);
  const dnsObj = object(synthData.dns);
  const tunObj = object(synthData.tun);
  const snifferObj = object(synthData.sniffer);

  // Gracefully attempt live controller enrichment; fall back to synthesized disk rules if offline
  const ctrlCtx = await resolveControllerClient(out, v, signal).catch(() => null);
  let transport: string = "offline-static";
  let liveConfigs: Record<string, any> | null = null;
  let rules: any[] = normalizeStaticRulesToRuntimeShape(synthData.rules);
  let proxiesMap: Record<string, any> = {};
  let activeConns: any[] = [];
  let liveAaaaGithub: string[] = [];
  let liveAaaaOpenAi: string[] = [];

  if (ctrlCtx) {
    transport = ctrlCtx.transport;
    const checkIpv6Aaaa = v.check_ipv6_aaaa !== false;
    const [cfgResp, rulesResp, proxiesResp, connsResp, aaaaGhResp, aaaaOaiResp] = await Promise.all([
      ctrlCtx.client.get("/configs").catch(() => null),
      ctrlCtx.client.get("/rules").catch(() => null),
      ctrlCtx.client.get("/proxies").catch(() => null),
      ctrlCtx.client.get("/connections").catch(() => null),
      checkIpv6Aaaa ? ctrlCtx.client.get("/dns/query?name=github.com&type=AAAA").catch(() => null) : Promise.resolve(null),
      checkIpv6Aaaa ? ctrlCtx.client.get("/dns/query?name=api.openai.com&type=AAAA").catch(() => null) : Promise.resolve(null),
    ]);
    if (cfgResp && typeof cfgResp === "object") liveConfigs = cfgResp;
    if (Array.isArray(rulesResp?.rules) && rulesResp.rules.length > 0) rules = rulesResp.rules;
    if (proxiesResp?.proxies) proxiesMap = object(proxiesResp.proxies);
    if (Array.isArray(connsResp?.connections)) activeConns = connsResp.connections;
    const extractAaaa = (resp: any) => (Array.isArray(resp?.Answer) ? resp.Answer : [])
      .filter((a: any) => a?.type === 28 && typeof a?.data === "string")
      .map((a: any) => String(a.data));
    liveAaaaGithub = extractAaaa(aaaaGhResp);
    liveAaaaOpenAi = extractAaaa(aaaaOaiResp);
  }

  const resolveChainLeaf = (startTarget: string): { finalOutbound: string; chain: string[] } => {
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

  // 1. Fake-IP filter coverage for Docker / WSL2 / local dev servers / NTP
  const enhancedMode = String(dnsObj["enhanced-mode"] ?? "").toLowerCase();
  const fakeIpFilters: string[] = Array.isArray(dnsObj["fake-ip-filter"])
    ? dnsObj["fake-ip-filter"].filter((x: unknown): x is string => typeof x === "string")
    : [];
  const normalizedFilters = new Set(fakeIpFilters.map(normalizeFilterEntry));
  const missingFakeIpFilters = enhancedMode === "fake-ip"
    ? DEV_REQUIRED_FAKE_IP_FILTERS.filter((req) => !isFakeIpFilterCovered(normalizedFilters, req))
    : [];

  // 2. Private loopback & container/WSL2 CIDR protection + TUN route-exclude-address
  const missingPrivateCidrs = DEV_PRIVATE_LOOPBACK_CIDRS.filter((c) => !ruleHasDirectCidr(rules, c));
  const tunEnabled = liveConfigs?.tun?.enable === true || tunObj.enable === true;
  const tunStrictRoute = liveConfigs?.tun?.["strict-route"] === true || tunObj["strict-route"] === true;
  const routeExcludeAddr: string[] = Array.isArray(tunObj["route-exclude-address"])
    ? tunObj["route-exclude-address"].filter((x: unknown): x is string => typeof x === "string")
    : [];

  // 3. Dual-stack IPv6 Happy Eyeballs blackhole & top-level vs DNS mismatch
  const topLevelIpv6 = typeof liveConfigs?.ipv6 === "boolean" ? liveConfigs.ipv6 : synthData.ipv6 === true;
  const dnsIpv6 = dnsObj.ipv6 === true;
  const proxiesArr: any[] = Array.isArray(synthData.proxies) ? synthData.proxies : [];
  const dualStackProxyCount = proxiesArr.filter(
    (p) => p && typeof p === "object" && (
      ["dual", "ipv6", "ipv6-prefer"].includes(String(p["ip-version"] ?? "").toLowerCase())
      || (typeof p.server === "string" && p.server.includes(":"))
    ),
  ).length;
  const aaaaReturnedLive = liveAaaaGithub.length > 0 || liveAaaaOpenAi.length > 0;
  // Note: /dns/query?type=AAAA queries upstream resolvers directly even when dns.ipv6=false drops client AAAA;
  // Happy Eyeballs blackhole risk only applies when top-level ipv6 or dns.ipv6 is actually enabled!
  const ipv6BlackholeRisk = (dnsIpv6 || topLevelIpv6) && dualStackProxyCount === 0;
  const ipv6ConfigMismatch = topLevelIpv6 !== dnsIpv6;

  // 4. Trace Git SSH (TCP:22 vs TCP:443), overseas package registries, AI Coding APIs & domestic CN mirrors
  const extraDevDomains: string[] = Array.isArray(v.extra_dev_domains)
    ? v.extra_dev_domains.map((d: unknown) => ensurePublicHostname(String(d ?? "")))
    : [];

  const traceProbe = async (domain: string, dims?: { network?: "tcp" | "udp"; dstPort?: number }) => {
    const hit = await matchDomainRule(rules, domain, sel, dims);
    const target = hit?.proxy ?? "DIRECT";
    const resolved = resolveChainLeaf(target);
    return {
      domain,
      port: dims?.dstPort ?? 443,
      ruleIndex: hit?.index ?? null,
      ruleType: hit?.type ?? null,
      target,
      activeLeaf: resolved.finalOutbound,
      exitRegion: inferExitRegion(resolved.finalOutbound),
    };
  };

  const [githubHttps, githubSsh22] = await Promise.all([
    traceProbe("github.com", { network: "tcp", dstPort: 443 }),
    traceProbe("github.com", { network: "tcp", dstPort: 22 }),
  ]);
  const snifferPort22Risk = snifferTouchesPort22(snifferObj);
  const gitSshMismatch = githubHttps.target !== githubSsh22.target
    || (githubHttps.activeLeaf !== "DIRECT" && githubSsh22.activeLeaf === "DIRECT");

  const registryRows = await Promise.all(
    [...DEV_OVERSEAS_REGISTRIES, ...extraDevDomains].map((d) => traceProbe(d)),
  );
  const aiApiRows = await Promise.all(
    DEV_AI_CODING_APIS.map((d) => traceProbe(d)),
  );
  const cnMirrorRows = await Promise.all(
    DEV_DOMESTIC_MIRROR_DOMAINS.map((d) => traceProbe(d)),
  );

  const directOverseasRegistries = registryRows.filter((r) => r.activeLeaf === "DIRECT");
  const blockedOrDirectAiApis = aiApiRows.filter(
    (r) => r.activeLeaf === "DIRECT" || AI_API_BLOCKED_REGIONS.has(r.exitRegion),
  );
  const proxiedCnMirrors = cnMirrorRows.filter((r) => r.activeLeaf !== "DIRECT");

  // 5. Active developer process inspection from /connections (path-stripped basenames only!)
  const devProcStats = new Map<string, { process: string; connections: number; sshPort22Conns: number; localToProxyLeaks: number }>();
  for (const c of activeConns) {
    const rawCandidate = String(c?.metadata?.process || c?.metadata?.processPath || "");
    const parts = rawCandidate.split(/[\\/]+/).filter(Boolean);
    const proc = parts.length > 0 ? parts[parts.length - 1] : "";
    if (!proc || !DEV_PROCESS_RE.test(proc)) continue;
    const rec = devProcStats.get(proc) ?? { process: proc, connections: 0, sshPort22Conns: 0, localToProxyLeaks: 0 };
    rec.connections += 1;
    const dstPort = Number(c?.metadata?.destinationPort ?? 0);
    if (dstPort === 22) rec.sshPort22Conns += 1;
    const host = String(c?.metadata?.host || c?.metadata?.destinationIP || "");
    const chains: string[] = Array.isArray(c?.chains) ? c.chains.map(String) : [];
    const viaProxy = chains.length > 0 && chains[0] !== "DIRECT" && chains[0] !== "REJECT";
    if (viaProxy && isPrivateOrLoopbackHost(host)) {
      rec.localToProxyLeaks += 1;
    }
    devProcStats.set(proc, rec);
  }
  const activeDevProcesses = [...devProcStats.values()];
  const totalLocalToProxyLeaks = activeDevProcesses.reduce((s, p) => s + p.localToProxyLeaks, 0);

  // Build prioritized vectors
  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];

  if (missingPrivateCidrs.length > 0) {
    vectors.push({
      code: "PRIVATE_LOOPBACK_OR_CONTAINER_SUBNET_EXPOSED",
      severity: "high",
      detail: `Missing explicit DIRECT rules for private/loopback/WSL2/Docker CIDRs: ${missingPrivateCidrs.join(", ")}. Local dev servers, WSL2 bridges, or local LLM endpoints risk being captured into proxy groups.`,
      remediation: "Apply preview_change({ recipe: 'dev_toolchain_friendly', ... }) to prepend explicit IP-CIDR/IP-CIDR6 DIRECT,no-resolve rules.",
    });
  }

  if (totalLocalToProxyLeaks > 0) {
    vectors.push({
      code: "DEV_PROCESS_LOCAL_TRAFFIC_CAPTURED",
      severity: "high",
      detail: `Observed ${totalLocalToProxyLeaks} live connection(s) from developer processes sending localhost/RFC1918/Docker-internal traffic into a non-DIRECT proxy chain.`,
      remediation: "Prepend private CIDR DIRECT rules and add *.lan, *.local, host.docker.internal to dns.fake-ip-filter.",
    });
  }

  if (blockedOrDirectAiApis.length > 0) {
    vectors.push({
      code: "AI_CODING_API_BLOCKED_OR_DIRECT",
      severity: "high",
      detail: `AI coding API(s) routed to geo-blocked or DIRECT egress: ${blockedOrDirectAiApis.map((r) => `${r.domain} -> ${r.target} (${r.exitRegion})`).join("; ")}.`,
      remediation: "Route api.openai.com, api.anthropic.com, and generativelanguage.googleapis.com to a clean US/TW/JP/SG group via recipe='dev_toolchain_friendly'.",
    });
  }

  if (ipv6BlackholeRisk) {
    vectors.push({
      code: "IPV6_HAPPY_EYEBALLS_BLACKHOLE_RISK",
      severity: aaaaReturnedLive ? "high" : "medium",
      detail: `IPv6 is active (topLevelIpv6=${topLevelIpv6}, dnsIpv6=${dnsIpv6}, liveAAAAObserved=${aaaaReturnedLive}) while 0 of ${proxiesArr.length} proxy node(s) declare IPv6/dual-stack ip-version. Developer CLIs (node/undici, git, pip, cargo, docker) frequently suffer 250ms–2000ms Happy Eyeballs stalls or ETIMEDOUT failures when AAAA connects hit IPv4-only proxy exits.`,
      remediation: "Set dns.ipv6: false (and top-level ipv6: false) via recipe='dev_toolchain_friendly' unless your upstream proxy provider explicitly supports dual-stack IPv6 exits.",
    });
  } else if (ipv6ConfigMismatch) {
    vectors.push({
      code: "IPV6_TOPLEVEL_DNS_MISMATCH",
      severity: "medium",
      detail: `Top-level ipv6 (${topLevelIpv6}) disagrees with dns.ipv6 (${dnsIpv6}), causing inconsistent AAAA lookup behavior.`,
      remediation: "Align top-level ipv6 and dns.ipv6 (recommended: both false for IPv4-only proxy chains).",
    });
  }

  if (missingFakeIpFilters.length > 0) {
    vectors.push({
      code: "DEV_FAKE_IP_FILTER_GAPS",
      severity: "medium",
      detail: `Fake-IP mode is active but dns.fake-ip-filter is missing ${missingFakeIpFilters.length} developer/local discovery pattern(s): ${missingFakeIpFilters.join(", ")}. This can return 198.18.x.x Fake-IPs to Docker Desktop (host.docker.internal), WSL2, mDNS (.local), or NTP time sync.`,
      remediation: "Merge missing developer patterns into dns.fake-ip-filter via recipe='dev_toolchain_friendly'.",
    });
  }

  if (gitSshMismatch || snifferPort22Risk) {
    vectors.push({
      code: "GIT_SSH_PORT_22_MISMATCH_OR_SNIFF_RISK",
      severity: "medium",
      detail: `Git SSH (github.com:22 -> ${githubSsh22.target}) differs from HTTPS (github.com:443 -> ${githubHttps.target}) or TLS sniffer touches port 22 (snifferPort22Risk=${snifferPort22Risk}), which can break 'git push' / SSH handshakes.`,
      remediation: "Keep port 22 out of TLS/HTTP sniffer port ranges and route github.com uniformly across TCP 22 and 443.",
    });
  }

  if (directOverseasRegistries.length > 0) {
    vectors.push({
      code: "OVERSEAS_DEV_REGISTRY_DIRECT",
      severity: "medium",
      detail: `Overseas package/container registry domain(s) currently resolve DIRECT: ${directOverseasRegistries.map((r) => r.domain).join(", ")}.`,
      remediation: "Route GitHub, npmjs, PyPI, Docker Hub, crates.io, and Go proxy through your stable proxy group via recipe='dev_toolchain_friendly'.",
    });
  }

  if (proxiedCnMirrors.length > 0) {
    vectors.push({
      code: "DOMESTIC_DEV_MIRROR_BURNING_PROXY",
      severity: "info",
      detail: `Domestic Chinese package mirror(s) are routed through proxy instead of DIRECT: ${proxiedCnMirrors.map((r) => `${r.domain} -> ${r.target}`).join(", ")}.`,
      remediation: "Keep registry.npmmirror.com, mirrors.tuna.tsinghua.edu.cn, mirrors.aliyun.com, and mirrors.ustc.edu.cn DIRECT to save quota and maximize download speed.",
    });
  }

  if (tunEnabled && tunStrictRoute && routeExcludeAddr.length === 0) {
    vectors.push({
      code: "TUN_STRICT_ROUTE_NO_DOCKER_WSL_EXCLUSION",
      severity: "info",
      detail: "TUN strict-route is enabled with empty tun.route-exclude-address. If you run WSL2 NAT or Docker Desktop bridged subnets (e.g. 172.16.0.0/12), consider excluding container bridge CIDRs via configure_tun_posture if container-to-host networking stalls.",
      remediation: "Optionally use configure_tun_posture({ action: 'preview', route_exclude_address: ['192.168.0.0/16', '172.16.0.0/12'] }) if WSL2/Docker bridge traffic drops.",
    });
  }

  // Pick a clean default target group for suggestedPreviewArgs
  const availableGroups: string[] = (Array.isArray(synthData["proxy-groups"]) ? synthData["proxy-groups"] : [])
    .map((g: any) => g?.name)
    .filter((n: unknown): n is string => typeof n === "string");
  const preferredGroup = (typeof v.target_group === "string" && v.target_group.trim())
    ? v.target_group.trim()
    : (availableGroups.find((g) => /US[-_ ]?Fallback|AI|Dev|Global/i.test(g))
      || availableGroups.find((g) => !/DIRECT|REJECT|国内|广告/i.test(g))
      || "Proxy");

  const hasFixableIssues = vectors.some((x) => x.severity === "high" || x.severity === "medium");

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    devToolchainHealthy: !hasFixableIssues,
    posture: {
      dnsEnhancedMode: enhancedMode || null,
      fakeIpFilterCount: fakeIpFilters.length,
      missingFakeIpFilterCount: missingFakeIpFilters.length,
      missingFakeIpFilters,
      missingPrivateCidrs,
      tunEnabled,
      tunStrictRoute,
      tunRouteExcludeCount: routeExcludeAddr.length,
      ipv6: {
        topLevelIpv6,
        dnsIpv6,
        dualStackProxyCount,
        totalProxyCount: proxiesArr.length,
        liveAaaaGithubCount: liveAaaaGithub.length,
        liveAaaaOpenAiCount: liveAaaaOpenAi.length,
        happyEyeballsBlackholeRisk: ipv6BlackholeRisk,
      },
      gitSsh: {
        httpsTarget: githubHttps.target,
        sshPort22Target: githubSsh22.target,
        snifferTouchesPort22: snifferPort22Risk,
        aligned: !gitSshMismatch && !snifferPort22Risk,
      },
      activeDevProcesses,
    },
    routes: {
      aiCodingApis: aiApiRows,
      overseasRegistries: registryRows,
      domesticMirrors: cnMirrorRows,
    },
    vectors,
    suggestedPreviewArgs: hasFixableIssues
      ? {
          profile: sel,
          recipe: "dev_toolchain_friendly",
          recipe_spec: {
            target_group: preferredGroup,
            direct_cn_mirrors: true,
            disable_ipv6_blackhole: true,
            configure_fake_ip_filter: true,
          },
        }
      : null,
  };
}
