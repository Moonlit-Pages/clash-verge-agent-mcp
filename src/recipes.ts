import { loadGeoSite, type GeoSiteIndex } from "./geodata.js";
import type { Vault } from "./safety.js";

export interface ServiceCatalogEntry {
  geosite: string;
  googleDirectExceptions?: boolean;
  extraRules: (group: string) => string[];
  fallbackDomains: string[];
}

const SERVICE_ALIASES: Record<string, string> = {
  chatgpt: "openai",
  openai: "openai",
  google: "google",
  youtube: "youtube",
  meta: "meta",
  facebook: "facebook",
  instagram: "instagram",
  whatsapp: "whatsapp",
  linkedin: "linkedin",
  anthropic: "anthropic",
  claude: "anthropic",
  github: "github",
  telegram: "telegram",
  ip_check: "ip_check",
  "ip-check": "ip_check",
  whatismyip: "ip_check",
};

const SERVICE_CATALOG: Record<string, ServiceCatalogEntry> = {
  openai: {
    geosite: "openai",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,chatgpt.com,${g}`,
      `DOMAIN-SUFFIX,openai.com,${g}`,
      `DOMAIN-SUFFIX,oaistatic.com,${g}`,
      `DOMAIN-SUFFIX,oaiusercontent.com,${g}`,
      `DOMAIN-SUFFIX,chat.com,${g}`,
      `DOMAIN-SUFFIX,sora.com,${g}`,
      `DOMAIN-SUFFIX,ai.com,${g}`,
      `DOMAIN-SUFFIX,chatgpt.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,host.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,turn.livekit.cloud,${g}`,
      `DOMAIN-SUFFIX,auth0.com,${g}`,
      `DOMAIN-SUFFIX,client-api.arkoselabs.com,${g}`,
      `DOMAIN-SUFFIX,events.statsigapi.net,${g}`,
      `DOMAIN-SUFFIX,featuregates.org,${g}`,
      `DOMAIN-SUFFIX,intercom.io,${g}`,
      `DOMAIN-SUFFIX,intercomcdn.com,${g}`,
      `DOMAIN-SUFFIX,stripe.com,${g}`,
    ],
    fallbackDomains: [
      "+.openai.com", "+.chatgpt.com", "+.oaistatic.com", "+.oaiusercontent.com",
      "+.chat.com", "+.sora.com", "+.ai.com", "+.chatgpt.livekit.cloud", "+.host.livekit.cloud", "+.turn.livekit.cloud",
    ],
  },
  google: {
    geosite: "google",
    googleDirectExceptions: true,
    extraRules: (g) => [
      `DOMAIN-SUFFIX,google.com,${g}`,
      `DOMAIN-SUFFIX,googleapis.com,${g}`,
      `DOMAIN-SUFFIX,gstatic.com,${g}`,
      `DOMAIN-SUFFIX,googleusercontent.com,${g}`,
      `DOMAIN-SUFFIX,gmail.com,${g}`,
      `DOMAIN-SUFFIX,ampproject.org,${g}`,
    ],
    fallbackDomains: [
      "+.google.com", "+.googleapis.com", "+.gstatic.com", "+.googleusercontent.com",
      "+.googlevideo.com", "+.youtube.com", "+.ytimg.com", "+.ggpht.com", "+.gmail.com", "+.youtu.be", "+.recaptcha.net",
    ],
  },
  youtube: {
    geosite: "youtube",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,youtube.com,${g}`,
      `DOMAIN-SUFFIX,googlevideo.com,${g}`,
      `DOMAIN-SUFFIX,ytimg.com,${g}`,
      `DOMAIN-SUFFIX,youtu.be,${g}`,
      `DOMAIN-SUFFIX,ggpht.com,${g}`,
    ],
    fallbackDomains: ["+.youtube.com", "+.googlevideo.com", "+.ytimg.com", "+.youtu.be", "+.ggpht.com"],
  },
  meta: {
    geosite: "meta",
    extraRules: (g) => [
      `DOMAIN,graph.facebook.com,${g}`,
      `DOMAIN-SUFFIX,facebook.com,${g}`,
      `DOMAIN-SUFFIX,fb.com,${g}`,
      `DOMAIN-SUFFIX,fb.me,${g}`,
      `DOMAIN-SUFFIX,fbcdn.net,${g}`,
      `DOMAIN-SUFFIX,fbsbx.com,${g}`,
      `DOMAIN-SUFFIX,fbaddins.com,${g}`,
      `DOMAIN-SUFFIX,messenger.com,${g}`,
      `DOMAIN-SUFFIX,m.me,${g}`,
      `DOMAIN-SUFFIX,instagram.com,${g}`,
      `DOMAIN-SUFFIX,cdninstagram.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.net,${g}`,
      `DOMAIN-SUFFIX,whatsapp.biz,${g}`,
      `DOMAIN-SUFFIX,threads.net,${g}`,
      `DOMAIN-SUFFIX,oculus.com,${g}`,
      `DOMAIN-SUFFIX,oculuscdn.com,${g}`,
    ],
    fallbackDomains: [
      "+.facebook.com", "+.fbcdn.net", "+.fbsbx.com", "+.fb.com", "+.fb.me",
      "+.messenger.com", "+.instagram.com", "+.cdninstagram.com", "+.whatsapp.com", "+.whatsapp.net", "+.meta.com", "+.threads.net", "+.oculus.com",
    ],
  },
  facebook: {
    geosite: "facebook",
    extraRules: (g) => [
      `DOMAIN,graph.facebook.com,${g}`,
      `DOMAIN-SUFFIX,facebook.com,${g}`,
      `DOMAIN-SUFFIX,fb.com,${g}`,
      `DOMAIN-SUFFIX,fb.me,${g}`,
      `DOMAIN-SUFFIX,fbcdn.net,${g}`,
      `DOMAIN-SUFFIX,fbsbx.com,${g}`,
      `DOMAIN-SUFFIX,fbaddins.com,${g}`,
      `DOMAIN-SUFFIX,messenger.com,${g}`,
      `DOMAIN-SUFFIX,m.me,${g}`,
    ],
    fallbackDomains: ["+.facebook.com", "+.fbcdn.net", "+.fbsbx.com", "+.fb.com", "+.fb.me", "+.messenger.com"],
  },
  instagram: {
    geosite: "instagram",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,instagram.com,${g}`,
      `DOMAIN-SUFFIX,cdninstagram.com,${g}`,
    ],
    fallbackDomains: ["+.instagram.com", "+.cdninstagram.com"],
  },
  whatsapp: {
    geosite: "whatsapp",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,whatsapp.com,${g}`,
      `DOMAIN-SUFFIX,whatsapp.net,${g}`,
      `DOMAIN-SUFFIX,whatsapp.biz,${g}`,
    ],
    fallbackDomains: ["+.whatsapp.com", "+.whatsapp.net"],
  },
  linkedin: {
    geosite: "linkedin",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,linkedin.com,${g}`,
      `DOMAIN-SUFFIX,licdn.com,${g}`,
      `DOMAIN-SUFFIX,lnkd.in,${g}`,
      `DOMAIN-SUFFIX,linkedin.cn,${g}`,
      `DOMAIN-SUFFIX,licdn.cn,${g}`,
      `DOMAIN-SUFFIX,bizographics.com,${g}`,
    ],
    fallbackDomains: ["+.linkedin.com", "+.licdn.com", "+.lnkd.in"],
  },
  anthropic: {
    geosite: "anthropic",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,anthropic.com,${g}`,
      `DOMAIN-SUFFIX,claude.ai,${g}`,
      `DOMAIN-SUFFIX,claudeusercontent.com,${g}`,
    ],
    fallbackDomains: ["+.anthropic.com", "+.claude.ai", "+.claudeusercontent.com"],
  },
  github: {
    geosite: "github",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,github.com,${g}`,
      `DOMAIN-SUFFIX,githubusercontent.com,${g}`,
      `DOMAIN-SUFFIX,githubassets.com,${g}`,
      `DOMAIN-SUFFIX,ghcr.io,${g}`,
    ],
    fallbackDomains: ["+.github.com", "+.githubusercontent.com", "+.githubassets.com"],
  },
  telegram: {
    geosite: "telegram",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,t.me,${g}`,
      `DOMAIN-SUFFIX,telegram.org,${g}`,
      `DOMAIN-SUFFIX,telegram.me,${g}`,
      `DOMAIN-SUFFIX,tdesktop.com,${g}`,
    ],
    fallbackDomains: ["+.t.me", "+.telegram.org", "+.telegram.me"],
  },
  ip_check: {
    geosite: "",
    extraRules: (g) => [
      `DOMAIN-SUFFIX,whatismyip.com,${g}`,
      `DOMAIN-SUFFIX,whatismyipaddress.com,${g}`,
      `DOMAIN-SUFFIX,ipip.net,${g}`,
      `DOMAIN-SUFFIX,ip.la,${g}`,
      `DOMAIN-SUFFIX,ip-cdn.com,${g}`,
      `DOMAIN-SUFFIX,ip.sb,${g}`,
      `DOMAIN-SUFFIX,ipinfo.io,${g}`,
      `DOMAIN-SUFFIX,ipify.org,${g}`,
      `DOMAIN-SUFFIX,ipapi.co,${g}`,
      `DOMAIN-SUFFIX,ifconfig.me,${g}`,
      `DOMAIN-SUFFIX,icanhazip.com,${g}`,
      `DOMAIN-SUFFIX,ipleak.net,${g}`,
      `DOMAIN-SUFFIX,browserleaks.com,${g}`,
      `DOMAIN-SUFFIX,whoer.net,${g}`,
      `DOMAIN-SUFFIX,ip-api.com,${g}`,
      `DOMAIN-SUFFIX,ipv6-test.com,${g}`,
      `DOMAIN-SUFFIX,test-ipv6.com,${g}`,
      `DOMAIN,checkip.amazonaws.com,${g}`,
    ],
    fallbackDomains: [
      "+.whatismyip.com", "+.whatismyipaddress.com", "+.ip.sb", "+.ipinfo.io",
      "+.ipify.org", "+.ipapi.co", "+.ipleak.net", "+.browserleaks.com", "+.whoer.net",
    ],
  },
};

export const CAPTCHA_CHALLENGE_PROBES = [
  "challenges.cloudflare.com",
  "hagen.challenges.cloudflare.com",
  "static.cloudflareinsights.com",
  "client-api.arkoselabs.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "hcaptcha.com",
  "newassets.hcaptcha.com",
  "recaptcha.net",
  "www.recaptcha.net",
];

export const RESIDENTIAL_NODE_RE = /家宽|home|residential|isp|原生|hinet|hkt/i;

export const DEFAULT_IP_CHECK_PROBES = [
  "whatismyip.com",
  "www.whatismyip.com",
  "whatismyipaddress.com",
  "ipip.net",
  "myip.ipip.net",
  "ip.la",
  "ip-cdn.com",
  "ip.sb",
  "ipinfo.io",
  "api.ipify.org",
  "ipapi.co",
  "ifconfig.me",
  "icanhazip.com",
  "ipleak.net",
  "browserleaks.com",
  "whoer.net",
  "ipv6-test.com",
  "test-ipv6.com",
  "checkip.amazonaws.com",
];

const DEFAULT_FAKE_IP_FILTER = [
  "*.lan",
  "*.local",
  "*.arpa",
  "time.*.com",
  "ntp.*.com",
  "+.market.xiaomi.com",
  "localhost.ptlogin2.qq.com",
  "*.msftncsi.com",
  "www.msftconnecttest.com",
];

const ALL_PRIVATE_GUARD_RULES = [
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
  "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
  "IP-CIDR6,::1/128,DIRECT,no-resolve",
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
  "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
];

export async function expandPolicyRecipe(
  out: Vault,
  recipeName: string,
  spec: Record<string, any> | undefined,
): Promise<{ changes: Record<string, any>[]; label: string }> {
  if (!spec || typeof spec !== "object") throw new Error(`Recipe '${recipeName}' requires recipe_spec.`);

  if (recipeName === "service_egress") {
    const rawServices: string[] = Array.isArray(spec.services) ? spec.services.map((s: unknown) => String(s ?? "").trim().toLowerCase()).filter(Boolean) : [];
    if (!rawServices.length || rawServices.length > 12) throw new Error("service_egress requires 1..12 service names in recipe_spec.services.");
    const groupName = String(spec.group_name ?? "").trim();
    if (!groupName || !/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,80}$/.test(groupName)) throw new Error("service_egress requires a valid recipe_spec.group_name.");
    const groupType = spec.group_type ?? "fallback";
    if (!["fallback", "url-test", "select", "load-balance"].includes(groupType)) throw new Error("Invalid group_type in service_egress.");

    const geo: GeoSiteIndex | undefined = await loadGeoSite(out.paths.root);
    const rules: string[] = [];
    const fallbackDomains: string[] = [];
    const seenRules = new Set<string>();
    const seenDomains = new Set<string>();
    const pushRule = (r: string) => { if (!seenRules.has(r)) { seenRules.add(r); rules.push(r); } };
    const pushDomain = (d: string) => { if (!seenDomains.has(d)) { seenDomains.add(d); fallbackDomains.push(d); } };

    const preserveGoogleDirect = spec.preserve_google_direct !== false;
    const resolvedEntries: Array<{ key: string; entry?: ServiceCatalogEntry }> = [];
    for (const raw of rawServices) {
      const canonical = SERVICE_ALIASES[raw] ?? raw;
      const catalogEntry = SERVICE_CATALOG[canonical];
      if (!catalogEntry) {
        if (!/^[a-z0-9!@_-]{2,64}$/.test(canonical)) throw new Error(`Unknown service or invalid geosite name '${raw}'.`);
        if (geo && !geo.categories.has(canonical.split("@")[0])) {
          throw new Error(`Unknown service '${raw}' and GEOSITE category '${canonical}' does not exist in local geosite.dat.`);
        }
        resolvedEntries.push({ key: canonical });
      } else {
        resolvedEntries.push({ key: canonical, entry: catalogEntry });
      }
    }

    if (preserveGoogleDirect && resolvedEntries.some((e) => e.entry?.googleDirectExceptions)) {
      pushRule("DOMAIN,dl.google.com,DIRECT");
      pushRule("DOMAIN,mtalk.google.com,DIRECT");
      pushRule("DOMAIN-SUFFIX,googletraveladservices.com,DIRECT");
    }

    for (const item of resolvedEntries) {
      if (item.entry) {
        if (item.entry.geosite && (!geo || geo.categories.has(item.entry.geosite))) {
          pushRule(`GEOSITE,${item.entry.geosite},${groupName}`);
        }
        for (const r of item.entry.extraRules(groupName)) pushRule(r);
        for (const d of item.entry.fallbackDomains) pushDomain(d);
      } else {
        pushRule(`GEOSITE,${item.key},${groupName}`);
      }
    }

    if (Array.isArray(spec.extra_domains)) {
      for (const dom of spec.extra_domains) {
        const clean = String(dom ?? "").trim().toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
        if (!clean || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(clean)) {
          throw new Error(`Invalid domain '${String(dom)}' in extra_domains.`);
        }
        pushRule(`DOMAIN-SUFFIX,${clean},${groupName}`);
        pushDomain(`+.${clean}`);
      }
    }

    const groupStep: Record<string, any> = {
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name: groupName,
        type: groupType,
        ...(Array.isArray(spec.proxies) && spec.proxies.length ? { proxies: spec.proxies } : {}),
        ...(Array.isArray(spec.use) && spec.use.length ? { use: spec.use } : {}),
        ...(typeof spec.filter_regex === "string" && spec.filter_regex ? { filter_regex: spec.filter_regex } : {}),
        url: typeof spec.url === "string" && spec.url ? spec.url : "https://www.gstatic.com/generate_204",
        interval: typeof spec.interval === "number" ? spec.interval : 300,
        timeout: typeof spec.timeout === "number" ? spec.timeout : 5000,
        ...(typeof spec.lazy === "boolean" ? { lazy: spec.lazy } : { lazy: false }),
      },
    };

    const rulesStep: Record<string, any> = {
      companion: "rules",
      action: "prepend_rules",
      rules,
    };

    const changes: Record<string, any>[] = [groupStep, rulesStep];

    if (spec.configure_dns !== false) {
      const upstreamUrls: string[] = Array.isArray(spec.doh_fallbacks) && spec.doh_fallbacks.length
        ? spec.doh_fallbacks
        : [`https://1.1.1.1/dns-query#${groupName}`, `https://8.8.8.8/dns-query#${groupName}`];
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          enable: true,
          ipv6: spec.ipv6 ?? true,
          "enhanced-mode": "fake-ip",
          "fake-ip-range": "198.18.0.1/16",
          "fake-ip-range6": "2001:2::0/64",
          "fake-ip-filter-mode": "blacklist",
          "fake-ip-filter": DEFAULT_FAKE_IP_FILTER,
          "use-hosts": true,
          "respect-rules": false,
          "default-nameserver": ["223.5.5.5", "119.29.29.29"],
          nameserver: ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query", "223.5.5.5"],
          fallback: upstreamUrls,
          "fallback-filter": {
            geoip: true,
            "geoip-code": "CN",
            ipcidr: ["240.0.0.0/4", "0.0.0.0/32"],
            ...(fallbackDomains.length ? { domain: fallbackDomains } : {}),
          },
        },
      });
    }

    return {
      changes,
      label: `recipe:service_egress (${rawServices.join(",")} -> ${groupName})`,
    };
  }

  if (recipeName === "tun_safe_guard") {
    const processes: string[] = Array.isArray(spec.processes) ? spec.processes.map((p: unknown) => String(p ?? "").trim()).filter(Boolean) : [];
    if (processes.length > 20) throw new Error("tun_safe_guard accepts at most 20 process names.");
    for (const proc of processes) {
      if (!/^[A-Za-z0-9_. -]{1,80}$/.test(proc)) throw new Error(`Invalid process basename '${proc}' in tun_safe_guard.`);
    }
    const extraCidrs: string[] = Array.isArray(spec.extra_direct_cidrs) ? spec.extra_direct_cidrs.map((c: unknown) => String(c ?? "").trim()).filter(Boolean) : [];
    for (const cidr of extraCidrs) {
      if (!/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(cidr)) throw new Error(`Invalid CIDR '${cidr}' in extra_direct_cidrs.`);
    }
    const rules: string[] = [
      ...processes.map((p) => `PROCESS-NAME,${p},DIRECT`),
      ...ALL_PRIVATE_GUARD_RULES,
      ...extraCidrs.map((c) => `${c.includes(":") ? "IP-CIDR6" : "IP-CIDR"},${c},DIRECT,no-resolve`),
    ];
    const changes: Record<string, any>[] = [
      {
        companion: "rules",
        action: "prepend_rules",
        rules,
      },
    ];
    if (spec.configure_fake_ip_filter === true) {
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          "fake-ip-filter-mode": "blacklist",
          "fake-ip-filter": DEFAULT_FAKE_IP_FILTER,
        },
      });
    }
    return {
      changes,
      label: `recipe:tun_safe_guard (${processes.length} processes + RFC1918/v6 LAN guards)`,
    };
  }

  if (recipeName === "cloudflare_human_friendly") {
    const browsingGroup = String(spec.browsing_group ?? "Proxy").trim();
    if (!browsingGroup || !/^[A-Za-z0-9_\u4e00-\u9fa5 -]{1,80}$/.test(browsingGroup)) {
      throw new Error("cloudflare_human_friendly requires a valid browsing_group.");
    }
    const removeConflictRules: string[] = Array.isArray(spec.remove_conflict_rules)
      ? spec.remove_conflict_rules.map((r: unknown) => String(r ?? "").trim()).filter(Boolean)
      : [];
    const challengeRules = [
      `DOMAIN-SUFFIX,challenges.cloudflare.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,cloudflareinsights.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,arkoselabs.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,funcaptcha.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,hcaptcha.com,${browsingGroup}`,
      `DOMAIN-SUFFIX,recaptcha.net,${browsingGroup}`,
    ];
    const changes: Record<string, any>[] = [];

    if (typeof spec.residential_group_name === "string" && spec.residential_group_name.trim()) {
      const rName = spec.residential_group_name.trim();
      changes.push({
        companion: "groups",
        action: "upsert_group",
        group_spec: {
          name: rName,
          type: spec.group_type ?? "fallback",
          filter_regex: typeof spec.filter_regex === "string" && spec.filter_regex
            ? spec.filter_regex
            : "家宽|home|residential|原生|HKT|HiNet",
          url: "https://www.gstatic.com/generate_204",
          interval: 300,
          timeout: 5000,
          lazy: false,
        },
      });
    }

    if (removeConflictRules.length > 0) {
      changes.push({
        companion: "rules",
        action: "remove_rules",
        rules: removeConflictRules,
      });
    }
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules: challengeRules,
    });

    if (spec.prefer_ipv4_dns !== false) {
      changes.push({
        companion: "merge",
        action: "configure_dns",
        preserve_provider_dns: true,
        dns: {
          ipv6: false,
        },
      });
    }

    return {
      changes,
      label: `recipe:cloudflare_human_friendly (unify challenge domains -> ${browsingGroup}, dns.ipv6=false)`,
    };
  }

  throw new Error(`Unknown recipe '${recipeName}'. Supported recipes: service_egress, tun_safe_guard, cloudflare_human_friendly.`);
}

function canonicalizeRuleType(rawType: string): string {
  const t = rawType.toUpperCase().replace(/[\s-]+/g, "");
  if (t === "IPCIDR6") return "IPCIDR";
  return t;
}

function normalizeRuleSignature(raw: string): string {
  const parts = raw.trim().split(/\s*,\s*/);
  if (parts.length < 2) return raw.trim();
  const t = canonicalizeRuleType(parts[0]);
  if (t === "MATCH") return `MATCH||${parts[1]}`;
  return `${t}|${(parts[1] ?? "").toLowerCase()}|${parts[2] ?? ""}`;
}

function normalizeRuntimeRuleSignature(r: any): string {
  const t = canonicalizeRuleType(String(r?.type ?? ""));
  if (t === "MATCH") return `MATCH||${r?.proxy ?? ""}`;
  return `${t}|${String(r?.payload ?? "").toLowerCase()}|${r?.proxy ?? ""}`;
}

export function computeRuntimeDiff(
  synthesizedData: Record<string, any>,
  liveConfigs: Record<string, any>,
  liveRules: any[],
  liveProxiesMap: Record<string, any>,
) {
  const diskMode = String(synthesizedData.mode ?? "rule").toLowerCase();
  const liveMode = String(liveConfigs.mode ?? "rule").toLowerCase();
  const diskTun = Boolean(synthesizedData.tun?.enable);
  const liveTun = Boolean(liveConfigs.tun?.enable);
  const diskIpv6 = Boolean(synthesizedData.ipv6);
  const liveIpv6 = Boolean(liveConfigs.ipv6);

  const settingDrifts: Array<{ field: string; disk: unknown; runtime: unknown }> = [];
  if (diskMode !== liveMode) settingDrifts.push({ field: "mode", disk: diskMode, runtime: liveMode });
  if (diskTun !== liveTun) settingDrifts.push({ field: "tun.enable", disk: diskTun, runtime: liveTun });
  if (diskIpv6 !== liveIpv6) settingDrifts.push({ field: "ipv6", disk: diskIpv6, runtime: liveIpv6 });

  const diskGroups: any[] = Array.isArray(synthesizedData["proxy-groups"]) ? synthesizedData["proxy-groups"] : [];
  const diskGroupMap = new Map<string, any>(diskGroups.filter((g) => typeof g?.name === "string").map((g) => [g.name, g]));
  const liveGroupTypes = new Set(["Selector", "URLTest", "Fallback", "LoadBalance", "Relay"]);
  const liveGroups = Object.values(liveProxiesMap).filter((p: any) => p && typeof p.name === "string" && p.name !== "GLOBAL" && liveGroupTypes.has(String(p.type)));
  const liveGroupMap = new Map<string, any>(liveGroups.map((g: any) => [g.name, g]));

  const groupsOnlyOnDisk = [...diskGroupMap.keys()].filter((n) => !liveGroupMap.has(n));
  const groupsOnlyInRuntime = [...liveGroupMap.keys()].filter((n) => !diskGroupMap.has(n));
  const groupMemberMismatches: Array<{ group: string; onlyOnDisk: string[]; onlyInRuntime: string[] }> = [];
  const degradedGroups: Array<{ group: string; type: string; now: string | null; reason: string }> = [];

  for (const [name, lg] of liveGroupMap.entries()) {
    const dg = diskGroupMap.get(name);
    if (dg && Array.isArray(dg.proxies) && !Array.isArray(dg.use) && !dg["include-all"] && Array.isArray(lg.all)) {
      const dSet = new Set<string>(dg.proxies);
      const lSet = new Set<string>(lg.all);
      const onlyDisk = dg.proxies.filter((m: string) => !lSet.has(m));
      const onlyLive = lg.all.filter((m: string) => !dSet.has(m));
      if (onlyDisk.length || onlyLive.length) {
        groupMemberMismatches.push({ group: name, onlyOnDisk: onlyDisk, onlyInRuntime: onlyLive });
      }
    }
    if (["Fallback", "URLTest", "LoadBalance"].includes(String(lg.type)) && Array.isArray(lg.all) && lg.all.length > 0) {
      const memberHistories = lg.all.map((mName: string) => liveProxiesMap[mName]?.history).filter(Array.isArray);
      if (memberHistories.length === lg.all.length && memberHistories.every((h: any[]) => h.length > 0 && (h[h.length - 1]?.delay ?? 0) === 0)) {
        degradedGroups.push({ group: name, type: lg.type, now: lg.now ?? null, reason: "All group members recorded 0ms (timeout/unreachable) on latest healthcheck." });
      }
    }
  }

  const diskRulesRaw: string[] = Array.isArray(synthesizedData.rules) ? synthesizedData.rules.filter((r: unknown): r is string => typeof r === "string") : [];
  const diskSigs = diskRulesRaw.map(normalizeRuleSignature);
  const liveSigs = liveRules.map(normalizeRuntimeRuleSignature);
  const liveSigSet = new Set(liveSigs);
  const diskSigSet = new Set(diskSigs);

  const rulesPendingReload = diskRulesRaw.filter((_, idx) => !liveSigSet.has(diskSigs[idx])).slice(0, 30);
  const rulesOnlyInRuntime = liveRules
    .filter((_, idx) => !diskSigSet.has(liveSigs[idx]))
    .slice(0, 30)
    .map((r) => `${r.type},${r.payload ?? ""},${r.proxy}`);
  const headAligned = diskSigs.slice(0, Math.min(10, diskSigs.length)).every((s, idx) => liveSigs[idx] === s);

  const inSync = settingDrifts.length === 0
    && groupsOnlyOnDisk.length === 0
    && groupsOnlyInRuntime.length === 0
    && groupMemberMismatches.length === 0
    && rulesPendingReload.length === 0
    && rulesOnlyInRuntime.length === 0
    && diskSigs.length === liveSigs.length
    && headAligned;

  return {
    inSync,
    reloadRecommended: groupsOnlyOnDisk.length > 0 || groupMemberMismatches.length > 0 || rulesPendingReload.length > 0 || !headAligned,
    counts: {
      diskGroups: diskGroupMap.size,
      runtimeGroups: liveGroupMap.size,
      diskRules: diskRulesRaw.length,
      runtimeRules: liveRules.length,
    },
    settingDrifts,
    groups: {
      onlyOnDisk: groupsOnlyOnDisk,
      onlyInRuntime: groupsOnlyInRuntime,
      memberMismatches: groupMemberMismatches,
      degradedAutomaticGroups: degradedGroups,
    },
    rules: {
      headAligned,
      pendingOnDiskSample: rulesPendingReload,
      onlyInRuntimeSample: rulesOnlyInRuntime,
    },
  };
}
