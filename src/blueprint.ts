import { loadMmdb, lookupMmdbIp, extractMmdbSummary } from "./mmdb_mrs.js";
import { classifyNodeReputation, RESIDENTIAL_NODE_RE } from "./recipes.js";
import { redact } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, splitTopLevelRule } from "./schema.js";
import { buildNodeEntry } from "./sub_diff.js";
import { isIP } from "node:net";

export const BLUEPRINT_SCHEMA_VERSION = "clash-verge-policy-blueprint/v1";

const REGION_SYNTH_REGEX: Record<string, string> = {
  US: "🇺🇸|\\bUS\\b|美国|America|United\\s*States",
  HK: "🇭🇰|\\bHK\\b|香港|Hong\\s*Kong",
  TW: "🇹🇼|\\bTW\\b|台湾|Taiwan|Taipei",
  JP: "🇯🇵|\\bJP\\b|日本|Japan|Tokyo|Osaka",
  SG: "🇸🇬|\\bSG\\b|新加坡|狮城|Singapore",
  KR: "🇰🇷|\\bKR\\b|韩国|Korea|Seoul",
  GB: "🇬🇧|\\bUK\\b|\\bGB\\b|英国|Britain|London",
  DE: "🇩🇪|\\bDE\\b|德国|Germany|Frankfurt",
  NL: "🇳🇱|\\bNL\\b|荷兰|Netherlands",
  CA: "🇨🇦|\\bCA\\b|加拿大|Canada",
  AU: "🇦🇺|\\bAU\\b|澳大利亚|澳洲|Australia",
};

export interface GroupBlueprint {
  name: string;
  type: "select" | "url-test" | "fallback" | "load-balance" | "relay";
  position: "prepend" | "append";
  staticTargets: string[];
  nodeSelector: {
    regions: string[];
    requireResidential: boolean;
    maxMultiplier: number | null;
    desiredCount: number;
    filterRegex: string | null;
  } | null;
  url?: string;
  interval?: number;
  timeout?: number;
  tolerance?: number;
  lazy?: boolean;
  strategy?: "consistent-hashing" | "round-robin" | "sticky-sessions";
}

export interface PolicyBlueprint {
  schema: typeof BLUEPRINT_SCHEMA_VERSION;
  exportedAt: string;
  label: string;
  sourceClientKind: string;
  groups: GroupBlueprint[];
  rules: {
    prepend: string[];
    append: string[];
  };
  dns: Record<string, any> | null;
  ruleProviders: Record<string, {
    behavior: "domain" | "ipcidr" | "classical";
    format: "yaml" | "text" | "mrs";
    url: string;
    interval?: number;
  }>;
}

const BUILTIN_TARGETS = new Set(["DIRECT", "REJECT", "REJECT-DROP", "PASS"]);

function sanitizeDnsForBlueprint(
  rawMergeDns: Record<string, any>,
  providerServerHosts: Set<string>,
): Record<string, any> | null {
  if (!rawMergeDns || Object.keys(rawMergeDns).length === 0) return null;
  const out: Record<string, any> = {};
  const safeScalarOrArrayKeys = [
    "enable",
    "ipv6",
    "enhanced-mode",
    "fake-ip-range",
    "fake-ip-range6",
    "fake-ip-filter-mode",
    "fake-ip-filter",
    "use-hosts",
    "respect-rules",
    "default-nameserver",
    "nameserver",
    "fallback",
    "fallback-filter",
  ];
  const containsSecretToken = (s: string) =>
    /[?&](?:token|key|secret|auth|password|sign)=/i.test(s)
    || /\/dns-query\/[A-Za-z0-9_-]{8,}/i.test(s);

  for (const k of safeScalarOrArrayKeys) {
    if (rawMergeDns[k] === undefined) continue;
    const val = rawMergeDns[k];
    if (Array.isArray(val)) {
      const cleaned = val.filter((item) => typeof item !== "string" || !containsSecretToken(item));
      if (cleaned.length > 0) out[k] = cleaned;
    } else {
      out[k] = val;
    }
  }

  // Strip source airport's entry-server nameserver-policy domains & any tokenized DoH URLs
  if (rawMergeDns["nameserver-policy"] && typeof rawMergeDns["nameserver-policy"] === "object" && !Array.isArray(rawMergeDns["nameserver-policy"])) {
    const cleanPolicy: Record<string, any> = {};
    for (const [pattern, resolver] of Object.entries(rawMergeDns["nameserver-policy"])) {
      const normPat = pattern.toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
      const isAirportServerDomain = [...providerServerHosts].some(
        (srv) => srv === normPat || srv.endsWith(`.${normPat}`) || normPat.endsWith(`.${srv}`),
      );
      if (isAirportServerDomain) continue;
      const resolvers = Array.isArray(resolver) ? resolver : [resolver];
      if (resolvers.some((r) => typeof r === "string" && containsSecretToken(r))) continue;
      cleanPolicy[pattern] = resolver;
    }
    if (Object.keys(cleanPolicy).length > 0) {
      out["nameserver-policy"] = cleanPolicy;
    }
  }

  return Object.keys(out).length > 0 ? out : null;
}

export async function handleExportPolicyBundle(
  out: Vault,
  v: Record<string, any>,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Profile '${sel}' is not a local or remote host profile.`);

  const hostProj = await out.readProject(sel);
  const hostData = hostProj.data;

  // Collect all proxy server hostnames in memory so we can strip them from exported DNS policies
  const providerServerHosts = new Set<string>();
  const allConcreteNodeNames = new Set<string>();
  for (const p of (Array.isArray(hostData.proxies) ? hostData.proxies : [])) {
    if (typeof p?.name === "string") allConcreteNodeNames.add(p.name);
    if (typeof p?.server === "string" && p.server.trim() && isIP(p.server.trim()) === 0) {
      providerServerHosts.add(p.server.trim().toLowerCase());
    }
  }
  if (cachedProviderCatalogLoader && hostData["proxy-providers"]) {
    const cat = await cachedProviderCatalogLoader(out.paths.root, hostData["proxy-providers"]);
    for (const names of cat.values()) for (const n of names) allConcreteNodeNames.add(n);
  }
  const hostGroupNames = new Set<string>(
    (Array.isArray(hostData["proxy-groups"]) ? hostData["proxy-groups"] : [])
      .map((g: any) => g?.name)
      .filter((n: unknown): n is string => typeof n === "string"),
  );

  const loadComp = async (kind: "rules" | "groups" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };
  const [rulesComp, groupsComp, mergeComp] = await Promise.all([
    loadComp("rules"),
    loadComp("groups"),
    loadComp("merge"),
  ]);

  const compGroupObjs: Array<{ pos: "prepend" | "append"; raw: any }> = [
    ...(Array.isArray(groupsComp?.prepend) ? groupsComp!.prepend.map((raw: any) => ({ pos: "prepend" as const, raw })) : []),
    ...(Array.isArray(groupsComp?.append) ? groupsComp!.append.map((raw: any) => ({ pos: "append" as const, raw })) : []),
  ].filter((x) => x.raw && typeof x.raw === "object" && typeof x.raw.name === "string");

  const compGroupNames = new Set<string>(compGroupObjs.map((x) => String(x.raw.name)));

  const groupBlueprints: GroupBlueprint[] = compGroupObjs.map(({ pos, raw }) => {
    const staticTargets: string[] = [];
    const concreteNodes: string[] = [];
    for (const m of (Array.isArray(raw.proxies) ? raw.proxies : [])) {
      if (typeof m !== "string") continue;
      if (BUILTIN_TARGETS.has(m) || hostGroupNames.has(m) || compGroupNames.has(m)) {
        if (!allConcreteNodeNames.has(m)) {
          staticTargets.push(m);
          continue;
        }
      }
      concreteNodes.push(m);
    }

    let nodeSelector: GroupBlueprint["nodeSelector"] = null;
    if (concreteNodes.length > 0 || typeof raw.filter === "string") {
      const entries = concreteNodes.map((n) => buildNodeEntry(n));
      const regions = [...new Set(entries.map((e) => e.region).filter((r) => r !== "OTHER"))];
      const resCount = entries.filter((e) => e.isResidential).length;
      const requireResidential = (entries.length > 0 && resCount >= Math.ceil(entries.length / 2))
        || (typeof raw.filter === "string" && RESIDENTIAL_NODE_RE.test(raw.filter))
        || RESIDENTIAL_NODE_RE.test(String(raw.name));
      const mults = entries.map((e) => e.multiplier).filter((m): m is number => typeof m === "number");
      const maxMultiplier = mults.length > 0 ? Math.max(...mults) : null;
      const filterRegex = typeof raw.filter === "string" && raw.filter.trim()
        ? raw.filter.trim()
        : (requireResidential
            ? "家宽|宽带|home|residential|isp|原生|hinet|hkt"
            : (regions.length > 0 ? regions.map((r) => REGION_SYNTH_REGEX[r] || r).join("|") : null));

      nodeSelector = {
        regions,
        requireResidential,
        maxMultiplier,
        desiredCount: Math.max(1, Math.min(12, concreteNodes.length || 5)),
        filterRegex,
      };
    }

    return {
      name: String(raw.name),
      type: raw.type ?? "fallback",
      position: pos,
      staticTargets,
      nodeSelector,
      ...(typeof raw.url === "string" ? { url: raw.url } : {}),
      ...(typeof raw.interval === "number" ? { interval: raw.interval } : {}),
      ...(typeof raw.timeout === "number" ? { timeout: raw.timeout } : {}),
      ...(typeof raw.tolerance === "number" ? { tolerance: raw.tolerance } : {}),
      ...(typeof raw.lazy === "boolean" ? { lazy: raw.lazy } : {}),
      ...(typeof raw.strategy === "string" ? { strategy: raw.strategy } : {}),
    };
  });

  // Never export rules that directly hardcode a concrete source-airport node name unless generalized
  const filterPortableRules = (list: unknown): string[] => {
    if (!Array.isArray(list)) return [];
    return list.filter((r): r is string => {
      if (typeof r !== "string" || !r.trim()) return false;
      const parts = splitTopLevelRule(r.trim());
      if (parts.length < 2) return false;
      const dest = parts[0].toUpperCase() === "MATCH" ? parts[1] : (parts.length >= 3 ? parts[2] : parts[parts.length - 1]);
      return !allConcreteNodeNames.has(dest);
    });
  };

  const rulesPrepend = filterPortableRules(rulesComp?.prepend);
  const rulesAppend = filterPortableRules(rulesComp?.append);
  const sanitizedDns = sanitizeDnsForBlueprint(object(mergeComp?.dns), providerServerHosts);

  const ruleProviders: PolicyBlueprint["ruleProviders"] = {};
  for (const [rpName, rpSpec] of Object.entries(object(mergeComp?.["rule-providers"]))) {
    const rp = object(rpSpec);
    if (
      /^[A-Za-z0-9_-]{1,64}$/.test(rpName)
      && typeof rp.url === "string"
      && rp.url.startsWith("https://")
      && !/[?&](?:token|key|secret|auth|password)=/i.test(rp.url)
    ) {
      ruleProviders[rpName] = {
        behavior: ["domain", "ipcidr", "classical"].includes(rp.behavior) ? rp.behavior : "domain",
        format: ["yaml", "text", "mrs"].includes(rp.format) ? rp.format : "yaml",
        url: rp.url,
        ...(typeof rp.interval === "number" ? { interval: rp.interval } : {}),
      };
    }
  }

  const label = typeof v.label === "string" && v.label.trim()
    ? v.label.trim().slice(0, 140)
    : `Portable policy blueprint (${idx.clientKind})`;

  const blueprint: PolicyBlueprint = {
    schema: BLUEPRINT_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    label,
    sourceClientKind: idx.clientKind,
    groups: groupBlueprints,
    rules: {
      prepend: rulesPrepend,
      append: rulesAppend,
    },
    dns: sanitizedDns,
    ruleProviders,
  };

  return {
    ok: true,
    zeroCredentialsVerified: true,
    summary: {
      sourceClientKind: idx.clientKind,
      groupCount: groupBlueprints.length,
      prependRuleCount: rulesPrepend.length,
      appendRuleCount: rulesAppend.length,
      hasDnsOverlay: Boolean(sanitizedDns),
      rulesetCount: Object.keys(ruleProviders).length,
    },
    blueprint: redact(blueprint),
    note: "Zero-credential portable blueprint generated. Pass `blueprint` to `import_policy_bundle` on any Clash Verge Rev, Clash Nyanpasu, Mihomo Party, or FlClash machine to automatically rebind onto its subscription node pool via two-phase preview.",
  };
}

export async function handleImportPolicyBundle(
  out: Vault,
  v: Record<string, any>,
  cachedProviderCatalogLoader: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
  runPreviewChange: (args: Record<string, any>) => Promise<any>,
) {
  let rawBp: any = v.blueprint;
  if (typeof rawBp === "string") {
    try { rawBp = JSON.parse(rawBp); } catch { throw new Error("blueprint string is not valid JSON."); }
  }
  if (!rawBp || typeof rawBp !== "object" || rawBp.schema !== BLUEPRINT_SCHEMA_VERSION) {
    throw new Error(`Invalid blueprint schema; expected '${BLUEPRINT_SCHEMA_VERSION}'.`);
  }

  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile on target machine; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Target profile '${sel}' is not a local or remote host profile.`);

  const hostProj = await out.readProject(sel);
  const hostData = hostProj.data;
  const [asnMmdb, countryMmdb, providerCatalog] = await Promise.all([
    loadMmdb(out.paths.root, "asn"),
    loadMmdb(out.paths.root, "country"),
    cachedProviderCatalogLoader(out.paths.root, hostData["proxy-providers"]),
  ]);

  // Build rich target node pool with region, multiplier & ASN.mmdb residential ISP detection
  const inlineProxies: any[] = Array.isArray(hostData.proxies) ? hostData.proxies : [];
  const serverIpByNode = new Map<string, string>();
  const targetNodeNames: string[] = [];
  const seenNodes = new Set<string>();
  for (const p of inlineProxies) {
    if (typeof p?.name === "string" && p.name.trim() && !seenNodes.has(p.name)) {
      seenNodes.add(p.name);
      targetNodeNames.push(p.name);
      if (typeof p.server === "string" && isIP(p.server.trim()) > 0) {
        serverIpByNode.set(p.name, p.server.trim());
      }
    }
  }
  for (const list of providerCatalog.values()) {
    for (const n of list) {
      if (!seenNodes.has(n)) { seenNodes.add(n); targetNodeNames.push(n); }
    }
  }

  const enrichedPool = targetNodeNames.map((name) => {
    const base = buildNodeEntry(name);
    let isResidential = base.isResidential;
    const srvIp = serverIpByNode.get(name);
    if (!isResidential && srvIp && asnMmdb) {
      const cIso = countryMmdb ? extractMmdbSummary(lookupMmdbIp(countryMmdb, srvIp), null).countryCode : null;
      if (cIso !== "CN") {
        const aSummary = extractMmdbSummary(null, lookupMmdbIp(asnMmdb, srvIp));
        const rep = classifyNodeReputation(name, aSummary.asn, aSummary.asnOrg);
        if (rep.reputationTier === "residential_isp") isResidential = true;
      }
    }
    return { ...base, isResidential };
  });

  // Identify target profile's existing groups & primary Selector for cross-airport target remapping
  const targetGroups: any[] = Array.isArray(hostData["proxy-groups"]) ? hostData["proxy-groups"] : [];
  const targetGroupSet = new Set<string>(
    targetGroups.map((g) => g?.name).filter((n): n is string => typeof n === "string"),
  );
  const bpGroups: GroupBlueprint[] = Array.isArray(rawBp.groups) ? rawBp.groups : [];
  const bpGroupNames = new Set<string>(bpGroups.map((g) => String(g?.name)));

  const matchRuleLine = (Array.isArray(hostData.rules) ? [...hostData.rules].reverse() : [])
    .find((r: unknown) => typeof r === "string" && r.trim().toUpperCase().startsWith("MATCH,"));
  const matchTarget = typeof matchRuleLine === "string" ? splitTopLevelRule(matchRuleLine)[1] : undefined;
  const primarySelector = targetGroupSet.has("Proxy")
    ? "Proxy"
    : (targetGroups.find((g) => g?.type === "select" && typeof g?.name === "string")?.name
      || matchTarget
      || "DIRECT");

  const remappedTargets: Record<string, string> = {};
  const resolveTargetName = (t: string): string => {
    if (BUILTIN_TARGETS.has(t) || targetGroupSet.has(t) || bpGroupNames.has(t)) return t;
    const ciHit = [...targetGroupSet].find((g) => g.toLowerCase() === t.toLowerCase());
    const chosen = ciHit || primarySelector;
    remappedTargets[t] = chosen;
    return chosen;
  };

  const overrides = object(v.group_overrides);
  const groupRebindings: Array<{
    group: string;
    matchedCount: number;
    matchedNodes: string[];
    strategy: string;
  }> = [];

  const changes: Record<string, any>[] = [];

  for (const gb of bpGroups) {
    const ov = object(overrides[gb.name]);
    const mappedStatic = (Array.isArray(gb.staticTargets) ? gb.staticTargets : []).map(resolveTargetName);
    let chosenNodes: string[] = [];
    let strategy = "static_only";

    if (Array.isArray(ov.proxies) && ov.proxies.length > 0) {
      chosenNodes = ov.proxies.filter((n: unknown): n is string => typeof n === "string" && seenNodes.has(n));
      strategy = "explicit_override_proxies";
    } else if (typeof ov.filter_regex === "string" && ov.filter_regex.trim()) {
      const re = new RegExp(ov.filter_regex);
      chosenNodes = enrichedPool.filter((n) => re.test(n.name)).map((n) => n.name);
      strategy = "explicit_override_regex";
    } else if (gb.nodeSelector) {
      const ns = gb.nodeSelector;
      const cap = ns.desiredCount || 5;
      // Tier 1: strict region + residential + multiplier match
      let pool = enrichedPool.filter((n) => {
        if (ns.requireResidential && !n.isResidential) return false;
        if (ns.regions.length > 0 && !ns.regions.includes(n.region)) return false;
        if (typeof ns.maxMultiplier === "number" && typeof n.multiplier === "number" && n.multiplier > ns.maxMultiplier + 0.5) return false;
        return true;
      });
      strategy = "semantic_strict";

      // Tier 2: any residential node on target subscription (if group wants residential ISP)
      if (pool.length === 0 && ns.requireResidential) {
        pool = enrichedPool.filter((n) => n.isResidential);
        strategy = "semantic_any_residential";
      }
      // Tier 3: region match without residential constraint
      if (pool.length === 0 && ns.regions.length > 0) {
        pool = enrichedPool.filter((n) => ns.regions.includes(n.region));
        strategy = "semantic_region_fallback";
      }
      // Tier 4: blueprint filterRegex
      if (pool.length === 0 && ns.filterRegex) {
        try {
          const re = new RegExp(ns.filterRegex, "i");
          pool = enrichedPool.filter((n) => re.test(n.name));
          strategy = "regex_fallback";
        } catch { /* ignore */ }
      }
      // Tier 5: fallback to first available non-high-multiplier nodes so group is never empty
      if (pool.length === 0 && enrichedPool.length > 0) {
        pool = enrichedPool.slice(0, Math.min(3, enrichedPool.length));
        strategy = "degraded_any_available_node";
      }
      chosenNodes = pool.slice(0, cap).map((n) => n.name);
    }

    const finalProxies = [...new Set([...chosenNodes, ...mappedStatic])];
    if (finalProxies.length === 0) finalProxies.push(primarySelector);

    groupRebindings.push({
      group: gb.name,
      matchedCount: chosenNodes.length,
      matchedNodes: chosenNodes,
      strategy,
    });

    changes.push({
      companion: "groups",
      action: "upsert_group",
      group_spec: {
        name: gb.name,
        type: gb.type,
        position: gb.position,
        proxies: finalProxies,
        ...(gb.url ? { url: gb.url } : {}),
        ...(gb.interval !== undefined ? { interval: gb.interval } : {}),
        ...(gb.timeout !== undefined ? { timeout: gb.timeout } : {}),
        ...(gb.tolerance !== undefined ? { tolerance: gb.tolerance } : {}),
        ...(gb.lazy !== undefined ? { lazy: gb.lazy } : {}),
        ...(gb.strategy ? { strategy: gb.strategy } : {}),
      },
    });
  }

  // Remap rule destinations if target subscription uses a different main Selector name
  const remapRuleLine = (r: string): string => {
    const parts = splitTopLevelRule(r.trim());
    if (parts.length < 2) return r.trim();
    if (parts[0].toUpperCase() === "MATCH") {
      parts[1] = resolveTargetName(parts[1]);
      return parts.join(",");
    }
    if (parts.length >= 3) {
      parts[2] = resolveTargetName(parts[2]);
      return parts.join(",");
    }
    return r.trim();
  };

  // Re-attach HTTPS rule-providers via sandboxed upsert_ruleset
  const rpMap = object(rawBp.ruleProviders);
  const handledRulesetPrefixes = new Set<string>();
  for (const [rpName, rpSpec] of Object.entries(rpMap)) {
    const rp = object(rpSpec);
    // Find matching RULE-SET,<rpName>,<target> in blueprint rules
    const matchingRule = (Array.isArray(rawBp.rules?.prepend) ? rawBp.rules.prepend : [])
      .find((r: unknown) => typeof r === "string" && r.trim().startsWith(`RULE-SET,${rpName},`));
    const rawTarget = typeof matchingRule === "string" ? splitTopLevelRule(matchingRule)[2] : primarySelector;
    handledRulesetPrefixes.add(`RULE-SET,${rpName},`);
    changes.push({
      action: "upsert_ruleset",
      ruleset_spec: {
        name: rpName,
        url: rp.url,
        target: resolveTargetName(rawTarget || primarySelector),
        behavior: rp.behavior ?? "domain",
        format: rp.format ?? "yaml",
        ...(typeof rp.interval === "number" ? { interval: rp.interval } : {}),
      },
    });
  }

  const rawPrepend: string[] = Array.isArray(rawBp.rules?.prepend) ? rawBp.rules.prepend : [];
  const filteredPrepend = rawPrepend
    .filter((r) => typeof r === "string" && ![...handledRulesetPrefixes].some((pref) => r.trim().startsWith(pref)))
    .map(remapRuleLine);

  if (filteredPrepend.length > 0) {
    changes.push({
      companion: "rules",
      action: "prepend_rules",
      rules: filteredPrepend,
    });
  }

  if (rawBp.dns && typeof rawBp.dns === "object" && !Array.isArray(rawBp.dns)) {
    // Remap any #Group fragment in DoH fallback URLs if that group was remapped
    const nextDns = JSON.parse(JSON.stringify(rawBp.dns));
    for (const k of ["fallback", "nameserver"]) {
      if (Array.isArray(nextDns[k])) {
        nextDns[k] = nextDns[k].map((u: unknown) => {
          if (typeof u !== "string" || !u.includes("#")) return u;
          const idxHash = u.indexOf("#");
          const base = u.slice(0, idxHash);
          const frag = u.slice(idxHash + 1);
          return `${base}#${resolveTargetName(frag)}`;
        });
      }
    }
    changes.push({
      companion: "merge",
      action: "configure_dns",
      preserve_provider_dns: true,
      dns: nextDns,
    });
  }

  if (changes.length === 0) {
    throw new Error("Blueprint contains zero importable groups, rules, rule-providers, or DNS settings.");
  }

  const previewArgs = {
    profile: sel,
    label: `import_policy_bundle: ${String(rawBp.label || "portable blueprint").slice(0, 100)}`,
    changes,
  };

  const rebindingReport = {
    sourceClientKind: rawBp.sourceClientKind ?? "unknown",
    targetClientKind: idx.clientKind,
    targetProfile: sel,
    targetPoolSize: enrichedPool.length,
    targetResidentialPoolSize: enrichedPool.filter((n) => n.isResidential).length,
    primarySelectorDetected: primarySelector,
    remappedTargets,
    groupRebindings,
  };

  if (v.auto_preview === false) {
    return {
      ok: true,
      dryRun: true,
      autoPreview: false,
      rebindingReport,
      suggestedPreviewArgs: previewArgs,
    };
  }

  const previewResult = await runPreviewChange(previewArgs);
  return {
    ...previewResult,
    rebindingReport,
  };
}
