import { object, splitTopLevelRule } from "./schema.js";
import type { Vault } from "./safety.js";

function tokenizeNodeName(name: string): string[] {
  const lower = name.toLowerCase();
  const tokens = lower.match(/[a-z]{2,}|\d+|[\u4e00-\u9fa5]{1,4}|[\u{1F1E6}-\u{1F1FF}]{2}/gu) ?? [];
  return [...new Set(tokens)];
}

function similarityScore(missing: string, candidate: string): number {
  if (missing === candidate) return 1;
  const a = tokenizeNodeName(missing);
  const b = tokenizeNodeName(candidate);
  if (!a.length || !b.length) return 0;
  const bSet = new Set(b);
  let shared = 0;
  for (const t of a) if (bSet.has(t)) shared++;
  const union = new Set([...a, ...b]).size;
  return union > 0 ? shared / union : 0;
}

function suggestReplacements(missing: string, pool: string[], limit = 3): string[] {
  return pool
    .map((c) => ({ c, score: similarityScore(missing, c) }))
    .filter((x) => x.score >= 0.2)
    .sort((a, b) => b.score - a.score || a.c.localeCompare(b.c))
    .slice(0, limit)
    .map((x) => x.c);
}

function extractDnsFragmentTargets(dnsObj: Record<string, any>): Array<{ location: string; server: string; target: string }> {
  const refs: Array<{ location: string; server: string; target: string }> = [];
  const inspectVal = (loc: string, val: unknown) => {
    if (typeof val === "string") {
      const hashIdx = val.indexOf("#");
      if (hashIdx >= 0) {
        const frag = val.slice(hashIdx + 1).split("&")[0].trim();
        if (frag && frag.toUpperCase() !== "RULES") refs.push({ location: loc, server: val, target: frag });
      }
    } else if (Array.isArray(val)) {
      val.forEach((item, i) => inspectVal(`${loc}[${i}]`, item));
    }
  };
  for (const key of ["nameserver", "fallback", "proxy-server-nameserver", "direct-nameserver"]) {
    if (dnsObj[key] !== undefined) inspectVal(`dns.${key}`, dnsObj[key]);
  }
  for (const pKey of ["nameserver-policy", "proxy-server-nameserver-policy"]) {
    const pol = object(dnsObj[pKey]);
    for (const [pat, servers] of Object.entries(pol)) {
      inspectVal(`dns.${pKey}[${pat}]`, servers);
    }
  }
  return refs;
}

interface ParsedRuleRef {
  raw: string;
  index: number;
  type: string;
  payload: string;
  target: string;
}

function parseCompanionRules(list: unknown): ParsedRuleRef[] {
  if (!Array.isArray(list)) return [];
  const out: ParsedRuleRef[] = [];
  list.forEach((r, index) => {
    if (typeof r !== "string") return;
    const parts = splitTopLevelRule(r.trim());
    if (parts.length < 2) return;
    const type = parts[0].toUpperCase();
    const isMatch = type === "MATCH";
    const target = isMatch ? parts[1] : (parts.length >= 3 ? parts[2] : parts[parts.length - 1]);
    const payload = isMatch ? "" : (parts[1] ?? "");
    out.push({ raw: r.trim(), index, type, payload, target });
  });
  return out;
}

function isRuleShadowedBy(earlier: ParsedRuleRef, later: ParsedRuleRef): boolean {
  const ePayload = earlier.payload.toLowerCase().replace(/\.$/, "");
  const lPayload = later.payload.toLowerCase().replace(/\.$/, "");
  if (earlier.type === later.type && ePayload === lPayload) return true;
  if (earlier.type === "DOMAIN-SUFFIX") {
    if (later.type === "DOMAIN" && (lPayload === ePayload || lPayload.endsWith(`.${ePayload}`))) return true;
    if (later.type === "DOMAIN-SUFFIX" && (lPayload === ePayload || lPayload.endsWith(`.${ePayload}`))) return true;
  }
  if (earlier.type === "DOMAIN-KEYWORD") {
    if (["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"].includes(later.type) && ePayload.length > 0 && lPayload.includes(ePayload)) return true;
  }
  return false;
}

export async function handleAuditCompanions(
  out: Vault,
  requestedProfile?: string,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
) {
  const idx = await out.profileIndex();
  const selectedId = requestedProfile || idx.current;
  if (!selectedId) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === selectedId);
  if (!hostItem || !["local", "remote"].includes(hostItem.type)) {
    throw new Error("audit_companions requires a local or remote host profile.");
  }
  const host = await out.readProject(hostItem.uid);
  const hostData = host.data;

  const loadLayer = async (kind: "rules" | "proxies" | "groups" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    try { return await out.relatedProfile(cid); } catch { return undefined; }
  };

  const [rulesComp, proxiesComp, groupsComp, mergeComp] = await Promise.all([
    loadLayer("rules"),
    loadLayer("proxies"),
    loadLayer("groups"),
    loadLayer("merge"),
  ]);

  const inlineProxies: string[] = [
    ...(Array.isArray(hostData.proxies) ? hostData.proxies.map((p: any) => p?.name) : []),
    ...(Array.isArray(proxiesComp?.data?.prepend) ? proxiesComp!.data.prepend.map((p: any) => p?.name) : []),
    ...(Array.isArray(proxiesComp?.data?.append) ? proxiesComp!.data.append.map((p: any) => p?.name) : []),
  ].filter((n): n is string => typeof n === "string" && n.length > 0);

  const declaredProviders = new Set<string>(Object.keys(object(hostData["proxy-providers"])));
  const providerCatalog = cachedProviderCatalogLoader
    ? await cachedProviderCatalogLoader(out.paths.root, hostData["proxy-providers"])
    : new Map<string, string[]>();

  const compGroups: any[] = [
    ...(Array.isArray(groupsComp?.data?.prepend) ? groupsComp!.data.prepend : []),
    ...(Array.isArray(groupsComp?.data?.append) ? groupsComp!.data.append : []),
  ].filter((g) => g && typeof g === "object" && typeof g.name === "string");

  const hostGroupNames: string[] = (Array.isArray(hostData["proxy-groups"]) ? hostData["proxy-groups"] : [])
    .map((g: any) => g?.name)
    .filter((n: unknown): n is string => typeof n === "string" && n.length > 0);
  const compGroupNames = compGroups.map((g) => g.name);

  const allValidOutbounds = new Set<string>([
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    ...inlineProxies,
    ...hostGroupNames,
    ...compGroupNames,
    ...declaredProviders,
  ]);
  const candidateSearchPool = [...new Set([...inlineProxies, ...hostGroupNames])];

  // 1. Audit groups & proxies companions (including dialer-proxy multi-hop references)
  const danglingGroupMembers: Array<{ group: string; missingMember: string; suggestions: string[] }> = [];
  const danglingGroupProviders: Array<{ group: string; missingProvider: string }> = [];
  const danglingDialerProxies: Array<{ ownerKind: "proxy" | "group"; ownerName: string; missingDialerProxy: string; suggestions: string[] }> = [];
  const healChanges: Record<string, any>[] = [];

  const compProxies: any[] = [
    ...(Array.isArray(proxiesComp?.data?.prepend) ? proxiesComp!.data.prepend : []),
    ...(Array.isArray(proxiesComp?.data?.append) ? proxiesComp!.data.append : []),
  ].filter((p) => p && typeof p === "object" && typeof p.name === "string");
  for (const cp of compProxies) {
    if (typeof cp["dialer-proxy"] === "string" && cp["dialer-proxy"].trim()) {
      const dp = cp["dialer-proxy"].trim();
      if (!allValidOutbounds.has(dp) || ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(dp)) {
        danglingDialerProxies.push({
          ownerKind: "proxy",
          ownerName: cp.name,
          missingDialerProxy: dp,
          suggestions: suggestReplacements(dp, [...compGroupNames, ...hostGroupNames, ...candidateSearchPool]),
        });
      }
    }
  }

  for (const g of compGroups) {
    if (typeof g["dialer-proxy"] === "string" && g["dialer-proxy"].trim()) {
      const dp = g["dialer-proxy"].trim();
      if (!allValidOutbounds.has(dp) || ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(dp)) {
        danglingDialerProxies.push({
          ownerKind: "group",
          ownerName: g.name,
          missingDialerProxy: dp,
          suggestions: suggestReplacements(dp, [...compGroupNames, ...hostGroupNames, ...candidateSearchPool]),
        });
      }
    }
    const members: string[] = Array.isArray(g.proxies) ? g.proxies.filter((x: unknown): x is string => typeof x === "string") : [];
    const missingInGroup: Array<{ oldName: string; replacement?: string }> = [];
    for (const m of members) {
      if (!allValidOutbounds.has(m)) {
        const suggestions = suggestReplacements(m, candidateSearchPool);
        danglingGroupMembers.push({ group: g.name, missingMember: m, suggestions });
        missingInGroup.push({ oldName: m, replacement: suggestions[0] });
      }
    }
    const uses: string[] = Array.isArray(g.use) ? g.use.filter((x: unknown): x is string => typeof x === "string") : [];
    for (const u of uses) {
      if (!declaredProviders.has(u)) {
        danglingGroupProviders.push({ group: g.name, missingProvider: u });
      }
    }

    if (missingInGroup.length > 0) {
      const healedProxies: string[] = [];
      const seen = new Set<string>();
      for (const m of members) {
        if (allValidOutbounds.has(m)) {
          if (!seen.has(m)) { seen.add(m); healedProxies.push(m); }
        } else {
          const hit = missingInGroup.find((x) => x.oldName === m);
          if (hit?.replacement && !seen.has(hit.replacement)) {
            seen.add(hit.replacement);
            healedProxies.push(hit.replacement);
          }
        }
      }
      if (healedProxies.length > 0) {
        healChanges.push({
          companion: "groups",
          action: "upsert_group",
          group_spec: {
            name: g.name,
            type: g.type || "fallback",
            proxies: healedProxies,
            ...(typeof g.url === "string" ? { url: g.url } : {}),
            ...(typeof g.interval === "number" ? { interval: g.interval } : {}),
            ...(typeof g.timeout === "number" ? { timeout: g.timeout } : {}),
            ...(typeof g.lazy === "boolean" ? { lazy: g.lazy } : {}),
          },
        });
      }
    }
  }

  // 2. Audit rules companion (dangling targets + shadowed dead rules)
  const prependParsed = parseCompanionRules(rulesComp?.data?.prepend);
  const appendParsed = parseCompanionRules(rulesComp?.data?.append);
  const allCompRules = [
    ...prependParsed.map((r) => ({ ...r, section: "prepend" as const })),
    ...appendParsed.map((r) => ({ ...r, section: "append" as const })),
  ];

  const danglingRules: Array<{ section: string; index: number; rule: string; missingTarget: string; suggestions: string[] }> = [];
  for (const r of allCompRules) {
    if (!allValidOutbounds.has(r.target)) {
      danglingRules.push({
        section: r.section,
        index: r.index,
        rule: r.raw,
        missingTarget: r.target,
        suggestions: suggestReplacements(r.target, [...compGroupNames, ...hostGroupNames, ...inlineProxies]),
      });
    }
  }

  const shadowedRules: Array<{ index: number; rule: string; shadowedByIndex: number; shadowedByRule: string; sameTarget: boolean }> = [];
  for (let i = 1; i < prependParsed.length; i++) {
    for (let j = 0; j < i; j++) {
      if (isRuleShadowedBy(prependParsed[j], prependParsed[i])) {
        shadowedRules.push({
          index: i,
          rule: prependParsed[i].raw,
          shadowedByIndex: j,
          shadowedByRule: prependParsed[j].raw,
          sameTarget: prependParsed[j].target === prependParsed[i].target,
        });
        break;
      }
    }
  }
  const conflictingShadowedRules = shadowedRules.filter((s) => !s.sameTarget);
  if (shadowedRules.length > 0 && danglingRules.length === 0) {
    healChanges.push({
      companion: "rules",
      action: "remove_rules",
      rules: [...new Set(shadowedRules.map((s) => s.rule))],
    });
  }

  // 3. Audit merge companion (DNS #ProxyOrGroup fragments + missing provider DNS policy warning)
  const mergeDns = object(mergeComp?.data?.dns);
  const hostDns = object(hostData.dns);
  const danglingDnsRefs: Array<{ location: string; target: string; suggestions: string[] }> = [];
  for (const ref of extractDnsFragmentTargets(mergeDns)) {
    if (!allValidOutbounds.has(ref.target)) {
      danglingDnsRefs.push({
        location: ref.location,
        target: ref.target,
        suggestions: suggestReplacements(ref.target, [...compGroupNames, ...hostGroupNames, ...inlineProxies]),
      });
    }
  }

  const droppedProviderPolicies: string[] = [];
  if (Object.keys(mergeDns).length > 0 && hostDns["nameserver-policy"] && typeof hostDns["nameserver-policy"] === "object") {
    const mergePolicy = object(mergeDns["nameserver-policy"]);
    if (mergeDns["nameserver-policy"] !== undefined) {
      for (const k of Object.keys(hostDns["nameserver-policy"])) {
        if (!(k in mergePolicy)) droppedProviderPolicies.push(k);
      }
    }
  }

  const healthy = danglingGroupMembers.length === 0
    && danglingGroupProviders.length === 0
    && danglingDialerProxies.length === 0
    && danglingRules.length === 0
    && conflictingShadowedRules.length === 0
    && danglingDnsRefs.length === 0
    && droppedProviderPolicies.length === 0;

  return {
    profile: hostItem.uid,
    healthy,
    inventory: {
      inlineProxies: inlineProxies.length,
      proxyProviders: declaredProviders.size,
      cachedProviderProxies: [...providerCatalog.values()].reduce((acc, arr) => acc + arr.length, 0),
      hostGroups: hostGroupNames.length,
      companionGroups: compGroups.length,
      companionRules: allCompRules.length,
    },
    issues: {
      danglingGroupMembers,
      danglingGroupProviders,
      danglingDialerProxies,
      danglingRules,
      shadowedRules,
      danglingDnsRefs,
      droppedProviderPolicies,
    },
    suggestedPreviewArgs: healChanges.length > 0
      ? {
          profile: hostItem.uid,
          label: "Self-heal companion references after subscription update",
          changes: healChanges,
        }
      : null,
  };
}
