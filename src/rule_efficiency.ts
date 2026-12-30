import { resolveControllerClient } from "./diagnostics.js";
import {
  geoSiteMatchesDomain,
  ipBytesMatchCidr,
  ipToBytes,
  loadGeoSite,
  parseGeoSiteSelector,
  type GeoSiteIndex,
} from "./geodata.js";
import type { Vault } from "./safety.js";
import { splitTopLevelRule } from "./schema.js";

interface NormalizedRuleRow {
  index: number;
  rawType: string;
  canonicalType: string;
  payload: string;
  normalizedPayload: string;
  proxy: string;
  noResolve: boolean;
  hitCount: number;
  hitAt: string | null;
  layer: "companion_prepend" | "companion_append" | "base_profile";
  companionRawLine: string | null;
}

function canonicalizeType(rawType: string): string {
  const t = rawType.trim().toUpperCase().replace(/[\s-]+/g, "");
  if (t === "IPCIDR6") return "IPCIDR";
  if (["AND", "OR", "NOT", "LOGIC"].includes(t)) return "LOGIC";
  return t;
}

function normalizeStaticLineKey(line: string): string | null {
  const parts = splitTopLevelRule(line);
  if (parts.length < 2) return null;
  const cType = canonicalizeType(parts[0]);
  if (cType === "MATCH") return `MATCH::${parts[1].trim()}`;
  if (cType === "LOGIC") {
    const target = parts[parts.length - 1].trim();
    const payload = parts.slice(1, -1).join(",").replace(/\s+/g, "").toLowerCase();
    return `LOGIC:${payload}:${target}`;
  }
  if (parts.length >= 3) {
    return `${cType}:${parts[1].trim().toLowerCase()}:${parts[2].trim()}`;
  }
  return null;
}

function parseCidrParts(cidr: string): { bytes: Uint8Array; prefix: number } | null {
  const [ipPart, prefPart] = cidr.trim().split("/");
  if (!ipPart || prefPart === undefined) return null;
  const bytes = ipToBytes(ipPart);
  const prefix = Number(prefPart);
  if (!bytes || !Number.isInteger(prefix) || prefix < 0 || prefix > bytes.length * 8) return null;
  return { bytes, prefix };
}

function geoSiteSubsumesDomainRule(
  geo: GeoSiteIndex,
  selector: string,
  ruleKind: "DOMAIN" | "DOMAINSUFFIX",
  domainPayload: string,
): boolean {
  const d = domainPayload.trim().toLowerCase().replace(/\.$/, "");
  if (!d) return false;
  if (ruleKind === "DOMAIN") {
    return geoSiteMatchesDomain(geo, selector, d);
  }
  // For DOMAIN-SUFFIX,d to be 100% subsumed by GEOSITE,selector, the category must contain a rootDomain or plain rule covering d and all *.d subdomains!
  const { category, attr, negateAttr } = parseGeoSiteSelector(selector);
  const cat = geo.categories.get(category);
  if (!cat) return false;
  for (const entry of cat.entries) {
    if (attr) {
      const hasAttr = Boolean(entry.attrs?.includes(attr));
      if (negateAttr ? hasAttr : !hasAttr) continue;
    }
    const v = entry.value.toLowerCase().replace(/\.$/, "");
    if (entry.type === "rootDomain" && (d === v || d.endsWith(`.${v}`))) return true;
    if (entry.type === "plain" && d.includes(v)) return true;
  }
  return false;
}

export async function handleAuditRuleEfficiency(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffectiveData: (profileUid: string) => Promise<Record<string, any>>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel);

  const deepThreshold = Math.max(50, Math.min(5000, Math.trunc(v.deep_index_threshold ?? 300)));
  const minHotHits = Math.max(1, Math.min(100000, Math.trunc(v.min_hot_hits ?? 15)));
  const maxItems = Math.max(5, Math.min(150, Math.trunc(v.max_items ?? 30)));

  const [synthData, geo] = await Promise.all([
    synthesizeEffectiveData(sel),
    loadGeoSite(out.paths.root),
  ]);

  // Build lookup maps of rules originating in the user's editable `rules` companion (`prepend` / `append`)
  const prependLinesByKey = new Map<string, string[]>();
  const appendLinesByKey = new Map<string, string[]>();
  const hasRulesCompanion = typeof hostItem?.option?.rules === "string";
  if (hasRulesCompanion) {
    const comp = await out.relatedProfile(hostItem.option.rules).catch(() => null);
    for (const line of (Array.isArray(comp?.data?.prepend) ? comp!.data.prepend : [])) {
      if (typeof line !== "string") continue;
      const k = normalizeStaticLineKey(line);
      if (k) prependLinesByKey.set(k, [...(prependLinesByKey.get(k) ?? []), line]);
    }
    for (const line of (Array.isArray(comp?.data?.append) ? comp!.data.append : [])) {
      if (typeof line !== "string") continue;
      const k = normalizeStaticLineKey(line);
      if (k) appendLinesByKey.set(k, [...(appendLinesByKey.get(k) ?? []), line]);
    }
  }

  // Prefer live controller /rules (which carries real hitCount / hitAt telemetry); fall back to synthesized static rules
  const ctrlCtx = await resolveControllerClient(out, v, signal).catch(() => null);
  let transport = "offline-static";
  let liveTelemetryAvailable = false;
  let rawRulesSource: any[] = [];

  if (ctrlCtx) {
    const liveResp = await ctrlCtx.client.get("/rules").catch(() => null);
    if (Array.isArray(liveResp?.rules) && liveResp.rules.length > 0) {
      transport = ctrlCtx.transport;
      liveTelemetryAvailable = true;
      rawRulesSource = liveResp.rules;
    }
  }

  const prependBudget = new Map<string, string[]>(
    [...prependLinesByKey.entries()].map(([k, arr]) => [k, [...arr]]),
  );
  const appendBudget = new Map<string, string[]>(
    [...appendLinesByKey.entries()].map(([k, arr]) => [k, [...arr]]),
  );

  const rows: NormalizedRuleRow[] = [];
  if (liveTelemetryAvailable) {
    for (let i = 0; i < rawRulesSource.length; i++) {
      const r = rawRulesSource[i];
      if (r?.extra?.disabled) continue;
      const rawType = String(r?.type ?? "");
      const canonicalType = canonicalizeType(rawType);
      const payload = String(r?.payload ?? "").trim();
      const normalizedPayload = canonicalType === "LOGIC"
        ? payload.replace(/\s+/g, "").toLowerCase()
        : payload.toLowerCase().replace(/\.$/, "");
      const proxy = String(r?.proxy ?? "DIRECT").trim();
      const key = canonicalType === "MATCH"
        ? `MATCH::${proxy}`
        : `${canonicalType}:${normalizedPayload}:${proxy}`;

      let layer: NormalizedRuleRow["layer"] = "base_profile";
      let companionRawLine: string | null = null;
      const prepQueue = prependBudget.get(key);
      const appQueue = appendBudget.get(key);
      if (prepQueue && prepQueue.length > 0) {
        layer = "companion_prepend";
        companionRawLine = prepQueue.shift()!;
      } else if (appQueue && appQueue.length > 0) {
        layer = "companion_append";
        companionRawLine = appQueue.shift()!;
      }

      rows.push({
        index: typeof r?.index === "number" ? r.index : i,
        rawType,
        canonicalType,
        payload,
        normalizedPayload,
        proxy,
        noResolve: Boolean(r?.extra?.noResolve),
        hitCount: typeof r?.extra?.hitCount === "number" ? r.extra.hitCount : 0,
        hitAt: typeof r?.extra?.hitAt === "string" && !r.extra.hitAt.startsWith("1970-") ? r.extra.hitAt : null,
        layer,
        companionRawLine,
      });
    }
  } else {
    const staticList = Array.isArray(synthData.rules) ? synthData.rules : [];
    for (let i = 0; i < staticList.length; i++) {
      const line = staticList[i];
      if (typeof line !== "string" || !line.trim()) continue;
      const parts = splitTopLevelRule(line);
      if (parts.length < 2) continue;
      const rawType = parts[0].trim();
      const canonicalType = canonicalizeType(rawType);
      let payload = "";
      let proxy = "DIRECT";
      let noResolve = false;
      if (canonicalType === "MATCH") {
        proxy = parts[1].trim();
      } else if (canonicalType === "LOGIC") {
        proxy = parts[parts.length - 1].trim();
        payload = parts.slice(1, -1).join(",");
      } else if (parts.length >= 3) {
        payload = parts[1].trim();
        proxy = parts[2].trim();
        noResolve = parts.slice(3).some((o) => o.trim().toLowerCase() === "no-resolve");
      } else {
        continue;
      }
      const normalizedPayload = canonicalType === "LOGIC"
        ? payload.replace(/\s+/g, "").toLowerCase()
        : payload.toLowerCase().replace(/\.$/, "");
      const key = canonicalType === "MATCH"
        ? `MATCH::${proxy}`
        : `${canonicalType}:${normalizedPayload}:${proxy}`;

      let layer: NormalizedRuleRow["layer"] = "base_profile";
      let companionRawLine: string | null = null;
      const prepQueue = prependBudget.get(key);
      const appQueue = appendBudget.get(key);
      if (prepQueue && prepQueue.length > 0) {
        layer = "companion_prepend";
        companionRawLine = prepQueue.shift()!;
      } else if (appQueue && appQueue.length > 0) {
        layer = "companion_append";
        companionRawLine = appQueue.shift()!;
      }

      rows.push({
        index: i,
        rawType,
        canonicalType,
        payload,
        normalizedPayload,
        proxy,
        noResolve,
        hitCount: 0,
        hitAt: null,
        layer,
        companionRawLine,
      });
    }
  }

  // ==================== SINGLE-PASS TOPOLOGICAL & HIT EFFICIENCY SCAN ====================
  const SINGLE_DIM_TYPES = new Set([
    "DOMAIN",
    "DOMAINSUFFIX",
    "DOMAINKEYWORD",
    "GEOSITE",
    "GEOIP",
    "IPCIDR",
    "IPASN",
    "PROCESSNAME",
    "RULESET",
    "LOGIC",
  ]);

  const seenExact = new Map<string, NormalizedRuleRow>();
  const seenSuffixes = new Map<string, NormalizedRuleRow>();
  const seenKeywords: NormalizedRuleRow[] = [];
  const seenGeosites: NormalizedRuleRow[] = [];
  const seenCidrs: Array<{ row: NormalizedRuleRow; bytes: Uint8Array; prefix: number }> = [];
  let firstMatchRow: NormalizedRuleRow | null = null;

  const exactDuplicates: Array<{
    index: number;
    type: string;
    payload: string;
    proxy: string;
    layer: string;
    firstSeenIndex: number;
    firstSeenProxy: string;
    sameTarget: boolean;
    companionRawLine: string | null;
  }> = [];

  const shadowedDeadRules: Array<{
    index: number;
    type: string;
    payload: string;
    proxy: string;
    layer: string;
    shadowedByIndex: number;
    shadowedByRule: string;
    shadowedByProxy: string;
    sameTarget: boolean;
    reason: string;
    companionRawLine: string | null;
  }> = [];

  let totalHits = 0;
  let weightedIndexHitSum = 0;
  let explicitRulesWithHits = 0;

  for (const row of rows) {
    totalHits += row.hitCount;
    weightedIndexHitSum += row.index * row.hitCount;
    if (row.hitCount > 0 && row.canonicalType !== "MATCH") {
      explicitRulesWithHits++;
    }

    // 1. Anything after first MATCH is 100% unreachable
    if (firstMatchRow) {
      shadowedDeadRules.push({
        index: row.index,
        type: row.rawType,
        payload: row.payload,
        proxy: row.proxy,
        layer: row.layer,
        shadowedByIndex: firstMatchRow.index,
        shadowedByRule: `MATCH,${firstMatchRow.proxy}`,
        shadowedByProxy: firstMatchRow.proxy,
        sameTarget: row.proxy === firstMatchRow.proxy,
        reason: "post_match_unreachable",
        companionRawLine: row.companionRawLine,
      });
      continue;
    }

    if (row.canonicalType === "MATCH") {
      firstMatchRow = row;
      continue;
    }

    // 2. Exact duplicate check
    if (SINGLE_DIM_TYPES.has(row.canonicalType)) {
      const exactKey = `${row.canonicalType}:${row.normalizedPayload}`;
      const earlier = seenExact.get(exactKey);
      if (earlier) {
        exactDuplicates.push({
          index: row.index,
          type: row.rawType,
          payload: row.payload,
          proxy: row.proxy,
          layer: row.layer,
          firstSeenIndex: earlier.index,
          firstSeenProxy: earlier.proxy,
          sameTarget: earlier.proxy === row.proxy,
          companionRawLine: row.companionRawLine,
        });
        continue;
      }
      seenExact.set(exactKey, row);
    }

    // 3. Hierarchical domain / keyword / GeoSite subsumption check
    if (row.canonicalType === "DOMAIN" || row.canonicalType === "DOMAINSUFFIX") {
      let shadowedBy: { earlier: NormalizedRuleRow; reason: string; ruleLabel: string } | null = null;

      // Check ancestor DOMAIN-SUFFIX
      const labels = row.normalizedPayload.split(".");
      const startOffset = row.canonicalType === "DOMAIN" ? 0 : 1;
      for (let li = startOffset; li < labels.length; li++) {
        const anc = labels.slice(li).join(".");
        const hitSuf = seenSuffixes.get(anc);
        if (hitSuf) {
          shadowedBy = {
            earlier: hitSuf,
            reason: "broader_domain_suffix",
            ruleLabel: `DOMAIN-SUFFIX,${hitSuf.payload}`,
          };
          break;
        }
      }

      // Check earlier DOMAIN-KEYWORD
      if (!shadowedBy) {
        for (const kwRow of seenKeywords) {
          if (kwRow.normalizedPayload && row.normalizedPayload.includes(kwRow.normalizedPayload)) {
            shadowedBy = {
              earlier: kwRow,
              reason: "broader_domain_keyword",
              ruleLabel: `DOMAIN-KEYWORD,${kwRow.payload}`,
            };
            break;
          }
        }
      }

      // Check earlier GEOSITE via local geosite.dat
      if (!shadowedBy && geo) {
        for (const gsRow of seenGeosites) {
          if (geoSiteSubsumesDomainRule(geo, gsRow.normalizedPayload, row.canonicalType, row.normalizedPayload)) {
            shadowedBy = {
              earlier: gsRow,
              reason: "subsumed_by_earlier_geosite",
              ruleLabel: `GEOSITE,${gsRow.payload}`,
            };
            break;
          }
        }
      }

      if (shadowedBy) {
        shadowedDeadRules.push({
          index: row.index,
          type: row.rawType,
          payload: row.payload,
          proxy: row.proxy,
          layer: row.layer,
          shadowedByIndex: shadowedBy.earlier.index,
          shadowedByRule: shadowedBy.ruleLabel,
          shadowedByProxy: shadowedBy.earlier.proxy,
          sameTarget: shadowedBy.earlier.proxy === row.proxy,
          reason: shadowedBy.reason,
          companionRawLine: row.companionRawLine,
        });
        continue;
      }

      if (row.canonicalType === "DOMAINSUFFIX") {
        seenSuffixes.set(row.normalizedPayload, row);
      }
    } else if (row.canonicalType === "DOMAINKEYWORD") {
      seenKeywords.push(row);
    } else if (row.canonicalType === "GEOSITE") {
      seenGeosites.push(row);
    } else if (row.canonicalType === "IPCIDR") {
      const parsed = parseCidrParts(row.normalizedPayload);
      if (parsed) {
        const broader = seenCidrs.find(
          (c) => c.bytes.length === parsed.bytes.length
            && c.prefix <= parsed.prefix
            && ipBytesMatchCidr(parsed.bytes, c.bytes, c.prefix),
        );
        if (broader) {
          shadowedDeadRules.push({
            index: row.index,
            type: row.rawType,
            payload: row.payload,
            proxy: row.proxy,
            layer: row.layer,
            shadowedByIndex: broader.row.index,
            shadowedByRule: `${broader.row.rawType},${broader.row.payload}`,
            shadowedByProxy: broader.row.proxy,
            sameTarget: broader.row.proxy === row.proxy,
            reason: "subsumed_by_broader_cidr",
            companionRawLine: row.companionRawLine,
          });
          continue;
        }
        seenCidrs.push({ row, bytes: parsed.bytes, prefix: parsed.prefix });
      }
    }
  }

  // ==================== HOT-PATH LINEAR SCAN DEPTH ANALYSIS ====================
  const weightedAvgMatchIndex = totalHits > 0
    ? Math.round((weightedIndexHitSum / totalHits) * 10) / 10
    : null;

  const deepHotRules = liveTelemetryAvailable
    ? rows
        .filter((r) => r.canonicalType !== "MATCH" && r.index >= deepThreshold && r.hitCount >= minHotHits)
        .sort((a, b) => (b.hitCount * b.index) - (a.hitCount * a.index))
        .slice(0, maxItems)
        .map((r) => ({
          index: r.index,
          type: r.rawType,
          payload: r.payload,
          proxy: r.proxy,
          hitCount: r.hitCount,
          hitSharePercent: totalHits > 0 ? Math.round((r.hitCount / totalHits) * 1000) / 10 : 0,
          scanCostScore: r.index * r.hitCount,
        }))
    : [];

  const topHitRules = liveTelemetryAvailable
    ? [...rows]
        .filter((r) => r.hitCount > 0)
        .sort((a, b) => b.hitCount - a.hitCount)
        .slice(0, 12)
        .map((r) => ({
          index: r.index,
          type: r.rawType,
          payload: r.payload,
          proxy: r.proxy,
          layer: r.layer,
          hitCount: r.hitCount,
          hitSharePercent: totalHits > 0 ? Math.round((r.hitCount / totalHits) * 1000) / 10 : 0,
        }))
    : [];

  // ==================== COMPANION-LAYER SAFE COMPACTION & CONFLICT ANALYSIS ====================
  const companionSafeRemovableLines = new Set<string>();
  const companionConflicts: typeof shadowedDeadRules = [];

  for (const dup of exactDuplicates) {
    if (dup.layer !== "base_profile") {
      if (dup.sameTarget && dup.companionRawLine) {
        companionSafeRemovableLines.add(dup.companionRawLine);
      } else if (!dup.sameTarget) {
        companionConflicts.push({
          index: dup.index,
          type: dup.type,
          payload: dup.payload,
          proxy: dup.proxy,
          layer: dup.layer,
          shadowedByIndex: dup.firstSeenIndex,
          shadowedByRule: `${dup.type},${dup.payload}`,
          shadowedByProxy: dup.firstSeenProxy,
          sameTarget: false,
          reason: "exact_duplicate_target_conflict",
          companionRawLine: dup.companionRawLine,
        });
      }
    }
  }

  for (const sh of shadowedDeadRules) {
    if (sh.layer !== "base_profile") {
      if (sh.sameTarget && sh.companionRawLine) {
        companionSafeRemovableLines.add(sh.companionRawLine);
      } else if (!sh.sameTarget) {
        companionConflicts.push(sh);
      }
    }
  }

  // ==================== PRIORITIZED VECTORS ====================
  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];

  if (companionConflicts.length > 0) {
    vectors.push({
      code: "COMPANION_RULE_SHADOWED_CONFLICT",
      severity: "high",
      detail: `${companionConflicts.length} rule(s) in your custom rules companion are completely shadowed by an earlier broader rule with a DIFFERENT target and will never fire: ${companionConflicts.slice(0, 4).map((c) => `[#${c.index} ${c.type},${c.payload},${c.proxy} shadowed by #${c.shadowedByIndex} ${c.shadowedByRule},${c.shadowedByProxy}]`).join("; ")}.`,
      remediation: "Hoist narrower exception rules ABOVE broader DOMAIN-SUFFIX / GEOSITE / IP-CIDR rules in your rules companion.",
    });
  }

  if (companionSafeRemovableLines.size > 0) {
    vectors.push({
      code: "COMPANION_REDUNDANT_RULES_COMPACTABLE",
      severity: "medium",
      detail: `${companionSafeRemovableLines.size} rule(s) in your custom rules companion are 100% redundant (already covered with the exact same target by an earlier rule) and can be compacted cleanly without changing any routing behavior.`,
      remediation: "Run preview_change with suggestedPreviewArgs to compact redundant companion rules.",
    });
  }

  if (deepHotRules.length > 0) {
    vectors.push({
      code: "HOT_RULES_BURIED_DEEP",
      severity: "medium",
      detail: `${deepHotRules.length} high-traffic rule(s) sit at index >= ${deepThreshold} (top: #${deepHotRules[0].index} ${deepHotRules[0].type},${deepHotRules[0].payload} -> ${deepHotRules[0].proxy} with ${deepHotRules[0].hitCount} hits), forcing Mihomo to scan hundreds of rules linearly on hot connections.`,
      remediation: "Optionally prepend frequently hit explicit rules into your rules companion to move them near index 0.",
    });
  }

  const baseDeadCount = exactDuplicates.filter((d) => d.layer === "base_profile").length
    + shadowedDeadRules.filter((s) => s.layer === "base_profile").length;
  if (baseDeadCount > 0) {
    vectors.push({
      code: "UPSTREAM_SUBSCRIPTION_SHADOWED_BLOAT",
      severity: "info",
      detail: `Detected ${baseDeadCount} unreachable/duplicate rule(s) inside the read-only upstream subscription (often caused by custom companion prepend rules intentionally overriding lower subscription defaults, or upstream template bloat).`,
      remediation: "No edit needed on the remote subscription itself (companion overrides are working as intended).",
    });
  }

  const removableArray = [...companionSafeRemovableLines];
  const efficiencyHealthy = !vectors.some((x) => x.severity === "high" || x.severity === "medium");

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    liveTelemetryAvailable,
    geositeEvaluated: Boolean(geo),
    efficiencyHealthy,
    summary: {
      totalRulesEvaluated: rows.length,
      companionRulesCount: rows.filter((r) => r.layer !== "base_profile").length,
      exactDuplicateCount: exactDuplicates.length,
      shadowedDeadRuleCount: shadowedDeadRules.length,
      companionConflictCount: companionConflicts.length,
      companionCompactableCount: removableArray.length,
      upstreamSubscriptionShadowedCount: baseDeadCount,
      totalObservedHits: totalHits,
      explicitRulesWithHits,
      weightedAvgMatchIndex,
      deepHotRuleCount: deepHotRules.length,
    },
    companionConflicts: companionConflicts.slice(0, maxItems),
    companionCompactableRules: removableArray.slice(0, maxItems),
    exactDuplicates: exactDuplicates.slice(0, maxItems),
    shadowedDeadRules: shadowedDeadRules.slice(0, maxItems),
    deepHotRules,
    topHitRules,
    vectors,
    suggestedPreviewArgs: hasRulesCompanion && removableArray.length > 0
      ? {
          profile: sel,
          companion: "rules",
          action: "remove_rules",
          rules: removableArray,
        }
      : null,
  };
}
