import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { resolveControllerClient } from "./diagnostics.js";
import { resolveSafeSubpath } from "./geodata.js";
import { parseMrsBuffer } from "./mmdb_mrs.js";
import { isLoopback, isPrivateLanHost } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, parseConfig, splitTopLevelRule } from "./schema.js";

export interface RulesetProviderAuditRow {
  name: string;
  type: string;
  behavior: string;
  format: string;
  httpsSecure: boolean;
  hasUrlSecretOrCreds: boolean;
  intervalSec: number | null;
  referencedInRules: boolean;
  referenceCount: number;
  cacheRelativePath: string | null;
  cacheExists: boolean;
  cacheBytes: number | null;
  cacheAgeHours: number | null;
  parsedEntryCount: number | null;
  liveRuleCount: number | null;
  parseError: string | null;
  status: "healthy" | "missing_cache" | "empty_or_corrupt" | "insecure_source" | "stale_cache" | "oversized" | "orphaned";
}

function extractReferencedRulesets(rawRules: unknown): Map<string, number> {
  const counts = new Map<string, number>();
  if (!Array.isArray(rawRules)) return counts;
  const regex = /\bRULE-SET\s*,\s*([A-Za-z0-9_.-]+)/gi;
  for (const r of rawRules) {
    if (typeof r !== "string") continue;
    const parts = splitTopLevelRule(r);
    if (parts[0]?.trim().toUpperCase() === "RULE-SET" && parts[1]) {
      const n = parts[1].trim();
      counts.set(n, (counts.get(n) ?? 0) + 1);
      continue;
    }
    let m: RegExpExecArray | null;
    regex.lastIndex = 0;
    while ((m = regex.exec(r)) !== null) {
      const n = m[1].trim();
      counts.set(n, (counts.get(n) ?? 0) + 1);
    }
  }
  return counts;
}

function inspectProviderUrlSafety(rawUrl: unknown): {
  hasUrl: boolean;
  httpsSecure: boolean;
  hasSecretOrPrivateHost: boolean;
  reason: string | null;
} {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { hasUrl: false, httpsSecure: true, hasSecretOrPrivateHost: false, reason: null };
  }
  try {
    const u = new URL(rawUrl.trim());
    const httpsSecure = u.protocol === "https:";
    const hasEmbeddedAuth = Boolean(u.username || u.password)
      || /[?&](?:token|access_token|api_key|apikey|key|auth|secret|password|passwd|sign|sig|jwt)=/i.test(u.search);
    const isLocalOrPrivate = isLoopback(u.hostname) || u.hostname.toLowerCase() === "localhost" || isPrivateLanHost(u.hostname);
    if (!httpsSecure) {
      return { hasUrl: true, httpsSecure: false, hasSecretOrPrivateHost: hasEmbeddedAuth || isLocalOrPrivate, reason: `Non-HTTPS protocol '${u.protocol}' exposes rule-set updates to MITM tampering.` };
    }
    if (isLocalOrPrivate) {
      return { hasUrl: true, httpsSecure: true, hasSecretOrPrivateHost: true, reason: "Rule-provider URL targets loopback or private RFC1918 LAN." };
    }
    if (hasEmbeddedAuth) {
      return { hasUrl: true, httpsSecure: true, hasSecretOrPrivateHost: true, reason: "Rule-provider URL embeds authentication credentials or query tokens." };
    }
    return { hasUrl: true, httpsSecure: true, hasSecretOrPrivateHost: false, reason: null };
  } catch {
    return { hasUrl: true, httpsSecure: false, hasSecretOrPrivateHost: true, reason: "Malformed rule-provider URL." };
  }
}

function parseRulesetEntriesFromBuffer(
  buf: Buffer,
  format: string,
): { count: number; entriesSampleSet: Set<string> | null; error: string | null } {
  const fmt = format.toLowerCase();
  if (fmt === "mrs") {
    try {
      const mrs = parseMrsBuffer(buf);
      return { count: mrs.count, entriesSampleSet: null, error: null };
    } catch (e: any) {
      return { count: 0, entriesSampleSet: null, error: e instanceof Error ? e.message : String(e) };
    }
  }

  const text = buf.toString("utf8");
  const trimmed = text.trim();
  if (!trimmed) {
    return { count: 0, entriesSampleSet: new Set(), error: "Cached rule-set file is empty (0 bytes / whitespace only)." };
  }
  if (/^<!DOCTYPE\s+html|^<html[\s>]/i.test(trimmed)) {
    return { count: 0, entriesSampleSet: new Set(), error: "Cached rule-set contains an HTML error page instead of rules (upstream 404/502/captive-portal)." };
  }

  if (fmt === "text") {
    const lines = trimmed
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#") && !l.startsWith("//"));
    const set = lines.length <= 15000 ? new Set(lines.map((x) => x.toLowerCase())) : null;
    return { count: lines.length, entriesSampleSet: set, error: null };
  }

  // YAML format (`payload: [...]`)
  try {
    const parsed = parseConfig(text).data;
    if (!Array.isArray(parsed.payload)) {
      return { count: 0, entriesSampleSet: null, error: "YAML rule-set is missing a 'payload' list." };
    }
    const items = parsed.payload.filter((x: unknown): x is string => typeof x === "string" && x.trim().length > 0);
    const set = items.length <= 15000 ? new Set(items.map((x) => x.trim().toLowerCase())) : null;
    return { count: items.length, entriesSampleSet: set, error: null };
  } catch (e: any) {
    return { count: 0, entriesSampleSet: null, error: e instanceof Error ? e.message : String(e) };
  }
}

export async function handleAuditRulesetSupplyChain(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffectiveData: (profileUid: string) => Promise<Record<string, any>>,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");

  const maxStaleHoursOpt = typeof v.max_stale_hours === "number" && v.max_stale_hours > 0
    ? v.max_stale_hours
    : null;
  const maxTextMb = typeof v.max_text_ruleset_mb === "number" && v.max_text_ruleset_mb > 0
    ? v.max_text_ruleset_mb
    : 5;

  const synthData = await synthesizeEffectiveData(sel);
  const rawProviders = object(synthData["rule-providers"]);
  const refCounts = extractReferencedRulesets(synthData.rules);

  // Optional live controller /providers/rules cross-check
  const ctrlCtx = await resolveControllerClient(out, v, signal).catch(() => null);
  let transport = "offline-static";
  let liveRuleProviders: Record<string, any> = {};
  if (ctrlCtx) {
    transport = ctrlCtx.transport;
    const liveResp = await ctrlCtx.client.get("/providers/rules").catch(() => null);
    if (liveResp?.providers) liveRuleProviders = object(liveResp.providers);
  }

  const providerRows: RulesetProviderAuditRow[] = [];
  const entrySetsForOverlap = new Map<string, Set<string>>();
  const declaredSafeRelPaths = new Set<string>();
  const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; provider?: string; detail: string; remediation: string }> = [];

  for (const [name, rawSpec] of Object.entries(rawProviders)) {
    const spec = object(rawSpec);
    const pType = String(spec.type ?? "http").toLowerCase();
    const behavior = String(spec.behavior ?? "classical").toLowerCase();
    const rawPath = typeof spec.path === "string" ? spec.path.trim() : "";
    const inferredFormat = rawPath.toLowerCase().endsWith(".mrs")
      ? "mrs"
      : rawPath.toLowerCase().endsWith(".txt") || rawPath.toLowerCase().endsWith(".list")
        ? "text"
        : "yaml";
    const format = String(spec.format ?? inferredFormat).toLowerCase();
    const intervalSec = typeof spec.interval === "number" && Number.isFinite(spec.interval) ? spec.interval : null;
    const referenceCount = refCounts.get(name) ?? 0;
    const referencedInRules = referenceCount > 0;

    const urlSafety = inspectProviderUrlSafety(spec.url);
    const defaultRel = `./ruleset/${name}.${format === "mrs" ? "mrs" : format === "text" ? "txt" : "yaml"}`;
    const candidateRel = rawPath || defaultRel;

    const absPrimary = resolveSafeSubpath(out.paths.root, candidateRel);
    const absStaged = resolveSafeSubpath(path.join(out.paths.root, "agent-mcp-core"), candidateRel);
    const cleanRel = absPrimary
      ? path.relative(out.paths.root, absPrimary).replace(/\\/g, "/")
      : null;
    if (cleanRel) declaredSafeRelPaths.add(cleanRel);

    let chosenAbs: string | null = null;
    let fileStat: Awaited<ReturnType<typeof lstat>> | null = null;
    for (const cand of [absPrimary, absStaged]) {
      if (!cand) continue;
      const st = await lstat(cand).catch(() => null);
      if (st && st.isFile() && !st.isSymbolicLink()) {
        chosenAbs = cand;
        fileStat = st;
        break;
      }
    }

    const pathEscaped = Boolean(rawPath && !absPrimary);
    let cacheBytes: number | null = null;
    let cacheAgeHours: number | null = null;
    let parsedEntryCount: number | null = null;
    let parseError: string | null = null;

    if (chosenAbs && fileStat) {
      cacheBytes = fileStat.size;
      cacheAgeHours = Math.round(((Date.now() - fileStat.mtimeMs) / 3600000) * 10) / 10;
      if (cacheBytes <= 32 * 1024 * 1024) {
        const buf = await readFile(chosenAbs).catch(() => null);
        if (buf) {
          const parsed = parseRulesetEntriesFromBuffer(buf, format);
          parsedEntryCount = parsed.count;
          parseError = parsed.error;
          if (parsed.entriesSampleSet && parsed.entriesSampleSet.size > 0) {
            entrySetsForOverlap.set(name, parsed.entriesSampleSet);
          }
        }
      } else {
        parseError = "Cached file exceeds 32 MiB inspection cap.";
      }
    }

    const liveEntry = liveRuleProviders[name];
    const liveRuleCount = typeof liveEntry?.ruleCount === "number" ? liveEntry.ruleCount : null;

    const staleThresholdHours = maxStaleHoursOpt
      ?? Math.max(24 * 7, intervalSec ? (intervalSec / 3600) * 3 : 24 * 14);
    const isStale = cacheAgeHours !== null && cacheAgeHours > staleThresholdHours;
    const isOversizedText = format !== "mrs" && (
      (cacheBytes !== null && cacheBytes > maxTextMb * 1024 * 1024)
      || (parsedEntryCount !== null && parsedEntryCount > 50000)
    );
    const isEmptyOrCorrupt = Boolean(
      (chosenAbs && (parseError || parsedEntryCount === 0))
      || (liveRuleCount === 0 && referencedInRules),
    );
    const isInsecureSource = !urlSafety.httpsSecure || urlSafety.hasSecretOrPrivateHost || pathEscaped;

    let status: RulesetProviderAuditRow["status"] = "healthy";
    if (isInsecureSource) {
      status = "insecure_source";
      vectors.push({
        code: "NON_HTTPS_OR_UNSAFE_RULESET_SOURCE",
        severity: "high",
        provider: name,
        detail: pathEscaped
          ? `Rule-provider '${name}' declares a path outside the client app root sandbox.`
          : `Rule-provider '${name}' has an unsafe source URL: ${urlSafety.reason}`,
        remediation: `Replace '${name}' with an unauthenticated public https:// URL under './ruleset/' via preview_change({ action: 'upsert_ruleset', ... }).`,
      });
    } else if (isEmptyOrCorrupt) {
      status = "empty_or_corrupt";
      vectors.push({
        code: "EMPTY_OR_CORRUPTED_RULESET_PAYLOAD",
        severity: "high",
        provider: name,
        detail: `Rule-provider '${name}' cached payload is empty or corrupted (${parseError || `entryCount=${parsedEntryCount ?? liveRuleCount ?? 0}`}). Active rules referencing '${name}' will silently match nothing!`,
        remediation: `Verify upstream rule-set URL health or remove/replace '${name}' via preview_change({ action: 'remove_ruleset', ruleset_spec: { name: '${name}' } }).`,
      });
    } else if (!chosenAbs && referencedInRules && liveRuleCount === null) {
      status = "missing_cache";
      vectors.push({
        code: "MISSING_RULESET_CACHE",
        severity: "medium",
        provider: name,
        detail: `Rule-provider '${name}' is referenced ${referenceCount} time(s) in rules, but its local cache file (${cleanRel ?? defaultRel}) is not present on disk yet.`,
        remediation: "Reload or trigger rule-provider refresh while online so mihomo caches the rule-set locally before offline/travel use.",
      });
    } else if (isStale && referencedInRules) {
      status = "stale_cache";
      vectors.push({
        code: "STALE_RULESET_CACHE",
        severity: "medium",
        provider: name,
        detail: `Rule-provider '${name}' cache is ${cacheAgeHours}h old (threshold ${Math.round(staleThresholdHours)}h).`,
        remediation: "Refresh rule-providers in the Clash client UI so newly added upstream domains/CIDRs take effect.",
      });
    } else if (isOversizedText) {
      status = "oversized";
      vectors.push({
        code: "OVERSIZED_TEXT_RULESET_MEMORY_RISK",
        severity: "medium",
        provider: name,
        detail: `Rule-provider '${name}' uses plaintext '${format}' format with ${parsedEntryCount ?? "many"} entries (${cacheBytes ? `${Math.round((cacheBytes / (1024 * 1024)) * 10) / 10} MiB` : "large"}), causing high RAM & startup parse cost on routers/mobile.`,
        remediation: `Switch '${name}' to compiled binary '.mrs' format (format: 'mrs') where upstream provides an .mrs artifact.`,
      });
    } else if (!referencedInRules) {
      status = "orphaned";
      vectors.push({
        code: "ORPHANED_RULE_PROVIDER",
        severity: "info",
        provider: name,
        detail: `Rule-provider '${name}' is declared in rule-providers (and periodically fetched) but zero RULE-SET rules reference it.`,
        remediation: `Remove unused provider '${name}' via preview_change({ action: 'remove_ruleset', ruleset_spec: { name: '${name}' } }).`,
      });
    }

    providerRows.push({
      name,
      type: pType,
      behavior,
      format,
      httpsSecure: urlSafety.httpsSecure && !pathEscaped,
      hasUrlSecretOrCreds: urlSafety.hasSecretOrPrivateHost,
      intervalSec,
      referencedInRules,
      referenceCount,
      cacheRelativePath: cleanRel,
      cacheExists: Boolean(chosenAbs),
      cacheBytes,
      cacheAgeHours,
      parsedEntryCount,
      liveRuleCount,
      parseError,
      status,
    });
  }

  // Check rules referencing undeclared rule-providers!
  for (const [refName, count] of refCounts.entries()) {
    if (!Object.hasOwn(rawProviders, refName)) {
      vectors.push({
        code: "UNDECLARED_RULESET_REFERENCED",
        severity: "high",
        provider: refName,
        detail: `Rules reference 'RULE-SET,${refName}' (${count} time(s)), but '${refName}' is not declared in rule-providers.`,
        remediation: `Declare '${refName}' via preview_change({ action: 'upsert_ruleset', ... }) or remove the dangling RULE-SET rule.`,
      });
    }
  }

  // Cross-ruleset overlap detection (>= 50% overlap of the smaller set, min 5 entries)
  const overlaps: Array<{ providerA: string; providerB: string; sharedEntries: number; overlapRatioOfSmaller: number }> = [];
  const setEntries = [...entrySetsForOverlap.entries()];
  for (let i = 0; i < setEntries.length; i++) {
    for (let j = i + 1; j < setEntries.length; j++) {
      const [nameA, setA] = setEntries[i];
      const [nameB, setB] = setEntries[j];
      const smaller = setA.size <= setB.size ? setA : setB;
      const larger = setA.size <= setB.size ? setB : setA;
      if (smaller.size < 5) continue;
      let shared = 0;
      for (const item of smaller) {
        if (larger.has(item)) shared++;
      }
      const ratio = Math.round((shared / smaller.size) * 1000) / 1000;
      if (ratio >= 0.5) {
        overlaps.push({ providerA: nameA, providerB: nameB, sharedEntries: shared, overlapRatioOfSmaller: ratio });
        vectors.push({
          code: "REDUNDANT_OVERLAPPING_RULESETS",
          severity: "info",
          detail: `Rule-providers '${nameA}' and '${nameB}' share ${shared} identical entries (${Math.round(ratio * 100)}% of smaller set).`,
          remediation: "Consolidate overlapping rule-providers to reduce background update traffic and memory footprint.",
        });
      }
    }
  }

  // Scan ./ruleset directory for untracked orphan files on disk (basename only, zero absolute user path!)
  const rulesetDir = path.join(out.paths.root, "ruleset");
  const untrackedCacheFiles: Array<{ relativePath: string; bytes: number }> = [];
  const rsDirStat = await lstat(rulesetDir).catch(() => null);
  if (rsDirStat && rsDirStat.isDirectory() && !rsDirStat.isSymbolicLink()) {
    const names = (await readdir(rulesetDir).catch(() => [] as string[])).sort();
    for (const fn of names) {
      if (!/\.(?:mrs|ya?ml|txt|list)$/i.test(fn)) continue;
      const rel = `ruleset/${fn}`;
      if (declaredSafeRelPaths.has(rel)) continue;
      const fst = await lstat(path.join(rulesetDir, fn)).catch(() => null);
      if (fst && fst.isFile() && !fst.isSymbolicLink()) {
        untrackedCacheFiles.push({ relativePath: rel, bytes: fst.size });
      }
    }
  }

  const hasHighOrMedium = vectors.some((x) => x.severity === "high" || x.severity === "medium");

  return {
    profile: sel,
    clientKind: idx.clientKind,
    transport,
    supplyChainHealthy: !hasHighOrMedium,
    summary: {
      declaredProviderCount: providerRows.length,
      referencedProviderCount: providerRows.filter((p) => p.referencedInRules).length,
      cachedOnDiskCount: providerRows.filter((p) => p.cacheExists).length,
      mrsBinaryCount: providerRows.filter((p) => p.format === "mrs").length,
      insecureOrCorruptCount: providerRows.filter((p) => p.status === "insecure_source" || p.status === "empty_or_corrupt").length,
      staleOrMissingCount: providerRows.filter((p) => p.status === "stale_cache" || p.status === "missing_cache").length,
      orphanedProviderCount: providerRows.filter((p) => p.status === "orphaned").length,
      untrackedDiskCacheFilesCount: untrackedCacheFiles.length,
      overlappingPairsCount: overlaps.length,
    },
    providers: providerRows,
    overlaps,
    untrackedCacheFiles: untrackedCacheFiles.slice(0, 30),
    vectors,
  };
}
