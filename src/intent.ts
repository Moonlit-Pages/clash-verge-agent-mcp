import path from "node:path";
import { networkInterfaces } from "node:os";
import { isIP } from "node:net";
import { clip, hash, runProcess, type Vault } from "./safety.js";
import { serializeConfig, splitTopLevelRule, validateConfig, parseConfig, object, type Finding } from "./schema.js";
import { ControllerError, MihomoClient } from "./client.js";
import { isAllowedDrainSuffix, isLoopback, redact, redactText } from "./redact.js";
import { mkdir, readFile } from "node:fs/promises";
import {
  findMatchingGeoCategories,
  findMatchingGeoIpCategories,
  geoIpCategoryMatchesIp,
  geoSiteMatchesDomain,
  ipMatchesCidrString,
  ipToBytes,
  listGeoIpCidrs,
  loadGeoIp,
  loadGeoSite,
  parseGeoSiteSelector,
  resolveSafeSubpath,
  ruleSetEntryMatchesDomain,
  ruleSetEntryMatchesIp,
  type GeoIpIndex,
  type GeoSiteIndex,
} from "./geodata.js";
import { handleConfigureTunPosture, handleFlushDnsCache, handleInspectRuntimeMetrics, handleListBackups, handleQueryDns, handleReadLogs, handleSelectFastestProxy, handleSelectOptimalProxy, handleSelectorSnapshot, handleSubscriptionQuota, handleTestDelay, handleVerifyRoute, resolveControllerClient, type ControllerTarget } from "./diagnostics.js";
import { CAPTCHA_CHALLENGE_PROBES, computeRuntimeDiff, DEFAULT_IP_CHECK_PROBES, expandPolicyRecipe, RESIDENTIAL_NODE_RE } from "./recipes.js";
import { extractMmdbSummary, loadMmdb, loadMrsFile, lookupMmdbIp, mrsDomainSetMatches, mrsIpCidrSetMatches, type MmdbDatabase, type MrsRuleSet } from "./mmdb_mrs.js";
import { handleAuditCompanions } from "./audit.js";
import { handleCompareProfiles } from "./doctor.js";
import { readClientRuntimeConfigs } from "./drivers.js";
import { captureSubscriptionInventory, computeSubscriptionDiff, handleDiffSubscriptionUpdate, saveSubscriptionBaseline } from "./sub_diff.js";
import { handleExportPolicyBundle, handleImportPolicyBundle } from "./blueprint.js";
import { handleAuditProxySecurity, handleDiagnoseConnectionStall } from "./security_stall.js";
import { expandChainedProxyBundleSteps } from "./chained_proxy.js";
import { handleInspectNodeReliability } from "./reliability.js";
import { handleAuditTiktokAccess, handleAuditTravelReadiness } from "./tiktok_travel.js";
import { handleAuditProcessEgress } from "./process_profiler.js";
import { handleAuditServiceMatrix, handleAuditSniPrivacy } from "./service_matrix_ech.js";
import { handleDiffBackupVersions, handleExportStandaloneProfile } from "./export_diff.js";
import { handleAuditDevToolchainProxy } from "./dev_toolchain.js";
import { handleAuditMetaCopilotAccess } from "./meta_copilot.js";
import { handleAuditRulesetSupplyChain } from "./supply_chain.js";
import { handleAuditRuleEfficiency } from "./rule_efficiency.js";

export type ToolName = "get_status" | "list_profiles" | "read_config" | "validate_config" | "preview_change" | "apply_change" | "rollback_change" | "set_proxy" | "select_fastest_proxy" | "select_optimal_proxy" | "set_mode" | "set_network_switch" | "configure_tun_posture" | "inspect_connections" | "inspect_rules" | "inspect_geodata" | "query_dns" | "test_delay" | "verify_route" | "read_logs" | "inspect_runtime_metrics" | "subscription_quota" | "audit_routing" | "flush_dns_cache" | "selector_snapshot" | "list_backups" | "diff_backup_versions" | "diff_runtime" | "audit_companions" | "audit_ip_leak" | "audit_captcha_friction" | "audit_tiktok_access" | "audit_meta_copilot_access" | "audit_travel_readiness" | "audit_process_egress" | "audit_service_matrix" | "audit_sni_privacy" | "audit_dev_toolchain_proxy" | "audit_ruleset_supply_chain" | "audit_rule_efficiency" | "audit_proxy_security" | "diagnose_connection_stall" | "inspect_node_reliability" | "compare_profiles" | "export_policy_bundle" | "import_policy_bundle" | "export_standalone_profile" | "diff_subscription_update" | "update_subscription" | "sync_runtime_ui" | "adapter_status";
export const toolNames: ToolName[] = ["get_status", "list_profiles", "read_config", "validate_config", "preview_change", "apply_change", "rollback_change", "set_proxy", "select_fastest_proxy", "select_optimal_proxy", "set_mode", "set_network_switch", "configure_tun_posture", "inspect_connections", "inspect_rules", "inspect_geodata", "query_dns", "test_delay", "verify_route", "read_logs", "inspect_runtime_metrics", "subscription_quota", "audit_routing", "flush_dns_cache", "selector_snapshot", "list_backups", "diff_backup_versions", "diff_runtime", "audit_companions", "audit_ip_leak", "audit_captcha_friction", "audit_tiktok_access", "audit_meta_copilot_access", "audit_travel_readiness", "audit_process_egress", "audit_service_matrix", "audit_sni_privacy", "audit_dev_toolchain_proxy", "audit_ruleset_supply_chain", "audit_rule_efficiency", "audit_proxy_security", "diagnose_connection_stall", "inspect_node_reliability", "compare_profiles", "export_policy_bundle", "import_policy_bundle", "export_standalone_profile", "diff_subscription_update", "update_subscription", "sync_runtime_ui", "adapter_status"];

const COMPANION_ACTIONS = new Set(["upsert_group", "remove_group", "upsert_proxy", "remove_proxy", "prepend_rules", "remove_rules", "remove_rules_by_targets", "configure_dns", "upsert_ruleset", "remove_ruleset", "upsert_chained_proxy", "remove_chained_proxy"]);
const PROTECTED_MERGE_KEYS = new Set(["external-controller", "external-controller-tls", "external-controller-unix", "external-controller-pipe", "secret"]);
const PROVIDER_DNS_KEYS = ["nameserver-policy", "proxy-server-nameserver", "proxy-server-nameserver-policy"] as const;

const enc = (s: string) => encodeURIComponent(s);
const pid = (v?: string) => { if (v !== undefined && !/^[A-Za-z0-9_-]{1,96}$/.test(v)) throw new Error("Invalid profile ID."); return v; };
const confirmation = (v: string | undefined) => { if (!v) throw new Error("CONFIRMATION_REQUIRED: inspect the preview and send its confirmation token in a separate call."); return v; };
const clamp = (n: number | undefined, fallback = 100, max = 200) => Math.max(1, Math.min(max, Math.trunc(n ?? fallback)));
async function client(out: Vault, v: ControllerTarget, signal?: AbortSignal): Promise<MihomoClient> {
  return (await resolveControllerClient(out, v, signal)).client;
}
function safeHeaders(value: Record<string, any>, keys: string[]) { return Object.fromEntries(keys.filter((k) => typeof value[k] === "string" && !/[\r\n]/.test(value[k])).map((k) => [k, value[k]])); }
async function profile(v: { profile?: string }, out: any) {
  const index = await out.profileIndex(); const id = pid(v.profile);
  const current = id || index.current;
  if (!current || !index.items.some((i: any) => i.uid === current)) throw new Error("Unknown profile; call list_profiles.");
  return { id: current, item: index.items.find((i: any) => i.uid === current) };
}
function source(v: any) { return { type: "file" as const, profile: v.id, digest: v.sha }; }
async function runtime(out: Vault, target: ControllerTarget, signal?: AbortSignal) {
  const resolved = await resolveControllerClient(out, target, signal);
  const [version, configs] = await Promise.all([resolved.client.get("/version"), resolved.client.get("/configs")]);
  if (!version || typeof version.version !== "string" || !configs || !Number.isInteger(configs["mixed-port"])) throw new Error("Unexpected local mihomo response; refusing to mutate.");
  return { version: { version: version.version, meta: version.meta }, configs, transport: resolved.transport, autoDiscovered: resolved.autoDiscovered };
}
const R = (result: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(redact(result)) }] });
const timeoutSignal = (signal?: AbortSignal) => (signal ? AbortSignal.any([signal, AbortSignal.timeout(Number(process.env.CLASH_VERGE_TOOL_TIMEOUT_MS || 55000))]) : AbortSignal.timeout(Number(process.env.CLASH_VERGE_TOOL_TIMEOUT_MS || 55000)));

const ERROR_RECOVERY_HINTS: Record<string, string> = {
  TIMEOUT: "Call get_status and list_backups to inspect whether a write completed before retrying.",
  CONFIRMATION_REQUIRED: "Ask the user for explicit approval, then pass a non-credential confirm string.",
  APPLY_REQUIRES_CONFIRMATION: "Run preview_change first, show the diff to the user, then pass its single-use preview_id and confirm_preview.",
  PREVIEW_INVALID: "Generate a fresh preview via preview_change; confirmation tokens are single-use.",
  PREVIEW_CHANGED: "Re-read the profile/companion and run preview_change again; the underlying file changed since preview.",
  CONFLICT: "Inspect current configuration via read_config and list_backups instead of forcing an overwrite.",
  Rollback_CONFLICT: "Target file was modified after apply; inspect list_backups or restore from a full app backup.",
  SAFE_EXIT: "Previous file bytes were restored automatically; inspect the reported validation/adapter error before retrying.",
  YAML_SYNTAX: "Fix YAML syntax, duplicate keys, or indentation and re-validate.",
  CORE_REJECTED: "Fix the rule, proxy-group, or DNS field rejected by mihomo -t and run preview_change again.",
  CORE_UNAVAILABLE: "Verify CLASH_VERGE_MIHOMO_BIN points to a working mihomo/verge-mihomo executable.",
  CORE_NOT_CONFIGURED: "Set CLASH_VERGE_MIHOMO_BIN to the local mihomo/verge-mihomo binary path.",
  POLICY_REJECTED: "Global mode is disabled for safety; route specific domains or services to a named selector/fallback group instead.",
  MODE_MUTATION_REJECTED: "Keep persistent mode as 'rule' or 'direct'.",
  DOMAIN_VERIFICATION_DISABLED: "Use preview_change for per-domain routing, or omit domain in set_proxy after confirming group-wide impact.",
  TUN_REQUIRES_SCOPE: "Pass scope='explicit_offload' and 1..5 process basenames after installing PROCESS-NAME DIRECT rules.",
  TUN_REQUIRES_DIRECT: "Install PROCESS-NAME,<proc>,DIRECT rules via preview_change and reload before toggling TUN.",
  SYSTEM_PROXY_SCOPE: "Pass scope='explicit_offload' after verifying system bypass rules.",
  DNS_CONSTRAINT: "Either set respect-rules:false or configure a non-empty proxy-server-nameserver list.",
  SCOPED_DRAIN_LIMIT: "Pass 1..5 concrete second-level domain suffixes (max_close <= 50) with confirm.",
  SECURITY_SANDBOX: "Use an unauthenticated public https:// URL or strong AEAD/TLS proxy spec without skip-cert-verify:true.",
  DIALER_PROXY_CYCLE: "Ensure the landing node/group and its upstream dialer_proxy do not reference or contain each other.",
  LAN_SECRET_REQUIRED: "Set a non-empty CLASH_VERGE_SECRET matching your OpenWrt / FlClash LAN gateway controller secret.",
  LAN_READONLY_ENFORCED: "LAN gateway mode (CLASH_VERGE_ALLOW_LAN_READONLY=1) is strictly read-only; run mutations locally on the gateway device.",
  INVALID_BACKUP_ID: "Call list_backups first and pass a valid backup ID matching /^b-[A-Za-z0-9-]+$/.",
  INVALID_EXPORT_FILENAME: "Use a plain filename ending in .yaml or .yml (no directory separators or '..'); files are always confined to agent-exports/.",
  EXPORT_VALIDATION_FAILED: "Fix the reported YAML/rule issue in the source profile/companions before writing an exported standalone YAML file.",
  PROVIDER_NAME_REQUIRED: "Pass an existing provider name visible in the live controller, never a subscription URL.",
  LOCK_ACTIVE: "Wait for the active operation to complete; stale locks from dead PIDs are reclaimed automatically.",
  UNAVAILABLE: "Ensure Clash Verge Rev is running and the local controller (Pipe/Unix/Loopback) is reachable.",
  IPC_UNAVAILABLE: "Verify Clash Verge Rev is running or fall back to loopback HTTP controller.",
  CONTROLLER_401: "Verify local controller secret or clear stale CLASH_VERGE_SECRET so auto-discovery reads the active runtime secret.",
  CONTROLLER_403: "Verify local controller secret permissions.",
  CONTROLLER_404: "Verify target group, proxy, connection ID, or controller route exists.",
  INVALID_INPUT: "Check tool parameter types, profile UIDs (via list_profiles), and domain/IP formatting.",
};

export function formatStructuredError(err: unknown): string {
  if (err instanceof ControllerError) {
    const code = err.code || "CONTROLLER_ERROR";
    const hint = ERROR_RECOVERY_HINTS[code] || "Check get_status and controller reachability.";
    return `[${code}] ${redactText(err.message, 1600)} (Recovery: ${hint})`;
  }
  const raw = redactText(err instanceof Error ? err.message : err, 1800);
  const prefixMatch = raw.match(/^([A-Za-z][A-Za-z0-9_-]{2,40}):\s*([\s\S]*)$/);
  if (prefixMatch) {
    const rawCode = prefixMatch[1];
    const normalizedCode = rawCode.replace(/-/g, "_");
    const hint = ERROR_RECOVERY_HINTS[rawCode] || ERROR_RECOVERY_HINTS[normalizedCode] || "Inspect current state with get_status / read_config before retrying.";
    return `[${normalizedCode}] ${raw} (Recovery: ${hint})`;
  }
  if (/Another configuration operation is active/i.test(raw)) {
    return `[LOCK_ACTIVE] ${raw} (Recovery: ${ERROR_RECOVERY_HINTS.LOCK_ACTIVE})`;
  }
  if (/Unknown(?: or unsafe)? profile|No current profile/i.test(raw)) {
    return `[UNKNOWN_PROFILE] ${raw} (Recovery: Call list_profiles to obtain a valid profile UID.)`;
  }
  if (/does not exist in local geo(?:site|ip)\.dat/i.test(raw)) {
    return `[GEODATA_CATEGORY_MISSING] ${raw} (Recovery: Call inspect_geodata to search valid category names on this machine.)`;
  }
  return `[INVALID_INPUT] ${raw} (Recovery: ${ERROR_RECOVERY_HINTS.INVALID_INPUT})`;
}

export async function callTool(name: ToolName, raw: Record<string, any>, vault: Vault, signal?: AbortSignal) {
  const own = timeoutSignal(signal);
  const request = <T>(p: Promise<T>) => new Promise<T>((resolve, reject) => {
    if (own.aborted) return reject(new Error("TIMEOUT: tool deadline reached; inspect state before retrying."));
    const abort = () => reject(new Error("TIMEOUT: tool deadline reached; inspect state before retrying."));
    own.addEventListener("abort", abort, { once: true });
    p.then(resolve, reject).finally(() => own.removeEventListener("abort", abort));
  });
  try {
    const body = await request(dispatch(name, raw, vault, own));
    return R(body);
  } catch (e) {
    if (own.aborted && !(e instanceof ControllerError)) {
      return { content: [{ type: "text" as const, text: formatStructuredError(new Error("TIMEOUT: tool deadline reached; inspect state before retrying.")) }], isError: true };
    }
    return { content: [{ type: "text" as const, text: formatStructuredError(e) }], isError: true };
  }
}

async function dispatch(name: ToolName, v: Record<string, any>, out: Vault, signal: AbortSignal): Promise<any> {
  const index = () => out.profileIndex();
  if (name === "list_profiles") {
    const i = await index();
    return { clientKind: i.clientKind, current: i.current, profiles: i.items.map((p: any) => ({ uid: p.uid, name: p.name, type: p.type, current: p.uid === i.current, selected: Array.isArray(p.selected) ? p.selected.length : 0, autoUpdate: p.allow_auto_update ?? p.option?.allow_auto_update ?? null })) };
  }
  if (name === "read_config") {
    const i = await index(); const selected = pid(v.profile) || i.current;
    if (!selected) throw new Error("No current profile. Pass a profile ID and source=original or full.");
    if (v.companion) {
      const item = i.items.find((p: any) => p.uid === selected);
      const cid = ["merge", "script", "rules", "proxies", "groups"].includes(v.companion) ? item?.option?.[v.companion] : undefined;
      if (typeof cid !== "string") return { profile: selected, companion: v.companion, available: false };
      const c = await out.relatedProfile(cid);
      if (v.companion === "script") {
        return { profile: selected, companion: v.companion, uid: cid, digest: c.sha, config: { note: "JavaScript requires explicit human review and is never executed by this tool." } };
      }
      if (v.companion === "merge") {
        return { profile: selected, companion: v.companion, uid: cid, digest: c.sha, config: c.data };
      }
      const keys = ["prepend", "append", "delete", "profile"];
      return { profile: selected, companion: v.companion, uid: cid, digest: c.sha, config: Object.fromEntries(keys.map((k) => [k, c.data[k] ?? null])) };
    }
    const sourceName = v.source ?? "original";
    if (!["original", "full"].includes(sourceName)) throw new Error("Unknown config source; use original or full.");
    const indexData = await index();
    const item = indexData.items.find((p: any) => p.uid === selected); if (!item || !item.file || /[\\/]/.test(item.file)) throw new Error("Unknown or unsafe profile.");
    const config = await out.readProject(selected);
    if (sourceName === "original") {
      const sections = (v.sections || ["mode", "mixed-port", "allow-lan", "dns", "tun", "proxies", "proxy-groups", "rules", "ipv6"]).filter((s: string) => typeof s === "string" && /^[a-z0-9-]+$/.test(s));
      return { source: "original", digest: config.sha, profile: selected, config: Object.fromEntries(sections.map((key: string) => [key, config.data[key] ?? null])), truncated: sections.length < Object.keys(config.data).length, connectionOverrides: v.include_connection_overrides === true ? Object.keys(object(config.data.proxySettingsProvider ?? {})) : undefined };
    }
    const c = await client(out, v, signal);
    const rules = await c.get("/rules"), proxies = await c.get("/proxies"), groups = await c.get("/group");
    return { source: "runtime", profile: selected, config: { mode: (await c.get("/configs")).mode, rules: rules.rules ?? [], groups: Array.isArray(groups.proxies) ? groups.proxies : [] }, names: Object.values(proxies.proxies ?? {}).map((p: any) => p.name), hint: "Rendered runtime view. Redacts endpoint/password/header detail." };
  }
  if (name === "get_status") {
    const clientKind = out.clientKind();
    let rt: any; try { rt = await runtime(out, v, signal); } catch (e) { return { clientKind, controllerAvailable: false, error: redactText(e instanceof Error ? e.message : e), configurationEditable: true }; }
    const verge = parseConfig(await readFile(out.paths.verge, "utf8").catch(() => "{}")).data;
    const rules = await (await client(out, v, signal)).get("/rules");
    return { clientKind, controllerAvailable: true, transport: rt.transport, autoDiscovered: rt.autoDiscovered, version: rt.version, mode: rt.configs.mode, ipv6: rt.configs.ipv6, tunActive: rt.configs.tun?.enable ?? false, systemProxy: typeof verge.enable_system_proxy === "boolean" ? verge.enable_system_proxy : null, mixedPort: rt.configs["mixed-port"], ruleCount: rules.rules?.length, switches: safeHeaders(verge, ["enable_system_proxy", "enable_tun_mode", "enable_auto_launch", "enable_proxy_guard"]) };
  }
  if (name === "validate_config") {
    if (v.profile) { const p = await profile(v, out); return await out.validateCandidate((await out.readProject(p.id)).text, true, signal); }
    if (v.file) throw new Error("Use raw_yaml or a profile ID, not a path.");
    if (typeof v.raw_yaml !== "string") throw new Error("Provide raw_yaml or profile.");
    return await out.validateCandidate(v.raw_yaml, false, signal);
  }
  if (name === "inspect_geodata") {
    const limit = clamp(v.limit, 50, 200);
    const offset = Math.max(0, Math.trunc(v.offset || 0));
    if (v.kind === "mmdb") {
      const [countryDb, asnDb] = await Promise.all([loadMmdb(out.paths.root, "country"), loadMmdb(out.paths.root, "asn")]);
      if (!countryDb && !asnDb) return { available: false, kind: "mmdb", note: "No Country.mmdb or ASN.mmdb found in CLASH_VERGE_DIR or agent-mcp-core." };
      if (typeof v.ip === "string" && v.ip.trim()) {
        const ipStr = v.ip.trim();
        const cRec = countryDb ? lookupMmdbIp(countryDb, ipStr) : null;
        const aRec = asnDb ? lookupMmdbIp(asnDb, ipStr) : null;
        return {
          available: true,
          kind: "mmdb",
          ip: ipStr,
          databases: { country: Boolean(countryDb), asn: Boolean(asnDb) },
          ...extractMmdbSummary(cRec, aRec),
        };
      }
      return {
        available: true,
        kind: "mmdb",
        databases: {
          country: countryDb ? { databaseType: countryDb.databaseType, ipVersion: countryDb.ipVersion, nodeCount: countryDb.nodeCount } : null,
          asn: asnDb ? { databaseType: asnDb.databaseType, ipVersion: asnDb.ipVersion, nodeCount: asnDb.nodeCount } : null,
        },
      };
    }
    const kind = v.kind === "geoip" || (v.kind === undefined && typeof v.ip === "string" && v.ip.trim().length > 0) ? "geoip" : "geosite";
    if (kind === "geoip") {
      const [geoip, countryDb, asnDb] = await Promise.all([
        loadGeoIp(out.paths.root),
        typeof v.ip === "string" && v.ip.trim() ? loadMmdb(out.paths.root, "country") : Promise.resolve(undefined),
        typeof v.ip === "string" && v.ip.trim() ? loadMmdb(out.paths.root, "asn") : Promise.resolve(undefined),
      ]);
      if (!geoip && !countryDb && !asnDb) return { available: false, kind: "geoip", totalCategories: 0, note: "No local geoip.dat or Country/ASN.mmdb found in CLASH_VERGE_DIR or agent-mcp-core." };
      if (typeof v.ip === "string" && v.ip.trim()) {
        const ipStr = v.ip.trim();
        const matches = geoip ? findMatchingGeoIpCategories(geoip, ipStr, 200) : [];
        const mmdbSummary = (countryDb || asnDb)
          ? extractMmdbSummary(countryDb ? lookupMmdbIp(countryDb, ipStr) : null, asnDb ? lookupMmdbIp(asnDb, ipStr) : null)
          : undefined;
        return {
          available: true,
          kind: "geoip",
          totalCategories: geoip?.categories.size ?? 0,
          ip: ipStr,
          matchedCount: matches.length,
          truncated: offset + limit < matches.length,
          categories: matches.slice(offset, offset + limit),
          ...(mmdbSummary ? { mmdb: mmdbSummary } : {}),
        };
      }
      if (!geoip) return { available: false, kind: "geoip", totalCategories: 0, note: "No local geoip.dat found for category enumeration; pass ip or kind:'mmdb' to query MMDB." };
      if (typeof v.category === "string" && v.category.trim()) {
        const code = v.category.trim().toLowerCase();
        const meta = geoip.categories.get(code);
        if (!meta) return { available: true, kind: "geoip", totalCategories: geoip.categories.size, category: code, exists: false, count: 0, cidrs: [] };
        const cidrs = listGeoIpCidrs(geoip, code, offset, limit);
        return {
          available: true,
          kind: "geoip",
          totalCategories: geoip.categories.size,
          category: meta.code.toLowerCase(),
          exists: true,
          count: meta.count,
          truncated: offset + limit < meta.count,
          cidrs,
        };
      }
      const q = typeof v.query === "string" ? v.query.trim().toLowerCase() : "";
      const all = [...geoip.categories.values()]
        .filter((c) => !q || c.code.toLowerCase().includes(q))
        .sort((a, b) => a.code.localeCompare(b.code))
        .map((c) => ({ category: c.code.toLowerCase(), count: c.count }));
      return {
        available: true,
        kind: "geoip",
        totalCategories: geoip.categories.size,
        matchedCount: all.length,
        truncated: offset + limit < all.length,
        categories: all.slice(offset, offset + limit),
      };
    }

    const geo = await loadGeoSite(out.paths.root);
    if (!geo) return { available: false, kind: "geosite", totalCategories: 0, note: "No local geosite.dat found in CLASH_VERGE_DIR or agent-mcp-core." };
    if (typeof v.domain === "string" && v.domain.trim()) {
      const dom = ensureDomain(v.domain.trim());
      if (!dom) throw new Error("Invalid domain.");
      const matches = findMatchingGeoCategories(geo, dom, 200);
      return {
        available: true,
        kind: "geosite",
        totalCategories: geo.categories.size,
        domain: dom,
        matchedCount: matches.length,
        truncated: offset + limit < matches.length,
        categories: matches.slice(offset, offset + limit),
      };
    }
    if (typeof v.category === "string" && v.category.trim()) {
      const sel = parseGeoSiteSelector(v.category);
      const entry = geo.categories.get(sel.category);
      if (!entry) return { available: true, kind: "geosite", totalCategories: geo.categories.size, category: sel.category, exists: false, count: 0, entries: [] };
      const filtered = sel.attr
        ? entry.entries.filter((e) => {
            const has = Boolean(e.attrs?.includes(sel.attr!));
            return sel.negateAttr ? !has : has;
          })
        : entry.entries;
      return {
        available: true,
        kind: "geosite",
        totalCategories: geo.categories.size,
        category: entry.code.toLowerCase(),
        selector: v.category.trim(),
        exists: true,
        count: filtered.length,
        truncated: offset + limit < filtered.length,
        entries: filtered.slice(offset, offset + limit),
      };
    }
    const q = typeof v.query === "string" ? v.query.trim().toLowerCase() : "";
    const all = [...geo.categories.values()]
      .filter((c) => !q || c.code.toLowerCase().includes(q))
      .sort((a, b) => a.code.localeCompare(b.code))
      .map((c) => ({ category: c.code.toLowerCase(), count: c.entries.length }));
    return {
      available: true,
      kind: "geosite",
      totalCategories: geo.categories.size,
      matchedCount: all.length,
      truncated: offset + limit < all.length,
      categories: all.slice(offset, offset + limit),
    };
  }
  if (name === "preview_change" || name === "apply_change") {
    const isApply = name === "apply_change";
    if (v.confirm && v.confirm_preview) throw new Error("Use either confirm or confirm_preview, not both.");
    const indexData = await out.profileIndex();
    const selectedId = pid(v.profile) || indexData.current;
    if (!selectedId) throw new Error("No current profile; call list_profiles.");
    const p = { id: selectedId, item: indexData.items.find((i: any) => i.uid === selectedId) };
    if (!p.item) throw new Error("Unknown profile; call list_profiles.");
    const base = await out.readProject(p.id);
    return await out.withState(async () => {
      await out.ensureDir();
      if (isApply) {
        if (!v.preview_id || !v.confirm_preview) throw new Error("APPLY_REQUIRES_CONFIRMATION: pass exact preview_id and confirm_preview; each is single-use.");
        const j = await out.readJournal(); const preview = j.backups.find((b: any) => b.id === v.preview_id);
        const baseCheck = await out.validateCandidate(base.text, true, signal);
        const originalValid = baseCheck.valid || baseCheck.findings.filter((f) => f.level === "error").every((f) => ["CORE_NOT_CONFIGURED", "CORE_UNAVAILABLE", "CORE_REJECTED"].includes(f.code));
        const ticket = `${preview?.id}:${String(v.confirm_preview).slice(0, 80)}`;
        if (!preview?.previewOnly || !preview.validated || j.previewUsed?.includes(ticket)) throw new Error("PREVIEW_INVALID: confirmation expired, unissued, or already used. Preview again.");
        await out.writeJournal((j) => { j.previewUsed = [...(Array.isArray(j.previewUsed) ? j.previewUsed : []), ticket]; });

        if (preview.kind === "bundle" && Array.isArray(preview.bundle)) {
          const overrides = new Map<string, Record<string, any>>();
          const applyItems: Array<{ index: number; targetId: string; baseSha: string; text: string }> = [];
          for (const it of preview.bundle) {
            if (!/^[A-Za-z0-9_-]+$/.test(String(it.targetId))) throw new Error("Unsafe preview target.");
            const targetBase = it.targetId === p.id ? base : await out.relatedProfile(it.targetId);
            if (it.baseSha !== targetBase.sha) throw new Error("PREVIEW_CHANGED: base profile no longer matches preview. Generate a new preview, do not force apply.");
            const text = await readFile(path.join(out.paths.backups, `${preview.id}.${it.index}.yaml`), "utf8");
            overrides.set(it.targetId, parseConfig(text).data);
            applyItems.push({ index: it.index, targetId: it.targetId, baseSha: it.baseSha, text });
          }
          const hostId = preview.pid || p.id;
          const rendered = await synthesizeVergeRender(out, indexData, hostId, overrides);
          if (!rendered) throw new Error("Unable to synthesize bundle host profile.");
          const check = await out.validateCandidate(rendered.yaml, true, signal);
          const allFindings = [...check.findings, ...rendered.findings];
          if ((allFindings.some((f) => f.level === "error") && originalValid) || check.summary.mode === "global") {
            throw new Error("Current validation constraints reject this bundle candidate (including core deep-test if configured).");
          }
          const appliedRecord = await out.writeBundleApplied(applyItems, preview.id, { pid: hostId, txn: preview.txn, previewOnly: false });
          await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); Object.assign(b, { previewOnly: false, state: "file-write", appliedSha: appliedRecord.sha }); });
          const adapter = process.env.CLASH_VERGE_ADAPTER_MODE || "none";
          let appResult: unknown = { applied: false, reason: "no_adapter" };
          try {
            if (adapter === "mihomo-reload" || adapter === "ui-sync") {
              appResult = await reloadMihomoRuntime(out, indexData, hostId, v, signal, { syncUiPreview: adapter === "ui-sync" });
            } else if (adapter !== "none") {
              const cmd = process.env.CLASH_VERGE_ADAPTER_BIN;
              if (!cmd || !path.isAbsolute(cmd)) throw new Error("CLASH_VERGE_ADAPTER_BIN must be an absolute path.");
              for (const t of appliedRecord.targets) {
                const r = await runProcess(cmd, [t.targetId, t.sha], 15000, { ...process.env, NO_PROXY: "*" }, signal);
                if (!r.ok || !r.stdout.includes(t.sha)) throw new Error(`Application adapter did not confirm ${t.targetId}.`);
              }
              appResult = { applied: true, adapter, digest: appliedRecord.sha, targets: appliedRecord.targets };
            }
            await out.writeJournal((j) => { j.backups.find((b: any) => b.id === preview.id).state = adapter === "none" ? "awaiting-app-apply" : "applied"; });
            return {
              ok: true,
              applied: adapter !== "none",
              bundle: true,
              preview_id: preview.id,
              rollback_ticket: preview.txn,
              targets: appliedRecord.targets.map((t) => source({ id: t.targetId, sha: t.sha })),
              application: appResult,
              ...(adapter === "none" ? { note: "Bundle preview is confirmed and atomically saved across all target companions. Restart/reload through the Clash Verge Rev UI or a separately configured reliable adapter before validating live behavior; no adapter was configured." } : {}),
            };
          } catch (e) {
            try {
              for (const it of [...applyItems].reverse()) {
                const original = await readFile(path.join(out.paths.backups, `${preview.id}.${it.index}.original`));
                const file = await out.profileFilePath(it.targetId);
                await out.atomic(file, original);
              }
              await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); b.state = "application-failed"; j.active = null; });
            } catch (inner) {
              await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); b.state = "application-and-rollback-failed"; b.applied = false; j.active = null; });
              throw new Error(`SAFE_EXIT: bundle application failed (${redactText(e, 300)}); rollback failed (${redactText(inner, 300)}).`);
            }
            throw new Error(`SAFE_EXIT: bundle application did not complete; companion files restored where possible. ${redactText(e, 800)}`);
          }
        }

        const targetId = preview.targetId || String(preview.pid);
        if (!/^[A-Za-z0-9_-]+$/.test(targetId)) throw new Error("Unsafe preview target.");
        const targetBase = targetId === p.id ? base : await out.relatedProfile(targetId);
        if (preview.baseSha !== targetBase.sha) throw new Error("PREVIEW_CHANGED: base profile no longer matches preview. Generate a new preview, do not force apply.");
        const candidateText = await readFile(path.join(out.paths.backups, `${preview.id}.yaml`), "utf8");
        let check = await out.validateCandidate(candidateText, preview.wholeProfile === true, signal);
        if (preview.wholeProfile === false) {
          const hostId = preview.effectiveBaseId && preview.effectiveBaseId !== targetId ? preview.effectiveBaseId : (indexData.current && indexData.current !== targetId ? indexData.current : undefined);
          const rendered = await synthesizeVergeRender(out, indexData, hostId, new Map([[targetId, parseConfig(candidateText).data]]));
          if (rendered) {
            const eff = await out.validateCandidate(rendered.yaml, true, signal);
            const mergedFindings = [...eff.findings, ...rendered.findings];
            check = { ...eff, valid: !mergedFindings.some((f) => f.level === "error"), findings: mergedFindings };
          }
        }
        if ((!check.valid && originalValid) || check.summary.mode === "global") throw new Error("Current validation constraints reject this candidate (including core deep-test if configured).");
        const appliedRecord = await out.writeApplied(targetId, candidateText, preview.id, { originalSha: preview.baseSha, txn: preview.txn, previewOnly: false });
        await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); Object.assign(b, { previewOnly: false, state: "file-write", appliedSha: appliedRecord.sha }); });
        let appResult: unknown = { applied: false, reason: "no_adapter" };
        const adapter = process.env.CLASH_VERGE_ADAPTER_MODE || "none";
        let changed: Buffer | undefined;
        try {
          const absolute = await out.profileFilename(targetId);
          if (!absolute || /[\\/]/.test(absolute)) throw new Error("Unsafe profile filename.");
          const file = await out.profileFilePath(targetId);
          changed = await readFile(file);
          if (adapter === "mihomo-reload" || adapter === "ui-sync") {
            const hostId = preview.wholeProfile === false
              ? (preview.effectiveBaseId && preview.effectiveBaseId !== targetId ? preview.effectiveBaseId : (indexData.current && indexData.current !== targetId ? indexData.current : p.id))
              : targetId;
            appResult = await reloadMihomoRuntime(out, indexData, hostId, v, signal, { syncUiPreview: adapter === "ui-sync" });
          } else if (adapter !== "none") {
            const cmd = process.env.CLASH_VERGE_ADAPTER_BIN;
            if (!cmd || !path.isAbsolute(cmd)) throw new Error("CLASH_VERGE_ADAPTER_BIN must be an absolute path.");
            const r = await runProcess(cmd, [targetId, hash(changed)], 15000, { ...process.env, NO_PROXY: "*" }, signal);
            if (!r.ok || !r.stdout.includes(hash(changed))) throw new Error("Application adapter did not confirm profile application. The file is written; runtime may be stale. Check the app and use restore ticket.");
            appResult = { applied: true, adapter: adapter, digest: hash(changed), pid: targetId, confirmation: r.stdout.slice(0, 1000) };
          }
          await out.writeJournal((j) => { j.backups.find((b: any) => b.id === preview.id).state = adapter === "none" ? "awaiting-app-apply" : "applied"; });
          return { ok: true, applied: adapter !== "none", preview_id: preview.id, rollback_ticket: preview.txn, source: source({ id: targetId, sha: hash(changed) }), application: appResult, ...(adapter === "none" ? { note: "Preview is confirmed and saved to the profile. Restart/reload through the Clash Verge Rev UI or a separately configured reliable adapter before validating live behavior; no adapter was configured." } : {}) };
        } catch (e) {
          try {
            if (changed) {
              const original = await readFile(path.join(out.paths.backups, `${preview.id}.original`));
              const file = await out.profileFilePath(targetId);
              const current = await readFile(file);
              if (hash(current) !== hash(changed)) throw new Error("CONFLICT: profile was edited while adapter ran.");
              await out.atomic(file, original);
              await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); b.state = "application-failed"; j.active = null; });
            }
          } catch (inner) {
            await out.writeJournal((j) => { const b = j.backups.find((b: any) => b.id === preview.id); b.state = "application-and-rollback-failed"; b.applied = false; j.active = null; });
            throw new Error(`SAFE_EXIT: application failed (${redactText(e, 300)}); rollback failed (${redactText(inner, 300)}).`);
          }
          throw new Error(`SAFE_EXIT: application did not complete; profile restored where possible. ${redactText(e, 800)}`);
        }
      }

      if (v.source && !["candidate", "file"].includes(v.source)) throw new Error("Unsupported source.");

      // Declarative policy recipe or cross-layer ruleset action -> expands into an atomic multi-companion bundle
      let effectiveChanges = v.changes;
      let effectiveLabel = v.label;
      if (typeof v.recipe === "string") {
        if (v.changes || v.companion || v.action || v.patch || v.raw_yaml !== undefined || v.profile_based_on) {
          throw new Error("When recipe is provided, omit changes, companion, action, patch, raw_yaml, and profile_based_on.");
        }
        const expanded = await expandPolicyRecipe(out, v.recipe, { ...object(v.recipe_spec), profile: p.id });
        effectiveChanges = expanded.changes;
        effectiveLabel = effectiveLabel || expanded.label;
      } else if (v.action === "upsert_ruleset" || v.action === "remove_ruleset") {
        if (v.changes || v.patch || v.raw_yaml !== undefined || v.profile_based_on) {
          throw new Error(`When action='${v.action}' is provided, omit changes, patch, raw_yaml, and profile_based_on.`);
        }
        const expanded = expandRulesetBundleSteps(p, v.action, v.ruleset_spec);
        effectiveChanges = expanded.changes;
        effectiveLabel = effectiveLabel || expanded.label;
      } else if (v.action === "upsert_chained_proxy" || v.action === "remove_chained_proxy") {
        if (v.changes || v.patch || v.raw_yaml !== undefined || v.profile_based_on) {
          throw new Error(`When action='${v.action}' is provided, omit changes, patch, raw_yaml, and profile_based_on.`);
        }
        const expanded = expandChainedProxyBundleSteps(p, v.action, v.chained_proxy_spec);
        effectiveChanges = expanded.changes;
        effectiveLabel = effectiveLabel || expanded.label;
      } else if (
        Array.isArray(effectiveChanges)
        && effectiveChanges.some((s: any) => (["upsert_ruleset", "remove_ruleset", "upsert_chained_proxy", "remove_chained_proxy"].includes(s?.action)) && !s?.companion)
      ) {
        const flattened: Record<string, any>[] = [];
        for (const s of effectiveChanges) {
          if ((s?.action === "upsert_ruleset" || s?.action === "remove_ruleset") && !s?.companion) {
            const expanded = expandRulesetBundleSteps(p, s.action, s.ruleset_spec);
            flattened.push(...expanded.changes);
          } else if ((s?.action === "upsert_chained_proxy" || s?.action === "remove_chained_proxy") && !s?.companion) {
            const expanded = expandChainedProxyBundleSteps(p, s.action, s.chained_proxy_spec);
            flattened.push(...expanded.changes);
          } else {
            flattened.push(s);
          }
        }
        effectiveChanges = flattened;
      }

      // Multi-file atomic bundle preview
      if (Array.isArray(effectiveChanges)) {
        if (
          !v.recipe
          && !["upsert_ruleset", "remove_ruleset", "upsert_chained_proxy", "remove_chained_proxy"].includes(v.action)
          && (v.companion || v.action || v.patch || v.raw_yaml !== undefined || v.profile_based_on)
        ) {
          throw new Error("When changes[] is provided, omit top-level companion, action, patch, raw_yaml, and profile_based_on.");
        }
        if (!["local", "remote"].includes(p.item.type)) throw new Error("Bundle preview requires a local or remote host profile.");
        const stagedOverrides = new Map<string, Record<string, any>>();
        const stagedMeta = new Map<string, { companion: "rules" | "proxies" | "groups" | "merge"; targetId: string; baseSha: string; baseText: string; guard: string[]; text: string }>();
        const order: string[] = [];
        for (const step of effectiveChanges) {
          const resolved = await resolveCompanionStep(out, indexData, p, base.data, step, stagedOverrides);
          const existing = stagedMeta.get(resolved.targetId);
          if (!existing) {
            order.push(resolved.targetId);
            stagedMeta.set(resolved.targetId, resolved);
          } else {
            existing.text = resolved.text;
          }
          stagedOverrides.set(resolved.targetId, resolved.data);
        }
        const items = order.map((tid) => {
          const m = stagedMeta.get(tid)!;
          return { targetId: m.targetId, companion: m.companion, baseSha: m.baseSha, baseText: m.baseText, text: m.text };
        });
        const rendered = await synthesizeVergeRender(out, indexData, p.id, stagedOverrides);
        if (!rendered) throw new Error("Unable to synthesize effective configuration for bundle.");
        const b = await out.bundleSnapshot(items, rendered.yaml, effectiveLabel || "reviewed multi-companion bundle", p.id, rendered.findings, signal);
        if (!b.validation.valid) {
          return { valid: false, bundle: true, ...(v.recipe ? { recipe: v.recipe } : {}), findings: b.validation.findings, dryRun: true, applied: false };
        }
        const diffs = items.map((it) => ({ targetId: it.targetId, companion: it.companion, diff: diffPreview(it.baseText, it.text) }));
        const txn = `${Buffer.from(b.id).toString("hex").slice(-24)}${hash(`${b.id}:${b.sha}`).slice(0, 24)}`;
        await out.writeJournal((j) => {
          const x = j.backups.find((e: any) => e.id === b.id);
          x.txn = txn; x.diffs = diffs; x.previewOnly = true; x.state = "preview";
          if (v.recipe) x.recipe = v.recipe;
        });
        return {
          preview_id: b.id,
          confirm_preview: txn,
          bundle: true,
          ...(v.recipe ? { recipe: v.recipe } : {}),
          valid: true,
          dryRun: true,
          validateApply: v.validateApply === true,
          validation: b.validation,
          summary: b.validation.summary,
          targets: b.bundle.map((it) => ({ companion: it.companion, base: source({ id: it.targetId, sha: it.baseSha }), candidate: source({ id: it.targetId, sha: it.sha }) })),
          diffs,
          runtimeChanged: false,
          note: "Dry-run bundle only. Apply in a separate call with preview_id and confirm_preview to atomically write all companion files.",
        };
      }

      // Single-target preview (supports companion actions, profile actions, rooted patch, merge raw_yaml, or profile_based_on)
      let text = base.text;
      let diffBaseText = base.text;
      let targetId = p.id;
      let wholeProfile = true;
      let baseSha = base.sha;
      let guard: string[] = [];
      let companionKind: "rules" | "proxies" | "groups" | "merge" | undefined;

      if (v.action && COMPANION_ACTIONS.has(v.action)) {
        if (v.patch || v.raw_yaml !== undefined || v.profile_based_on) throw new Error("Choose action, patch, raw_yaml, or profile_based_on separately.");
        const resolved = await resolveCompanionStep(out, indexData, p, base.data, v, new Map());
        targetId = resolved.targetId;
        wholeProfile = false;
        baseSha = resolved.baseSha;
        diffBaseText = resolved.baseText;
        companionKind = resolved.companion;
        guard = resolved.guard;
        text = resolved.text;
      } else {
        if (v.companion && !v.raw_yaml) {
          const kind = v.companion;
          if (!["rules", "proxies", "groups"].includes(kind)) throw new Error("Only prepend/append/delete companions are edited by this rooted path. Pass raw_yaml or action:'configure_dns' with companion:'merge' for merge overlay review.");
          const cid = p.item.option?.[kind]; if (typeof cid !== "string") throw new Error("This profile has no linked companion of that kind.");
          const companion = await out.relatedProfile(cid);
          targetId = cid; wholeProfile = false; baseSha = companion.sha; diffBaseText = companion.text; companionKind = kind;
          guard = companion.data.delete ?? []; text = applyPatch(companion.text, v.patch ?? { set: {} });
        } else if (v.companion === "merge" && v.raw_yaml !== undefined) {
          const cid = p.item.option?.merge; if (typeof cid !== "string") throw new Error("This profile has no linked companion of that kind.");
          const companion = await out.relatedProfile(cid);
          targetId = cid; wholeProfile = false; baseSha = companion.sha; diffBaseText = companion.text; companionKind = "merge";
        } else if (!v.companion && ["rules", "proxies", "groups", "merge"].includes(p.item.type)) {
          wholeProfile = false; companionKind = p.item.type;
          if (companionKind !== "merge") guard = base.data.delete ?? [];
        } else if (v.profile_based_on) {
          if (!/^b-[A-Za-z0-9-]+$/.test(v.profile_based_on)) throw new Error("Invalid backup identifier.");
          text = await readFile(path.join(out.paths.backups, `${v.profile_based_on}.yaml`), "utf8");
        }
        if (v.profile_based_on && v.raw_yaml !== undefined && v.patch) throw new Error("Use only one of profile_based_on, raw_yaml or patch.");
        if (v.companion && (v.action || v.profile_based_on || (v.raw_yaml !== undefined && v.companion !== "merge"))) throw new Error("Companion edits accept a companion action, a rooted patch, or raw_yaml for companion='merge'.");
        if (!wholeProfile && v.companion && v.companion !== "merge" && !v.patch) throw new Error("Pass a rooted companion patch or companion action.");
        if (v.patch && !v.companion) text = applyPatch(text, v.patch);
        else if (v.action) text = applyAction(text, v.action, v.domain, v.target, v.group, v.ips);
        if (v.action && v.patch) throw new Error("Choose action or patch, not both.");
        if (v.action && (v.profile_based_on || v.raw_yaml || !wholeProfile)) throw new Error("Profile actions modify the selected local profile directly; use companion actions (upsert_group, prepend_rules, remove_rules, configure_dns) for remote/companion layers.");
        if (v.raw_yaml !== undefined) {
          const parsedRaw = parseConfig(v.raw_yaml).data;
          if (companionKind === "merge") assertSafeMergeOverlay(parsedRaw);
          for (const f of validateConfig(parsedRaw)) if (f.code === "MODE_NOT_SAFE") throw new Error("MODE_MUTATION_REJECTED: not a permitted persistent mode.");
          text = v.raw_yaml;
        }
        if (v.raw_yaml !== undefined && v.profile_based_on) throw new Error("Use exactly one of raw_yaml or profile_based_on.");
        if (v.patch && (v.raw_yaml !== undefined || v.profile_based_on)) throw new Error("Choose patch, raw_yaml, or profile_based_on separately.");
      }

      let renderedResult: { yaml: string; findings: Finding[] } | undefined;
      if (!wholeProfile) {
        const inner = parseConfig(text).data;
        if (companionKind !== "merge") {
          if (Array.isArray(inner.delete) && inner.delete.length !== guard.length) throw new Error("Deleting existing rule/group entries expands beyond a rooted edit; use a complete reviewed profile instead.");
          if (inner.delete !== undefined && JSON.stringify(inner.delete) !== JSON.stringify(guard)) throw new Error("Existing delete selectors must not be altered; use explicit profile-level review.");
        }
        const hostId = p.id === targetId ? (indexData.current && indexData.current !== targetId ? indexData.current : undefined) : p.id;
        renderedResult = await synthesizeVergeRender(out, indexData, hostId, new Map([[targetId, inner]]));
      }
      const b = await out.candidateSnapshot(text, isApply ? "initially empty backup" : (v.label || "reviewed configuration change"), p.id, { previewOnly: true, baseSha, originalBackup: isApply ? null : targetId, targetId, wholeProfile, companionKind, effectiveBaseId: p.id });
      let effectiveValidation = b.validation;
      if (renderedResult) {
        const eff = await out.validateCandidate(renderedResult.yaml, true, signal);
        const mergedFindings = [...eff.findings, ...renderedResult.findings];
        effectiveValidation = { ...eff, valid: !mergedFindings.some((f) => f.level === "error"), findings: mergedFindings };
      }
      if (b.validation.valid && effectiveValidation.valid && !isApply) {
        const delta = diffPreview(diffBaseText, text);
        const txn = `${Buffer.from(b.id).toString("hex").slice(-24)}${hash(`${b.id}:${baseSha}:${b.sha}`).slice(0, 24)}`;
        await out.writeJournal((j) => { const x = j.backups.find((x: any) => x.id === b.id); x.txn = txn; x.originalSha = baseSha; x.delta = delta; x.previewOnly = true; x.state = "preview"; });
        return { preview_id: b.id, confirm_preview: txn, valid: true, dryRun: true, validateApply: v.validateApply === true, validation: effectiveValidation, summary: effectiveValidation.summary, diff: delta, base: source({ id: targetId, sha: baseSha }), candidate: source({ id: targetId, sha: b.sha }), runtimeChanged: false, note: "Dry-run only. Apply in a separate call. Merge/script layers may change effective behavior; a preview does not prove live egress or preserve unrelated traffic." };
      }
      const failed = !b.validation.valid ? b.validation : effectiveValidation;
      if (!failed.valid) {
        await out.writeJournal((j) => { const x = j.backups.find((x: any) => x.id === b.id); if (x) x.validated = false; });
        return { valid: false, findings: failed.findings, dryRun: true, applied: false };
      }
      throw new Error("Use preview_change first, then apply_change with its two tokens. Profile backups are validated retention artifacts, not runtime flips.");
    });
  }
  if (name === "rollback_change") {
    confirmation(v.confirm);
    const liveClient = await client(out, v, signal);
    const target = await liveClient.get("/configs");
    if (!target || typeof target.mode !== "string") throw new Error("Cannot verify live controller before rollback.");
    const adapterMode = process.env.CLASH_VERGE_ADAPTER_MODE || "none";
    await out.rollbackConfig(v.backup_id, v.txn, async (_text, targetId) => {
      if (adapterMode === "app-confirm") {
        const bin = process.env.CLASH_VERGE_ADAPTER_BIN;
        if (!bin || !path.isAbsolute(bin)) throw new Error("Missing rollback adapter executable.");
        const file = await out.profileFilePath(targetId);
        const digest = hash(await readFile(file));
        const r = await runProcess(bin, ["rollback", v.backup_id, digest], 15000, { ...process.env, NO_PROXY: "*" }, signal);
        if (!r.ok || !r.stdout.includes(digest)) throw new Error("Adapter did not confirm rollback reload.");
      }
    });
    if (adapterMode === "mihomo-reload" || adapterMode === "ui-sync") {
      const idx = await out.profileIndex();
      const hostId = pid(v.profile) || idx.current;
      if (hostId) await reloadMihomoRuntime(out, idx, hostId, v, signal, { syncUiPreview: adapterMode === "ui-sync" });
    }
    return { rolledBack: true, backup_id: v.backup_id, liveReload: adapterMode === "app-confirm" || adapterMode === "mihomo-reload" || adapterMode === "ui-sync" };
  }
  if (name === "set_proxy") {
    confirmation(v.confirm);
    const c = await client(out, v, signal);
    const [proxies] = await Promise.all([c.get("/proxies"), c.get("/configs")]);
    const groups = Object.values(proxies.proxies ?? {}) as any[];
    const g = groups.find((x) => x.name === v.group && Array.isArray(x.all));
    if (!g || ["URLTest", "Fallback", "LoadBalance"].includes(g.type)) throw new Error("Only an explicit selector group can be changed; automatic groups follow health checks.");
    const target = groups.find((x) => x.name === v.target); if (!target) throw new Error("Target is not a configured outbound.");
    if (v.selector_only === false) throw new Error("Proxy selection edits are selector-only; use preview_change for other groups.");
    if (v.domain) throw new Error("DOMAIN_VERIFICATION_DISABLED: this selector operation is group-wide. Use preview_change for a domain-specific rule; use domain-free set_proxy only with the user's consent for the whole group.");
    if (!g.all.includes(v.target)) throw new Error("Target is not a member of this selector.");
    await c.put(`/proxies/${enc(v.group)}`, { name: v.target });
    const now = (await c.get(`/proxies/${enc(v.group)}`)).now;
    if (now !== v.target) throw new Error("Controller did not confirm selector state.");
    return { group: g.name, previous: g.now, selected: now, liveApplied: true, note: "A selector change affects shared connections, not only the requested domain. Use preview_change for a persistent per-domain rule; no reload or connection teardown was requested.", closedConnections: false };
  }
  if (name === "select_fastest_proxy") {
    return await handleSelectFastestProxy(out, v, signal);
  }
  if (name === "select_optimal_proxy") {
    return await handleSelectOptimalProxy(out, v, signal);
  }
  if (name === "configure_tun_posture") {
    return await handleConfigureTunPosture(out, v);
  }
  if (name === "set_mode") {
    confirmation(v.confirm);
    const c = await client(out, v, signal); const before = await c.get("/configs");
    if (String(v.mode).toLowerCase() === "global") throw new Error("POLICY_REJECTED: global is disabled in this daily-use server; use a named selector and a domain rule in preview_change.");
    if (!["rule", "direct"].includes(v.mode)) throw new Error("Only a temporary switch between rule and direct is offered; use a preview for persistence. Direct bypasses rules.");
    if (v.temporary !== true) throw new Error("Mode switches are runtime-only and require temporary: true. Persist reviewable config through preview_change.");
    await c.patch("/configs", { mode: v.mode });
    return { mode: (await c.get("/configs")).mode, previous: before.mode, liveApplied: true, temporary: true, warning: "Temporary only; app restarts or profile reload may restore the saved mode. Direct may require disabling system proxy and TUN manually if already captured.", changedSwitches: [] };
  }
  if (name === "set_network_switch") {
    confirmation(v.confirm);
    if (!["system_proxy", "tun"].includes(v.switch) || typeof v.enable !== "boolean") throw new Error("Invalid switch request.");
    if (v.profile || v.raw_yaml) throw new Error("Switch tool only changes Clash Verge switch files, not rules.");
    const c = await client(out, v, signal);
    const before = await c.get("/configs");
    if (before.mode === "global") throw new Error("POLICY_REJECTED: global is active. Restore rule mode in the UI before changing network capture.");
    if (v.switch === "tun" && v.enable) {
      if (v.scope !== "explicit_offload") throw new Error("TUN_REQUIRES_SCOPE: choose explicit_offload and name only short-lived service processes.");
      if (!Array.isArray(v.processes) || v.processes.length < 1 || v.processes.length > 5 || v.processes.some((p: unknown) => typeof p !== "string" || !/^[A-Za-z0-9_. -]{1,80}$/.test(p))) throw new Error("List 1..5 exact process names for explicit offload, never shell metacharacters.");
      const current = await c.get("/rules");
      if (!(current.rules ?? []).some((r: any) => r.type === "ProcessName" && r.proxy === "DIRECT" && v.processes.includes(r.payload))) throw new Error("TUN_REQUIRES_DIRECT: install explicit process DIRECT rules through preview_change first. LAN and DNS alone do not exclude other applications.");
    }
    if (v.switch === "system_proxy" && v.enable && v.scope !== "explicit_offload") throw new Error("SYSTEM_PROXY_SCOPE: verify the existing bypass policy in the UI; prefer mixed-port with an explicit application proxy unless the system default must be captured.");
    const verge = parseConfig(await readFile(out.paths.verge, "utf8").catch(() => "{}")).data;
    const key = v.switch === "tun" ? "enable_tun_mode" : "enable_system_proxy";
    const backup = await out.candidateSnapshot(await readFile(out.paths.verge, "utf8").catch(() => "{}"), `switch ${v.switch}`, "verge", { kind: "verge" });
    const previous = verge[key] ?? false;
    const next = { ...verge, [key]: v.enable };
    await out.atomic(out.paths.verge, serializeConfig(next));
    const after = await c.get("/configs");
    return { switch: v.switch, requested: v.enable, previous, saved: true, runtimeVerified: v.switch === "tun" ? after.tun?.enable === v.enable : null, backup_id: backup.id, note: "Writing a native switch does not verify the OS setting or apply it. Change this switch in the app; verify OS /configs before relying on it. No system settings or TUN interface was touched directly." };
  }
  if (name === "inspect_connections") {
    const c = await client(out, v, signal); const limit = clamp(v.limit);
    if (v.close_id !== undefined && v.drain_domains !== undefined) {
      throw new Error("Choose either close_id or drain_domains, not both.");
    }
    if (v.close_id !== undefined) {
      confirmation(v.confirm);
      if (typeof v.close_id !== "string" || !/^[a-zA-Z0-9_-]{4,160}$/.test(v.close_id)) throw new Error("Invalid connection ID.");
      const snapshot = await c.get("/connections"); const target = (snapshot.connections ?? []).find((x: any) => x.id === v.close_id);
      if (!target) throw new Error("Connection is no longer active.");
      await c.delete(`/connections/${enc(v.close_id)}`);
      return { closedId: v.close_id, scope: "single_connection_only", liveApplied: true };
    }
    if (v.drain_domains !== undefined) {
      confirmation(v.confirm);
      if (!Array.isArray(v.drain_domains) || v.drain_domains.length < 1 || v.drain_domains.length > 5) {
        throw new Error("SCOPED_DRAIN_LIMIT: drain_domains requires 1..5 explicit domain suffixes; bulk-all drain is prohibited.");
      }
      const suffixes = v.drain_domains.map((d: unknown) => {
        const clean = typeof d === "string" ? ensureDomain(d.trim().replace(/^\+\./, "").replace(/^\./, "")) : null;
        if (!clean || !isAllowedDrainSuffix(clean)) throw new Error(`Invalid drain domain '${String(d)}'; wildcards, generic public TLDs, or IP literals are rejected.`);
        return clean;
      });
      const maxClose = Math.max(1, Math.min(50, Math.trunc(v.max_close ?? 25)));
      const snapshot = await c.get("/connections");
      const allConns: any[] = Array.isArray(snapshot.connections) ? snapshot.connections : [];
      const matching = allConns.filter((x) => {
        const h = String(x?.metadata?.host || x?.metadata?.sniffHost || "").toLowerCase().replace(/\.$/, "");
        if (!h) return false;
        return suffixes.some((suf) => h === suf || h.endsWith(`.${suf}`));
      });
      const toClose = matching.slice(0, maxClose);
      const closedIds: string[] = [];
      for (const conn of toClose) {
        if (typeof conn?.id === "string" && /^[a-zA-Z0-9_-]{4,160}$/.test(conn.id)) {
          await c.delete(`/connections/${enc(conn.id)}`).catch(() => null);
          closedIds.push(conn.id);
        }
      }
      return {
        scope: "scoped_domain_drain",
        domains: suffixes,
        matchedCount: matching.length,
        closedCount: closedIds.length,
        capped: matching.length > maxClose,
        closedIds,
        liveApplied: true,
        note: "Closed only connections matching the requested domain suffixes; unrelated connections were untouched.",
      };
    }
    const snapshot = await c.get("/connections"); const host = v.host?.replace(/\.$/i, "").toLowerCase();
    if (v.host !== undefined && !ensureDomain(v.host)) throw new Error("Invalid host filter.");
    let rows = snapshot.connections ?? [];
    if (host) rows = rows.filter((x: any) => x.metadata?.host?.toLowerCase() === host || x.metadata?.sniffHost?.toLowerCase() === host || ((x.metadata?.destinationIP === v.resolvedIp || x.metadata?.destinationIP === v.ip) && Boolean(v.resolvedIp || v.ip)));
    if (v.rule) rows = rows.filter((x: any) => x.rule === v.rule);
    return { closeableCount: snapshot.connections?.length ?? 0, matched: rows.length, connections: clip(rows, limit).map((x: any) => ({ id: String(x.id), host: x.metadata?.host || x.metadata?.sniffHost || null, destination: x.metadata?.destinationIP || null, destinationPort: x.metadata?.destinationPort || null, process: x.metadata?.process || x.metadata?.processPath || null, network: x.metadata?.network || null, type: x.metadata?.type || null, rule: x.rule || null, rulePayload: x.rulePayload || null, chains: Array.isArray(x.chains) ? x.chains : [], startedAt: x.start || null })), truncated: rows.length > limit, note: "Active connections only. Existing connections may continue on a previous selector; no live connections closed." };
  }
  if (name === "inspect_rules") {
    const c = await client(out, v, signal); const limit = clamp(v.limit);
    const result = await c.get("/rules"); const rules = result.rules ?? [];
    if (!Array.isArray(rules) || rules.some((r: any) => typeof r.type !== "string" || typeof r.proxy !== "string")) throw new Error("Unexpected rules response.");
    const query = typeof v.domain === "string" ? v.domain.toLowerCase().replace(/\.$/, "") : undefined; if (v.domain && !ensureDomain(v.domain)) throw new Error("Invalid domain.");
    const ipQuery = typeof v.ip === "string" && v.ip.trim() ? v.ip.trim() : undefined;
    if (ipQuery && !ipToBytes(ipQuery)) throw new Error("Invalid IP literal.");
    const netQuery = typeof v.network === "string" ? v.network.toLowerCase() as "tcp" | "udp" : undefined;
    if (netQuery && netQuery !== "tcp" && netQuery !== "udp") throw new Error("Invalid network; expected 'tcp' or 'udp'.");
    const dstPort = v.dst_port !== undefined ? Number(v.dst_port) : undefined;
    if (dstPort !== undefined && (!Number.isInteger(dstPort) || dstPort < 1 || dstPort > 65535)) throw new Error("Invalid dst_port.");
    const srcPort = v.src_port !== undefined ? Number(v.src_port) : undefined;
    if (srcPort !== undefined && (!Number.isInteger(srcPort) || srcPort < 1 || srcPort > 65535)) throw new Error("Invalid src_port.");
    const procQuery = typeof v.process_name === "string" && v.process_name.trim() ? v.process_name.trim() : undefined;
    const offset = Math.max(0, Math.trunc(v.offset || 0));
    const hasFilter = Boolean(query || ipQuery || netQuery || dstPort !== undefined || srcPort !== undefined || procQuery);
    const geo = query && v.include_geosite !== false ? await loadGeoSite(out.paths.root) : undefined;
    const geoip = ipQuery && v.include_geoip !== false ? await loadGeoIp(out.paths.root) : undefined;
    const countryMmdb = ipQuery && v.include_geoip !== false ? await loadMmdb(out.paths.root, "country") : undefined;
    const asnMmdb = ipQuery && v.include_geoip !== false ? await loadMmdb(out.paths.root, "asn") : undefined;
    const ruleSets = hasFilter && v.include_ruleset !== false ? await loadProfileRuleSets(out, v.profile) : undefined;
    const extraDims: RuleQueryDims = { network: netQuery, dstPort, srcPort, processName: procQuery };
    const matched = hasFilter ? rules.filter((r: any) => runtimeRuleMatchesTarget(r, query, ipQuery, geo, geoip, countryMmdb, asnMmdb, ruleSets?.sets, extraDims)) : rules;
    const formatRule = (r: any) => ({ index: r.index, type: r.type, payload: r.payload, proxy: r.proxy, extra: r.extra ? { hitCount: r.extra.hitCount, disabled: r.extra.disabled, hitAt: r.extra.hitAt } : null });
    const firstActive = hasFilter ? matched.find((r: any) => !r.extra?.disabled) : undefined;
    return {
      passive: true,
      matched: matched.length,
      total: rules.length,
      geositeEvaluated: Boolean(query && geo),
      geoipEvaluated: Boolean(ipQuery && (geoip || countryMmdb)),
      asnEvaluated: Boolean(ipQuery && asnMmdb),
      rulesetEvaluated: Boolean(hasFilter && ruleSets && ruleSets.loadedCount > 0),
      compoundEvaluated: hasFilter,
      ...(ruleSets && ruleSets.unverifiedBinary.length ? { binaryRuleSetsSkipped: ruleSets.unverifiedBinary } : {}),
      ...(hasFilter ? { firstMatch: firstActive ? formatRule(firstActive) : null } : {}),
      truncated: matched.slice(offset, offset + limit).length < matched.length && offset + limit < matched.length,
      rules: clip(matched.slice(offset, offset + limit).map(formatRule), limit),
      note: "Rule index/order comes from runtime where available. Evaluation covers explicit domain/CIDR/port/network/process rules, compound AND/OR/NOT (Logic) rules, GEOSITE, GEOIP, IP-ASN, cached YAML/text/.mrs RULE-SET files, and final MATCH.",
    };
  }
  if (name === "query_dns") return await handleQueryDns(out, v, signal);
  if (name === "test_delay") return await handleTestDelay(out, v, signal);
  if (name === "verify_route") return await handleVerifyRoute(out, v, signal);
  if (name === "read_logs") return await handleReadLogs(out, v, signal);
  if (name === "inspect_runtime_metrics") return await handleInspectRuntimeMetrics(out, v, signal);
  if (name === "subscription_quota") return await handleSubscriptionQuota(out, pid(v.profile));
  if (name === "flush_dns_cache") return await handleFlushDnsCache(out, v, signal);
  if (name === "selector_snapshot") return await handleSelectorSnapshot(out, v, signal);
  if (name === "audit_routing") {
    if (!Array.isArray(v.domains) || v.domains.length < 1 || v.domains.length > 30) {
      throw new Error("audit_routing requires 1..30 domains.");
    }
    const cleanDomains = v.domains.map((d: unknown) => {
      const clean = typeof d === "string" ? ensureDomain(d.trim().replace(/\.$/, "")) : null;
      if (!clean) throw new Error(`Invalid domain '${String(d)}' in audit_routing.`);
      return clean;
    });
    const c = await client(out, v, signal);
    const rulesResp = await c.get("/rules");
    const rules: any[] = Array.isArray(rulesResp?.rules) ? rulesResp.rules : [];
    const resolveIp = v.resolve_ip !== false;
    const [geo, geoip, countryMmdb, asnMmdb, ruleSets] = await Promise.all([
      loadGeoSite(out.paths.root),
      loadGeoIp(out.paths.root),
      loadMmdb(out.paths.root, "country"),
      loadMmdb(out.paths.root, "asn"),
      loadProfileRuleSets(out, v.profile),
    ]);

    const resolvedIps = new Map<string, string | null>();
    if (resolveIp) {
      for (const dom of cleanDomains) {
        try {
          const r = await c.get(`/dns/query?name=${enc(dom)}&type=A`);
          const firstA = (Array.isArray(r?.Answer) ? r.Answer : []).find((a: any) => a?.type === 1 && typeof a?.data === "string" && ipToBytes(a.data));
          resolvedIps.set(dom, firstA ? firstA.data : null);
        } catch {
          resolvedIps.set(dom, null);
        }
      }
    }

    const netQuery = typeof v.network === "string" ? v.network.toLowerCase() as "tcp" | "udp" : undefined;
    const dstPort = v.dst_port !== undefined ? Number(v.dst_port) : undefined;
    const extraDims: RuleQueryDims = { network: netQuery, dstPort };
    const byTarget: Record<string, number> = {};
    const results = cleanDomains.map((dom) => {
      const ip = resolvedIps.get(dom) ?? undefined;
      const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, ip, geo, geoip, countryMmdb, asnMmdb, ruleSets.sets, extraDims));
      const target = hit?.proxy ?? "UNMATCHED";
      byTarget[target] = (byTarget[target] ?? 0) + 1;
      return {
        domain: dom,
        resolvedIp: ip ?? null,
        matched: Boolean(hit),
        ruleIndex: hit?.index ?? null,
        ruleType: hit?.type ?? null,
        rulePayload: hit?.payload ?? null,
        target,
      };
    });

    return {
      totalDomains: cleanDomains.length,
      engines: {
        geosite: Boolean(geo),
        geoip: Boolean(geoip || countryMmdb),
        asn: Boolean(asnMmdb),
        rulesetsLoaded: ruleSets.loadedCount,
      },
      byTarget,
      results,
    };
  }
  if (name === "list_backups") return await handleListBackups(out, v);
  if (name === "diff_backup_versions") return await handleDiffBackupVersions(out, v);
  if (name === "diff_runtime") {
    const idx = await out.profileIndex();
    const sel = pid(v.profile) || idx.current;
    if (!sel) throw new Error("No current profile; call list_profiles.");
    const rendered = await synthesizeVergeRender(out, idx, sel, new Map());
    const diskData = rendered ? parseConfig(rendered.yaml).data : (await out.readProject(sel)).data;
    const c = await client(out, v, signal);
    const [liveConfigs, liveRulesResp, liveProxiesResp] = await Promise.all([
      c.get("/configs"),
      c.get("/rules"),
      c.get("/proxies"),
    ]);
    const report = computeRuntimeDiff(
      diskData,
      object(liveConfigs),
      Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [],
      object(liveProxiesResp?.proxies),
    );
    return {
      profile: sel,
      ...report,
      renderWarnings: rendered?.findings ?? [],
    };
  }
  if (name === "audit_companions") {
    return await handleAuditCompanions(out, pid(v.profile), loadCachedProviderCatalog);
  }
  if (name === "audit_ip_leak") {
    const idx = await out.profileIndex();
    const sel = pid(v.profile) || idx.current;
    if (!sel) throw new Error("No current profile; call list_profiles.");
    const rendered = await synthesizeVergeRender(out, idx, sel, new Map());
    const synthData = rendered ? parseConfig(rendered.yaml).data : (await out.readProject(sel)).data;
    const c = await client(out, v, signal);
    const [liveConfigs, liveRulesResp, liveProxiesResp] = await Promise.all([
      c.get("/configs"),
      c.get("/rules"),
      c.get("/proxies"),
    ]);
    const rules: any[] = Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [];
    const proxiesMap = object(liveProxiesResp?.proxies);
    const extraDomains: string[] = Array.isArray(v.extra_domains)
      ? v.extra_domains.map((d: unknown) => {
          const clean = typeof d === "string" ? ensureDomain(d.trim().replace(/\.$/, "")) : null;
          if (!clean) throw new Error(`Invalid domain '${String(d)}' in extra_domains.`);
          return clean;
        })
      : [];
    const probes = [...new Set([...DEFAULT_IP_CHECK_PROBES, ...extraDomains])];
    const [geo, ruleSets] = await Promise.all([
      loadGeoSite(out.paths.root),
      loadProfileRuleSets(out, sel),
    ]);

    const resolveChainLeaf = (startTarget: string): { finalOutbound: string; chain: string[] } => {
      const chain: string[] = [startTarget];
      let cur = startTarget;
      for (let depth = 0; depth < 8; depth++) {
        if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(cur)) break;
        const g = proxiesMap[cur];
        if (!g || typeof g.now !== "string" || !g.now) break;
        chain.push(g.now);
        cur = g.now;
      }
      return { finalOutbound: cur, chain };
    };

    const leakedSites: Array<{ domain: string; ruleIndex: number | null; ruleType: string | null; rulePayload: string | null; target: string; chain: string[] }> = [];
    const protectedSites: Array<{ domain: string; ruleIndex: number | null; ruleType: string | null; target: string; finalOutbound: string }> = [];

    for (const dom of probes) {
      const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets));
      const target = hit?.proxy ?? "DIRECT";
      const resolved = resolveChainLeaf(target);
      if (resolved.finalOutbound === "DIRECT") {
        leakedSites.push({
          domain: dom,
          ruleIndex: hit?.index ?? null,
          ruleType: hit?.type ?? null,
          rulePayload: hit?.payload ?? null,
          target,
          chain: resolved.chain,
        });
      } else {
        protectedSites.push({
          domain: dom,
          ruleIndex: hit?.index ?? null,
          ruleType: hit?.type ?? null,
          target,
          finalOutbound: resolved.finalOutbound,
        });
      }
    }

    const tunObj = { ...object(synthData.tun), ...object(liveConfigs?.tun) };
    const tunEnabled = Boolean(liveConfigs?.tun?.enable ?? synthData.tun?.enable);
    const strictRoute = Boolean(tunObj["strict-route"]);
    const dnsHijackList: string[] = Array.isArray(tunObj["dns-hijack"])
      ? tunObj["dns-hijack"].filter((x: unknown): x is string => typeof x === "string")
      : [];
    const hasAny53Hijack = dnsHijackList.some((h) => /(?:^|\/\/)(?:any|0\.0\.0\.0):53$/i.test(h.trim()));
    const tunMtu = typeof tunObj.mtu === "number" ? tunObj.mtu : null;

    const dnsObj = object(synthData.dns);
    const enhancedMode = String(dnsObj["enhanced-mode"] ?? "normal");
    const hasProxyFallback = Array.isArray(dnsObj.fallback) && dnsObj.fallback.some((s: unknown) => typeof s === "string" && s.includes("#"));
    const respectRules = dnsObj["respect-rules"] === true;
    const proxyServerNameservers: string[] = Array.isArray(dnsObj["proxy-server-nameserver"])
      ? dnsObj["proxy-server-nameserver"].filter((x: unknown): x is string => typeof x === "string")
      : [];
    const nsPolicyObj = object(dnsObj["nameserver-policy"]);

    // Inspect whether host profile has domain-based proxy servers without bootstrap DNS coverage
    const hostProjForDns = await out.readProject(sel).catch(() => null);
    const domainProxyServers = [...new Set(
      (Array.isArray(hostProjForDns?.data?.proxies) ? hostProjForDns!.data.proxies : [])
        .map((p: any) => (typeof p?.server === "string" ? p.server.trim().toLowerCase() : ""))
        .filter((s: string) => s.length > 0 && isIP(s) === 0 && !isLoopback(s) && s !== "localhost"),
    )];
    const primaryNameservers: string[] = Array.isArray(dnsObj.nameserver)
      ? dnsObj.nameserver.filter((x: unknown): x is string => typeof x === "string")
      : [];
    const primaryNsAllOverseasOrTunneled = primaryNameservers.length > 0 && primaryNameservers.every(
      (u) => u.includes("#") || /1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9|dns\.google|cloudflare-dns\.com|quad9\.net/i.test(u),
    );
    const uncoveredProviderServers = domainProxyServers.filter((srv) => {
      const coveredByPolicy = Object.keys(nsPolicyObj).some((pat) => {
        const cleanPat = pat.toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
        return srv === cleanPat || srv.endsWith(`.${cleanPat}`);
      });
      return !coveredByPolicy;
    });
    const bootstrapDnsRisk = (respectRules && proxyServerNameservers.length === 0)
      || (primaryNsAllOverseasOrTunneled && proxyServerNameservers.length === 0 && uncoveredProviderServers.length > 0);

    // Pure-Node (zero subprocess) host multi-homed & global IPv6 interface check
    const rawIfaces = networkInterfaces();
    let activeExternalInterfaceCount = 0;
    let hasPhysicalGlobalIpv6 = false;
    for (const [ifName, addrs] of Object.entries(rawIfaces)) {
      if (!Array.isArray(addrs)) continue;
      const nonInternal = addrs.filter((a) => !a.internal);
      if (nonInternal.length === 0) continue;
      activeExternalInterfaceCount++;
      const isTunAdapter = /mihomo|meta|clash|utun|tun|wintun|sing-box/i.test(ifName);
      if (!isTunAdapter) {
        for (const a of nonInternal) {
          if (a.family === "IPv6" && !a.address.toLowerCase().startsWith("fe80:") && !a.address.toLowerCase().startsWith("fc") && !a.address.toLowerCase().startsWith("fd")) {
            hasPhysicalGlobalIpv6 = true;
          }
        }
      }
    }

    const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];
    if (leakedSites.length > 0) {
      vectors.push({
        code: "IP_CHECK_DIRECT_RULE_LEAK",
        severity: "high",
        detail: `${leakedSites.length} IP-check/leak-test domains (including ${leakedSites.slice(0, 4).map((x) => x.domain).join(", ")}) resolve to DIRECT and expose your real ISP IP.`,
        remediation: "Prepend high-priority proxy rules for these IP-check domains via preview_change (see suggestedPreviewArgs).",
      });
    }
    if (tunEnabled && !strictRoute) {
      vectors.push({
        code: "TUN_SOFT_ROUTE_INTERFACE_LEAK",
        severity: "medium",
        detail: "TUN is active with strict-route:false. Applications or WebRTC STUN sockets that bind directly to your physical Wi-Fi/Ethernet IP can bypass the TUN default route and reveal your real IP.",
        remediation: "Enable strict_route:true via configure_tun_posture (see suggestedTunPostureArgs).",
      });
    }
    if (tunEnabled && !hasAny53Hijack) {
      vectors.push({
        code: "TUN_DNS_HIJACK_MISSING_ANY53",
        severity: "high",
        detail: `TUN is active but tun.dns-hijack (${JSON.stringify(dnsHijackList)}) does not intercept 'any:53'. Applications with hardcoded DNS (8.8.8.8:53 / 114.114.114.114:53) or OS parallel resolvers can bypass Mihomo DNS and leak domain queries directly to your ISP.`,
        remediation: "Set dns_hijack:['any:53'] via configure_tun_posture (see suggestedTunPostureArgs).",
      });
    }
    if (tunEnabled && tunMtu !== null && tunMtu > 1500) {
      vectors.push({
        code: "TUN_MTU_FRAGMENTATION_RISK",
        severity: "info",
        detail: `TUN MTU is set to ${tunMtu} (> 1500). Nested proxy encapsulation over standard 1500-byte Ethernet / 1492-byte PPPoE broadband can cause PMTU blackholes, TLS stalls, and distinct packet-fragmentation signatures.`,
        remediation: "Set mtu:1400 (or 1420) via configure_tun_posture.",
      });
    }
    if (bootstrapDnsRisk) {
      vectors.push({
        code: "PROVIDER_BOOTSTRAP_DNS_DEADLOCK_OR_LEAK",
        severity: "high",
        detail: "Primary DNS uses overseas/tunneled resolvers (or respect-rules:true) while proxy-server-nameserver is empty and proxy server entry domains are not covered by nameserver-policy. This causes chicken-and-egg bootstrap deadlocks or plaintext fallback leaks.",
        remediation: "Configure domestic DoH/DNS in proxy-server-nameserver (e.g. ['https://doh.pub/dns-query', '223.5.5.5']) or preserve provider nameserver-policy.",
      });
    }
    if (process.platform === "win32" && tunEnabled && activeExternalInterfaceCount >= 2 && (!strictRoute || !hasAny53Hijack || (hasPhysicalGlobalIpv6 && dnsObj.ipv6 !== false))) {
      vectors.push({
        code: "WINDOWS_MULTI_HOMED_DNS_ESCAPE_RISK",
        severity: (!strictRoute || !hasAny53Hijack) ? "medium" : "info",
        detail: `Windows has ${activeExternalInterfaceCount} active external interfaces${hasPhysicalGlobalIpv6 ? " (with physical global IPv6)" : ""}. Windows Smart Multi-Homed Name Resolution (SMHNR) dispatches DNS queries across all interfaces in parallel unless TUN enforces strict-route:true + dns-hijack:['any:53'] and dns.ipv6:false.`,
        remediation: "Enforce strict_route:true + dns_hijack:['any:53'] via configure_tun_posture and set dns.ipv6:false in merge companion.",
      });
    }
    if (enhancedMode !== "fake-ip") {
      vectors.push({
        code: "DNS_NOT_FAKE_IP",
        severity: "medium",
        detail: `DNS enhanced-mode is '${enhancedMode}' rather than 'fake-ip'; real IP connections may trigger GEOIP,CN,DIRECT or physical interface binding leaks.`,
        remediation: "Use enhanced-mode: fake-ip in merge DNS configuration.",
      });
    }
    if (!hasProxyFallback) {
      vectors.push({
        code: "DNS_FALLBACK_NOT_TUNNELED",
        severity: "info",
        detail: "DNS fallback servers do not specify a '#ProxyGroup' outbound fragment; overseas DNS queries could egress directly.",
        remediation: "Configure DoH fallback servers with '#<ProxyGroup>' in merge companion.",
      });
    }

    const defaultGroup = typeof v.target_group === "string" && v.target_group.trim()
      ? v.target_group.trim()
      : (proxiesMap["US-Fallback"] ? "US-Fallback" : (proxiesMap["Proxy"] ? "Proxy" : Object.keys(proxiesMap).find((k) => proxiesMap[k]?.type === "Selector" && k !== "GLOBAL") || "Proxy"));

    const fixSuffixes = [...new Set(leakedSites.map((s) => {
      const parts = s.domain.split(".");
      return parts.length > 2 && parts[0] === "www" ? parts.slice(1).join(".") : (s.ruleType?.toUpperCase().replace(/-/g, "") === "DOMAINSUFFIX" && s.rulePayload ? String(s.rulePayload) : s.domain);
    }))];
    const fixRules = fixSuffixes.map((suf) => `DOMAIN-SUFFIX,${suf},${defaultGroup}`);

    const needTunPostureFix = tunEnabled && (!strictRoute || !hasAny53Hijack || (tunMtu !== null && tunMtu > 1500));

    return {
      profile: sel,
      leakDetected: vectors.some((vec) => vec.severity === "high" || vec.severity === "medium"),
      posture: {
        mode: liveConfigs?.mode ?? null,
        tunEnabled,
        strictRoute,
        dnsHijackAny53: hasAny53Hijack,
        tunMtu,
        dnsEnhancedMode: enhancedMode,
        dnsFallbackTunneled: hasProxyFallback,
        bootstrapDnsSafe: !bootstrapDnsRisk,
        activeExternalInterfaces: activeExternalInterfaceCount,
        physicalGlobalIpv6Detected: hasPhysicalGlobalIpv6,
      },
      vectors,
      leakedSites,
      protectedCount: protectedSites.length,
      suggestedPreviewArgs: fixRules.length > 0
        ? {
            profile: sel,
            action: "prepend_rules",
            label: `Route ${fixRules.length} IP-check domains through ${defaultGroup} to prevent real-IP exposure`,
            rules: fixRules,
          }
        : null,
      suggestedTunPostureArgs: needTunPostureFix
        ? {
            action: "preview",
            ...(!strictRoute ? { strict_route: true } : {}),
            ...(!hasAny53Hijack ? { dns_hijack: ["any:53"] } : {}),
            ...(tunMtu !== null && tunMtu > 1500 ? { mtu: 1400 } : {}),
          }
        : null,
    };
  }
  if (name === "audit_captcha_friction") {
    const idx = await out.profileIndex();
    const sel = pid(v.profile) || idx.current;
    if (!sel) throw new Error("No current profile; call list_profiles.");
    const hostItem = idx.items.find((i: any) => i.uid === sel);
    const rendered = await synthesizeVergeRender(out, idx, sel, new Map());
    const synthData = rendered ? parseConfig(rendered.yaml).data : (await out.readProject(sel)).data;
    const c = await client(out, v, signal);
    const [liveConfigs, liveRulesResp, liveProxiesResp] = await Promise.all([
      c.get("/configs"),
      c.get("/rules"),
      c.get("/proxies"),
    ]);
    const rules: any[] = Array.isArray(liveRulesResp?.rules) ? liveRulesResp.rules : [];
    const proxiesMap = object(liveProxiesResp?.proxies);
    const [geo, ruleSets] = await Promise.all([
      loadGeoSite(out.paths.root),
      loadProfileRuleSets(out, sel),
    ]);

    const resolveChainLeaf = (startTarget: string): { finalOutbound: string; chain: string[] } => {
      const chain: string[] = [startTarget];
      let cur = startTarget;
      for (let depth = 0; depth < 8; depth++) {
        if (["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(cur)) break;
        const g = proxiesMap[cur];
        if (!g || typeof g.now !== "string" || !g.now) break;
        chain.push(g.now);
        cur = g.now;
      }
      return { finalOutbound: cur, chain };
    };

    const matchRule = [...rules].reverse().find((r) => String(r?.type ?? "").toUpperCase() === "MATCH" && !r.extra?.disabled);
    const defaultBrowsingTarget = typeof v.browsing_group === "string" && v.browsing_group.trim()
      ? v.browsing_group.trim()
      : (proxiesMap["Proxy"] ? "Proxy" : (matchRule?.proxy || "Proxy"));
    const browsingResolved = resolveChainLeaf(defaultBrowsingTarget);
    const matchResolved = resolveChainLeaf(matchRule?.proxy || defaultBrowsingTarget);

    const challengeRoutes = CAPTCHA_CHALLENGE_PROBES.map((dom) => {
      const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets));
      const target = hit?.proxy ?? "DIRECT";
      const resolved = resolveChainLeaf(target);
      return {
        domain: dom,
        ruleIndex: hit?.index ?? null,
        ruleType: hit?.type ?? null,
        rulePayload: hit?.payload ?? null,
        target,
        finalOutbound: resolved.finalOutbound,
        matchesBrowsingGroup: target === defaultBrowsingTarget || (target === (matchRule?.proxy ?? "") && resolved.finalOutbound === browsingResolved.finalOutbound),
        matchesBrowsingLeaf: resolved.finalOutbound === matchResolved.finalOutbound,
      };
    });

    const splitDomains = challengeRoutes.filter((r) => r.target !== defaultBrowsingTarget && r.target !== (matchRule?.proxy ?? defaultBrowsingTarget));
    const leafMismatchDomains = challengeRoutes.filter((r) => !r.matchesBrowsingLeaf);

    const allProxyNames: string[] = [
      ...(Array.isArray(synthData.proxies) ? synthData.proxies.map((p: any) => p?.name) : []),
    ].filter((n): n is string => typeof n === "string" && n.length > 0);
    const residentialNodes = allProxyNames.filter((n) => RESIDENTIAL_NODE_RE.test(n));
    const currentBrowsingIsResidential = RESIDENTIAL_NODE_RE.test(matchResolved.finalOutbound);

    const dnsObj = object(synthData.dns);
    const dnsIpv6Enabled = dnsObj.ipv6 === true || (dnsObj.ipv6 === undefined && liveConfigs?.ipv6 === true);

    // Inspect rules companion for hardcoded narrow challenge rules pinned to non-browsing groups
    let conflictCompanionRules: string[] = [];
    if (hostItem?.option?.rules) {
      const rc = await out.relatedProfile(hostItem.option.rules).catch(() => undefined);
      const prepend: string[] = Array.isArray(rc?.data?.prepend) ? rc!.data.prepend : [];
      conflictCompanionRules = prepend.filter((r) =>
        typeof r === "string"
        && /challenges\.cloudflare\.com|cloudflareinsights\.com|arkoselabs\.com|hcaptcha\.com|recaptcha\.net/i.test(r)
        && !r.endsWith(`,${defaultBrowsingTarget}`),
      );
    }

    const vectors: Array<{ code: string; severity: "high" | "medium" | "info"; detail: string; remediation: string }> = [];
    if (splitDomains.length > 0) {
      vectors.push({
        code: "CHALLENGE_SPLIT_EGRESS",
        severity: leafMismatchDomains.length > 0 ? "high" : "medium",
        detail: `${splitDomains.length} CAPTCHA/Turnstile domains (${splitDomains.slice(0, 4).map((x) => `${x.domain}->${x.target}`).join(", ")}) are pinned to a different group than general browsing ('${defaultBrowsingTarget}' -> '${matchResolved.finalOutbound}'). Whenever general browsing uses another node, Cloudflare Turnstile sees two different IPs between the website and the challenge iframe, triggering endless verification loops.`,
        remediation: `Route all challenge domains (*.challenges.cloudflare.com, arkoselabs, hcaptcha, recaptcha) to '${defaultBrowsingTarget}' via recipe='cloudflare_human_friendly'.`,
      });
    }
    if (dnsIpv6Enabled) {
      vectors.push({
        code: "DUAL_STACK_IPV6_CHALLENGE_DRIFT",
        severity: "medium",
        detail: "dns.ipv6 is enabled. Proxy nodes often egress IPv4 and IPv6 on different datacenter ASNs/colos; Happy Eyeballs switching between v4 and v6 invalidates Cloudflare cf_clearance IP bindings.",
        remediation: "Set dns.ipv6: false in merge companion so proxied HTTPS traffic consistently uses IPv4.",
      });
    }
    if (!currentBrowsingIsResidential && residentialNodes.length > 0) {
      vectors.push({
        code: "DATACENTER_DEFAULT_EGRESS",
        severity: "medium",
        detail: `General browsing currently exits via datacenter node '${matchResolved.finalOutbound}', while your subscription includes ${residentialNodes.length} residential/ISP nodes (${residentialNodes.join(", ")}) with much higher Cloudflare trust scores.`,
        remediation: "Create a Residential-Home fallback group (or select a residential node on 'Proxy') for daily web browsing while keeping ChatGPT/Google on US-Fallback.",
      });
    }

    return {
      profile: sel,
      frictionDetected: vectors.length > 0,
      browsingPosture: {
        browsingGroup: defaultBrowsingTarget,
        matchTarget: matchRule?.proxy ?? null,
        activeBrowsingLeaf: matchResolved.finalOutbound,
        activeLeafIsResidential: currentBrowsingIsResidential,
        dnsIpv6Enabled,
        availableResidentialNodes: residentialNodes,
      },
      vectors,
      challengeRoutes,
      conflictCompanionRules,
      suggestedPreviewArgs: {
        profile: sel,
        recipe: "cloudflare_human_friendly",
        recipe_spec: {
          browsing_group: defaultBrowsingTarget,
          ...(residentialNodes.length > 0 ? { residential_group_name: "Residential-Auto" } : {}),
          ...(conflictCompanionRules.length > 0 ? { remove_conflict_rules: conflictCompanionRules } : {}),
          prefer_ipv4_dns: true,
        },
      },
    };
  }
  if (name === "audit_tiktok_access") {
    return await handleAuditTiktokAccess(
      out,
      { ...v, profile: pid(v.profile) },
      async (rules, dom, ip, profUid, dims) => {
        const [geo, geoip, countryMmdb, asnMmdb, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          ip ? loadGeoIp(out.paths.root) : Promise.resolve(undefined),
          ip ? loadMmdb(out.paths.root, "country") : Promise.resolve(undefined),
          ip ? loadMmdb(out.paths.root, "asn") : Promise.resolve(undefined),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, ip, geo, geoip, countryMmdb, asnMmdb, ruleSets.sets, dims));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      signal,
    );
  }
  if (name === "audit_travel_readiness") {
    return await handleAuditTravelReadiness(out, { ...v, profile: pid(v.profile) });
  }
  if (name === "audit_process_egress") {
    return await handleAuditProcessEgress(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        if (!profUid) return null;
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      signal,
    );
  }
  if (name === "audit_service_matrix") {
    return await handleAuditServiceMatrix(
      out,
      { ...v, profile: pid(v.profile) },
      async (rules, dom, profUid, dims) => {
        const [geo, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets, dims));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      signal,
    );
  }
  if (name === "audit_sni_privacy") {
    return await handleAuditSniPrivacy(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      async (rules, dom, profUid, dims) => {
        const [geo, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets, dims));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      signal,
    );
  }
  if (name === "audit_meta_copilot_access") {
    return await handleAuditMetaCopilotAccess(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      async (rules, dom, ipStr, profUid, dims) => {
        const [geo, geoip, countryMmdb, asnMmdb, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          loadGeoIp(out.paths.root),
          loadMmdb(out.paths.root, "country").catch(() => undefined),
          loadMmdb(out.paths.root, "asn").catch(() => undefined),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets.sets, dims));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      loadCachedProviderCatalog,
      signal,
    );
  }
  if (name === "audit_dev_toolchain_proxy") {
    return await handleAuditDevToolchainProxy(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      async (rules, dom, profUid, dims) => {
        const [geo, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets, dims));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      signal,
    );
  }
  if (name === "audit_ruleset_supply_chain") {
    return await handleAuditRulesetSupplyChain(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      signal,
    );
  }
  if (name === "audit_rule_efficiency") {
    return await handleAuditRuleEfficiency(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        const rendered = await synthesizeVergeRender(out, idx, profUid, new Map());
        return rendered ? parseConfig(rendered.yaml).data : (await out.readProject(profUid)).data;
      },
      signal,
    );
  }
  if (name === "audit_proxy_security") {
    return await handleAuditProxySecurity(out, { ...v, profile: pid(v.profile) }, signal);
  }
  if (name === "diagnose_connection_stall") {
    return await handleDiagnoseConnectionStall(
      out,
      { ...v, profile: pid(v.profile) },
      async (rules, dom, profUid) => {
        const [geo, ruleSets] = await Promise.all([
          loadGeoSite(out.paths.root),
          loadProfileRuleSets(out, profUid),
        ]);
        const hit = rules.find((r) => !r.extra?.disabled && runtimeRuleMatchesTarget(r, dom, undefined, geo, undefined, undefined, undefined, ruleSets.sets));
        return hit ? { index: hit.index ?? 0, type: String(hit.type ?? ""), payload: String(hit.payload ?? ""), proxy: String(hit.proxy ?? "DIRECT") } : null;
      },
      signal,
    );
  }
  if (name === "inspect_node_reliability") {
    return await handleInspectNodeReliability(out, { ...v, profile: pid(v.profile) });
  }
  if (name === "compare_profiles") {
    return await handleCompareProfiles(out, pid(v.base_profile), String(v.target_profile ?? ""), loadCachedProviderCatalog);
  }
  if (name === "export_policy_bundle") {
    return await handleExportPolicyBundle(out, { ...v, profile: pid(v.profile) }, loadCachedProviderCatalog);
  }
  if (name === "import_policy_bundle") {
    return await handleImportPolicyBundle(
      out,
      { ...v, profile: pid(v.profile) },
      loadCachedProviderCatalog,
      (previewArgs) => dispatch("preview_change", previewArgs, out, signal),
    );
  }
  if (name === "export_standalone_profile") {
    return await handleExportStandaloneProfile(
      out,
      { ...v, profile: pid(v.profile) },
      async (profUid) => {
        const idx = await out.profileIndex();
        return await synthesizeVergeRender(out, idx, profUid, new Map());
      },
      confirmation,
      signal,
    );
  }
  if (name === "diff_subscription_update") {
    return await handleDiffSubscriptionUpdate(out, { ...v, profile: pid(v.profile) }, loadCachedProviderCatalog);
  }
  if (name === "update_subscription") {
    confirmation(v.confirm);
    const p = await profile(v, out); if (p.item.type !== "remote" || v.type !== "remote") throw new Error("Only a remote profile can be updated.");
    const action = v.action === "healthcheck" ? "healthcheck" : "update";
    const c = await client(out, v, signal); const before = await c.get("/providers/proxies");
    const provider = v.provider;
    if (typeof provider !== "string" || !provider || !before.providers?.[provider]) throw new Error("PROVIDER_NAME_REQUIRED: use the controller's provider name, not the subscription URL.");
    if (!p.item.option?.rules && !p.item.option?.proxies && !p.item.option?.groups) throw new Error("No linked remote profile provider is evident.");
    const beforeTarget = (await c.get("/proxies")).proxies ?? {};
    const providerMatches = p.item.name === provider || Object.values(beforeTarget).some((x: any) => x?.name === provider);
    if (!providerMatches) throw new Error("Only a controller-visible provider matching this profile name can be refreshed; provider names are never inferred from credentials.");

    // Capture pre-update node inventory from live provider + disk profile (zero credentials)
    const extractProviderNodes = (provObj: any): Array<{ name: string; type?: string }> => {
      const arr = Array.isArray(provObj?.proxies) ? provObj.proxies : [];
      return arr
        .filter((x: any) => typeof x?.name === "string" && !["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL", "Selector", "URLTest", "Fallback", "LoadBalance"].includes(x?.type))
        .map((x: any) => ({ name: String(x.name), type: typeof x.type === "string" ? x.type : undefined }));
    };
    const beforeLiveNodes = extractProviderNodes(before.providers?.[provider]);
    const beforeInventory = await captureSubscriptionInventory(out, p.id, loadCachedProviderCatalog, beforeLiveNodes, `pre-update:${provider}`).catch(() => null);
    if (beforeInventory && action === "update") {
      await saveSubscriptionBaseline(out, beforeInventory).catch(() => {});
    }

    const previous: [string, string][] = Object.values(beforeTarget).filter((x: any) => x?.type === "Selector" && typeof x.name === "string" && typeof x.now === "string").map((x: any) => [x.name, x.now]);
    const snapshot = await out.candidateSnapshot(JSON.stringify(previous), "provider update selection snapshot", p.id, { kind: "selection-snapshot" });
    if (action === "healthcheck") await c.get(`/providers/proxies/${enc(provider)}/healthcheck`);
    else await c.put(`/providers/proxies/${enc(provider)}`, {});
    if (!(await out.profileFilename(p.id))) throw new Error("Not a saved profile provider update.");
    const [afterProxiesResp, afterProvResp] = await Promise.all([
      c.get("/proxies"),
      c.get("/providers/proxies").catch(() => ({ providers: {} })),
    ]);
    const after = afterProxiesResp.proxies ?? {}; const restored: string[] = [];
    for (const [group, value] of previous) {
      const g = after[group];
      if (g?.type === "Selector" && g.all?.includes(value) && (value === group || beforeTarget[value]?.type !== "Selector")) {
        await c.put(`/proxies/${enc(group)}`, { name: value }); if ((await c.get(`/proxies/${enc(group)}`)).now === value) restored.push(group);
      }
    }
    const missing = previous.filter(([group, value]) => after[group]?.all?.includes(value) === false).map(([group]) => group);

    let subscriptionDiff: unknown = null;
    let companionHealth: unknown = null;
    if (beforeInventory && action === "update") {
      const afterLiveNodes = extractProviderNodes(afterProvResp?.providers?.[provider]);
      const afterInventory = await captureSubscriptionInventory(out, p.id, loadCachedProviderCatalog, afterLiveNodes, `post-update:${provider}`).catch(() => null);
      if (afterInventory) {
        subscriptionDiff = computeSubscriptionDiff(beforeInventory, afterInventory);
      }
      const audit = await handleAuditCompanions(out, p.id, loadCachedProviderCatalog).catch(() => null);
      if (audit) {
        companionHealth = {
          healthy: audit.healthy,
          danglingGroupMembers: audit.issues.danglingGroupMembers,
          danglingRules: audit.issues.danglingRules,
          danglingDnsRefs: audit.issues.danglingDnsRefs,
          suggestedSelfHealPreviewArgs: audit.suggestedPreviewArgs ?? null,
        };
      }
    }

    return {
      updated: action === "update",
      healthcheck: action === "healthcheck",
      liveApplied: true,
      provider,
      profile: p.id,
      selectionBackup: snapshot.id,
      restoredGroups: restored,
      missingSelections: missing,
      priorSelections: previous.length,
      ...(subscriptionDiff ? { subscriptionDiff } : {}),
      ...(companionHealth ? { companionHealth } : {}),
      note: "Provider update may change names, egress and credentials. Inspect missingSelections and subscriptionDiff. Existing connections may retain old endpoints.",
    };
  }
  if (name === "sync_runtime_ui") {
    confirmation(v.confirm);
    const idx = await out.profileIndex();
    const hostId = pid(v.profile) || idx.current;
    if (!hostId) throw new Error("No current profile; call list_profiles.");
    return await reloadMihomoRuntime(out, idx, hostId, v, signal, {
      syncUiPreview: v.sync_preview_file !== false,
      flushFakeIp: v.flush_fakeip !== false,
    });
  }
  if (name === "adapter_status") {
    const supported = process.env.CLASH_VERGE_ADAPTER_MODE || "none";
    const configured = supported === "mihomo-reload" || supported === "ui-sync" || (supported === "app-confirm" && Boolean(process.env.CLASH_VERGE_ADAPTER_BIN));
    return { mode: supported, configured, supportedModes: ["none", "mihomo-reload", "ui-sync", "app-confirm"], contract: "Adapter reload is opt-in: 'mihomo-reload' hot-pushes synthesized config via local controller PUT /configs?force=true while preserving live Selector choices; 'ui-sync' additionally syncs the desktop client's runtime preview file (clash-verge.yaml / clash-nyanpasu.yaml / work/config.yaml) with backup so UI rule counts and runtime config view match the kernel immediately; 'app-confirm' invokes a user-approved external executable." };
  }
  throw new Error("Unknown tool.");
}

function assertSafeMergeOverlay(parsedRaw: Record<string, any>) {
  for (const k of Object.keys(parsedRaw)) {
    if (PROTECTED_MERGE_KEYS.has(k.toLowerCase())) {
      throw new Error(`TOP-LEVEL_PROTECTED: ${k} cannot be modified through a merge companion.`);
    }
  }
}

async function resolveCompanionStep(
  out: Vault,
  indexData: { items: any[]; current?: string },
  host: { id: string; item: any },
  hostData: Record<string, any>,
  step: Record<string, any>,
  stagedOverrides: Map<string, Record<string, any>>,
): Promise<{ companion: "rules" | "proxies" | "groups" | "merge"; targetId: string; baseSha: string; baseText: string; guard: string[]; text: string; data: Record<string, any> }> {
  const inferredCompanion = step.companion || (
    step.action === "upsert_group" || step.action === "remove_group" ? "groups" :
    step.action === "upsert_proxy" || step.action === "remove_proxy" ? "proxies" :
    step.action === "prepend_rules" || step.action === "remove_rules" || step.action === "remove_rules_by_targets" ? "rules" :
    step.action === "configure_dns" ? "merge" : undefined
  );
  if (!inferredCompanion || !["rules", "proxies", "groups", "merge"].includes(inferredCompanion)) {
    throw new Error("Each companion change must specify companion ('rules'|'proxies'|'groups'|'merge') or a companion action.");
  }
  const kind = inferredCompanion as "rules" | "proxies" | "groups" | "merge";
  const cid = host.item.option?.[kind];
  if (typeof cid !== "string") throw new Error(`Host profile ${host.id} has no linked '${kind}' companion.`);
  const diskCompanion = await out.relatedProfile(cid);
  const currentData: Record<string, any> = stagedOverrides.has(cid)
    ? JSON.parse(JSON.stringify(stagedOverrides.get(cid)!))
    : JSON.parse(JSON.stringify(diskCompanion.data));
  const guard: string[] = kind !== "merge" && Array.isArray(diskCompanion.data.delete) ? diskCompanion.data.delete : [];

  const modes = [step.action !== undefined, step.patch !== undefined, step.raw_yaml !== undefined].filter(Boolean).length;
  if (modes !== 1) throw new Error(`Companion '${kind}' step requires exactly one of action, patch, or raw_yaml.`);

  let nextText: string;
  if (step.raw_yaml !== undefined) {
    if (kind !== "merge") throw new Error(`raw_yaml is only supported for companion='merge', not '${kind}'.`);
    const parsed = parseConfig(step.raw_yaml).data;
    assertSafeMergeOverlay(parsed);
    for (const f of validateConfig(parsed)) if (f.code === "MODE_NOT_SAFE") throw new Error("MODE_MUTATION_REJECTED: not a permitted persistent mode.");
    nextText = step.raw_yaml;
  } else if (step.patch !== undefined) {
    if (kind === "merge") throw new Error("Use action:'configure_dns' or raw_yaml for companion='merge'.");
    nextText = applyPatch(serializeConfig(currentData), step.patch);
  } else {
    nextText = await applyCompanionAction(out, indexData, host, hostData, kind, currentData, step, stagedOverrides);
  }

  const nextData = parseConfig(nextText).data;
  if (kind !== "merge") {
    if (Array.isArray(nextData.delete) && nextData.delete.length !== guard.length) throw new Error("Deleting existing rule/group entries expands beyond a rooted edit; use a complete reviewed profile instead.");
    if (nextData.delete !== undefined && JSON.stringify(nextData.delete) !== JSON.stringify(guard)) throw new Error("Existing delete selectors must not be altered; use explicit profile-level review.");
  }
  return { companion: kind, targetId: cid, baseSha: diskCompanion.sha, baseText: diskCompanion.text, guard, text: nextText, data: nextData };
}

async function applyCompanionAction(
  out: Vault,
  indexData: { items: any[]; current?: string },
  host: { id: string; item: any },
  hostData: Record<string, any>,
  kind: "rules" | "proxies" | "groups" | "merge",
  currentData: Record<string, any>,
  step: Record<string, any>,
  stagedOverrides: Map<string, Record<string, any>>,
): Promise<string> {
  const action = step.action;
  if (action === "upsert_group") {
    if (kind !== "groups") throw new Error("upsert_group targets companion='groups'.");
    const spec = step.group_spec;
    if (!spec || typeof spec !== "object") throw new Error("upsert_group requires group_spec.");
    const name = String(spec.name ?? "").trim();
    if (!name || ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].includes(name.toUpperCase())) throw new Error("Invalid or reserved group name.");

    const proxiesCid = host.item.option?.proxies;
    const proxiesLayer = typeof proxiesCid === "string"
      ? (stagedOverrides.get(proxiesCid) ?? await out.relatedProfile(proxiesCid).then((r) => r.data).catch(() => undefined))
      : undefined;
    const providerCatalog = await loadCachedProviderCatalog(out.paths.root, hostData["proxy-providers"]);
    const declaredProviders = new Set<string>(Object.keys(object(hostData["proxy-providers"])));
    const inlineProxies: string[] = [
      ...(Array.isArray(hostData.proxies) ? hostData.proxies.map((p: any) => p?.name) : []),
      ...(Array.isArray(proxiesLayer?.prepend) ? proxiesLayer.prepend.map((p: any) => p?.name) : []),
      ...(Array.isArray(proxiesLayer?.append) ? proxiesLayer.append.map((p: any) => p?.name) : []),
    ].filter((n): n is string => typeof n === "string" && n.length > 0);
    const availableGroups: string[] = [
      ...(Array.isArray(hostData["proxy-groups"]) ? hostData["proxy-groups"].map((g: any) => g?.name) : []),
      ...(Array.isArray(currentData.prepend) ? currentData.prepend.map((g: any) => g?.name) : []),
      ...(Array.isArray(currentData.append) ? currentData.append.map((g: any) => g?.name) : []),
    ].filter((n): n is string => typeof n === "string" && n.length > 0 && n !== name);
    const validInlineTargets = new Set<string>(["DIRECT", "REJECT", "PASS", ...inlineProxies, ...availableGroups]);

    const useProviders: string[] = [];
    if (Array.isArray(spec.use)) {
      for (const prov of spec.use) {
        if (!declaredProviders.has(prov)) throw new Error(`Proxy provider '${prov}' is not declared in host profile proxy-providers.`);
        if (!useProviders.includes(prov)) useProviders.push(prov);
      }
    }

    const members: string[] = [];
    const seen = new Set<string>();
    const pushMember = (m: string) => { if (!seen.has(m)) { seen.add(m); members.push(m); } };
    if (Array.isArray(spec.proxies)) {
      for (const m of spec.proxies) {
        if (!validInlineTargets.has(m)) {
          const inProvider = [...providerCatalog.entries()].find(([, list]) => list.includes(m));
          if (inProvider) throw new Error(`Proxy '${m}' belongs to proxy-provider '${inProvider[0]}'; reference it via use:['${inProvider[0]}'] + filter rather than static proxies[].`);
          throw new Error(`Group member '${m}' does not exist in host profile or companion proxies/groups.`);
        }
        pushMember(m);
      }
    }
    let autoFilterFromRegex: string | undefined;
    if (typeof spec.filter_regex === "string" && spec.filter_regex.length > 0) {
      let re: RegExp;
      try { re = new RegExp(spec.filter_regex); } catch { throw new Error("Invalid filter_regex in group_spec."); }
      for (const pName of inlineProxies) if (re.test(pName)) pushMember(pName);
      for (const [provName, pList] of providerCatalog.entries()) {
        if (pList.some((pName) => re.test(pName))) {
          if (!useProviders.includes(provName)) useProviders.push(provName);
          autoFilterFromRegex = spec.filter_regex;
        }
      }
    }
    const includeAll = spec.include_all === true;
    if (!members.length && !useProviders.length && !includeAll) {
      throw new Error("upsert_group resolved zero members; check proxies, filter_regex, use, or include_all.");
    }

    const groupObj: Record<string, any> = { name, type: spec.type };
    if (members.length) groupObj.proxies = members;
    if (useProviders.length) groupObj.use = useProviders;
    if (includeAll) groupObj["include-all"] = true;
    const effectiveFilter = typeof spec.filter === "string" && spec.filter.length > 0 ? spec.filter : autoFilterFromRegex;
    if (effectiveFilter) {
      try { new RegExp(effectiveFilter); } catch { throw new Error("Invalid filter regex in group_spec."); }
      groupObj.filter = effectiveFilter;
    }
    if (typeof spec.exclude_filter === "string" && spec.exclude_filter.length > 0) {
      try { new RegExp(spec.exclude_filter); } catch { throw new Error("Invalid exclude_filter regex in group_spec."); }
      groupObj["exclude-filter"] = spec.exclude_filter;
    }
    if (typeof spec.dialer_proxy === "string" && spec.dialer_proxy.trim()) {
      const dp = spec.dialer_proxy.trim();
      if (["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].includes(dp.toUpperCase()) || dp === name) {
        throw new Error(`DIALER_PROXY_CYCLE: invalid dialer_proxy '${dp}' on group '${name}'.`);
      }
      if (!validInlineTargets.has(dp)) {
        throw new Error(`dialer_proxy '${dp}' does not exist in host profile or companion proxies/groups.`);
      }
      if (members.includes(dp)) {
        throw new Error(`DIALER_PROXY_CYCLE: group '${name}' cannot include its own dialer_proxy '${dp}' as a member.`);
      }
      groupObj["dialer-proxy"] = dp;
    }
    if (["url-test", "fallback", "load-balance"].includes(spec.type)) {
      groupObj.url = spec.url || "https://www.gstatic.com/generate_204";
      groupObj.interval = spec.interval ?? 300;
      if (spec.timeout !== undefined) groupObj.timeout = spec.timeout;
      if (spec.lazy !== undefined) groupObj.lazy = spec.lazy;
      if (spec.type === "url-test" && spec.tolerance !== undefined) groupObj.tolerance = spec.tolerance;
      if (spec.type === "load-balance" && spec.strategy !== undefined) groupObj.strategy = spec.strategy;
    } else {
      if (spec.url !== undefined) groupObj.url = spec.url;
      if (spec.interval !== undefined) groupObj.interval = spec.interval;
      if (spec.timeout !== undefined) groupObj.timeout = spec.timeout;
      if (spec.lazy !== undefined) groupObj.lazy = spec.lazy;
    }

    const pos = spec.position === "append" ? "append" : "prepend";
    const other = pos === "prepend" ? "append" : "prepend";
    const listPos = Array.isArray(currentData[pos]) ? [...currentData[pos]] : [];
    const listOther = Array.isArray(currentData[other]) ? currentData[other].filter((g: any) => g?.name !== name) : [];
    const idx = listPos.findIndex((g: any) => g?.name === name);
    if (idx >= 0) listPos[idx] = groupObj;
    else listPos.push(groupObj);

    return serializeConfig({
      prepend: pos === "prepend" ? listPos : listOther,
      append: pos === "append" ? listPos : listOther,
      delete: Array.isArray(currentData.delete) ? currentData.delete : [],
    });
  }

  if (action === "remove_group") {
    if (kind !== "groups") throw new Error("remove_group targets companion='groups'.");
    const namesToRemove = new Set<string>(
      (Array.isArray(step.group_names) ? step.group_names : (step.target ? [step.target] : []))
        .map((x: unknown) => String(x ?? "").trim())
        .filter(Boolean),
    );
    const curPrepend = Array.isArray(currentData.prepend) ? currentData.prepend.filter((g: any) => !namesToRemove.has(String(g?.name ?? ""))) : [];
    const curAppend = Array.isArray(currentData.append) ? currentData.append.filter((g: any) => !namesToRemove.has(String(g?.name ?? ""))) : [];
    return serializeConfig({
      prepend: curPrepend,
      append: curAppend,
      delete: Array.isArray(currentData.delete) ? currentData.delete : [],
    });
  }

  if (action === "upsert_proxy" || action === "remove_proxy") {
    if (kind !== "proxies") throw new Error(`${action} targets companion='proxies'.`);
    const curPrepend: any[] = Array.isArray(currentData.prepend) ? [...currentData.prepend] : [];
    const curAppend: any[] = Array.isArray(currentData.append) ? [...currentData.append] : [];
    const curDelete = Array.isArray(currentData.delete) ? currentData.delete : [];

    if (action === "remove_proxy") {
      const targetName = String(step.target ?? step.proxy_spec?.name ?? "").trim();
      if (!targetName) throw new Error("remove_proxy requires target proxy name.");
      return serializeConfig({
        prepend: curPrepend.filter((p) => p?.name !== targetName),
        append: curAppend.filter((p) => p?.name !== targetName),
        delete: curDelete,
      });
    }

    const pSpec = object(step.proxy_spec);
    const pName = String(pSpec.name ?? "").trim();
    if (!pName || ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].includes(pName.toUpperCase())) {
      throw new Error("Invalid or reserved proxy_spec.name.");
    }
    if (pSpec["skip-cert-verify"] === true) {
      throw new Error("SECURITY_SANDBOX: upsert_proxy refuses skip-cert-verify:true to prevent TLS MITM decryption.");
    }
    const idx = curPrepend.findIndex((p) => p?.name === pName);
    if (idx >= 0) curPrepend[idx] = pSpec;
    else curPrepend.push(pSpec);
    return serializeConfig({
      prepend: curPrepend,
      append: curAppend.filter((p) => p?.name !== pName),
      delete: curDelete,
    });
  }

  if (action === "remove_rules_by_targets") {
    if (kind !== "rules") throw new Error("remove_rules_by_targets targets companion='rules'.");
    const targetSet = new Set<string>((Array.isArray(step.targets) ? step.targets : []).map((t: unknown) => String(t ?? "").trim()).filter(Boolean));
    const keepRule = (r: unknown): r is string => {
      if (typeof r !== "string") return false;
      const parts = splitTopLevelRule(r.trim());
      const dest = parts[0]?.toUpperCase() === "MATCH" ? parts[1] : (parts.length >= 3 ? parts[2] : parts[parts.length - 1]);
      return !targetSet.has(dest);
    };
    return serializeConfig({
      prepend: (Array.isArray(currentData.prepend) ? currentData.prepend : []).filter(keepRule),
      append: (Array.isArray(currentData.append) ? currentData.append : []).filter(keepRule),
      delete: Array.isArray(currentData.delete) ? currentData.delete : [],
    });
  }

  if (action === "prepend_rules" || action === "remove_rules") {
    if (kind !== "rules") throw new Error(`${action} targets companion='rules'.`);
    const inputRules: string[] = Array.isArray(step.rules) ? step.rules.map((r: string) => r.trim()).filter(Boolean) : [];
    if (!inputRules.length) throw new Error(`${action} requires a non-empty rules[] list.`);
    const curPrepend: string[] = Array.isArray(currentData.prepend) ? currentData.prepend.filter((x: unknown): x is string => typeof x === "string") : [];
    const curAppend: string[] = Array.isArray(currentData.append) ? currentData.append.filter((x: unknown): x is string => typeof x === "string") : [];
    const curDelete = Array.isArray(currentData.delete) ? currentData.delete : [];

    if (action === "remove_rules") {
      const toRemove = new Set(inputRules);
      return serializeConfig({
        prepend: curPrepend.filter((r) => !toRemove.has(r)),
        append: curAppend.filter((r) => !toRemove.has(r)),
        delete: curDelete,
      });
    }

    const geo = await loadGeoSite(out.paths.root);
    const geoip = await loadGeoIp(out.paths.root);
    for (const r of inputRules) {
      const parts = splitTopLevelRule(r);
      if (parts.length < 3 || parts[0].toUpperCase() === "MATCH") throw new Error(`prepend_rules rejects malformed or MATCH rule: ${r}`);
      if (parts[0].toUpperCase() === "GEOSITE" && geo) {
        const sel = parseGeoSiteSelector(parts[1]);
        if (!geo.categories.has(sel.category)) throw new Error(`GEOSITE category '${sel.category}' does not exist in local geosite.dat.`);
      }
      if (parts[0].toUpperCase() === "GEOIP" && geoip) {
        const code = parts[1].trim().toLowerCase();
        const normalized = code === "lan" && !geoip.categories.has("lan") && geoip.categories.has("private") ? "private" : code;
        if (!geoip.categories.has(normalized)) throw new Error(`GEOIP category '${code}' does not exist in local geoip.dat.`);
      }
    }
    const existingSet = new Set(curPrepend);
    const dedupNew: string[] = [];
    const seenNew = new Set<string>();
    for (const r of inputRules) {
      if (!existingSet.has(r) && !seenNew.has(r)) {
        seenNew.add(r);
        dedupNew.push(r);
      }
    }
    return serializeConfig({
      prepend: [...dedupNew, ...curPrepend],
      append: curAppend,
      delete: curDelete,
    });
  }

  if (action === "configure_dns") {
    if (kind !== "merge") throw new Error("configure_dns targets companion='merge'.");
    const dnsInput = step.dns;
    if (!dnsInput || typeof dnsInput !== "object" || Array.isArray(dnsInput)) throw new Error("configure_dns requires a dns mapping.");
    const preserveProvider = step.preserve_provider_dns !== false;
    const baseDns = object(hostData.dns);
    const existingMergeDns = object(currentData.dns);
    const mergedDns: Record<string, any> = { ...existingMergeDns, ...dnsInput };

    if (preserveProvider) {
      for (const key of PROVIDER_DNS_KEYS) {
        const hostVal = baseDns[key];
        if (hostVal === undefined) continue;
        if (key === "nameserver-policy" && typeof hostVal === "object" && hostVal && !Array.isArray(hostVal)) {
          const userPolicy = object(dnsInput[key]);
          const prevMergePolicy = object(existingMergeDns[key]);
          // Host provider resolver keys win unless preserve_provider_dns is explicitly false
          mergedDns[key] = { ...prevMergePolicy, ...userPolicy, ...hostVal };
        } else if (dnsInput[key] === undefined && existingMergeDns[key] === undefined) {
          mergedDns[key] = hostVal;
        }
      }
    }

    const effectiveRespectRules = mergedDns["respect-rules"] ?? baseDns["respect-rules"];
    const effectiveProxyServerNs = mergedDns["proxy-server-nameserver"] ?? baseDns["proxy-server-nameserver"];
    if (effectiveRespectRules === true && (!Array.isArray(effectiveProxyServerNs) || effectiveProxyServerNs.length === 0)) {
      throw new Error("DNS_CONSTRAINT: respect-rules:true requires a non-empty proxy-server-nameserver list in mihomo.");
    }

    const geo = await loadGeoSite(out.paths.root);
    if (geo && mergedDns["nameserver-policy"] && typeof mergedDns["nameserver-policy"] === "object") {
      for (const pattern of Object.keys(mergedDns["nameserver-policy"])) {
        if (pattern.toLowerCase().startsWith("geosite:")) {
          const cats = pattern.slice("geosite:".length).split(",").map((s) => s.trim()).filter(Boolean);
          for (const c of cats) {
            const sel = parseGeoSiteSelector(c);
            if (!geo.categories.has(sel.category)) throw new Error(`GEOSITE category '${sel.category}' in nameserver-policy does not exist in local geosite.dat.`);
          }
        }
      }
    }

    const nextMerge = { ...currentData, dns: mergedDns };
    assertSafeMergeOverlay(nextMerge);
    return serializeConfig(nextMerge);
  }

  if (action === "upsert_ruleset" && kind === "merge") {
    const p = step._validated_provider;
    if (!p || typeof p.name !== "string") throw new Error("Missing validated ruleset provider spec.");
    const curRuleProviders = { ...object(currentData["rule-providers"]), [p.name]: p.entry };
    const nextMerge = { ...currentData, "rule-providers": curRuleProviders };
    assertSafeMergeOverlay(nextMerge);
    return serializeConfig(nextMerge);
  }

  if (action === "remove_ruleset" && kind === "merge") {
    const rsName = String(step.ruleset_spec?.name ?? "").trim();
    const curRuleProviders = { ...object(currentData["rule-providers"]) };
    delete curRuleProviders[rsName];
    const nextMerge: Record<string, any> = { ...currentData };
    if (Object.keys(curRuleProviders).length > 0) nextMerge["rule-providers"] = curRuleProviders;
    else delete nextMerge["rule-providers"];
    assertSafeMergeOverlay(nextMerge);
    return serializeConfig(nextMerge);
  }

  if (action === "remove_ruleset" && kind === "rules") {
    const rsName = String(step.ruleset_spec?.name ?? "").trim();
    const prefix = `RULE-SET,${rsName},`;
    const curPrepend: string[] = Array.isArray(currentData.prepend) ? currentData.prepend.filter((x: unknown): x is string => typeof x === "string") : [];
    const curAppend: string[] = Array.isArray(currentData.append) ? currentData.append.filter((x: unknown): x is string => typeof x === "string") : [];
    const curDelete = Array.isArray(currentData.delete) ? currentData.delete : [];
    return serializeConfig({
      prepend: curPrepend.filter((r) => !r.startsWith(prefix)),
      append: curAppend.filter((r) => !r.startsWith(prefix)),
      delete: curDelete,
    });
  }

  throw new Error(`Unsupported companion action: ${action}`);
}

function ensureDomain(value: string) {
  if (!value || value.length > 253 || value.includes("*") || value.includes("/")) throw new Error("Invalid domain.");
  try { return new URL(`http://${value}`).hostname.toLowerCase() === value.toLowerCase() && !value.includes(":") ? value.toLowerCase() : null; } catch { return null; }
}
function jsonRuleMatches(r: any, q: string): boolean {
  const t = String(r.type).toUpperCase().replace(/\s+/g, ""), p = String(r.payload ?? "").toLowerCase().replace(/\.$/, "");
  if (t === "DOMAIN" || t === "DOMAIN-REGEX" || t === "DOMAINREGEX") return t === "DOMAIN" ? q === p : safeRegex(p, q);
  if (t === "DOMAIN-SUFFIX" || t === "DOMAINSUFFIX") return q === p || q.endsWith(`.${p}`);
  if (t === "DOMAIN-KEYWORD" || t === "DOMAINKEYWORD") return q.includes(p);
  if (t === "DOMAIN-WILDCARD" || t === "DOMAINWILDCARD") return new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$").test(q);
  return false;
}
interface LoadedRuleSet { behavior: string; entries: string[]; format: string; mrs?: MrsRuleSet; }

async function loadCachedProviderCatalog(rootDir: string, rawProviders: unknown): Promise<Map<string, string[]>> {
  const providers = object(rawProviders);
  const catalog = new Map<string, string[]>();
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
      const text = await readFile(file, "utf8").catch(() => "");
      if (!text) continue;
      try {
        const parsed = parseConfig(text).data;
        if (Array.isArray(parsed.proxies)) {
          const names: string[] = [];
          const seen = new Set<string>();
          for (const item of parsed.proxies) {
            if (typeof item?.name === "string" && item.name.trim() && !seen.has(item.name)) {
              seen.add(item.name);
              names.push(item.name);
            }
          }
          catalog.set(provName, names);
          break;
        }
      } catch { /* ignore unreadable cache */ }
    }
  }
  return catalog;
}

async function loadProfileRuleSets(out: Vault, requestedProfile?: string): Promise<{ sets: Map<string, LoadedRuleSet>; loadedCount: number; unverifiedBinary: string[] }> {
  const sets = new Map<string, LoadedRuleSet>();
  const unverifiedBinary: string[] = [];
  let hostData: Record<string, any> = {};
  try {
    const idx = await out.profileIndex();
    const sel = pid(requestedProfile) || idx.current;
    if (sel) {
      const rendered = await synthesizeVergeRender(out, idx, sel, new Map());
      hostData = rendered ? parseConfig(rendered.yaml).data : (await out.readProject(sel)).data;
    }
  } catch { /* best-effort */ }
  const providers = object(hostData["rule-providers"]);
  for (const [name, rawSpec] of Object.entries(providers)) {
    const spec = object(rawSpec);
    const behavior = typeof spec.behavior === "string" ? spec.behavior.toLowerCase() : "classical";
    const format = typeof spec.format === "string" ? spec.format.toLowerCase() : (typeof spec.path === "string" && spec.path.toLowerCase().endsWith(".mrs") ? "mrs" : "yaml");
    const candidates: string[] = [];
    if (typeof spec.path === "string" && spec.path.trim()) {
      const s1 = resolveSafeSubpath(out.paths.root, spec.path.trim());
      const s2 = resolveSafeSubpath(path.join(out.paths.root, "agent-mcp-core"), spec.path.trim());
      if (s1) candidates.push(s1);
      if (s2) candidates.push(s2);
    }
    if (format === "mrs") {
      const fbMrs = resolveSafeSubpath(out.paths.root, path.join("ruleset", `${name}.mrs`));
      if (fbMrs) candidates.push(fbMrs);
      let loadedMrs: MrsRuleSet | undefined;
      for (const file of candidates) {
        loadedMrs = await loadMrsFile(file);
        if (loadedMrs) break;
      }
      if (loadedMrs) {
        sets.set(name.toLowerCase(), { behavior: loadedMrs.behavior, entries: [], format: "mrs", mrs: loadedMrs });
      } else {
        unverifiedBinary.push(name);
      }
      continue;
    }
    for (const ext of [".yaml", ".yml", ".txt", ".list"]) {
      const fb = resolveSafeSubpath(out.paths.root, path.join("ruleset", `${name}${ext}`));
      if (fb) candidates.push(fb);
    }
    for (const file of candidates) {
      const raw = await readFile(file, "utf8").catch(() => "");
      if (!raw) continue;
      if (format === "text" || file.endsWith(".txt") || file.endsWith(".list")) {
        const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#") && !l.startsWith("//"));
        sets.set(name.toLowerCase(), { behavior, entries: lines, format: "text" });
        break;
      }
      try {
        const parsed = parseConfig(raw).data;
        if (Array.isArray(parsed.payload)) {
          sets.set(name.toLowerCase(), { behavior, entries: parsed.payload.filter((x: unknown): x is string => typeof x === "string"), format: "yaml" });
          break;
        }
      } catch {
        const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
        if (lines.length) {
          sets.set(name.toLowerCase(), { behavior, entries: lines, format: "text" });
          break;
        }
      }
    }
  }
  return { sets, loadedCount: sets.size, unverifiedBinary };
}

interface RuleQueryDims {
  network?: "tcp" | "udp";
  dstPort?: number;
  srcPort?: number;
  processName?: string;
}

type KleeneVal = true | false | "unknown";

function portExprMatches(expr: string, port: number): boolean {
  const tokens = expr.split(/[\/,]/).map((s) => s.trim()).filter(Boolean);
  for (const tok of tokens) {
    if (tok.includes("-")) {
      const [lo, hi] = tok.split("-").map((n) => Number(n.trim()));
      if (Number.isInteger(lo) && Number.isInteger(hi) && port >= lo && port <= hi) return true;
    } else {
      const n = Number(tok);
      if (Number.isInteger(n) && port === n) return true;
    }
  }
  return false;
}

function unwrapOuterParens(raw: string): string {
  let s = raw.trim();
  while (s.length >= 2 && s[0] === "(" && s[s.length - 1] === ")") {
    let depth = 0;
    let wrapsEntire = true;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "(") depth++;
      else if (s[i] === ")") {
        depth--;
        if (depth === 0 && i < s.length - 1) {
          wrapsEntire = false;
          break;
        }
      }
    }
    if (!wrapsEntire || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function splitDepthZeroClauses(body: string): { op: "AND" | "OR" | null; clauses: string[] } {
  const groups: string[] = [];
  const separators: string[] = [];
  let depth = 0;
  let segStart = 0;
  let inGroup = false;
  let lastGroupEnd = 0;

  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === "(") {
      if (depth === 0) {
        if (groups.length > 0) separators.push(body.slice(lastGroupEnd, i).trim());
        segStart = i;
        inGroup = true;
      }
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth === 0 && inGroup) {
        groups.push(body.slice(segStart, i + 1).trim());
        lastGroupEnd = i + 1;
        inGroup = false;
      }
    }
  }
  if (groups.length >= 2) {
    const sepJoined = separators.join(" ").toUpperCase();
    const detectedOp: "AND" | "OR" | null = /\bOR\b|\|\|/.test(sepJoined)
      ? "OR"
      : (/\bAND\b|&&/.test(sepJoined) ? "AND" : null);
    return { op: detectedOp, clauses: groups };
  }
  return { op: null, clauses: splitTopLevelRule(body).filter(Boolean) };
}

function evaluateRuleKleene(
  r: { type: string; payload?: string },
  domain: string | undefined,
  ipStr: string | undefined,
  geo?: GeoSiteIndex,
  geoip?: GeoIpIndex,
  countryMmdb?: MmdbDatabase,
  asnMmdb?: MmdbDatabase,
  ruleSets?: Map<string, LoadedRuleSet>,
  dims?: RuleQueryDims,
  depth = 0,
): KleeneVal {
  if (depth > 8) return false;
  const rawType = String(r.type ?? "").trim();
  const t = rawType.toUpperCase().replace(/[\s-]+/g, "");
  const payload = String(r.payload ?? "").trim();

  if (["AND", "OR", "NOT", "LOGIC"].includes(t)) {
    let inner = unwrapOuterParens(payload);
    if (t === "NOT" || inner.startsWith("!") || /^NOT\s*\(/i.test(inner)) {
      const stripped = inner.startsWith("!") ? inner.slice(1).trim() : (inner.replace(/^NOT\b/i, "").trim());
      const sub = evaluateRuleKleene({ type: "LOGIC", payload: stripped }, domain, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets, dims, depth + 1);
      return sub === "unknown" ? "unknown" : !sub;
    }
    if (/^(AND|OR|NOT)\s*,/i.test(inner)) {
      const subParts = splitTopLevelRule(inner);
      return evaluateRuleKleene({ type: subParts[0], payload: subParts.slice(1).join(",") }, domain, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets, dims, depth + 1);
    }
    if (!inner.includes("(")) {
      const leafParts = splitTopLevelRule(inner);
      if (leafParts.length >= 2) {
        return evaluateRuleKleene({ type: leafParts[0], payload: leafParts.slice(1).join(",") }, domain, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets, dims, depth + 1);
      }
      return "unknown";
    }
    const split = splitDepthZeroClauses(inner);
    const op: "AND" | "OR" = split.op ?? (t === "OR" ? "OR" : "AND");
    const subResults = split.clauses.map((cl) =>
      evaluateRuleKleene({ type: "LOGIC", payload: cl }, domain, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets, dims, depth + 1),
    );
    if (op === "AND") {
      if (subResults.some((v) => v === false)) return false;
      if (subResults.some((v) => v === "unknown")) return "unknown";
      return subResults.length > 0;
    }
    // op === "OR"
    if (subResults.some((v) => v === true)) return true;
    if (subResults.every((v) => v === false)) return false;
    return "unknown";
  }

  if (["DOMAIN", "DOMAINSUFFIX", "DOMAINKEYWORD", "DOMAINWILDCARD", "DOMAINREGEX"].includes(t)) {
    if (!domain) return "unknown";
    return jsonRuleMatches(r, domain);
  }
  if (t === "GEOSITE") {
    if (!domain || !geo || !payload) return "unknown";
    return geoSiteMatchesDomain(geo, payload, domain);
  }
  if (t === "IPCIDR" || t === "IPCIDR6") {
    if (!ipStr) return "unknown";
    return ipMatchesCidrString(ipStr, payload);
  }
  if (t === "GEOIP") {
    if (!ipStr || !payload) return "unknown";
    let checked = false;
    if (geoip) {
      checked = true;
      const targetBytes = ipToBytes(ipStr);
      if (targetBytes && geoIpCategoryMatchesIp(geoip, payload, targetBytes)) return true;
    }
    if (countryMmdb) {
      checked = true;
      const rec = lookupMmdbIp(countryMmdb, ipStr);
      const iso = extractMmdbSummary(rec, null).countryCode;
      if (iso && iso.toLowerCase() === payload.toLowerCase()) return true;
    }
    return checked ? false : "unknown";
  }
  if (t === "IPASN") {
    if (!ipStr || !asnMmdb || !payload) return "unknown";
    const rec = lookupMmdbIp(asnMmdb, ipStr);
    const asn = extractMmdbSummary(null, rec).asn;
    return asn !== null && String(asn) === payload.replace(/^AS/i, "");
  }
  if (t === "NETWORK") {
    if (!dims?.network || !payload) return "unknown";
    return dims.network === payload.toLowerCase();
  }
  if (t === "DSTPORT" || t === "INPORT") {
    if (dims?.dstPort === undefined || !payload) return "unknown";
    return portExprMatches(payload, dims.dstPort);
  }
  if (t === "SRCPORT") {
    if (dims?.srcPort === undefined || !payload) return "unknown";
    return portExprMatches(payload, dims.srcPort);
  }
  if (t === "PROCESSNAME") {
    if (!dims?.processName || !payload) return "unknown";
    return dims.processName.toLowerCase() === payload.toLowerCase();
  }
  if (t === "PROCESSNAMEREGEX") {
    if (!dims?.processName || !payload) return "unknown";
    return safeRegex(payload, dims.processName);
  }
  if (t === "RULESET") {
    if (!ruleSets || !payload) return "unknown";
    const rs = ruleSets.get(payload.toLowerCase());
    if (!rs) return "unknown";
    if (rs.mrs) {
      if (rs.mrs.behavior === "domain") return domain ? mrsDomainSetMatches(rs.mrs, domain) : "unknown";
      if (rs.mrs.behavior === "ipcidr") return ipStr ? mrsIpCidrSetMatches(rs.mrs, ipStr) : "unknown";
      return "unknown";
    }
    if (rs.behavior === "domain") return domain ? rs.entries.some((e) => ruleSetEntryMatchesDomain(rs.behavior, e, domain)) : "unknown";
    if (rs.behavior === "ipcidr") return ipStr ? rs.entries.some((e) => ruleSetEntryMatchesIp(rs.behavior, e, ipStr)) : "unknown";
    const domHit = domain ? rs.entries.some((e) => ruleSetEntryMatchesDomain(rs.behavior, e, domain)) : false;
    const ipHit = ipStr ? rs.entries.some((e) => ruleSetEntryMatchesIp(rs.behavior, e, ipStr)) : false;
    if (domHit || ipHit) return true;
    return domain || ipStr ? false : "unknown";
  }
  if (t === "MATCH") return true;
  return "unknown";
}

function runtimeRuleMatchesTarget(
  r: any,
  domain: string | undefined,
  ipStr: string | undefined,
  geo?: GeoSiteIndex,
  geoip?: GeoIpIndex,
  countryMmdb?: MmdbDatabase,
  asnMmdb?: MmdbDatabase,
  ruleSets?: Map<string, LoadedRuleSet>,
  dims?: RuleQueryDims,
): boolean {
  return evaluateRuleKleene(r, domain, ipStr, geo, geoip, countryMmdb, asnMmdb, ruleSets, dims) === true;
}
function safeRegex(p: string, q: string) { try { return new RegExp(p, "i").test(q); } catch { return false; } }
function applyPatch(text: string, patch: string | Record<string, unknown>) {
  const current = parseConfig(text).data;
  const next = patch as any;
  if (!next || typeof next !== "object" || Array.isArray(next)) throw new Error("Edits must be explicit key operations.");
  const allowed = new Set(["set", "unset"]);
  if (Object.keys(next).some((x) => !allowed.has(x))) throw new Error("Patch must contain only set and unset. No arbitrary code or substitution.");
  if (next.set !== undefined && (typeof next.set !== "object" || Array.isArray(next.set))) throw new Error("set must be a mapping.");
  if (next.unset !== undefined && (!Array.isArray(next.unset) || next.unset.some((x: unknown) => typeof x !== "string"))) throw new Error("unset must be a list of keys.");
  for (const [k, val] of Object.entries(next.set ?? {})) {
    if (!/^[a-z][a-z0-9-]*$/.test(k) || ["external-controller-tls", "external-controller", "secret", "proxy-providers", "rules", "proxies", "proxy-groups", "dns", "tun"].includes(k)) throw new Error(`TOP-LEVEL_PROTECTED: edit ${k} through the structured settings tool, not this generic patch.`);
    current[k] = val;
  }
  for (const k of next.unset ?? []) {
    if (typeof k !== "string" || !Object.hasOwn(current, k)) throw new Error("Key not found.");
    if (["mode", "dns", "tun", "proxies", "proxy-groups", "rules"].includes(k)) throw new Error("Cannot unset required daily-use section.");
    delete current[k];
  }
  const checked = validateConfig(current);
  if (checked.some((f) => f.level === "error")) throw new Error("Candidate validation failed before preview.");
  return serializeConfig(current);
}
function applyAction(text: string, action: string, domain: string, target: string, _group: string, ips: string[]) {
  const data = parseConfig(text).data;
  const rules: string[] = data.rules;
  if (!Array.isArray(rules)) throw new Error("Missing rules list.");
  let row: string;
  if (action === "domain_direct" || action === "domain_node") {
    if (!domain || !ensureDomain(domain)) throw new Error("A single concrete domain is required.");
    if (rules.some((r) => /^DOMAIN(?:-SUFFIX)?,/i.test(r) && r.includes(`,${domain},`) && /,REJECT$/i.test(r))) throw new Error("A block rule exists; remove it explicitly.");
    if (action === "domain_node") {
      if (!target || (data["proxy-groups"] ?? []).some((g: any) => g?.name === target)) throw new Error("Target must be a literal proxy, not a group.");
      if (!(data["proxy-providers"] ?? {})[target] && !(data.proxies ?? []).some((p: any) => p?.name === target)) throw new Error("Target proxy is not defined.");
    } else if (target !== "DIRECT") throw new Error("Use target DIRECT.");
    row = `DOMAIN,${domain},${action === "domain_direct" ? "DIRECT" : target}`;
  } else if (action === "offload_process") {
    if (!target || !/^[A-Za-z0-9_. -]{1,80}$/.test(target)) throw new Error("Exact process basename required.");
    row = `PROCESS-NAME,${target},DIRECT`;
  } else if (action === "lan_guard") {
    if (!Array.isArray(ips) || !ips.length) throw new Error("Supply explicit private subnets.");
    for (const ip of ips) checkPrivateCidr(ip);
    data.rules = [...ips.map((ip) => `IP-CIDR,${ip},DIRECT,no-resolve`), ...rules];
    return serializeConfig(data);
  } else throw new Error("Unknown profile action; use domain_direct, domain_node, offload_process, lan_guard, or companion actions (upsert_group, prepend_rules, remove_rules, configure_dns).");
  const guards = rules.filter((r) => /^(?:IP-CIDR6?|GEOIP),.*,DIRECT(?:,no-resolve)?$/i.test(r));
  if (action.startsWith("domain_") && rules.includes(row)) throw new Error("Rule already exists; no duplicate inserted.");
  data.rules = [...guards, row, ...rules.filter((r) => !guards.includes(r))];
  return serializeConfig(data);
}
function checkPrivateCidr(cidr: string) {
  const [address, bits] = cidr.split("/"); const octets = address.split(".").map(Number); const len = Number(bits);
  const valid = [10, 127, 172, 192, 169].some((p) => {
    if (p === 169) return octets[0] === 169 && octets[1] === 254 && len >= 16;
    if (p === 172) return octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31 && len >= 12;
    if (p === 192) return octets[0] === 192 && octets[1] === 168 && len >= 16;
    return octets[0] === p && len >= 8;
  });
  if (!valid) throw new Error("Only private/local subnets may enter this guard action.");
}
function deepMergeValue(existing: unknown, overlay: unknown): unknown {
  if (existing && overlay && typeof existing === "object" && typeof overlay === "object" && !Array.isArray(existing) && !Array.isArray(overlay)) {
    const out: Record<string, any> = { ...(existing as Record<string, any>) };
    for (const [k, val] of Object.entries(overlay as Record<string, any>)) {
      out[k] = k in out ? deepMergeValue(out[k], val) : val;
    }
    return out;
  }
  return overlay;
}
function applyMergeOverlay(config: Record<string, any>, mergeData: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = { ...config };
  for (const [rawKey, value] of Object.entries(mergeData ?? {})) {
    const key = rawKey.toLowerCase();
    const cur = out[key];
    if (key === "dns" && cur && value && typeof cur === "object" && typeof value === "object" && !Array.isArray(cur) && !Array.isArray(value)) {
      out[key] = { ...cur, ...value };
    } else if (key !== "hosts" && cur !== undefined) {
      out[key] = deepMergeValue(cur, value);
    } else {
      out[key] = value;
    }
  }
  return out;
}
function applySeqCompanion(config: Record<string, any>, field: "rules" | "proxies" | "proxy-groups", seq: Record<string, any>): Record<string, any> {
  const prepend = Array.isArray(seq?.prepend) ? seq.prepend : [];
  const append = Array.isArray(seq?.append) ? seq.append : [];
  const del = new Set<string>(Array.isArray(seq?.delete) ? seq.delete.filter((x: unknown): x is string => typeof x === "string") : []);
  let items: any[] = Array.isArray(config[field]) ? [...config[field]] : [];
  if (del.size) {
    items = items.filter((item) => {
      const name = typeof item === "string" ? item : (item && typeof item === "object" && typeof item.name === "string" ? item.name : undefined);
      return name === undefined || !del.has(name);
    });
  }
  if (field === "rules") {
    const additions = append.filter((row: unknown) => typeof row === "string" && !row.toUpperCase().startsWith("MATCH,"));
    const merged = [...prepend, ...items];
    const at = merged.findIndex((row: unknown) => typeof row === "string" && row.toUpperCase().startsWith("MATCH,"));
    config[field] = at === -1 ? [...merged, ...additions] : [...merged.slice(0, at), ...additions, ...merged.slice(at)];
    return config;
  }
  config[field] = [...prepend, ...items, ...append];
  if (field !== "proxies") return config;
  const addedNames = [...prepend, ...append].map((x) => (typeof x === "string" ? x : x?.name)).filter((x): x is string => typeof x === "string" && x.length > 0);
  if (!Array.isArray(config["proxy-groups"]) || (!addedNames.length && !del.size)) return config;
  let appendedToSelector = false;
  config["proxy-groups"] = config["proxy-groups"].map((g: any) => {
    if (!g || typeof g !== "object" || !Array.isArray(g.proxies)) return g;
    let members: any[] = del.size ? g.proxies.filter((m: any) => !(typeof m === "string" && del.has(m))) : [...g.proxies];
    const gType = typeof g.type === "string" ? g.type.toLowerCase() : "";
    if (!appendedToSelector && addedNames.length && (gType === "select" || gType === "selector")) {
      const seen = new Set<string>();
      const next: any[] = [];
      for (const n of addedNames) if (!seen.has(n)) { seen.add(n); next.push(n); }
      for (const m of members) {
        if (typeof m === "string") {
          if (seen.has(m)) continue;
          seen.add(m);
        }
        next.push(m);
      }
      members = next;
      appendedToSelector = true;
    }
    return { ...g, proxies: members };
  });
  return config;
}

function isPassThroughScript(code: string): boolean {
  const stripped = code
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "")
    .replace(/\s+/g, "");
  return stripped === "" || /^functionmain\(([a-zA-Z_$][\w$]*)(?:,[a-zA-Z_$][\w$]*)?\)\{return\1;?\}$/.test(stripped);
}

/**
 * Full Clash Verge Rev render pipeline simulator:
 * 1. Host profile
 * 2. Sequence companions (rules, proxies, proxy-groups)
 * 3. use_tun adjustments when verge.yaml enable_tun_mode is true
 * 4. dns_config.yaml authoritative capture when verge.yaml DNS override is active
 * 5. Global Merge + profile merge
 * 6. Authoritative DNS enforcement & non-passthrough Script layer detection
 */
async function synthesizeVergeRender(
  out: Vault,
  indexData: { items: any[]; current?: string },
  hostId: string | undefined,
  overrides: Map<string, Record<string, any>>,
): Promise<{ yaml: string; findings: Finding[] } | undefined> {
  const overrideTargets = [...overrides.keys()];
  const hostItem = (hostId ? indexData.items.find((i: any) => i.uid === hostId && ["local", "remote"].includes(i.type)) : undefined)
    || indexData.items.find((i: any) => ["local", "remote"].includes(i.type) && overrideTargets.some((tid) => Object.values(i.option ?? {}).includes(tid)));
  if (!hostItem) return undefined;

  const findings: Finding[] = [];
  const host = await out.readProject(hostItem.uid);
  let wrapper: Record<string, any> = overrides.has(hostItem.uid)
    ? JSON.parse(JSON.stringify(overrides.get(hostItem.uid)!))
    : JSON.parse(JSON.stringify(host.data));

  const loadCompanion = async (kind: "rules" | "proxies" | "groups" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    if (overrides.has(cid)) return overrides.get(cid);
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };

  const rulesLayer = await loadCompanion("rules");
  if (rulesLayer) wrapper = applySeqCompanion(wrapper, "rules", rulesLayer);
  const proxiesLayer = await loadCompanion("proxies");
  if (proxiesLayer) wrapper = applySeqCompanion(wrapper, "proxies", proxiesLayer);
  const groupsLayer = await loadCompanion("groups");
  if (groupsLayer) wrapper = applySeqCompanion(wrapper, "proxy-groups", groupsLayer);

  const appTemplate = parseConfig(await readFile(out.paths.config, "utf8").catch(() => "{}")).data;
  for (const k of ["mode", "ipv6", "allow-lan", "log-level", "unified-delay", "mixed-port"]) {
    if (appTemplate[k] !== undefined) wrapper[k] = appTemplate[k];
  }
  if (appTemplate.tun && typeof appTemplate.tun === "object" && !Array.isArray(appTemplate.tun)) {
    wrapper.tun = { ...object(wrapper.tun), ...appTemplate.tun };
  }

  const verge = parseConfig(await readFile(out.paths.verge, "utf8").catch(() => "{}")).data;
  const tunEnabled = verge.enable_tun_mode === true;
  if (tunEnabled) {
    const tunMap = { ...object(wrapper.tun), enable: true };
    wrapper.tun = tunMap;
    const dnsMap = { ...object(wrapper.dns) };
    const mode = typeof dnsMap["enhanced-mode"] === "string" ? dnsMap["enhanced-mode"] : "fake-ip";
    if (mode === "fake-ip") {
      dnsMap.enable = true;
      dnsMap.ipv6 = wrapper.ipv6 === true;
      if (!dnsMap["enhanced-mode"]) dnsMap["enhanced-mode"] = "fake-ip";
      if (!dnsMap["fake-ip-range"]) dnsMap["fake-ip-range"] = "198.18.0.1/16";
      if (!dnsMap["fake-ip-range6"]) dnsMap["fake-ip-range6"] = "2001:2::0/64";
    }
    wrapper.dns = dnsMap;
  }

  const profileDnsSetting = object(verge.profile_dns_settings)[hostItem.uid];
  const dnsOverrideEnabled = profileDnsSetting && typeof profileDnsSetting.enabled === "boolean"
    ? profileDnsSetting.enabled
    : verge.enable_dns_settings === true;
  let authoritativeDns: Record<string, any> | undefined;
  if (dnsOverrideEnabled) {
    const dnsCfgText = await readFile(path.join(out.paths.root, "dns_config.yaml"), "utf8").catch(() => "{}");
    const dnsCfgRaw = parseConfig(dnsCfgText).data;
    const candidateDns = dnsCfgRaw.dns && typeof dnsCfgRaw.dns === "object" && !Array.isArray(dnsCfgRaw.dns) ? dnsCfgRaw.dns : dnsCfgRaw;
    if (Object.keys(candidateDns).length > 0) {
      authoritativeDns = candidateDns;
      wrapper.dns = { ...object(wrapper.dns), ...authoritativeDns };
    }
  }

  const globalMergeItem = indexData.items.find((i: any) => i.uid === "Merge" && i.type === "merge");
  let mergeTouchedDns = false;
  if (globalMergeItem) {
    const gm = overrides.has(globalMergeItem.uid)
      ? overrides.get(globalMergeItem.uid)
      : await out.relatedProfile(globalMergeItem.uid).then((r) => r.data).catch(() => undefined);
    if (gm) {
      if (gm.dns !== undefined) mergeTouchedDns = true;
      wrapper = applyMergeOverlay(wrapper, gm);
    }
  }
  const mergeLayer = await loadCompanion("merge");
  if (mergeLayer) {
    if (mergeLayer.dns !== undefined) mergeTouchedDns = true;
    wrapper = applyMergeOverlay(wrapper, mergeLayer);
  }

  if (dnsOverrideEnabled && mergeTouchedDns) {
    if (authoritativeDns) {
      const shadowed = Object.keys(authoritativeDns).filter((k) => mergeLayer?.dns && k in object(mergeLayer.dns));
      wrapper.dns = { ...object(wrapper.dns), ...authoritativeDns };
      findings.push({
        code: "DNS_OVERRIDE_SHADOWED",
        level: "warning",
        path: "dns",
        message: `Clash Verge UI DNS override is enabled for profile ${hostItem.uid}; authoritative dns_config.yaml keys (${shadowed.join(", ") || "dns.*"}) will shadow merge companion DNS settings until DNS override is disabled in the UI.`,
      });
    } else {
      findings.push({
        code: "DNS_OVERRIDE_SHADOWED",
        level: "warning",
        path: "dns",
        message: `Clash Verge UI DNS override is enabled for profile ${hostItem.uid}; UI DNS settings may shadow merge companion DNS settings.`,
      });
    }
  }

  for (const scriptUid of ["Script", hostItem.option?.script]) {
    if (typeof scriptUid !== "string") continue;
    const sItem = indexData.items.find((i: any) => i.uid === scriptUid && i.type === "script");
    if (!sItem || typeof sItem.file !== "string" || /[\\/]/.test(sItem.file)) continue;
    const code = await readFile(path.join(out.paths.profiles, sItem.file), "utf8").catch(() => "");
    if (code && !isPassThroughScript(code)) {
      findings.push({
        code: "SCRIPT_LAYER_UNVERIFIED",
        level: "warning",
        path: `script:${scriptUid}`,
        message: `Script companion '${scriptUid}' contains active JavaScript logic that is never executed by this server and may alter final runtime rules, groups, or DNS.`,
      });
    }
  }

  return { yaml: serializeConfig(wrapper), findings };
}

const CONTROL_PLANE_PRESERVE_KEYS = [
  "external-controller",
  "external-controller-unix",
  "external-controller-pipe",
  "external-controller-tls",
  "external-controller-cors",
  "secret",
  "mixed-port",
  "socks-port",
  "port",
  "redir-port",
  "tproxy-port",
  "allow-lan",
  "bind-address",
  "log-level",
  "unified-delay",
  "profile",
] as const;

async function reloadMihomoRuntime(
  out: Vault,
  indexData: { items: any[]; current?: string },
  hostId: string,
  target: ControllerTarget,
  signal?: AbortSignal,
  opts?: { syncUiPreview?: boolean; flushFakeIp?: boolean },
) {
  const rendered = await synthesizeVergeRender(out, indexData, hostId, new Map());
  if (!rendered) throw new Error("Unable to synthesize configuration for mihomo-reload.");
  const data = parseConfig(rendered.yaml).data;
  const rtConfigs = await readClientRuntimeConfigs(out.paths.root);
  for (const runtimeCfg of rtConfigs) {
    let copied = false;
    for (const k of CONTROL_PLANE_PRESERVE_KEYS) {
      if (runtimeCfg[k] !== undefined) { data[k] = runtimeCfg[k]; copied = true; }
    }
    if (copied) break;
  }
  const finalPayload = serializeConfig(data);
  const stagedPath = path.join(out.paths.root, "clash-verge-agent.yaml");
  await out.atomic(stagedPath, finalPayload);

  const clientKind = out.clientKind();
  let uiPreviewFile: string | null = null;
  let reloadTargetPath = stagedPath;
  if (opts?.syncUiPreview === true) {
    const previewRel = clientKind === "clash-nyanpasu"
      ? "clash-nyanpasu.yaml"
      : clientKind === "mihomo-party"
        ? path.join("work", "config.yaml")
        : clientKind === "clash-verge-rev"
          ? "clash-verge.yaml"
          : null;
    if (previewRel) {
      const previewAbs = path.join(out.paths.root, previewRel);
      await out.ensureDir();
      const prevBytes = await readFile(previewAbs).catch(() => null);
      if (prevBytes) {
        await out.atomic(path.join(out.paths.backups, "ui-preview-last.original"), prevBytes);
      }
      await mkdir(path.dirname(previewAbs), { recursive: true, mode: 0o700 });
      await out.atomic(previewAbs, finalPayload);
      uiPreviewFile = previewRel.replace(/\\/g, "/");
      reloadTargetPath = previewAbs;
    }
  }

  const c = await client(out, target, signal);
  const preProxies = await c.get("/proxies").catch(() => null);
  const preSelectors: Array<[string, string]> = Object.values(object(preProxies?.proxies))
    .filter((g: any) => g && g.type === "Selector" && typeof g.name === "string" && g.name !== "GLOBAL" && typeof g.now === "string" && g.now.length > 0)
    .map((g: any) => [String(g.name), String(g.now)]);

  await c.put("/configs?force=true", { path: reloadTargetPath, payload: finalPayload });

  // Restore user's live Selector choices across hot-reload so UI & active nodes never reset unexpectedly
  const restoredSelectors: string[] = [];
  if (preSelectors.length > 0) {
    const postProxies = await c.get("/proxies").catch(() => null);
    const postMap = object(postProxies?.proxies);
    for (const [gName, prevNow] of preSelectors) {
      const pg = postMap[gName];
      if (pg?.type === "Selector" && Array.isArray(pg.all) && pg.all.includes(prevNow) && pg.now !== prevNow) {
        await c.put(`/proxies/${enc(gName)}`, { name: prevNow }).catch(() => null);
        restoredSelectors.push(gName);
      }
    }
  }

  let fakeIpFlushed = false;
  if (opts?.flushFakeIp === true) {
    await c.post("/cache/fakeip/flush").then(() => { fakeIpFlushed = true; }).catch(() => {});
  }

  // Optional loopback UI refresh webhook signal (strictly loopback-only)
  let uiWebhookNotified = false;
  const webhookRaw = process.env.CLASH_VERGE_UI_WEBHOOK;
  if (opts?.syncUiPreview === true && typeof webhookRaw === "string" && webhookRaw.trim()) {
    try {
      const wu = new URL(webhookRaw.trim());
      if (["http:", "https:"].includes(wu.protocol) && isLoopback(wu.hostname) && !wu.username && !wu.password) {
        const wc = new MihomoClient({ endpoint: `${wu.protocol}//${wu.host}`, timeout: 2000, signal });
        await wc.post(wu.pathname + wu.search, { event: "runtime-reloaded", profile: hostId, digest: hash(finalPayload) }).catch(() => null);
        uiWebhookNotified = true;
      }
    } catch { /* ignore invalid webhook */ }
  }

  const [verify, postRules] = await Promise.all([
    c.get("/configs"),
    c.get("/rules").catch(() => null),
  ]);
  if (!verify || typeof verify.mode !== "string") throw new Error("Controller did not confirm live reload state.");
  const synthesizedRuleCount = Array.isArray(data.rules) ? data.rules.length : 0;
  const liveRuleCount = Array.isArray(postRules?.rules) ? postRules.rules.length : null;

  return {
    applied: true,
    adapter: opts?.syncUiPreview ? "ui-sync" : "mihomo-reload",
    clientKind,
    hostProfile: hostId,
    stagedFile: "clash-verge-agent.yaml",
    ...(uiPreviewFile ? { uiPreviewFile } : {}),
    digest: hash(finalPayload),
    mode: verify.mode,
    synthesizedRuleCount,
    liveRuleCount,
    ...(liveRuleCount !== null ? { ruleCountAligned: liveRuleCount === synthesizedRuleCount } : {}),
    restoredSelectors,
    ...(opts?.flushFakeIp ? { fakeIpFlushed } : {}),
    ...(uiWebhookNotified ? { uiWebhookNotified } : {}),
  };
}

function diffPreview(before: string, after: string) {
  const a = before.trimEnd().split("\n"), b = after.trimEnd().split("\n");
  const out: string[] = []; let common = 0, max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i++) {
    if (a[i] === b[i]) { common++; if (out.length) out.push(`  ${i + 1}: ${(a[i] ?? "").slice(0, 280)}`); }
    else { out.push(`- ${i + 1}: ${(a[i] ?? "").slice(0, 280)}`); out.push(`+ ${i + 1}: ${(b[i] ?? "").slice(0, 280)}`); }
    if (out.length >= 85) { out.push("[diff truncated; inspect candidate before applying]"); break; }
  }
  return { additions: b.length - common, removals: a.length - common, unifiedPreview: out, note: "Only validation and diff are provided; unchanged existing credentials may appear, so do not publish previews." };
}
function isLoopbackOrPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
  const b = ipToBytes(h);
  if (!b) return false;
  if (b.length === 4) {
    if (b[0] === 127 || b[0] === 10 || b[0] === 0) return true;
    if (b[0] === 169 && b[1] === 254) return true;
    if (b[0] === 192 && b[1] === 168) return true;
    if (b[0] === 172 && b[1] >= 16 && b[1] <= 31) return true;
    if (b[0] === 100 && b[1] >= 64 && b[1] <= 127) return true;
    return false;
  }
  return (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) || (b[0] & 0xfe) === 0xfc || b.every((v, i) => (i < 15 ? v === 0 : v === 1));
}

function expandRulesetBundleSteps(
  host: { id: string; item: any },
  action: "upsert_ruleset" | "remove_ruleset",
  spec: Record<string, any> | undefined,
): { changes: Record<string, any>[]; label: string } {
  if (!spec || typeof spec !== "object") throw new Error(`${action} requires ruleset_spec.`);
  const rsName = String(spec.name ?? "").trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(rsName)) {
    throw new Error("Invalid ruleset_spec.name; only 1..64 alphanumeric, dash, or underscore characters are permitted.");
  }
  const mergeCid = host.item?.option?.merge;
  const rulesCid = host.item?.option?.rules;
  if (typeof mergeCid !== "string" || typeof rulesCid !== "string") {
    throw new Error(`${action} requires both 'merge' and 'rules' companions linked on profile ${host.id}.`);
  }

  if (action === "remove_ruleset") {
    return {
      changes: [
        { companion: "merge", action: "remove_ruleset", ruleset_spec: { name: rsName } },
        { companion: "rules", action: "remove_ruleset", ruleset_spec: { name: rsName } },
      ],
      label: `remove_ruleset:${rsName}`,
    };
  }

  // upsert_ruleset
  const rawUrl = String(spec.url ?? "").trim();
  let parsedUrl: URL;
  try { parsedUrl = new URL(rawUrl); } catch { throw new Error("ruleset_spec.url must be a valid https:// URL."); }
  if (parsedUrl.protocol !== "https:" || parsedUrl.username || parsedUrl.password || isLoopbackOrPrivateHost(parsedUrl.hostname)) {
    throw new Error("SECURITY_SANDBOX: ruleset_spec.url must be an unauthenticated public https:// endpoint (private/loopback/http rejected).");
  }
  const target = String(spec.target ?? "").trim();
  if (!target || target === "GLOBAL") throw new Error("ruleset_spec.target is required and cannot be GLOBAL.");
  const behavior = spec.behavior ?? "domain";
  if (!["domain", "ipcidr", "classical"].includes(behavior)) throw new Error("Invalid ruleset behavior.");
  const format = spec.format ?? (parsedUrl.pathname.toLowerCase().endsWith(".mrs") ? "mrs" : "yaml");
  if (!["yaml", "text", "mrs"].includes(format)) throw new Error("Invalid ruleset format.");
  if (format === "mrs" && behavior === "classical") {
    throw new Error("mihomo .mrs binary format supports 'domain' and 'ipcidr' behaviors only, not 'classical'.");
  }
  const ext = format === "mrs" ? "mrs" : (format === "text" ? "txt" : "yaml");
  const sandboxPath = `./ruleset/${rsName}.${ext}`;
  const interval = typeof spec.interval === "number" ? Math.max(300, Math.min(604800, Math.trunc(spec.interval))) : 86400;

  const providerEntry = {
    type: "http",
    behavior,
    format,
    url: parsedUrl.toString(),
    path: sandboxPath,
    interval,
  };

  const noResolve = spec.no_resolve === true || (spec.no_resolve === undefined && behavior === "ipcidr");
  const ruleLine = noResolve ? `RULE-SET,${rsName},${target},no-resolve` : `RULE-SET,${rsName},${target}`;

  return {
    changes: [
      { companion: "merge", action: "upsert_ruleset", _validated_provider: { name: rsName, entry: providerEntry } },
      { companion: "rules", action: "prepend_rules", rules: [ruleLine] },
    ],
    label: `upsert_ruleset:${rsName} -> ${target} (${format}/${behavior})`,
  };
}

export function runSummary(name: ToolName, args: Record<string, any>) {
  return { name, mayModifyFiles: ["preview_change", "apply_change", "rollback_change", "set_network_switch", "configure_tun_posture", "selector_snapshot", "import_policy_bundle", "diff_subscription_update", "update_subscription", "sync_runtime_ui", "inspect_node_reliability"].includes(name), canModifyLive: ["apply_change", "rollback_change", "set_proxy", "select_fastest_proxy", "select_optimal_proxy", "set_mode", "set_network_switch", "inspect_connections", "flush_dns_cache", "selector_snapshot", "update_subscription", "sync_runtime_ui"].includes(name), args: redact(args) };
}
