import { chmod, lstat, mkdir, readFile, realpath } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import { parseMihomoPartyOverrideAsSeq, resolveItemAbsolutePath } from "./drivers.js";
import { redact, redactText } from "./redact.js";
import { hash, type Vault } from "./safety.js";
import { object, parseConfig, serializeConfig, splitTopLevelRule, type Finding } from "./schema.js";

export type ExportTargetPlatform =
  | "mihomo_generic"
  | "android_cmfa"
  | "ios_stash"
  | "openwrt_openclash";

const BACKUP_ID_RE = /^b-[A-Za-z0-9-]+$/;
const SAFE_EXPORT_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.ya?ml$/i;

const DESKTOP_IPC_AND_SECRET_KEYS = [
  "secret",
  "authentication",
  "external-controller-pipe",
  "external-controller-unix",
  "external-controller-tls",
  "external-ui",
  "external-ui-name",
  "external-ui-url",
];

const SENSITIVE_PROXY_FIELDS = new Set([
  "server",
  "servername",
  "sni",
  "password",
  "uuid",
  "psk",
  "private-key",
  "public-key",
  "pre-shared-key",
  "short-id",
  "auth",
  "auth-str",
  "username",
  "token",
  "obfs-password",
  "ports",
  "mport",
]);

function isDesktopOnlyProcessRule(rule: string, targetPlatform: ExportTargetPlatform): boolean {
  const parts = splitTopLevelRule(rule);
  if (parts.length < 2) return false;
  const type = parts[0].toUpperCase();
  if (!["PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"].includes(type)) {
    return false;
  }
  // Routers (OpenWrt) and iOS NetworkExtension cannot inspect client OS process names at all
  if (targetPlatform === "openwrt_openclash" || targetPlatform === "ios_stash") {
    return true;
  }
  // On Android (CMFA / FlClash), keep Android package-ID rules (e.g. com.ss.android.ugc.aweme),
  // strip desktop executables (.exe, .app, Windows/macOS paths, or known desktop binaries).
  const payload = parts[1].trim();
  if (/\.(?:exe|app|dll|msi|bat|cmd|sh)$/i.test(payload)) return true;
  if (/[\\/]|^[A-Za-z]:/.test(payload)) return true;
  // Android package names always contain at least one dot with reverse-DNS style segments (e.g. com.foo.bar)
  if (/^[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,}$/i.test(payload)) return false;
  return true;
}

function collectProviderServerHosts(data: Record<string, any>): Set<string> {
  const hosts = new Set<string>();
  const proxies = Array.isArray(data.proxies) ? data.proxies : [];
  for (const p of proxies) {
    if (typeof p?.server === "string" && p.server.trim() && isIP(p.server.trim()) === 0) {
      hosts.add(p.server.trim().toLowerCase());
    }
  }
  return hosts;
}

function collectOriginalSecrets(data: Record<string, any>): string[] {
  const secrets: string[] = [];
  const pushSecret = (val: unknown) => {
    if (typeof val === "string") {
      const s = val.trim();
      if (s.length >= 6) secrets.push(s);
    }
  };
  pushSecret(data.secret);
  for (const p of (Array.isArray(data.proxies) ? data.proxies : [])) {
    if (!p || typeof p !== "object") continue;
    pushSecret(p.password);
    pushSecret(p.uuid);
    pushSecret(p["private-key"]);
    pushSecret(p.psk);
    pushSecret(p["auth-str"]);
  }
  for (const prov of Object.values(object(data["proxy-providers"]))) {
    pushSecret((prov as any)?.url);
  }
  return [...new Set(secrets)];
}

/**
 * Produces a structurally faithful, 100% credential-free YAML object safe for
 * LLM conversation review or public template sharing.
 */
export function redactStandaloneConfig(raw: Record<string, any>): Record<string, any> {
  const clone = JSON.parse(JSON.stringify(raw)) as Record<string, any>;
  const providerHosts = collectProviderServerHosts(clone);

  for (const k of [...DESKTOP_IPC_AND_SECRET_KEYS, "external-controller"]) {
    delete clone[k];
  }

  if (Array.isArray(clone.proxies)) {
    clone.proxies = clone.proxies.map((p: any, idx: number) => {
      if (!p || typeof p !== "object" || Array.isArray(p)) return p;
      const out: Record<string, any> = {};
      for (const [k, v] of Object.entries(p)) {
        const lk = k.toLowerCase();
        if (lk === "server") {
          out[k] = `proxy-${idx + 1}.example.invalid`;
        } else if (SENSITIVE_PROXY_FIELDS.has(lk)) {
          out[k] = "[REDACTED]";
        } else if (lk === "reality-opts" && v && typeof v === "object") {
          out[k] = { "public-key": "[REDACTED]", "short-id": "[REDACTED]" };
        } else if ((lk === "ws-opts" || lk === "http-opts" || lk === "h2-opts" || lk === "grpc-opts") && v && typeof v === "object") {
          out[k] = redact(v);
          if (out[k]?.headers && typeof out[k].headers === "object") {
            for (const hk of Object.keys(out[k].headers)) {
              if (/^(host|authorization|cookie|x-)/i.test(hk)) out[k].headers[hk] = "[REDACTED]";
            }
          }
          if (typeof out[k]?.["grpc-service-name"] === "string") out[k]["grpc-service-name"] = "[REDACTED]";
          if (typeof out[k]?.path === "string" && out[k].path !== "/") out[k].path = "/[REDACTED]";
          if (Array.isArray(out[k]?.path)) out[k].path = out[k].path.map((x: unknown) => (x === "/" ? "/" : "/[REDACTED]"));
          if (Array.isArray(out[k]?.host)) out[k].host = out[k].host.map(() => "[REDACTED]");
        } else {
          out[k] = redact(v, k);
        }
      }
      return out;
    });
  }

  if (clone["proxy-providers"] && typeof clone["proxy-providers"] === "object" && !Array.isArray(clone["proxy-providers"])) {
    const cleanProviders: Record<string, any> = {};
    for (const [pname, pval] of Object.entries(clone["proxy-providers"])) {
      const po = object(pval);
      cleanProviders[pname] = {
        ...object(redact(po)),
        ...(po.url ? { url: "https://provider.example.invalid/[REDACTED]" } : {}),
        ...(po.header ? { header: "[REDACTED]" } : {}),
      };
    }
    clone["proxy-providers"] = cleanProviders;
  }

  if (clone.dns && typeof clone.dns === "object" && !Array.isArray(clone.dns)) {
    const dnsCopy = redact(clone.dns) as Record<string, any>;
    if (dnsCopy["nameserver-policy"] && typeof dnsCopy["nameserver-policy"] === "object" && !Array.isArray(dnsCopy["nameserver-policy"])) {
      const cleanPolicy: Record<string, any> = {};
      for (const [pat, resolver] of Object.entries(dnsCopy["nameserver-policy"])) {
        const normPat = pat.toLowerCase().replace(/^\+\./, "").replace(/^\./, "");
        const isAirportDomain = [...providerHosts].some(
          (srv) => srv === normPat || srv.endsWith(`.${normPat}`) || normPat.endsWith(`.${srv}`),
        );
        if (isAirportDomain) {
          cleanPolicy["[REDACTED-PROVIDER-DOMAIN]"] = resolver;
        } else {
          cleanPolicy[pat] = resolver;
        }
      }
      dnsCopy["nameserver-policy"] = cleanPolicy;
    }
    clone.dns = dnsCopy;
  }

  return clone;
}

function buildPlatformNotes(targetPlatform: ExportTargetPlatform): string[] {
  switch (targetPlatform) {
    case "android_cmfa":
      return [
        "Import into Clash Meta for Android (CMFA) or FlClash via Profiles -> Local File.",
        "Desktop .exe/.app PROCESS-NAME rules were stripped while Android package-ID rules (if any) were preserved.",
        "Turn off Android system Private DNS (set to Off) when Fake-IP TUN mode is enabled to prevent DNS bypass.",
      ];
    case "ios_stash":
      return [
        "Import into Stash (iOS/macOS) or Mihomo-compatible iOS client.",
        "Desktop tun and PROCESS-NAME blocks were stripped because iOS NEPacketTunnelProvider manages TUN natively.",
      ];
    case "openwrt_openclash":
      return [
        "Import into OpenWrt OpenClash / Nikki as a standalone Mihomo config.",
        "allow-lan is enabled, find-process-mode is set to off to save router CPU, and client OS PROCESS-NAME rules were stripped.",
        "Verify your OpenWrt firewall/LAN port rules before exposing mixed-port or controller listeners on LAN.",
      ];
    default:
      return [
        "Portable single-file Mihomo YAML with desktop named-pipe/IPC keys and controller secrets stripped.",
        "Suitable for headless Linux/macOS/Windows mihomo deployments without Clash Verge companion layering.",
      ];
  }
}

export async function handleExportStandaloneProfile(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffective: (profileUid: string) => Promise<{ yaml: string; findings: Finding[] } | undefined>,
  requireConfirmation: (confirm: string | undefined) => unknown,
  signal?: AbortSignal,
) {
  const idx = await out.profileIndex();
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Profile '${sel}' is not a local or remote host profile.`);

  const targetPlatform: ExportTargetPlatform = (
    ["mihomo_generic", "android_cmfa", "ios_stash", "openwrt_openclash"].includes(String(v.target_platform ?? ""))
      ? String(v.target_platform)
      : "mihomo_generic"
  ) as ExportTargetPlatform;

  const stripDesktopProcessRules = typeof v.strip_desktop_process_rules === "boolean"
    ? v.strip_desktop_process_rules
    : targetPlatform !== "mihomo_generic";
  const stripControllerSecrets = v.strip_controller_secrets !== false;
  const includeRedactedYaml = v.include_redacted_yaml !== false;
  const writeToExports = v.write_to_exports === true;
  const redactExportedFile = v.redact_exported_file === true;

  if (writeToExports) {
    requireConfirmation(typeof v.confirm === "string" ? v.confirm : undefined);
  }

  const rendered = await synthesizeEffective(sel);
  if (!rendered) throw new Error(`Unable to synthesize effective configuration for profile '${sel}'.`);

  const compiled = JSON.parse(JSON.stringify(parseConfig(rendered.yaml).data)) as Record<string, any>;
  const appliedTransforms: string[] = [];

  if (stripControllerSecrets) {
    let strippedKeys = 0;
    for (const k of DESKTOP_IPC_AND_SECRET_KEYS) {
      if (k in compiled) {
        delete compiled[k];
        strippedKeys++;
      }
    }
    if (targetPlatform === "android_cmfa" || targetPlatform === "ios_stash") {
      if ("external-controller" in compiled) {
        delete compiled["external-controller"];
        strippedKeys++;
      }
    } else if (typeof compiled["external-controller"] === "string" && !/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(compiled["external-controller"])) {
      compiled["external-controller"] = "127.0.0.1:9090";
      strippedKeys++;
    }
    if (strippedKeys > 0) appliedTransforms.push(`stripped_${strippedKeys}_desktop_ipc_or_secret_keys`);
  }

  // Strip Windows/desktop process rules when compiling for mobile or router
  let strippedProcessRuleCount = 0;
  if (stripDesktopProcessRules && Array.isArray(compiled.rules)) {
    const beforeLen = compiled.rules.length;
    compiled.rules = compiled.rules.filter((r: unknown) => {
      if (typeof r !== "string") return true;
      return !isDesktopOnlyProcessRule(r, targetPlatform);
    });
    strippedProcessRuleCount = beforeLen - compiled.rules.length;
    if (strippedProcessRuleCount > 0) {
      appliedTransforms.push(`stripped_${strippedProcessRuleCount}_incompatible_process_rules`);
    }
  }

  // Apply target platform runtime posture adjustments
  compiled.mode = compiled.mode === "direct" ? "direct" : "rule";
  if (targetPlatform === "android_cmfa") {
    compiled["allow-lan"] = false;
    compiled["find-process-mode"] = "strict";
    const tun: Record<string, any> = { ...object(compiled.tun), enable: true, stack: "system", "auto-route": true, "auto-detect-interface": true, "strict-route": true };
    if (!Array.isArray(tun["dns-hijack"]) || tun["dns-hijack"].length === 0) {
      tun["dns-hijack"] = ["any:53"];
    }
    delete tun.device;
    compiled.tun = tun;
    if (compiled.dns && typeof compiled.dns === "object" && !Array.isArray(compiled.dns)) {
      compiled.dns = { ...compiled.dns, enable: true };
    }
    appliedTransforms.push("normalized_android_cmfa_tun_and_dns");
  } else if (targetPlatform === "ios_stash") {
    compiled["allow-lan"] = false;
    delete compiled.tun;
    delete compiled["find-process-mode"];
    appliedTransforms.push("normalized_ios_stash_native_ne_tun");
  } else if (targetPlatform === "openwrt_openclash") {
    compiled["allow-lan"] = true;
    delete compiled["bind-address"];
    compiled["find-process-mode"] = "off";
    const dns = object(compiled.dns);
    if (Object.keys(dns).length > 0 && dns.enable !== false && !dns.listen) {
      compiled.dns = { ...dns, listen: "0.0.0.0:1053" };
    }
    appliedTransforms.push("normalized_openwrt_lan_gateway_posture");
  } else {
    appliedTransforms.push("compiled_portable_mihomo_generic");
  }

  // Validate real compiled standalone YAML via local mihomo -t before exporting!
  let coreValidation: "passed" | "not_configured" | "failed" = "not_configured";
  let coreError: string | null = null;
  try {
    const res = await out.coreCheck(compiled, signal, `export-${process.pid}-${Date.now()}.yaml`);
    coreValidation = res === "passed" ? "passed" : "not_configured";
  } catch (e: any) {
    coreValidation = "failed";
    coreError = redactText(e instanceof Error ? e.message : e, 400);
  }

  const realYaml = serializeConfig(compiled);
  const redactedObj = redactStandaloneConfig(compiled);
  const redactedYamlFull = redactText(serializeConfig(redactedObj), 20000);

  // Defense-in-depth leak assertion on the response-bound redacted YAML
  const rawSecrets = collectOriginalSecrets(compiled);
  const leakedSecretInPreview = rawSecrets.some((s) => redactedYamlFull.includes(s));
  if (leakedSecretInPreview) {
    throw new Error("REDACTION_GUARD: refused to return preview because a credential fragment survived redaction.");
  }

  const warnings: Array<{ code: string; message: string }> = rendered.findings
    .filter((f) => f.level === "warning" || f.level === "error")
    .map((f) => ({ code: f.code, message: redactText(f.message, 300) }));

  if (compiled["proxy-providers"] && Object.keys(object(compiled["proxy-providers"])).length > 0) {
    warnings.push({
      code: "REMOTE_PROXY_PROVIDERS_REFERENCED",
      message: "Standalone config still references proxy-providers URLs; target device will need initial network access to fetch provider node lists.",
    });
  }
  if (coreValidation === "failed" && coreError) {
    warnings.push({ code: "CORE_VALIDATION_FAILED", message: coreError });
  }

  let exportedFile: {
    written: boolean;
    relativePath: string;
    bytes: number;
    sha256: string;
    redacted: boolean;
    permissions: string;
  } | null = null;

  if (writeToExports) {
    if (coreValidation === "failed") {
      throw new Error(`EXPORT_VALIDATION_FAILED: compiled standalone config was rejected by mihomo -t (${coreError || "unknown error"}).`);
    }
    const rawFile = typeof v.export_filename === "string" && v.export_filename.trim()
      ? v.export_filename.trim()
      : `standalone-${targetPlatform}.yaml`;
    if (!SAFE_EXPORT_FILENAME_RE.test(rawFile)) {
      throw new Error("INVALID_EXPORT_FILENAME: export_filename must be a plain filename matching /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\.ya?ml$/ (no directory separators or '..').");
    }
    const exportsDir = path.join(out.paths.root, "agent-exports");
    await mkdir(exportsDir, { recursive: true, mode: 0o700 });
    const [realExports, realRoot] = await Promise.all([realpath(exportsDir), realpath(out.paths.root)]);
    if (!realExports.startsWith(realRoot + path.sep)) {
      throw new Error("EXPORT_DIR_ESCAPE: agent-exports directory escapes client data root.");
    }
    await chmod(exportsDir, 0o700).catch(() => {});

    const targetPath = path.join(exportsDir, rawFile);
    const existingSt = await lstat(targetPath).catch((e: any) => (e?.code === "ENOENT" ? null : Promise.reject(e)));
    if (existingSt && (!existingSt.isFile() || existingSt.isSymbolicLink())) {
      throw new Error("EXPORT_TARGET_UNSAFE: destination inside agent-exports is a symlink or non-regular file.");
    }

    const diskContent = redactExportedFile ? serializeConfig(redactedObj) : realYaml;
    await out.atomic(targetPath, diskContent, 0o600);
    exportedFile = {
      written: true,
      relativePath: `agent-exports/${rawFile}`,
      bytes: Buffer.byteLength(diskContent, "utf8"),
      sha256: hash(diskContent),
      redacted: redactExportedFile,
      permissions: "0600",
    };
  }

  return {
    profile: sel,
    clientKind: idx.clientKind,
    targetPlatform,
    coreValidation,
    stats: {
      proxiesCount: Array.isArray(compiled.proxies) ? compiled.proxies.length : 0,
      proxyGroupsCount: Array.isArray(compiled["proxy-groups"]) ? compiled["proxy-groups"].length : 0,
      rulesCount: Array.isArray(compiled.rules) ? compiled.rules.length : 0,
      strippedProcessRuleCount,
      ruleProvidersCount: Object.keys(object(compiled["rule-providers"])).length,
      proxyProvidersCount: Object.keys(object(compiled["proxy-providers"])).length,
      compiledBytes: Buffer.byteLength(realYaml, "utf8"),
      compiledSha256: hash(realYaml),
    },
    appliedTransforms,
    warnings,
    exportedFile,
    containsSecretsInResponse: false,
    ...(includeRedactedYaml ? { redactedPreviewYaml: redactedYamlFull } : {}),
    platformNotes: buildPlatformNotes(targetPlatform),
  };
}

// ============================================================================
// Tool 2: diff_backup_versions (Semantic Transaction Diff & Rollback Inspector)
// ============================================================================

interface RuleDiffBucket {
  added: string[];
  removed: string[];
  reordered: Array<{ rule: string; fromIndex: number; toIndex: number; delta: number }>;
  totalAdded: number;
  totalRemoved: number;
  totalReordered: number;
}

function diffStringSequence(before: string[], after: string[], maxItems: number): RuleDiffBucket {
  const beforeIdx = new Map<string, number>();
  const afterIdx = new Map<string, number>();
  before.forEach((r, i) => { if (!beforeIdx.has(r)) beforeIdx.set(r, i); });
  after.forEach((r, i) => { if (!afterIdx.has(r)) afterIdx.set(r, i); });

  const addedAll = after.filter((r) => !beforeIdx.has(r));
  const removedAll = before.filter((r) => !afterIdx.has(r));
  const reorderedAll: Array<{ rule: string; fromIndex: number; toIndex: number; delta: number }> = [];
  for (const [rule, toIndex] of afterIdx.entries()) {
    const fromIndex = beforeIdx.get(rule);
    if (fromIndex !== undefined && fromIndex !== toIndex) {
      reorderedAll.push({ rule, fromIndex, toIndex, delta: toIndex - fromIndex });
    }
  }
  return {
    added: addedAll.slice(0, maxItems),
    removed: removedAll.slice(0, maxItems),
    reordered: reorderedAll.slice(0, maxItems),
    totalAdded: addedAll.length,
    totalRemoved: removedAll.length,
    totalReordered: reorderedAll.length,
  };
}

function extractGroupList(data: Record<string, any>): any[] {
  if (Array.isArray(data["proxy-groups"])) return data["proxy-groups"];
  const out: any[] = [];
  if (Array.isArray(data.prepend)) {
    for (const item of data.prepend) if (item && typeof item === "object" && typeof item.name === "string") out.push(item);
  }
  if (Array.isArray(data.append)) {
    for (const item of data.append) if (item && typeof item === "object" && typeof item.name === "string") out.push(item);
  }
  return out;
}

function extractProxyList(data: Record<string, any>): any[] {
  if (Array.isArray(data.proxies)) return data.proxies;
  const out: any[] = [];
  if (Array.isArray(data.prepend)) {
    for (const item of data.prepend) if (item && typeof item === "object" && typeof item.server === "string") out.push(item);
  }
  if (Array.isArray(data.append)) {
    for (const item of data.append) if (item && typeof item === "object" && typeof item.server === "string") out.push(item);
  }
  return out;
}

function flattenPolicySettings(data: Record<string, any>): Map<string, unknown> {
  const flat = new Map<string, unknown>();
  const topScalars = ["mode", "ipv6", "allow-lan", "mixed-port", "log-level", "unified-delay", "find-process-mode", "global-client-fingerprint"];
  for (const k of topScalars) {
    if (data[k] !== undefined) flat.set(k, redact(data[k], k));
  }
  const sections = ["dns", "tun", "sniffer", "rule-providers"];
  const walk = (prefix: string, obj: any, depth: number) => {
    if (depth > 3 || obj === null || obj === undefined) {
      flat.set(prefix, redact(obj, prefix));
      return;
    }
    if (Array.isArray(obj)) {
      flat.set(prefix, redact(obj, prefix));
      return;
    }
    if (typeof obj === "object") {
      const entries = Object.entries(obj);
      if (entries.length === 0) {
        flat.set(prefix, {});
        return;
      }
      for (const [k, val] of entries) {
        walk(`${prefix}.${k}`, val, depth + 1);
      }
      return;
    }
    flat.set(prefix, redact(obj, prefix));
  };
  for (const sec of sections) {
    if (data[sec] !== undefined) walk(sec, data[sec], 0);
  }
  return flat;
}

function semanticDiffObjects(
  beforeData: Record<string, any>,
  afterData: Record<string, any>,
  roleHint: string | null,
  maxItems: number,
) {
  const isRuleCompanion = roleHint === "rules"
    || (!Array.isArray(beforeData.rules) && !Array.isArray(afterData.rules)
      && (Array.isArray(beforeData.prepend) || Array.isArray(afterData.prepend))
      && [...(beforeData.prepend ?? []), ...(afterData.prepend ?? []), ...(beforeData.append ?? []), ...(afterData.append ?? [])]
        .some((x) => typeof x === "string"));

  let rulesDiff: Record<string, RuleDiffBucket> | null = null;
  if (isRuleCompanion) {
    const asStrings = (arr: unknown) => Array.isArray(arr) ? arr.filter((x): x is string => typeof x === "string") : [];
    const prepend = diffStringSequence(asStrings(beforeData.prepend), asStrings(afterData.prepend), maxItems);
    const append = diffStringSequence(asStrings(beforeData.append), asStrings(afterData.append), maxItems);
    const del = diffStringSequence(asStrings(beforeData.delete), asStrings(afterData.delete), maxItems);
    if (
      prepend.totalAdded + prepend.totalRemoved + prepend.totalReordered
      + append.totalAdded + append.totalRemoved + append.totalReordered
      + del.totalAdded + del.totalRemoved > 0
    ) {
      rulesDiff = { prepend, append, delete: del };
    }
  } else if (Array.isArray(beforeData.rules) || Array.isArray(afterData.rules)) {
    const asStrings = (arr: unknown) => Array.isArray(arr) ? arr.filter((x): x is string => typeof x === "string") : [];
    const main = diffStringSequence(asStrings(beforeData.rules), asStrings(afterData.rules), maxItems);
    if (main.totalAdded + main.totalRemoved + main.totalReordered > 0) {
      rulesDiff = { rules: main };
    }
  }

  // Proxy-Groups diff
  const bGroups = new Map<string, any>();
  const aGroups = new Map<string, any>();
  for (const g of extractGroupList(beforeData)) {
    if (typeof g?.name === "string" && !g.server) bGroups.set(g.name, g);
  }
  for (const g of extractGroupList(afterData)) {
    if (typeof g?.name === "string" && !g.server) aGroups.set(g.name, g);
  }
  const addedGroups: Array<{ name: string; type: string; memberCount: number }> = [];
  const removedGroups: Array<{ name: string; type: string; memberCount: number }> = [];
  const modifiedGroups: Array<{
    name: string;
    typeBefore: string;
    typeAfter: string;
    membersAdded: string[];
    membersRemoved: string[];
    otherChangedKeys: string[];
  }> = [];

  for (const [name, ag] of aGroups.entries()) {
    const bg = bGroups.get(name);
    if (!bg) {
      addedGroups.push({ name, type: String(ag.type ?? "unknown"), memberCount: Array.isArray(ag.proxies) ? ag.proxies.length : 0 });
    } else {
      const bMembers: string[] = Array.isArray(bg.proxies) ? bg.proxies.map(String) : [];
      const aMembers: string[] = Array.isArray(ag.proxies) ? ag.proxies.map(String) : [];
      const bSet = new Set(bMembers);
      const aSet = new Set(aMembers);
      const membersAdded = aMembers.filter((m) => !bSet.has(m));
      const membersRemoved = bMembers.filter((m) => !aSet.has(m));
      const otherKeys = [...new Set([...Object.keys(bg), ...Object.keys(ag)])].filter(
        (k) => k !== "name" && k !== "proxies" && JSON.stringify(bg[k]) !== JSON.stringify(ag[k]),
      );
      if (membersAdded.length > 0 || membersRemoved.length > 0 || otherKeys.length > 0) {
        modifiedGroups.push({
          name,
          typeBefore: String(bg.type ?? "unknown"),
          typeAfter: String(ag.type ?? "unknown"),
          membersAdded: membersAdded.slice(0, maxItems),
          membersRemoved: membersRemoved.slice(0, maxItems),
          otherChangedKeys: otherKeys,
        });
      }
    }
  }
  for (const [name, bg] of bGroups.entries()) {
    if (!aGroups.has(name)) {
      removedGroups.push({ name, type: String(bg.type ?? "unknown"), memberCount: Array.isArray(bg.proxies) ? bg.proxies.length : 0 });
    }
  }
  const groupsDiff = (addedGroups.length + removedGroups.length + modifiedGroups.length) > 0
    ? { addedGroups: addedGroups.slice(0, maxItems), removedGroups: removedGroups.slice(0, maxItems), modifiedGroups: modifiedGroups.slice(0, maxItems) }
    : null;

  // Proxies diff (STRICTLY zero credentials / zero server hostnames)
  const bProxies = new Map<string, any>();
  const aProxies = new Map<string, any>();
  for (const p of extractProxyList(beforeData)) {
    if (typeof p?.name === "string") bProxies.set(p.name, p);
  }
  for (const p of extractProxyList(afterData)) {
    if (typeof p?.name === "string") aProxies.set(p.name, p);
  }
  const addedNodes: Array<{ name: string; type: string; dialerProxy: string | null }> = [];
  const removedNodes: Array<{ name: string; type: string }> = [];
  const modifiedNodes: Array<{ name: string; changedFields: string[] }> = [];
  for (const [name, ap] of aProxies.entries()) {
    const bp = bProxies.get(name);
    if (!bp) {
      addedNodes.push({ name, type: String(ap.type ?? "unknown"), dialerProxy: typeof ap["dialer-proxy"] === "string" ? ap["dialer-proxy"] : null });
    } else {
      const changedFields = [...new Set([...Object.keys(bp), ...Object.keys(ap)])].filter(
        (k) => k !== "name" && JSON.stringify(bp[k]) !== JSON.stringify(ap[k]),
      );
      if (changedFields.length > 0) {
        modifiedNodes.push({ name, changedFields });
      }
    }
  }
  for (const [name, bp] of bProxies.entries()) {
    if (!aProxies.has(name)) removedNodes.push({ name, type: String(bp.type ?? "unknown") });
  }
  const proxiesDiff = (addedNodes.length + removedNodes.length + modifiedNodes.length) > 0
    ? { addedNodes: addedNodes.slice(0, maxItems), removedNodes: removedNodes.slice(0, maxItems), modifiedNodes: modifiedNodes.slice(0, maxItems) }
    : null;

  // Policy settings diff (DNS / TUN / Sniffer / rule-providers / top-level scalars)
  const bFlat = flattenPolicySettings(beforeData);
  const aFlat = flattenPolicySettings(afterData);
  const allKeys = [...new Set([...bFlat.keys(), ...aFlat.keys()])].sort();
  const settingsChanged: Array<{ path: string; change: "added" | "removed" | "modified"; before: unknown; after: unknown }> = [];
  for (const k of allKeys) {
    const hasB = bFlat.has(k);
    const hasA = aFlat.has(k);
    const bv = hasB ? bFlat.get(k) : undefined;
    const av = hasA ? aFlat.get(k) : undefined;
    if (JSON.stringify(bv) === JSON.stringify(av)) continue;
    settingsChanged.push({
      path: k,
      change: !hasB ? "added" : !hasA ? "removed" : "modified",
      before: hasB ? bv : null,
      after: hasA ? av : null,
    });
  }

  const totalSemanticChanges = (rulesDiff
    ? Object.values(rulesDiff).reduce((s, b) => s + b.totalAdded + b.totalRemoved + b.totalReordered, 0)
    : 0)
    + (groupsDiff ? addedGroups.length + removedGroups.length + modifiedGroups.length : 0)
    + (proxiesDiff ? addedNodes.length + removedNodes.length + modifiedNodes.length : 0)
    + settingsChanged.length;

  return {
    identical: totalSemanticChanges === 0,
    totalSemanticChanges,
    rules: rulesDiff,
    groups: groupsDiff,
    proxies: proxiesDiff,
    settingsChanged: settingsChanged.slice(0, maxItems),
    totalSettingsChanged: settingsChanged.length,
  };
}

function parseArtifactYaml(raw: string, companionRole: string | null, dialect?: string): Record<string, any> {
  if (!raw.trim()) return {};
  if (dialect === "mihomo-party-override" && (companionRole === "rules" || companionRole === "groups" || companionRole === "proxies")) {
    return parseMihomoPartyOverrideAsSeq(raw, companionRole);
  }
  try {
    return parseConfig(raw).data;
  } catch {
    return {};
  }
}

export async function handleDiffBackupVersions(out: Vault, v: Record<string, any>) {
  const backupId = typeof v.backup_id === "string" ? v.backup_id.trim() : "";
  if (!BACKUP_ID_RE.test(backupId)) {
    throw new Error("INVALID_BACKUP_ID: backup_id must match /^b-[A-Za-z0-9-]+$/ (call list_backups first).");
  }
  const otherId = typeof v.other_backup_id === "string" && v.other_backup_id.trim()
    ? v.other_backup_id.trim()
    : null;
  if (otherId && !BACKUP_ID_RE.test(otherId)) {
    throw new Error("INVALID_BACKUP_ID: other_backup_id must match /^b-[A-Za-z0-9-]+$/.");
  }
  const maxItems = Math.max(5, Math.min(200, Math.trunc(v.max_items ?? 60)));

  const journal = await out.readJournal();
  const backups: any[] = Array.isArray(journal.backups) ? journal.backups : [];
  const entryA = backups.find((b) => b?.id === backupId);
  if (!entryA) throw new Error(`Backup '${backupId}' not found in agent-mcp.json journal.`);

  const entryB = otherId ? backups.find((b) => b?.id === otherId) : null;
  if (otherId && !entryB) throw new Error(`Other backup '${otherId}' not found in agent-mcp.json journal.`);

  const mode = otherId
    ? "backup_vs_backup"
    : (["transaction_delta", "original_vs_current", "applied_vs_current"].includes(String(v.compare_mode ?? ""))
      ? String(v.compare_mode)
      : "transaction_delta");

  // Selection-snapshot backups store JSON pairs rather than YAML profiles
  if (entryA.kind === "selection-snapshot") {
    const snapText = await readFile(path.join(out.paths.backups, `${backupId}.json`), "utf8").catch(() => "[]");
    let pairs: Array<[string, string]> = [];
    try { pairs = JSON.parse(snapText); } catch {}
    return {
      backupId,
      compareMode: mode,
      kind: "selection-snapshot",
      label: entryA.label ?? null,
      at: entryA.at ?? null,
      savedSelectionsCount: Array.isArray(pairs) ? pairs.length : 0,
      savedSelections: Object.fromEntries(Array.isArray(pairs) ? pairs.slice(0, maxItems) : []),
      note: "Selection snapshots record live Selector choices rather than persistent YAML files.",
    };
  }

  const manifest = await out.profileIndex().catch(() => ({ items: [] as any[], clientKind: out.clientKind() }));
  const manifestItems: any[] = Array.isArray(manifest.items) ? manifest.items : [];

  const readCurrentDisk = async (targetId: string): Promise<{ text: string; sha: string | null; role: string | null; dialect?: string }> => {
    const item = manifestItems.find((i) => i?.uid === targetId);
    if (!item || typeof item.file !== "string" || /[\\/]/.test(item.file)) {
      return { text: "", sha: null, role: null };
    }
    try {
      const fullPath = resolveItemAbsolutePath(out.paths.root, item);
      const bytes = await readFile(fullPath);
      return { text: bytes.toString("utf8"), sha: hash(bytes), role: item.type ?? null, dialect: item.dialect };
    } catch {
      return { text: "", sha: null, role: item.type ?? null, dialect: item.dialect };
    }
  };

  const readBackupArtifacts = async (entry: any) => {
    const map = new Map<string, { targetId: string; role: string | null; originalText: string | null; candidateText: string | null; expectedAppliedSha: string | null }>();
    if (entry.kind === "bundle" && Array.isArray(entry.bundle)) {
      const appliedBundle: any[] = journal.applied?.backupId === entry.id && Array.isArray(journal.applied?.bundle)
        ? journal.applied.bundle
        : entry.bundle;
      const appliedShaMap = new Map<string, string>(appliedBundle.map((x: any) => [String(x.targetId), String(x.sha ?? "")]));
      for (const it of entry.bundle) {
        const tid = String(it.targetId);
        const origText = await readFile(path.join(out.paths.backups, `${entry.id}.${it.index}.original`), "utf8").catch(() => null);
        const candText = await readFile(path.join(out.paths.backups, `${entry.id}.${it.index}.yaml`), "utf8").catch(() => null);
        map.set(tid, {
          targetId: tid,
          role: it.companion ?? null,
          originalText: origText,
          candidateText: candText,
          expectedAppliedSha: appliedShaMap.get(tid) || null,
        });
      }
    } else {
      const tid = String(entry.targetId || entry.pid);
      const origText = await readFile(path.join(out.paths.backups, `${entry.id}.original`), "utf8").catch(() => null);
      const candText = await readFile(path.join(out.paths.backups, `${entry.id}.yaml`), "utf8").catch(() => null);
      const item = manifestItems.find((i) => i?.uid === tid);
      map.set(tid, {
        targetId: tid,
        role: entry.companion ?? item?.type ?? (entry.wholeProfile === false ? "companion" : "profile"),
        originalText: origText,
        candidateText: candText,
        expectedAppliedSha: typeof entry.appliedSha === "string" ? entry.appliedSha : null,
      });
    }
    return map;
  };

  const artifactsA = await readBackupArtifacts(entryA);
  const artifactsB = entryB ? await readBackupArtifacts(entryB) : null;

  const targetIds = new Set<string>([...artifactsA.keys(), ...(artifactsB ? artifactsB.keys() : [])]);
  const targets: any[] = [];
  const driftedTargets: string[] = [];
  let hasAllOriginals = true;
  let grandTotalChanges = 0;

  for (const tid of targetIds) {
    const recA = artifactsA.get(tid);
    const recB = artifactsB?.get(tid);
    const disk = await readCurrentDisk(tid);
    const role = recA?.role ?? recB?.role ?? disk.role;

    if (recA && recA.originalText === null && !entryA.previewOnly) {
      hasAllOriginals = false;
    }
    if (recA?.expectedAppliedSha && (!disk.sha || disk.sha !== recA.expectedAppliedSha)) {
      driftedTargets.push(tid);
    }

    let beforeLabel = "";
    let afterLabel = "";
    let beforeText = "";
    let afterText = "";
    let beforeDialect: string | undefined;
    let afterDialect: string | undefined;

    if (mode === "backup_vs_backup") {
      beforeLabel = `backup:${backupId}`;
      afterLabel = `backup:${otherId}`;
      beforeText = recA?.candidateText ?? recA?.originalText ?? disk.text;
      afterText = recB?.candidateText ?? recB?.originalText ?? disk.text;
    } else if (mode === "original_vs_current") {
      beforeLabel = `backup:${backupId}:original`;
      afterLabel = "workspace:current";
      beforeText = recA?.originalText ?? "";
      afterText = disk.text;
      beforeDialect = disk.dialect;
      afterDialect = disk.dialect;
    } else if (mode === "applied_vs_current") {
      beforeLabel = `backup:${backupId}:candidate`;
      afterLabel = "workspace:current";
      beforeText = recA?.candidateText ?? "";
      afterText = disk.text;
      afterDialect = disk.dialect;
    } else {
      // transaction_delta
      if (recA?.originalText !== null && recA?.originalText !== undefined) {
        beforeLabel = `backup:${backupId}:before_apply`;
        afterLabel = `backup:${backupId}:after_apply`;
        beforeText = recA.originalText;
        afterText = recA.candidateText ?? "";
        beforeDialect = disk.dialect;
      } else {
        // Preview-only snapshot has no .original yet -> compare current disk vs staged preview candidate
        beforeLabel = "workspace:current";
        afterLabel = `preview:${backupId}:candidate`;
        beforeText = disk.text;
        afterText = recA?.candidateText ?? "";
        beforeDialect = disk.dialect;
      }
    }

    const beforeObj = parseArtifactYaml(beforeText, role, beforeDialect);
    const afterObj = parseArtifactYaml(afterText, role, afterDialect);
    const diff = semanticDiffObjects(beforeObj, afterObj, role, maxItems);
    grandTotalChanges += diff.totalSemanticChanges;

    targets.push({
      targetId: tid,
      role,
      beforeLabel,
      afterLabel,
      beforeSha256: hash(beforeText),
      afterSha256: hash(afterText),
      driftedFromApplied: driftedTargets.includes(tid),
      ...diff,
    });
  }

  const isActive = journal.active === backupId;
  const isRollbackEligible = isActive && !entryA.previewOnly && hasAllOriginals && driftedTargets.length === 0;
  const rollbackRecommendation = entryA.previewOnly
    ? "This entry is a dry-run preview (never applied); no rollback needed."
    : isRollbackEligible
      ? `Safe to rollback via rollback_change({ backup_id: '${backupId}', txn: '<issued-txn>', confirm: '...' }): reverts ${grandTotalChanges} semantic change(s) across ${targets.length} file(s) with zero disk drift.`
      : !isActive
        ? `Backup '${backupId}' is not the active top transaction (active=${journal.active ?? "none"}); rollback_change only restores the active transaction.`
        : `Disk drift detected on [${driftedTargets.join(", ")}]; rollback_change will reject to prevent overwriting newer edits. Inspect applied_vs_current diff first.`;

  return {
    backupId,
    ...(otherId ? { otherBackupId: otherId } : {}),
    compareMode: mode,
    label: entryA.label ?? null,
    state: entryA.state ?? (entryA.previewOnly ? "preview" : "recorded"),
    at: entryA.at ?? null,
    identical: grandTotalChanges === 0,
    totalSemanticChanges: grandTotalChanges,
    targets,
    rollbackReadiness: {
      isActiveBackup: isActive,
      isRollbackEligible,
      driftedTargets,
      recommendation: rollbackRecommendation,
    },
  };
}
