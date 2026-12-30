import { constants as fsConstants, existsSync } from "node:fs";
import { access } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { callTool } from "./intent.js";
import { loadGeoIp, loadGeoSite } from "./geodata.js";
import { loadMmdb } from "./mmdb_mrs.js";
import { object, splitTopLevelRule } from "./schema.js";
import { redact, redactText } from "./redact.js";
import { resolvePaths, runProcess, Vault } from "./safety.js";

const REGION_PATTERNS: Array<{ code: string; re: RegExp }> = [
  { code: "US", re: /🇺🇸|\bUS\b|美国|America|United\s*States/i },
  { code: "HK", re: /🇭🇰|\bHK\b|香港|Hong\s*Kong/i },
  { code: "JP", re: /🇯🇵|\bJP\b|日本|Japan|Tokyo|Osaka/i },
  { code: "SG", re: /🇸🇬|\bSG\b|新加坡|狮城|Singapore/i },
  { code: "TW", re: /🇹🇼|\bTW\b|台湾|Taiwan|Taipei/i },
  { code: "KR", re: /🇰🇷|\bKR\b|韩国|Korea|Seoul/i },
  { code: "GB", re: /🇬🇧|\bUK\b|\bGB\b|英国|Britain|London/i },
  { code: "DE", re: /🇩🇪|\bDE\b|德国|Germany|Frankfurt/i },
  { code: "NL", re: /🇳🇱|\bNL\b|荷兰|Netherlands|Amsterdam/i },
  { code: "CA", re: /🇨🇦|\bCA\b|加拿大|Canada/i },
  { code: "AU", re: /🇦🇺|\bAU\b|澳大利亚|澳洲|Australia/i },
];

function classifyRegion(nodeName: string): string {
  for (const r of REGION_PATTERNS) {
    if (r.re.test(nodeName)) return r.code;
  }
  return "OTHER";
}

function summarizeRegions(proxyNames: string[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const n of proxyNames) {
    const c = classifyRegion(n);
    counts[c] = (counts[c] ?? 0) + 1;
  }
  return counts;
}

export async function handleCompareProfiles(
  out: Vault,
  baseProfileId: string | undefined,
  targetProfileId: string,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
) {
  const idx = await out.profileIndex();
  const baseId = baseProfileId || idx.current;
  if (!baseId) throw new Error("No current profile; specify base_profile explicitly.");
  if (!targetProfileId || !/^[A-Za-z0-9_-]{1,96}$/.test(targetProfileId)) {
    throw new Error("Invalid target_profile ID.");
  }
  if (baseId === targetProfileId) throw new Error("base_profile and target_profile must differ.");

  const baseItem = idx.items.find((i: any) => i.uid === baseId && ["local", "remote"].includes(i.type));
  const targetItem = idx.items.find((i: any) => i.uid === targetProfileId && ["local", "remote"].includes(i.type));
  if (!baseItem) throw new Error(`Base profile '${baseId}' is not a local or remote host profile.`);
  if (!targetItem) throw new Error(`Target profile '${targetProfileId}' is not a local or remote host profile.`);

  const [baseProj, targetProj] = await Promise.all([out.readProject(baseId), out.readProject(targetProfileId)]);
  const collectProfileInventory = async (data: Record<string, any>) => {
    const inlineNames: string[] = (Array.isArray(data.proxies) ? data.proxies : [])
      .map((p: any) => p?.name)
      .filter((n: unknown): n is string => typeof n === "string" && n.length > 0);
    const providerCatalog = cachedProviderCatalogLoader
      ? await cachedProviderCatalogLoader(out.paths.root, data["proxy-providers"])
      : new Map<string, string[]>();
    const providerNodes = [...providerCatalog.values()].flat();
    const allProxyNames = [...new Set([...inlineNames, ...providerNodes])];
    const groupNames: string[] = (Array.isArray(data["proxy-groups"]) ? data["proxy-groups"] : [])
      .map((g: any) => g?.name)
      .filter((n: unknown): n is string => typeof n === "string" && n.length > 0);
    const dns = object(data.dns);
    return {
      proxyCount: allProxyNames.length,
      inlineProxyCount: inlineNames.length,
      providerCount: Object.keys(object(data["proxy-providers"])).length,
      ruleProviderCount: Object.keys(object(data["rule-providers"])).length,
      ruleCount: Array.isArray(data.rules) ? data.rules.length : 0,
      groupCount: groupNames.length,
      proxyNames: allProxyNames,
      groupNames,
      regions: summarizeRegions(allProxyNames),
      dnsSummary: {
        enabled: Boolean(dns.enable),
        enhancedMode: dns["enhanced-mode"] ?? null,
        hasNameserverPolicy: Object.keys(object(dns["nameserver-policy"])).length > 0,
        policyDomainCount: Object.keys(object(dns["nameserver-policy"])).length,
        fallbackCount: Array.isArray(dns.fallback) ? dns.fallback.length : 0,
      },
    };
  };

  const [baseInv, targetInv] = await Promise.all([
    collectProfileInventory(baseProj.data),
    collectProfileInventory(targetProj.data),
  ]);

  const targetGroupSet = new Set(targetInv.groupNames);
  const baseGroupSet = new Set(baseInv.groupNames);
  const targetProxySet = new Set(targetInv.proxyNames);

  const sharedGroups = baseInv.groupNames.filter((g) => targetGroupSet.has(g));
  const groupsMissingInTarget = baseInv.groupNames.filter((g) => !targetGroupSet.has(g));
  const groupsAddedInTarget = targetInv.groupNames.filter((g) => !baseGroupSet.has(g));

  // Check whether base profile's companions could cleanly migrate onto target profile
  const loadBaseCompanion = async (kind: "rules" | "groups" | "merge") => {
    const cid = baseItem.option?.[kind];
    if (typeof cid !== "string") return undefined;
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };
  const [baseRulesComp, baseGroupsComp] = await Promise.all([
    loadBaseCompanion("rules"),
    loadBaseCompanion("groups"),
  ]);

  const compGroups: any[] = [
    ...(Array.isArray(baseGroupsComp?.prepend) ? baseGroupsComp!.prepend : []),
    ...(Array.isArray(baseGroupsComp?.append) ? baseGroupsComp!.append : []),
  ].filter((g) => g && typeof g === "object" && typeof g.name === "string");
  const compGroupNames = new Set<string>(compGroups.map((g) => String(g.name)));

  const incompatibleCompanionNodes: Array<{ group: string; missingNodeInTarget: string }> = [];
  for (const g of compGroups) {
    for (const m of (Array.isArray(g.proxies) ? g.proxies : [])) {
      if (typeof m !== "string") continue;
      if (!["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(m) && !targetProxySet.has(m) && !targetGroupSet.has(m) && !compGroupNames.has(m)) {
        incompatibleCompanionNodes.push({ group: g.name, missingNodeInTarget: m });
      }
    }
  }

  const compRules: string[] = [
    ...(Array.isArray(baseRulesComp?.prepend) ? baseRulesComp!.prepend : []),
    ...(Array.isArray(baseRulesComp?.append) ? baseRulesComp!.append : []),
  ].filter((r): r is string => typeof r === "string");
  const incompatibleCompanionRuleTargets: string[] = [];
  for (const r of compRules) {
    const parts = splitTopLevelRule(r.trim());
    if (parts.length < 2) continue;
    const isMatch = parts[0].toUpperCase() === "MATCH";
    const dest = isMatch ? parts[1] : (parts.length >= 3 ? parts[2] : parts[parts.length - 1]);
    if (!["DIRECT", "REJECT", "REJECT-DROP", "PASS"].includes(dest) && !targetProxySet.has(dest) && !targetGroupSet.has(dest) && !compGroupNames.has(dest)) {
      if (!incompatibleCompanionRuleTargets.includes(dest)) incompatibleCompanionRuleTargets.push(dest);
    }
  }

  return {
    baseProfile: {
      uid: baseId,
      name: baseItem.name ?? null,
      type: baseItem.type,
      proxyCount: baseInv.proxyCount,
      providerCount: baseInv.providerCount,
      ruleProviderCount: baseInv.ruleProviderCount,
      groupCount: baseInv.groupCount,
      ruleCount: baseInv.ruleCount,
      regions: baseInv.regions,
      dns: baseInv.dnsSummary,
    },
    targetProfile: {
      uid: targetProfileId,
      name: targetItem.name ?? null,
      type: targetItem.type,
      proxyCount: targetInv.proxyCount,
      providerCount: targetInv.providerCount,
      ruleProviderCount: targetInv.ruleProviderCount,
      groupCount: targetInv.groupCount,
      ruleCount: targetInv.ruleCount,
      regions: targetInv.regions,
      dns: targetInv.dnsSummary,
    },
    comparison: {
      sharedGroups,
      groupsMissingInTarget,
      groupsAddedInTarget,
      companionMigration: {
        readyWithoutEdits: incompatibleCompanionNodes.length === 0 && incompatibleCompanionRuleTargets.length === 0,
        incompatibleCompanionNodes: incompatibleCompanionNodes.slice(0, 30),
        incompatibleCompanionRuleTargets,
      },
    },
  };
}

async function unwrapTool(vault: Vault, name: any, args: Record<string, any> = {}) {
  const res: any = await callTool(name, args, vault);
  const text = res.content?.[0]?.text ?? "{}";
  if (res.isError) return { error: true, message: text };
  try { return JSON.parse(text); } catch { return { raw: text }; }
}

/**
 * Privacy-preserving CLI health check (`clash-verge-agent-mcp --doctor [--json]`).
 * Never prints local filesystem usernames/paths, subscription URLs, node servers, or secrets.
 */
export async function buildDoctorReport(vault = new Vault(resolvePaths())) {
  const checks: Array<{ check: string; ok: boolean; detail: Record<string, any> }> = [];

  // 1. App directory & profiles.yaml
  let rootExists = false;
  try { await access(vault.paths.root, fsConstants.R_OK); rootExists = true; } catch { rootExists = false; }
  const profilesRes = rootExists ? await unwrapTool(vault, "list_profiles") : { error: true, message: "App directory not readable." };
  checks.push({
    check: "app_directory_and_manifest",
    ok: rootExists && !profilesRes.error,
    detail: profilesRes.error
      ? { rootReadable: rootExists, error: redactText(profilesRes.message, 200) }
      : {
          rootReadable: true,
          clientKind: profilesRes.clientKind ?? vault.clientKind(),
          hasCurrentProfile: Boolean(profilesRes.current),
          profileCount: Array.isArray(profilesRes.profiles) ? profilesRes.profiles.length : 0,
          currentType: Array.isArray(profilesRes.profiles) ? (profilesRes.profiles.find((p: any) => p.current)?.type ?? null) : null,
        },
  });

  // 2. Core binary (`CLASH_VERGE_MIHOMO_BIN`)
  const bin = process.env.CLASH_VERGE_MIHOMO_BIN;
  let coreOk = false;
  let coreVersion: string | null = null;
  if (bin && path.isAbsolute(bin)) {
    const r = await runProcess(bin, ["-v"], 5000, { ...process.env, NO_PROXY: "*" }).catch(() => null);
    if (r?.ok) {
      coreOk = true;
      coreVersion = redactText((r.stdout || "").split(/\r?\n/)[0]?.trim() ?? "ok", 120);
    }
  }
  checks.push({
    check: "mihomo_core_binary",
    ok: coreOk,
    detail: { configured: Boolean(bin), executableOk: coreOk, versionLine: coreVersion },
  });

  // 3. Live controller connectivity (Pipe / Unix / Loopback auto-discovery)
  const statusRes = await unwrapTool(vault, "get_status");
  checks.push({
    check: "live_controller",
    ok: statusRes.controllerAvailable === true,
    detail: statusRes.controllerAvailable === true
      ? {
          transport: statusRes.transport ?? "http",
          autoDiscovered: Boolean(statusRes.autoDiscovered),
          version: statusRes.version?.version ?? null,
          mode: statusRes.mode ?? null,
          tunActive: Boolean(statusRes.tunActive),
          mixedPort: statusRes.mixedPort ?? null,
          ruleCount: statusRes.ruleCount ?? null,
        }
      : { controllerAvailable: false, error: redactText(statusRes.error || statusRes.message || "unavailable", 200) },
  });

  // 4. Geodata databases
  const [geosite, geoip, countryMmdb, asnMmdb] = await Promise.all([
    rootExists ? loadGeoSite(vault.paths.root).catch(() => undefined) : Promise.resolve(undefined),
    rootExists ? loadGeoIp(vault.paths.root).catch(() => undefined) : Promise.resolve(undefined),
    rootExists ? loadMmdb(vault.paths.root, "country").catch(() => undefined) : Promise.resolve(undefined),
    rootExists ? loadMmdb(vault.paths.root, "asn").catch(() => undefined) : Promise.resolve(undefined),
  ]);
  checks.push({
    check: "geodata_databases",
    ok: Boolean(geosite && (geoip || countryMmdb)),
    detail: {
      geositeCategories: geosite?.categories.size ?? 0,
      geoipCategories: geoip?.categories.size ?? 0,
      countryMmdbReady: Boolean(countryMmdb),
      asnMmdbReady: Boolean(asnMmdb),
    },
  });

  // 5. Companion audit & runtime drift
  if (!profilesRes.error && profilesRes.current) {
    const auditRes = await unwrapTool(vault, "audit_companions");
    checks.push({
      check: "companion_integrity",
      ok: !auditRes.error && auditRes.healthy === true,
      detail: auditRes.error
        ? { error: redactText(auditRes.message, 200) }
        : {
            healthy: auditRes.healthy,
            danglingGroupMembers: auditRes.issues?.danglingGroupMembers?.length ?? 0,
            danglingRules: auditRes.issues?.danglingRules?.length ?? 0,
            shadowedRules: auditRes.issues?.shadowedRules?.length ?? 0,
            danglingDnsRefs: auditRes.issues?.danglingDnsRefs?.length ?? 0,
            droppedProviderPolicies: auditRes.issues?.droppedProviderPolicies?.length ?? 0,
          },
    });
    if (statusRes.controllerAvailable === true) {
      const driftRes = await unwrapTool(vault, "diff_runtime");
      checks.push({
        check: "runtime_sync",
        ok: !driftRes.error && driftRes.inSync === true,
        detail: driftRes.error
          ? { error: redactText(driftRes.message, 200) }
          : {
              inSync: driftRes.inSync,
              reloadRecommended: driftRes.reloadRecommended,
              degradedGroups: driftRes.groups?.degradedAutomaticGroups?.length ?? 0,
              settingDrifts: driftRes.settingDrifts ?? [],
            },
      });
    }
  }

  const adapterRes = await unwrapTool(vault, "adapter_status");
  const allCriticalOk = checks
    .filter((c) => ["app_directory_and_manifest", "live_controller"].includes(c.check))
    .every((c) => c.ok);

  return redact({
    package: "clash-verge-agent-mcp",
    version: "2.5.0",
    platform: process.platform,
    nodeVersion: process.version,
    healthy: checks.every((c) => c.ok),
    controlPlaneReady: allCriticalOk,
    adapter: { mode: adapterRes.mode ?? "none", configured: Boolean(adapterRes.configured) },
    checks,
    privacyNote: "Filesystem paths, usernames, profile UIDs, node names, subscription URLs, and credentials are intentionally omitted.",
  }) as Record<string, any>;
}

export function formatDoctorMarkdown(report: Record<string, any>): string {
  const lines: string[] = [
    `# Clash Verge Agent MCP Doctor (v${report.version})`,
    `- Platform: \`${report.platform}\` | Node: \`${report.nodeVersion}\` | Adapter: \`${report.adapter?.mode}\``,
    `- Overall Healthy: **${report.healthy ? "YES" : "ATTENTION NEEDED"}** | Control Plane Ready: **${report.controlPlaneReady ? "YES" : "NO"}**`,
    "",
    "## Checks",
  ];
  for (const c of report.checks ?? []) {
    lines.push(`- [${c.ok ? "PASS" : "WARN"}] **${c.check}**: \`${JSON.stringify(c.detail)}\``);
  }
  lines.push("", `> ${report.privacyNote}`);
  return lines.join("\n");
}

function discoverMihomoBinary(): string | null {
  if (process.env.CLASH_VERGE_MIHOMO_BIN && existsSync(process.env.CLASH_VERGE_MIHOMO_BIN)) {
    return process.env.CLASH_VERGE_MIHOMO_BIN;
  }
  const candidates = process.platform === "win32"
    ? [
        path.join(process.env.ProgramFiles || "C:\\Program Files", "Clash Verge", "verge-mihomo.exe"),
        path.join(process.env.LOCALAPPDATA || "", "Programs", "Clash Verge", "verge-mihomo.exe"),
        path.join(process.env.ProgramFiles || "C:\\Program Files", "Clash Verge", "clash-meta.exe"),
      ]
    : process.platform === "darwin"
      ? [
          "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
          "/Applications/Clash Verge.app/Contents/Resources/sidecar/verge-mihomo",
          "/opt/homebrew/bin/mihomo",
          "/usr/local/bin/mihomo",
        ]
      : [
          "/usr/bin/verge-mihomo",
          "/usr/local/bin/verge-mihomo",
          "/usr/bin/mihomo",
          "/usr/local/bin/mihomo",
        ];
  for (const c of candidates) {
    if (c && existsSync(c)) return c;
  }
  return null;
}

export function formatMcpConfigOutput(clientKind = "standard", vault = new Vault(resolvePaths())): string {
  const normalized = clientKind.trim().toLowerCase();
  if (!["standard", "claude", "cursor", "opencode", "codex"].includes(normalized)) {
    throw new Error(`Unsupported --client '${clientKind}'. Use standard, claude, cursor, opencode, or codex.`);
  }
  const cliEntry = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "cli.js").replace(/\\/g, "/");
  const vergeDir = vault.paths.root.replace(/\\/g, "/");
  const mihomoBin = discoverMihomoBinary()?.replace(/\\/g, "/") ?? null;

  if (normalized === "codex") {
    const lines = [
      "[mcp_servers.clash-verge]",
      'command = "node"',
      `args = [${JSON.stringify(cliEntry)}]`,
      "",
      "[mcp_servers.clash-verge.env]",
      `CLASH_VERGE_DIR = ${JSON.stringify(vergeDir)}`,
    ];
    if (mihomoBin) lines.push(`CLASH_VERGE_MIHOMO_BIN = ${JSON.stringify(mihomoBin)}`);
    return lines.join("\n");
  }
  return JSON.stringify(buildMcpConfigSnippet(normalized === "opencode" ? "opencode" : "standard", vault), null, 2);
}

export function buildMcpConfigSnippet(clientKind = "standard", vault = new Vault(resolvePaths())): Record<string, any> {
  const cliEntry = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "cli.js").replace(/\\/g, "/");
  const vergeDir = vault.paths.root.replace(/\\/g, "/");
  const mihomoBin = discoverMihomoBinary()?.replace(/\\/g, "/") ?? null;
  const env: Record<string, string> = {
    CLASH_VERGE_DIR: vergeDir,
    ...(mihomoBin ? { CLASH_VERGE_MIHOMO_BIN: mihomoBin } : {}),
  };

  if (clientKind === "opencode") {
    return {
      mcp: {
        "clash-verge": {
          type: "local",
          command: ["node", cliEntry],
          enabled: true,
          environment: env,
        },
      },
    };
  }
  return {
    mcpServers: {
      "clash-verge": {
        command: "node",
        args: [cliEntry],
        env,
        type: "stdio",
      },
    },
  };
}
