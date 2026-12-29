import { setTimeout as sleepMs } from "node:timers/promises";
import { resolveControllerClient } from "./diagnostics.js";
import { redactText } from "./redact.js";
import type { Vault } from "./safety.js";
import { object, splitTopLevelRule } from "./schema.js";
import { parseNodeMultiplier } from "./sub_diff.js";

export type ProcessCategory =
  | "p2p_bittorrent"
  | "domestic_app_or_cloud"
  | "game_or_bulk_downloader"
  | "os_updater_or_sync"
  | "browser"
  | "ai_or_dev_tool"
  | "other";

const P2P_PROCESS_RE = /^(?:qbittorrent|utorrent|bitcomet|transmission(?:-qt|-daemon)?|deluge|vuze|tixati|thunder|thunderplatform|xunlei|downloadsdkserver)(?:\.exe)?$/i;

const DOMESTIC_APP_PROCESS_RE = /^(?:wechat|wechatappex|weixin|qq|qqnt|tim|dingtalk|feishu|lark|baidunetdisk|baidunetdiskhost|aliyundrive|adrive|quark|cloudmusic|qqmusic|kugou|kuwomusic|qiyi|iqiyi|youku|bilibili|douyin|jianyingpro|wps|wpscloudsvr|todesk|todesk_service|sunloginclient|oray)(?:\.exe)?$/i;

const GAME_OR_BULK_DOWNLOADER_RE = /^(?:steam|steamservice|epicgameslauncher|battle\.net|agent|riotclientservices|yuanshen|genshinimpact|starrail|zenlesszonezero|aria2c|idman|idm|motrix|fdm|freedownloadmanager|curl|wget)(?:\.exe)?$/i;

const OS_UPDATER_OR_SYNC_RE = /^(?:wuauclt|usoclient|tiworker|trustedinstaller|dosvc|msedgeupdate|googleupdate|googlecrashhandler(?:64)?|onedrive|onedrive\.sync\.service|dropbox|icloudservices|iclouddrive|nsurlsessiond|softwareupdated|apt-get|apt|yum|dnf)(?:\.exe)?$/i;

const BROWSER_PROCESS_RE = /^(?:chrome|msedge|firefox|brave|vivaldi|opera|arc|safari|tabbit(?:\s*browser)?|tor)(?:\.exe)?$/i;

const AI_OR_DEV_PROCESS_RE = /^(?:code|cursor|windsurf|opencode|claude|codex|node|bun|deno|python|python3|go|git|git-remote-https|ssh|docker|kubectl|idea64|pycharm64|webstorm64|zed)(?:\.exe)?$/i;

/**
 * Extract only the executable basename; NEVER return full filesystem paths
 * (which frequently embed the local OS username under C:\Users\<user>\ or /Users/<user>/).
 */
export function extractSafeProcessBasename(metadata: Record<string, any>): string {
  const raw = (typeof metadata.process === "string" && metadata.process.trim())
    ? metadata.process.trim()
    : (typeof metadata.processPath === "string" && metadata.processPath.trim() ? metadata.processPath.trim() : "");
  if (!raw) return "[unattributed]";
  const parts = raw.split(/[\\/]+/).filter(Boolean);
  const base = parts.length > 0 ? parts[parts.length - 1].trim() : "";
  if (!base || base.length > 120 || /[\r\n,]/.test(base)) return "[unattributed]";
  return base;
}

export function classifyProcessCategory(procBase: string): ProcessCategory {
  if (procBase === "[unattributed]") return "other";
  if (P2P_PROCESS_RE.test(procBase)) return "p2p_bittorrent";
  if (DOMESTIC_APP_PROCESS_RE.test(procBase)) return "domestic_app_or_cloud";
  if (OS_UPDATER_OR_SYNC_RE.test(procBase)) return "os_updater_or_sync";
  if (GAME_OR_BULK_DOWNLOADER_RE.test(procBase)) return "game_or_bulk_downloader";
  if (BROWSER_PROCESS_RE.test(procBase)) return "browser";
  if (AI_OR_DEV_PROCESS_RE.test(procBase)) return "ai_or_dev_tool";
  return "other";
}

function toMB(bytes: number): number {
  return Math.round((bytes / (1024 * 1024)) * 100) / 100;
}

export async function handleAuditProcessEgress(
  out: Vault,
  v: Record<string, any>,
  synthesizeEffectiveData: (profileUid: string | undefined) => Promise<Record<string, any> | null>,
  signal?: AbortSignal,
) {
  const sampleMs = v.sample_ms !== undefined
    ? Math.max(0, Math.min(5000, Math.trunc(Number(v.sample_ms))))
    : 0;
  const minProxyMb = typeof v.min_proxy_mb === "number" && v.min_proxy_mb >= 0
    ? v.min_proxy_mb
    : 0;
  const limit = Math.max(1, Math.min(100, Math.trunc(v.limit ?? 30)));

  const idx = await out.profileIndex().catch(() => ({ items: [] as any[], current: undefined as string | undefined, clientKind: out.clientKind() }));
  const sel = (typeof v.profile === "string" && v.profile.trim()) ? v.profile.trim() : idx.current;
  const synthData = await synthesizeEffectiveData(sel).catch(() => null);

  const { client, transport } = await resolveControllerClient(out, v, signal, Math.max(5000, sampleMs + 3000));
  const [liveConfigs, snap1] = await Promise.all([
    client.get("/configs").catch(() => ({})),
    client.get("/connections"),
  ]);

  let snap2: any = null;
  let elapsedSec = 0;
  if (sampleMs >= 250) {
    const t0 = Date.now();
    await sleepMs(sampleMs, undefined, { signal });
    snap2 = await client.get("/connections").catch(() => null);
    elapsedSec = Math.max(0.1, (Date.now() - t0) / 1000);
  }

  const activeConns: any[] = Array.isArray((snap2 ?? snap1)?.connections) ? (snap2 ?? snap1).connections : [];
  const snap1ById = new Map<string, { up: number; down: number }>();
  if (snap2 && Array.isArray(snap1?.connections)) {
    for (const c of snap1.connections) {
      if (typeof c?.id === "string") {
        snap1ById.set(c.id, { up: Number(c.upload ?? 0), down: Number(c.download ?? 0) });
      }
    }
  }

  interface MutableProcAgg {
    process: string;
    category: ProcessCategory;
    totalConnections: number;
    proxyConnections: number;
    directConnections: number;
    rejectConnections: number;
    proxyUploadBytes: number;
    proxyDownloadBytes: number;
    directUploadBytes: number;
    directDownloadBytes: number;
    deltaProxyUpBytes: number;
    deltaProxyDownBytes: number;
    outbounds: Map<string, number>;
    proxyDomains: Map<string, number>;
    matchedRules: Map<string, number>;
    fallbackMatchConnections: number;
    maxMultiplier: number;
    highMultiplierNodes: Set<string>;
  }

  const aggMap = new Map<string, MutableProcAgg>();
  let totalProxyBytesAll = 0;
  let totalDirectBytesAll = 0;
  let unattributedConnections = 0;

  for (const c of activeConns) {
    const meta = object(c?.metadata);
    const procName = extractSafeProcessBasename(meta);
    if (procName === "[unattributed]") unattributedConnections++;

    let entry = aggMap.get(procName);
    if (!entry) {
      entry = {
        process: procName,
        category: classifyProcessCategory(procName),
        totalConnections: 0,
        proxyConnections: 0,
        directConnections: 0,
        rejectConnections: 0,
        proxyUploadBytes: 0,
        proxyDownloadBytes: 0,
        directUploadBytes: 0,
        directDownloadBytes: 0,
        deltaProxyUpBytes: 0,
        deltaProxyDownBytes: 0,
        outbounds: new Map(),
        proxyDomains: new Map(),
        matchedRules: new Map(),
        fallbackMatchConnections: 0,
        maxMultiplier: 1,
        highMultiplierNodes: new Set(),
      };
      aggMap.set(procName, entry);
    }

    const up = Math.max(0, Number(c?.upload ?? 0));
    const down = Math.max(0, Number(c?.download ?? 0));
    const chains: string[] = Array.isArray(c?.chains) ? c.chains.map((x: unknown) => String(x ?? "")) : [];
    const leafOutbound = chains[0] || "DIRECT";
    const upperLeaf = leafOutbound.toUpperCase();
    const isDirect = upperLeaf === "DIRECT";
    const isReject = upperLeaf === "REJECT" || upperLeaf === "REJECT-DROP";
    const isProxy = !isDirect && !isReject && upperLeaf !== "PASS";

    entry.totalConnections++;
    const ruleLabel = c?.rulePayload ? `${c?.rule ?? "Rule"}(${redactText(String(c.rulePayload), 80)})` : String(c?.rule ?? "Unknown");
    entry.matchedRules.set(ruleLabel, (entry.matchedRules.get(ruleLabel) ?? 0) + 1);

    if (isReject) {
      entry.rejectConnections++;
    } else if (isDirect) {
      entry.directConnections++;
      entry.directUploadBytes += up;
      entry.directDownloadBytes += down;
      totalDirectBytesAll += up + down;
    } else if (isProxy) {
      entry.proxyConnections++;
      entry.proxyUploadBytes += up;
      entry.proxyDownloadBytes += down;
      totalProxyBytesAll += up + down;

      entry.outbounds.set(leafOutbound, (entry.outbounds.get(leafOutbound) ?? 0) + up + down);
      const host = String(meta.host || meta.sniffHost || meta.destinationIP || "").trim().toLowerCase();
      if (host) {
        const safeHost = redactText(host, 120);
        entry.proxyDomains.set(safeHost, (entry.proxyDomains.get(safeHost) ?? 0) + up + down);
      }
      if (String(c?.rule ?? "").toUpperCase() === "MATCH") {
        entry.fallbackMatchConnections++;
      }

      const mult = parseNodeMultiplier(leafOutbound).multiplier;
      if (typeof mult === "number" && mult > 1) {
        if (mult > entry.maxMultiplier) entry.maxMultiplier = mult;
        entry.highMultiplierNodes.add(`${leafOutbound} (${mult}x)`);
      }

      if (snap2 && typeof c?.id === "string") {
        const prev = snap1ById.get(c.id);
        if (prev) {
          entry.deltaProxyUpBytes += Math.max(0, up - prev.up);
          entry.deltaProxyDownBytes += Math.max(0, down - prev.down);
        } else {
          entry.deltaProxyUpBytes += up;
          entry.deltaProxyDownBytes += down;
        }
      }
    }
  }

  // Check existing PROCESS-NAME,*,DIRECT companion rules so we don't re-suggest already offloaded processes
  const existingDirectProcs = new Set<string>();
  if (sel) {
    const hostItem = idx.items.find((i: any) => i.uid === sel);
    if (hostItem?.option?.rules) {
      const rc = await out.relatedProfile(hostItem.option.rules).catch(() => null);
      for (const r of [...(rc?.data?.prepend ?? []), ...(rc?.data?.append ?? [])]) {
        if (typeof r !== "string") continue;
        const parts = splitTopLevelRule(r.trim());
        if (parts[0]?.toUpperCase() === "PROCESS-NAME" && parts[2]?.toUpperCase() === "DIRECT" && parts[1]) {
          existingDirectProcs.add(parts[1].trim().toLowerCase());
        }
      }
    }
  }

  const processRows = [...aggMap.values()]
    .map((e) => {
      const proxyTotal = e.proxyUploadBytes + e.proxyDownloadBytes;
      const directTotal = e.directUploadBytes + e.directDownloadBytes;
      const proxyShare = totalProxyBytesAll > 0 ? Math.round((proxyTotal / totalProxyBytesAll) * 1000) / 10 : 0;
      const topOutbounds = [...e.outbounds.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([outbound, bytes]) => ({ outbound, mb: toMB(bytes) }));
      const topDomains = [...e.proxyDomains.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([domain, bytes]) => ({ domain, mb: toMB(bytes) }));
      const topRules = [...e.matchedRules.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([rule, count]) => ({ rule, count }));

      return {
        process: e.process,
        category: e.category,
        totalConnections: e.totalConnections,
        proxyConnections: e.proxyConnections,
        directConnections: e.directConnections,
        rejectConnections: e.rejectConnections,
        fallbackMatchConnections: e.fallbackMatchConnections,
        proxyUploadMB: toMB(e.proxyUploadBytes),
        proxyDownloadMB: toMB(e.proxyDownloadBytes),
        proxyTotalBytes: proxyTotal,
        proxyTotalMB: toMB(proxyTotal),
        proxySharePercent: proxyShare,
        directTotalMB: toMB(directTotal),
        ...(snap2
          ? {
              activeProxyUpBps: Math.round(e.deltaProxyUpBytes / elapsedSec),
              activeProxyDownBps: Math.round(e.deltaProxyDownBytes / elapsedSec),
            }
          : {}),
        maxMultiplierUsed: e.maxMultiplier,
        highMultiplierNodes: [...e.highMultiplierNodes],
        alreadyHasDirectRule: existingDirectProcs.has(e.process.toLowerCase()),
        topProxyOutbounds: topOutbounds,
        topProxyDomains: topDomains,
        topMatchedRules: topRules,
      };
    })
    .filter((row) => row.proxyTotalMB >= minProxyMb || row.proxyConnections > 0 || minProxyMb === 0)
    .sort((a, b) => b.proxyTotalBytes - a.proxyTotalBytes || b.proxyConnections - a.proxyConnections || b.totalConnections - a.totalConnections);

  const findProcessMode = String(liveConfigs?.["find-process-mode"] ?? synthData?.["find-process-mode"] ?? "strict").toLowerCase();

  // Identify governance anomalies & quota leaks
  const vectors: Array<{
    code: string;
    severity: "high" | "medium" | "info";
    processes: string[];
    wastedProxyMB: number;
    detail: string;
    remediation: string;
  }> = [];

  const offloadCandidates = new Set<string>();

  const p2pOverProxy = processRows.filter((r) => r.category === "p2p_bittorrent" && r.proxyConnections > 0);
  if (p2pOverProxy.length > 0) {
    const mb = Math.round(p2pOverProxy.reduce((s, x) => s + x.proxyTotalMB, 0) * 100) / 100;
    for (const r of p2pOverProxy) if (!r.alreadyHasDirectRule) offloadCandidates.add(r.process);
    vectors.push({
      code: "P2P_BITTORRENT_OVER_PROXY",
      severity: "high",
      processes: p2pOverProxy.map((x) => x.process),
      wastedProxyMB: mb,
      detail: `BitTorrent/P2P client(s) (${p2pOverProxy.map((x) => `${x.process}: ${x.proxyTotalMB} MB`).join(", ")}) are routing peer traffic through overseas proxy nodes. This rapidly drains subscription quota and frequently triggers provider DMCA / account bans.`,
      remediation: "Prepend PROCESS-NAME,<client>,DIRECT rules immediately via suggestedPreviewArgs.",
    });
  }

  const domesticOverProxy = processRows.filter((r) => r.category === "domestic_app_or_cloud" && r.proxyConnections > 0);
  if (domesticOverProxy.length > 0) {
    const mb = Math.round(domesticOverProxy.reduce((s, x) => s + x.proxyTotalMB, 0) * 100) / 100;
    for (const r of domesticOverProxy) if (!r.alreadyHasDirectRule) offloadCandidates.add(r.process);
    vectors.push({
      code: "DOMESTIC_APP_ROUTED_VIA_PROXY",
      severity: mb >= 5 ? "high" : "medium",
      processes: domesticOverProxy.map((x) => x.process),
      wastedProxyMB: mb,
      detail: `Domestic IM / cloud-drive / media app(s) (${domesticOverProxy.map((x) => `${x.process}: ${x.proxyTotalMB} MB`).join(", ")}) have ${domesticOverProxy.reduce((s, x) => s + x.proxyConnections, 0)} active connection(s) routed through overseas proxies instead of DIRECT.`,
      remediation: "Offload domestic desktop apps to DIRECT via PROCESS-NAME rules (see suggestedPreviewArgs).",
    });
  }

  const updaterOverProxy = processRows.filter((r) => r.category === "os_updater_or_sync" && r.proxyConnections > 0);
  if (updaterOverProxy.length > 0) {
    const mb = Math.round(updaterOverProxy.reduce((s, x) => s + x.proxyTotalMB, 0) * 100) / 100;
    for (const r of updaterOverProxy) {
      // Do not blindly force generic svchost.exe; offload specific updater binaries cleanly
      if (!r.alreadyHasDirectRule && r.process.toLowerCase() !== "svchost.exe") {
        offloadCandidates.add(r.process);
      }
    }
    vectors.push({
      code: "OS_UPDATER_OR_SYNC_QUOTA_DRAIN",
      severity: mb >= 20 ? "high" : "medium",
      processes: updaterOverProxy.map((x) => x.process),
      wastedProxyMB: mb,
      detail: `Background OS updater / cloud-sync daemon(s) (${updaterOverProxy.map((x) => `${x.process}: ${x.proxyTotalMB} MB`).join(", ")}) are consuming subscription quota over proxy tunnels.`,
      remediation: "Prepend PROCESS-NAME DIRECT rules for background updater executables.",
    });
  }

  const gameBulkOverProxy = processRows.filter(
    (r) => r.category === "game_or_bulk_downloader" && r.proxyConnections > 0 && (r.proxyTotalMB >= 10 || r.fallbackMatchConnections > 0),
  );
  if (gameBulkOverProxy.length > 0) {
    const mb = Math.round(gameBulkOverProxy.reduce((s, x) => s + x.proxyTotalMB, 0) * 100) / 100;
    for (const r of gameBulkOverProxy) {
      // Bulk downloaders like aria2c/IDMan/Motrix/Epic/Battle.net can be optionally offloaded; keep Steam optional in review diff
      if (!r.alreadyHasDirectRule && !/^curl|wget$/i.test(r.process)) {
        offloadCandidates.add(r.process);
      }
    }
    vectors.push({
      code: "GAME_OR_BULK_DOWNLOADER_QUOTA_BURN",
      severity: mb >= 50 ? "high" : "medium",
      processes: gameBulkOverProxy.map((x) => x.process),
      wastedProxyMB: mb,
      detail: `Game launcher / bulk downloader process(es) (${gameBulkOverProxy.map((x) => `${x.process}: ${x.proxyTotalMB} MB`).join(", ")}) are pulling bulk CDN data through proxy outbounds.`,
      remediation: "Review suggestedPreviewArgs to offload game/CDN downloaders to DIRECT (keep Steam Community domain rules on proxy if needed).",
    });
  }

  const highMultRows = processRows.filter((r) => r.maxMultiplierUsed > 1 && r.proxyTotalMB >= 1);
  if (highMultRows.length > 0) {
    const mb = Math.round(highMultRows.reduce((s, x) => s + x.proxyTotalMB, 0) * 100) / 100;
    vectors.push({
      code: "HIGH_MULTIPLIER_NODE_QUOTA_AMPLIFICATION",
      severity: "medium",
      processes: highMultRows.map((x) => x.process),
      wastedProxyMB: mb,
      detail: `${highMultRows.length} process(es) (${highMultRows.map((x) => `${x.process} on ${x.highMultiplierNodes.join("/")}`).join(", ")}) are transmitting traffic over >1x billing-multiplier nodes.`,
      remediation: "Switch daily browsing / download selectors to 1x residential or standard nodes via select_optimal_proxy.",
    });
  }

  if (findProcessMode === "off" || (activeConns.length > 0 && unattributedConnections === activeConns.length)) {
    vectors.push({
      code: "PROCESS_ATTRIBUTION_DISABLED",
      severity: "info",
      processes: [],
      wastedProxyMB: 0,
      detail: `find-process-mode is '${findProcessMode}' (or 100% of active sockets lack process metadata), preventing per-application quota attribution.`,
      remediation: "Set 'find-process-mode: strict' in merge companion so Mihomo attributes sockets to local process basenames.",
    });
  }

  if (Array.isArray(v.extra_offload_processes)) {
    for (const ep of v.extra_offload_processes) {
      const clean = extractSafeProcessBasename({ process: String(ep ?? "") });
      if (clean !== "[unattributed]" && !BROWSER_PROCESS_RE.test(clean) && !existingDirectProcs.has(clean.toLowerCase())) {
        offloadCandidates.add(clean);
      }
    }
  }

  const offloadRules = [...offloadCandidates].map((proc) => `PROCESS-NAME,${proc},DIRECT`);

  return {
    profile: sel ?? null,
    clientKind: idx.clientKind,
    transport,
    findProcessMode,
    quotaDrainDetected: vectors.some((vec) => vec.severity === "high" || vec.severity === "medium"),
    summary: {
      activeConnections: activeConns.length,
      distinctProcesses: processRows.length,
      unattributedConnections,
      activeProxyTotalMB: toMB(totalProxyBytesAll),
      activeDirectTotalMB: toMB(totalDirectBytesAll),
      offloadCandidateCount: offloadRules.length,
      ...(snap2 ? { sampleWindowMs: Math.round(elapsedSec * 1000) } : {}),
    },
    vectors,
    processes: processRows.slice(0, limit),
    suggestedPreviewArgs: offloadRules.length > 0
      ? {
          ...(sel ? { profile: sel } : {}),
          companion: "rules",
          action: "prepend_rules",
          label: `Offload ${offloadRules.length} quota-draining domestic/P2P/updater process(es) to DIRECT`,
          rules: offloadRules,
        }
      : null,
    privacyNote: "Only executable basenames are reported; full local filesystem paths and usernames are stripped.",
  };
}
