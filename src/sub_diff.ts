import { readFile } from "node:fs/promises";
import path from "node:path";
import { handleAuditCompanions } from "./audit.js";
import type { ClientKind } from "./drivers.js";
import { RESIDENTIAL_NODE_RE } from "./recipes.js";
import type { Vault } from "./safety.js";
import { object } from "./schema.js";

export interface NodeSnapshotEntry {
  name: string;
  type: string | null;
  region: string;
  isResidential: boolean;
  multiplier: number | null;
  multiplierRaw: string | null;
  baseKey: string;
}

export interface SubscriptionInventorySnapshot {
  id: string;
  profile: string;
  profileName: string | null;
  clientKind: ClientKind;
  label: string;
  createdAt: number;
  nodes: NodeSnapshotEntry[];
  groupNames: string[];
  quota: {
    usedGB: number | null;
    totalGB: number | null;
    remainingGB: number | null;
    expireDate: string | null;
  } | null;
}

const REGION_RULES: Array<{ code: string; re: RegExp }> = [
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

function classifyNodeRegion(name: string): string {
  for (const r of REGION_RULES) {
    if (r.re.test(name)) return r.code;
  }
  return "OTHER";
}

export function parseNodeMultiplier(name: string): { multiplier: number | null; raw: string | null; baseKey: string } {
  const patterns: Array<{ re: RegExp; numGroup: number }> = [
    { re: /(\d+(?:\.\d+)?)\s*倍(?:率)?/i, numGroup: 1 },
    { re: /(?:^|[\s|丨(\[【\-])(\d+(?:\.\d+)?)\s*[xX✕×](?=$|[\s|丨)\]】\-])/i, numGroup: 1 },
    { re: /(?:^|[\s|丨(\[【\-])[xX✕×]\s*(\d+(?:\.\d+)?)(?=$|[\s|丨)\]】\-])/i, numGroup: 1 },
  ];
  for (const p of patterns) {
    const m = name.match(p.re);
    if (m && m[p.numGroup]) {
      const val = Number(m[p.numGroup]);
      if (Number.isFinite(val) && val > 0 && val <= 100) {
        const stripped = name
          .replace(m[0], " ")
          .replace(/[\[\]()（）【】|丨\-]+/g, " ")
          .replace(/\s+/g, " ")
          .trim()
          .toLowerCase();
        return { multiplier: val, raw: m[0].trim(), baseKey: stripped || name.trim().toLowerCase() };
      }
    }
  }
  const baseKey = name
    .replace(/[\[\]()（）【】|丨\-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  return { multiplier: null, raw: null, baseKey };
}

export function buildNodeEntry(name: string, type: string | null = null): NodeSnapshotEntry {
  const mult = parseNodeMultiplier(name);
  return {
    name,
    type,
    region: classifyNodeRegion(name),
    isResidential: RESIDENTIAL_NODE_RE.test(name),
    multiplier: mult.multiplier,
    multiplierRaw: mult.raw,
    baseKey: mult.baseKey,
  };
}

function extractQuotaSummary(extraRaw: unknown) {
  const extra = object(extraRaw);
  const up = typeof extra.upload === "number" ? extra.upload : null;
  const down = typeof extra.download === "number" ? extra.download : null;
  const tot = typeof extra.total === "number" ? extra.total : null;
  const exp = typeof extra.expire === "number" ? extra.expire : null;
  if (up === null && down === null && tot === null && exp === null) return null;
  const toGB = (b: number) => Math.round((b / (1024 ** 3)) * 100) / 100;
  const used = (up ?? 0) + (down ?? 0);
  return {
    usedGB: toGB(used),
    totalGB: tot && tot > 0 ? toGB(tot) : null,
    remainingGB: tot && tot > 0 ? toGB(Math.max(0, tot - used)) : null,
    expireDate: exp ? new Date(exp * 1000).toISOString().slice(0, 10) : null,
  };
}

export async function captureSubscriptionInventory(
  out: Vault,
  profileUid?: string,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
  liveNodesOverride?: Array<{ name: string; type?: string }>,
  label = "subscription snapshot",
): Promise<SubscriptionInventorySnapshot> {
  const idx = await out.profileIndex();
  const sel = profileUid || idx.current;
  if (!sel) throw new Error("No current profile; call list_profiles.");
  const hostItem = idx.items.find((i: any) => i.uid === sel && ["local", "remote"].includes(i.type));
  if (!hostItem) throw new Error(`Profile '${sel}' is not a local or remote host profile.`);

  const proj = await out.readProject(sel);
  const nodeMap = new Map<string, NodeSnapshotEntry>();

  for (const p of (Array.isArray(proj.data.proxies) ? proj.data.proxies : [])) {
    if (typeof p?.name === "string" && p.name.trim()) {
      nodeMap.set(p.name, buildNodeEntry(p.name, typeof p.type === "string" ? p.type : null));
    }
  }
  if (cachedProviderCatalogLoader && proj.data["proxy-providers"]) {
    const cat = await cachedProviderCatalogLoader(out.paths.root, proj.data["proxy-providers"]);
    for (const names of cat.values()) {
      for (const n of names) {
        if (!nodeMap.has(n)) nodeMap.set(n, buildNodeEntry(n, null));
      }
    }
  }
  if (Array.isArray(liveNodesOverride)) {
    for (const ln of liveNodesOverride) {
      if (typeof ln?.name === "string" && ln.name.trim() && !["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"].includes(ln.name)) {
        nodeMap.set(ln.name, buildNodeEntry(ln.name, ln.type ?? nodeMap.get(ln.name)?.type ?? null));
      }
    }
  }

  const groupNames: string[] = (Array.isArray(proj.data["proxy-groups"]) ? proj.data["proxy-groups"] : [])
    .map((g: any) => g?.name)
    .filter((n: unknown): n is string => typeof n === "string" && n.length > 0);

  return {
    id: `subsnap-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    profile: sel,
    profileName: hostItem.name ?? null,
    clientKind: idx.clientKind,
    label: label.slice(0, 140),
    createdAt: Date.now(),
    nodes: [...nodeMap.values()],
    groupNames,
    quota: extractQuotaSummary(hostItem.extra),
  };
}

export function computeSubscriptionDiff(
  before: SubscriptionInventorySnapshot,
  after: SubscriptionInventorySnapshot,
) {
  const beforeByName = new Map<string, NodeSnapshotEntry>(before.nodes.map((n) => [n.name, n]));
  const afterByName = new Map<string, NodeSnapshotEntry>(after.nodes.map((n) => [n.name, n]));

  const addedNodes = after.nodes.filter((n) => !beforeByName.has(n.name)).map((n) => n.name);
  const removedNodes = before.nodes.filter((n) => !afterByName.has(n.name)).map((n) => n.name);

  // Detect multiplier changes across either identical node names or baseKey-matched renamed nodes
  const multiplierChanges: Array<{
    beforeNode: string;
    afterNode: string;
    beforeMultiplier: number | null;
    afterMultiplier: number | null;
  }> = [];

  const beforeRemovedByBase = new Map<string, NodeSnapshotEntry>();
  for (const n of before.nodes) {
    if (!afterByName.has(n.name) && n.baseKey) beforeRemovedByBase.set(n.baseKey, n);
  }
  for (const n of after.nodes) {
    const exactPrev = beforeByName.get(n.name);
    if (exactPrev && exactPrev.multiplier !== n.multiplier) {
      multiplierChanges.push({
        beforeNode: exactPrev.name,
        afterNode: n.name,
        beforeMultiplier: exactPrev.multiplier,
        afterMultiplier: n.multiplier,
      });
    } else if (!exactPrev && n.baseKey && beforeRemovedByBase.has(n.baseKey)) {
      const basePrev = beforeRemovedByBase.get(n.baseKey)!;
      if ((basePrev.multiplier ?? 1) !== (n.multiplier ?? 1)) {
        multiplierChanges.push({
          beforeNode: basePrev.name,
          afterNode: n.name,
          beforeMultiplier: basePrev.multiplier ?? 1,
          afterMultiplier: n.multiplier ?? 1,
        });
      }
    }
  }

  const highMultiplierNodes = after.nodes
    .filter((n) => typeof n.multiplier === "number" && n.multiplier > 1)
    .map((n) => ({ name: n.name, multiplier: n.multiplier! }));

  const resBefore = before.nodes.filter((n) => n.isResidential).map((n) => n.name);
  const resAfter = after.nodes.filter((n) => n.isResidential).map((n) => n.name);
  const resBeforeSet = new Set(resBefore);
  const resAfterSet = new Set(resAfter);

  const countRegions = (list: NodeSnapshotEntry[]) => {
    const m: Record<string, number> = {};
    for (const x of list) m[x.region] = (m[x.region] ?? 0) + 1;
    return m;
  };
  const regBefore = countRegions(before.nodes);
  const regAfter = countRegions(after.nodes);
  const allRegs = [...new Set([...Object.keys(regBefore), ...Object.keys(regAfter)])].sort();
  const regionDelta: Record<string, { before: number; after: number; delta: number }> = {};
  for (const r of allRegs) {
    const b = regBefore[r] ?? 0;
    const a = regAfter[r] ?? 0;
    regionDelta[r] = { before: b, after: a, delta: a - b };
  }

  return {
    baselineId: before.id,
    baselineCreatedAt: new Date(before.createdAt).toISOString(),
    comparedAt: new Date(after.createdAt).toISOString(),
    profile: after.profile,
    clientKind: after.clientKind,
    changed: addedNodes.length > 0 || removedNodes.length > 0 || multiplierChanges.length > 0,
    summary: {
      beforeCount: before.nodes.length,
      afterCount: after.nodes.length,
      netDelta: after.nodes.length - before.nodes.length,
      addedCount: addedNodes.length,
      removedCount: removedNodes.length,
      residentialBeforeCount: resBefore.length,
      residentialAfterCount: resAfter.length,
      multiplierChangedCount: multiplierChanges.length,
    },
    addedNodes,
    removedNodes,
    residentialDelta: {
      before: resBefore,
      after: resAfter,
      added: resAfter.filter((n) => !resBeforeSet.has(n)),
      removed: resBefore.filter((n) => !resAfterSet.has(n)),
    },
    multiplierChanges,
    highMultiplierNodes,
    regionDelta,
    quota: after.quota,
  };
}

function snapshotsFilePath(out: Vault): string {
  return path.join(out.paths.root, "agent-sub-snapshots.json");
}

async function readStoredSubSnapshots(out: Vault): Promise<SubscriptionInventorySnapshot[]> {
  const raw = await readFile(snapshotsFilePath(out), "utf8").catch(() => "");
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed?.snapshots) ? parsed.snapshots : [];
  } catch {
    return [];
  }
}

async function writeStoredSubSnapshots(out: Vault, list: SubscriptionInventorySnapshot[]) {
  await out.atomic(snapshotsFilePath(out), JSON.stringify({ version: 1, snapshots: list.slice(0, 30) }, null, 2) + "\n");
}

export async function saveSubscriptionBaseline(out: Vault, snap: SubscriptionInventorySnapshot) {
  await out.withState(async () => {
    const cur = await readStoredSubSnapshots(out);
    await writeStoredSubSnapshots(out, [snap, ...cur]);
  });
}

export async function handleDiffSubscriptionUpdate(
  out: Vault,
  v: Record<string, any>,
  cachedProviderCatalogLoader?: (rootDir: string, rawProviders: unknown) => Promise<Map<string, string[]>>,
) {
  const action = String(v.action ?? "diff");
  if (!["snapshot", "diff", "list", "delete"].includes(action)) {
    throw new Error("diff_subscription_update action must be 'snapshot', 'diff', 'list', or 'delete'.");
  }

  if (action === "list") {
    const list = await readStoredSubSnapshots(out);
    const filtered = typeof v.profile === "string" && v.profile.trim()
      ? list.filter((s) => s.profile === v.profile.trim())
      : list;
    return {
      count: filtered.length,
      snapshots: filtered.map((s) => ({
        id: s.id,
        profile: s.profile,
        profileName: s.profileName,
        clientKind: s.clientKind,
        label: s.label,
        createdAt: new Date(s.createdAt).toISOString(),
        nodeCount: s.nodes.length,
        residentialCount: s.nodes.filter((n) => n.isResidential).length,
      })),
    };
  }

  if (action === "delete") {
    const id = String(v.baseline_id ?? "").trim();
    if (!id) throw new Error("Provide baseline_id to delete a stored subscription snapshot.");
    let deleted = false;
    await out.withState(async () => {
      const list = await readStoredSubSnapshots(out);
      const next = list.filter((s) => s.id !== id);
      deleted = next.length < list.length;
      await writeStoredSubSnapshots(out, next);
    });
    return { ok: true, deleted, baseline_id: id };
  }

  const label = typeof v.label === "string" && v.label.trim() ? v.label.trim() : "pre-update baseline";
  const currentSnap = await captureSubscriptionInventory(out, v.profile, cachedProviderCatalogLoader, undefined, label);

  if (action === "snapshot") {
    await saveSubscriptionBaseline(out, currentSnap);
    return {
      ok: true,
      savedBaselineId: currentSnap.id,
      profile: currentSnap.profile,
      clientKind: currentSnap.clientKind,
      nodeCount: currentSnap.nodes.length,
      residentialNodes: currentSnap.nodes.filter((n) => n.isResidential).map((n) => n.name),
      highMultiplierNodes: currentSnap.nodes.filter((n) => typeof n.multiplier === "number" && n.multiplier > 1).map((n) => ({ name: n.name, multiplier: n.multiplier })),
      note: "Redacted baseline snapshot saved (zero credentials/URLs). After refreshing your subscription, call diff_subscription_update({ action: 'diff' }) to inspect node/ISP/multiplier deltas and companion self-heal suggestions.",
    };
  }

  // action === "diff"
  const list = await readStoredSubSnapshots(out);
  let baseline: SubscriptionInventorySnapshot | undefined;
  if (typeof v.baseline_id === "string" && v.baseline_id.trim()) {
    baseline = list.find((s) => s.id === v.baseline_id.trim());
    if (!baseline) throw new Error(`Stored subscription baseline '${v.baseline_id}' was not found; call diff_subscription_update({ action: 'list' }).`);
  } else {
    baseline = list.find((s) => s.profile === currentSnap.profile);
  }

  const audit = await handleAuditCompanions(out, currentSnap.profile, cachedProviderCatalogLoader);
  const companionHealth = {
    healthy: audit.healthy,
    danglingGroupMembers: audit.issues.danglingGroupMembers,
    danglingRules: audit.issues.danglingRules,
    danglingDnsRefs: audit.issues.danglingDnsRefs,
    suggestedSelfHealPreviewArgs: audit.suggestedPreviewArgs ?? null,
  };

  if (!baseline) {
    if (v.save_if_missing !== false) {
      await saveSubscriptionBaseline(out, currentSnap);
    }
    return {
      baselineExists: false,
      seededInitialBaselineId: v.save_if_missing !== false ? currentSnap.id : null,
      profile: currentSnap.profile,
      clientKind: currentSnap.clientKind,
      currentInventory: {
        nodeCount: currentSnap.nodes.length,
        residentialNodes: currentSnap.nodes.filter((n) => n.isResidential).map((n) => n.name),
        highMultiplierNodes: currentSnap.nodes.filter((n) => typeof n.multiplier === "number" && n.multiplier > 1).map((n) => ({ name: n.name, multiplier: n.multiplier })),
        quota: currentSnap.quota,
      },
      companionHealth,
      note: "No prior baseline snapshot existed; saved current inventory as baseline. Future diff calls or update_subscription runs will report full deltas against this baseline.",
    };
  }

  const diff = computeSubscriptionDiff(baseline, currentSnap);
  return {
    baselineExists: true,
    ...diff,
    companionHealth,
  };
}
