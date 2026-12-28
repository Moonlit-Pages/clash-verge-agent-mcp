import { existsSync } from "node:fs";
import { mkdir, readFile, unlink } from "node:fs/promises";
import { homedir, platform } from "node:os";
import path from "node:path";
import { object, parseConfig, serializeConfig } from "./schema.js";

export type ClientKind = "clash-verge-rev" | "clash-nyanpasu" | "mihomo-party" | "flclash";

export interface NormalizedProfileItem {
  uid: string;
  type: "local" | "remote" | "merge" | "rules" | "proxies" | "groups" | "script";
  name?: string;
  file: string;
  /** Directory relative to root where `file` resides ("profiles" default, or "override" for Mihomo Party). */
  dir?: "profiles" | "override";
  /** True when the companion slot will be lazily created on apply_change. */
  virtual?: boolean;
  /** Serialization dialect for companion files. */
  dialect?: "verge-seq" | "mihomo-party-override" | "merge-map";
  option?: {
    rules?: string;
    proxies?: string;
    groups?: string;
    merge?: string;
    script?: string;
  };
  extra?: {
    upload?: number;
    download?: number;
    total?: number;
    expire?: number;
  };
  updated?: number;
  selected?: Array<{ name?: string; now?: string }>;
  allow_auto_update?: boolean;
}

export interface NormalizedManifest {
  clientKind: ClientKind;
  manifestPath: string;
  items: NormalizedProfileItem[];
  current?: string;
  raw: string;
}

const VALID_CLIENT_KINDS = new Set<ClientKind>([
  "clash-verge-rev",
  "clash-nyanpasu",
  "mihomo-party",
  "flclash",
]);

export function discoverClientDataDir(): string {
  const home = homedir();
  const explicitClient = (process.env.CLASH_CLIENT || process.env.MIHOMO_CLIENT || "").trim().toLowerCase();

  const appRelPaths = [
    "io.github.clash-verge-rev.clash-verge-rev",
    "io.github.clash-verge-rev.clash-verge",
    "clash-verge",
    "clash-nyanpasu",
    "mihomo-party",
    "sparkle",
    path.join("com.follow", "FlClash"),
    "com.follow.clash",
    "FlClash",
  ];

  const bases = platform() === "win32"
    ? [process.env.APPDATA || path.join(home, "AppData", "Roaming")]
    : platform() === "darwin"
      ? [path.join(home, "Library", "Application Support")]
      : [
          process.env.XDG_DATA_HOME || path.join(home, ".local", "share"),
          process.env.XDG_CONFIG_HOME || path.join(home, ".config"),
        ];

  const candidates: string[] = [];
  for (const base of bases) {
    for (const rel of appRelPaths) candidates.push(path.join(base, rel));
  }

  if (explicitClient && VALID_CLIENT_KINDS.has(explicitClient as ClientKind)) {
    const matchRe = explicitClient === "mihomo-party"
      ? /mihomo-party|sparkle/i
      : explicitClient === "flclash"
        ? /flclash|com\.follow/i
        : explicitClient === "clash-nyanpasu"
          ? /nyanpasu/i
          : /clash-verge/i;
    const filtered = candidates.filter((d) => matchRe.test(d));
    for (const dir of filtered) {
      if (hasAnyClientMarker(dir)) return dir;
    }
  }

  for (const dir of candidates) {
    if (hasAnyClientMarker(dir)) return dir;
  }
  return candidates[0];
}

function hasAnyClientMarker(dir: string): boolean {
  try {
    return (
      existsSync(path.join(dir, "profiles.yaml"))
      || existsSync(path.join(dir, "profile.yaml"))
      || existsSync(path.join(dir, "config.json"))
      || existsSync(path.join(dir, "clash-verge.yaml"))
      || existsSync(path.join(dir, "clash-nyanpasu.yaml"))
      || existsSync(path.join(dir, "config.yaml"))
    );
  } catch {
    return false;
  }
}

export function detectClientKind(root: string): ClientKind {
  const envClient = (process.env.CLASH_CLIENT || process.env.MIHOMO_CLIENT || "").trim().toLowerCase();
  if (VALID_CLIENT_KINDS.has(envClient as ClientKind)) {
    return envClient as ClientKind;
  }
  try {
    if (existsSync(path.join(root, "profiles.yaml"))) {
      if (
        existsSync(path.join(root, "nyanpasu.yaml"))
        || existsSync(path.join(root, "clash-nyanpasu.yaml"))
        || /nyanpasu/i.test(path.basename(root))
      ) {
        return "clash-nyanpasu";
      }
      return "clash-verge-rev";
    }
    if (existsSync(path.join(root, "profile.yaml"))) {
      return "mihomo-party";
    }
    if (existsSync(path.join(root, "config.json"))) {
      return "flclash";
    }
  } catch { /* fall through */ }

  const base = path.basename(root).toLowerCase();
  if (base.includes("mihomo-party") || base.includes("sparkle")) return "mihomo-party";
  if (base.includes("flclash") || base.includes("com.follow")) return "flclash";
  if (base.includes("nyanpasu")) return "clash-nyanpasu";
  return "clash-verge-rev";
}

function isSafeFlatYamlName(file: unknown): file is string {
  return (
    typeof file === "string"
    && file.length > 0
    && !file.includes("/")
    && !file.includes("\\")
    && !file.startsWith(".")
    && /\.ya?ml$/i.test(file)
  );
}

/**
 * Convert Mihomo Party YAML override (`+rules`, `rules+`, `+proxy-groups`, `+proxies`)
 * into Clash Verge sequence companion shape `{ prepend, append, delete }`.
 */
export function parseMihomoPartyOverrideAsSeq(
  rawText: string,
  kind: "rules" | "groups" | "proxies",
): Record<string, any> {
  const data = parseConfig(rawText).data;
  // Also accept standard prepend/append if already written in sequence format
  if (Array.isArray(data.prepend) || Array.isArray(data.append)) {
    return {
      prepend: Array.isArray(data.prepend) ? data.prepend : [],
      append: Array.isArray(data.append) ? data.append : [],
      delete: Array.isArray(data.delete) ? data.delete : [],
    };
  }
  const baseKey = kind === "groups" ? "proxy-groups" : kind;
  const preKey = `+${baseKey}`;
  const appKey = `${baseKey}+`;
  return {
    prepend: Array.isArray(data[preKey]) ? data[preKey] : (Array.isArray(data[baseKey]) ? data[baseKey] : []),
    append: Array.isArray(data[appKey]) ? data[appKey] : [],
    delete: [],
  };
}

/**
 * Serialize Clash Verge sequence companion `{ prepend, append }` back into
 * Mihomo Party's native `+rules` / `+proxy-groups` / `+proxies` override YAML!
 */
export function serializeSeqToMihomoPartyOverride(
  seqText: string,
  kind: "rules" | "groups" | "proxies",
): string {
  const data = parseConfig(seqText).data;
  const baseKey = kind === "groups" ? "proxy-groups" : kind;
  if (data[`+${baseKey}`] !== undefined || data[`${baseKey}+`] !== undefined) {
    return seqText;
  }
  const prepend = Array.isArray(data.prepend) ? data.prepend : [];
  const append = Array.isArray(data.append) ? data.append : [];
  const out: Record<string, any> = {
    [`+${baseKey}`]: prepend,
  };
  if (append.length > 0) {
    out[`${baseKey}+`] = append;
  }
  return serializeConfig(out);
}

export async function readNormalizedManifest(root: string): Promise<NormalizedManifest> {
  const clientKind = detectClientKind(root);

  if (clientKind === "clash-verge-rev" || clientKind === "clash-nyanpasu") {
    const manifestPath = path.join(root, "profiles.yaml");
    let raw: string;
    try {
      raw = await readFile(manifestPath, "utf8");
    } catch {
      throw new Error("profiles.yaml does not exist; install and start Clash Verge Rev / Clash Nyanpasu first.");
    }
    const { data } = parseConfig(raw);
    const rawItems: any[] = Array.isArray(data.items) ? data.items : [];
    const current = Array.isArray(data.current)
      ? (typeof data.current[0] === "string" ? data.current[0] : undefined)
      : (typeof data.current === "string" ? data.current : undefined);

    // In Clash Nyanpasu, global chain IDs may live in top-level `chain: [...]`
    const globalChains: string[] = Array.isArray(data.chain)
      ? data.chain.filter((c: unknown): c is string => typeof c === "string")
      : [];
    const globalMergeUid = globalChains.find((cid) => rawItems.some((it) => it?.uid === cid && it?.type === "merge"));

    const items: NormalizedProfileItem[] = rawItems.map((it) => {
      if (!it || typeof it !== "object") return it;
      if (clientKind === "clash-nyanpasu" && ["local", "remote"].includes(it.type) && globalMergeUid && !it.option?.merge) {
        return { ...it, dir: "profiles", option: { ...object(it.option), merge: globalMergeUid } };
      }
      return { ...it, dir: "profiles" };
    });

    return { clientKind, manifestPath, items, current, raw };
  }

  if (clientKind === "mihomo-party") {
    const manifestPath = path.join(root, "profile.yaml");
    let raw: string;
    try {
      raw = await readFile(manifestPath, "utf8");
    } catch {
      throw new Error("profile.yaml does not exist; install and start Mihomo Party first.");
    }
    const { data } = parseConfig(raw);
    const rawProfiles: any[] = Array.isArray(data.items) ? data.items : [];
    const current = typeof data.current === "string" ? data.current : undefined;

    const overrideManifestRaw = await readFile(path.join(root, "override.yaml"), "utf8").catch(() => "{}");
    const overrideData = parseConfig(overrideManifestRaw).data;
    const rawOverrides: any[] = Array.isArray(overrideData.items) ? overrideData.items : [];
    const overrideById = new Map<string, any>();
    for (const ov of rawOverrides) {
      const oid = typeof ov?.id === "string" ? ov.id : (typeof ov?.uid === "string" ? ov.uid : "");
      if (oid) overrideById.set(oid, ov);
    }

    const items: NormalizedProfileItem[] = [];
    const addedCompanions = new Set<string>();

    const classifyOverrideKind = async (oid: string, ov: any): Promise<"rules" | "groups" | "proxies" | "merge" | "script"> => {
      const ext = String(ov?.ext ?? (typeof ov?.file === "string" && ov.file.endsWith(".js") ? "js" : "yaml")).toLowerCase();
      if (ext === "js") return "script";
      if (/(?:^|[-_])rules(?:$|[-_])/i.test(oid)) return "rules";
      if (/(?:^|[-_])groups(?:$|[-_])/i.test(oid)) return "groups";
      if (/(?:^|[-_])proxies(?:$|[-_])/i.test(oid)) return "proxies";
      if (/(?:^|[-_])merge(?:$|[-_])/i.test(oid)) return "merge";
      const fname = isSafeFlatYamlName(ov?.file) ? ov.file : `${oid}.yaml`;
      const ovText = await readFile(path.join(root, "override", fname), "utf8").catch(() => "");
      if (ovText) {
        try {
          const parsed = parseConfig(ovText).data;
          const keys = Object.keys(parsed);
          if (keys.length > 0 && keys.every((k) => k === "+rules" || k === "rules+")) return "rules";
          if (keys.length > 0 && keys.every((k) => k === "+proxy-groups" || k === "proxy-groups+")) return "groups";
          if (keys.length > 0 && keys.every((k) => k === "+proxies" || k === "proxies+")) return "proxies";
        } catch { /* fall through */ }
      }
      return "merge";
    };

    for (const p of rawProfiles) {
      const uid = String(p?.id ?? p?.uid ?? "").trim();
      if (!uid || !/^[A-Za-z0-9_-]{1,96}$/.test(uid)) continue;
      const file = isSafeFlatYamlName(p?.file) ? p.file : `${uid}.yaml`;
      const linkedOverrides: string[] = Array.isArray(p?.override)
        ? p.override.filter((x: unknown): x is string => typeof x === "string" && /^[A-Za-z0-9_-]{1,96}$/.test(x))
        : [];

      const option: NonNullable<NormalizedProfileItem["option"]> = {};
      for (const oid of linkedOverrides) {
        const ov = overrideById.get(oid) ?? { id: oid, ext: "yaml" };
        const kind = await classifyOverrideKind(oid, ov);
        if (!option[kind]) option[kind] = oid;
        if (!addedCompanions.has(oid)) {
          addedCompanions.add(oid);
          const ext = kind === "script" ? "js" : "yaml";
          const ovFile = typeof ov?.file === "string" && !/[\\/]/.test(ov.file) ? ov.file : `${oid}.${ext}`;
          items.push({
            uid: oid,
            type: kind,
            name: ov?.name ?? oid,
            file: ovFile,
            dir: "override",
            virtual: !existsSync(path.join(root, "override", ovFile)),
            dialect: ["rules", "groups", "proxies"].includes(kind) ? "mihomo-party-override" : "merge-map",
          });
        }
      }

      // Expose virtual lazy-provisioned override slots for any unlinked companion kinds
      for (const kind of ["rules", "groups", "proxies", "merge"] as const) {
        if (!option[kind]) {
          const vUid = `mp-${kind}-${uid}`;
          option[kind] = vUid;
          if (!addedCompanions.has(vUid)) {
            addedCompanions.add(vUid);
            const vFile = `${vUid}.yaml`;
            const onDisk = existsSync(path.join(root, "override", vFile));
            items.push({
              uid: vUid,
              type: kind,
              name: `Agent ${kind} (${uid})`,
              file: vFile,
              dir: "override",
              virtual: !onDisk,
              dialect: kind === "merge" ? "merge-map" : "mihomo-party-override",
            });
          }
        }
      }

      items.unshift({
        uid,
        type: p?.type === "remote" ? "remote" : "local",
        name: p?.name ?? uid,
        file,
        dir: "profiles",
        option,
        extra: p?.extra,
        updated: typeof p?.updated === "number" ? (p.updated > 1e12 ? Math.floor(p.updated / 1000) : p.updated) : undefined,
        selected: Array.isArray(p?.selected) ? p.selected : undefined,
        allow_auto_update: Boolean(p?.autoUpdate ?? p?.interval),
      });
    }

    return { clientKind, manifestPath, items, current, raw };
  }

  // clientKind === "flclash"
  const manifestPath = path.join(root, "config.json");
  let raw: string;
  try {
    raw = await readFile(manifestPath, "utf8");
  } catch {
    throw new Error("config.json does not exist; install and start FlClash first.");
  }
  let parsedJson: Record<string, any>;
  try {
    parsedJson = object(JSON.parse(raw));
  } catch {
    throw new Error("FlClash config.json is not valid JSON.");
  }
  const rawProfiles: any[] = Array.isArray(parsedJson.profiles) ? parsedJson.profiles : [];
  const current = typeof parsedJson.currentProfileId === "string"
    ? parsedJson.currentProfileId
    : (rawProfiles[0]?.id ? String(rawProfiles[0].id) : undefined);

  const items: NormalizedProfileItem[] = [];
  const addedCompanions = new Set<string>();

  for (const p of rawProfiles) {
    const uid = String(p?.id ?? "").trim();
    if (!uid || !/^[A-Za-z0-9_-]{1,96}$/.test(uid)) continue;
    const file = isSafeFlatYamlName(p?.file) ? p.file : `${uid}.yaml`;
    const subInfo = object(p?.subscriptionInfo);
    const hasSub = Object.keys(subInfo).length > 0;
    const isRemote = p?.type === "url" || p?.type === "remote" || (typeof p?.url === "string" && p.url.length > 0);

    const option: NonNullable<NormalizedProfileItem["option"]> = {};
    for (const kind of ["rules", "groups", "proxies", "merge"] as const) {
      const cUid = `fc-${kind}-${uid}`;
      option[kind] = cUid;
      if (!addedCompanions.has(cUid)) {
        addedCompanions.add(cUid);
        const cFile = `${cUid}.yaml`;
        const onDisk = existsSync(path.join(root, "profiles", cFile));
        items.push({
          uid: cUid,
          type: kind,
          name: `Agent ${kind} (${uid})`,
          file: cFile,
          dir: "profiles",
          virtual: !onDisk,
          dialect: kind === "merge" ? "merge-map" : "verge-seq",
        });
      }
    }

    items.unshift({
      uid,
      type: isRemote ? "remote" : "local",
      name: p?.label ?? p?.name ?? uid,
      file,
      dir: "profiles",
      option,
      ...(hasSub
        ? {
            extra: {
              upload: typeof subInfo.upload === "number" ? subInfo.upload : undefined,
              download: typeof subInfo.download === "number" ? subInfo.download : undefined,
              total: typeof subInfo.total === "number" ? subInfo.total : undefined,
              expire: typeof subInfo.expire === "number" ? (subInfo.expire > 1e12 ? Math.floor(subInfo.expire / 1000) : subInfo.expire) : undefined,
            },
          }
        : {}),
      updated: typeof p?.lastUpdateDate === "number"
        ? (p.lastUpdateDate > 1e12 ? Math.floor(p.lastUpdateDate / 1000) : p.lastUpdateDate)
        : undefined,
      allow_auto_update: Boolean(p?.autoUpdate),
    });
  }

  return { clientKind, manifestPath, items, current, raw };
}

export function resolveItemAbsolutePath(root: string, item: NormalizedProfileItem): string {
  if (!isSafeFlatYamlName(item.file)) {
    throw new Error("Profile filename is unsafe.");
  }
  const subDir = item.dir === "override" ? "override" : "profiles";
  const baseDir = path.resolve(root, subDir);
  const full = path.resolve(baseDir, item.file);
  if (path.dirname(full) !== baseDir) {
    throw new Error("Profile source escapes expected directory.");
  }
  return full;
}

/**
 * When a Mihomo Party virtual override slot (`mp-rules-<uid>`, etc.) is applied for the first time,
 * register it in `override.yaml` and the host profile's `override: [...]` array in `profile.yaml`.
 */
export async function registerMihomoPartyOverrides(
  root: string,
  hostUid: string | undefined,
  appliedItems: NormalizedProfileItem[],
  atomicWrite: (file: string, content: string) => Promise<void>,
): Promise<{ prevProfileYaml?: string; prevOverrideYaml?: string }> {
  const mpOverrides = appliedItems.filter((it) => it.dir === "override");
  if (!mpOverrides.length) return {};

  const overrideDir = path.join(root, "override");
  await mkdir(overrideDir, { recursive: true, mode: 0o700 });

  const overrideYamlPath = path.join(root, "override.yaml");
  const prevOverrideYaml = await readFile(overrideYamlPath, "utf8").catch(() => "");
  const ovData = prevOverrideYaml ? parseConfig(prevOverrideYaml).data : { items: [] };
  const ovItems: any[] = Array.isArray(ovData.items) ? [...ovData.items] : [];
  let ovChanged = false;
  for (const it of mpOverrides) {
    if (!ovItems.some((x) => (x?.id ?? x?.uid) === it.uid)) {
      ovItems.push({
        id: it.uid,
        name: it.name ?? it.uid,
        type: "local",
        ext: "yaml",
        file: it.file,
        updated: Date.now(),
      });
      ovChanged = true;
    }
  }
  if (ovChanged) {
    await atomicWrite(overrideYamlPath, serializeConfig({ ...ovData, items: ovItems }));
  }

  let prevProfileYaml: string | undefined;
  if (hostUid) {
    const profYamlPath = path.join(root, "profile.yaml");
    prevProfileYaml = await readFile(profYamlPath, "utf8");
    const profData = parseConfig(prevProfileYaml).data;
    const pItems: any[] = Array.isArray(profData.items) ? [...profData.items] : [];
    const hIdx = pItems.findIndex((p) => String(p?.id ?? p?.uid) === hostUid);
    if (hIdx >= 0) {
      const curList: string[] = Array.isArray(pItems[hIdx].override) ? [...pItems[hIdx].override] : [];
      let pChanged = false;
      for (const it of mpOverrides) {
        if (!curList.includes(it.uid)) {
          curList.push(it.uid);
          pChanged = true;
        }
      }
      if (pChanged) {
        pItems[hIdx] = { ...pItems[hIdx], override: curList };
        await atomicWrite(profYamlPath, serializeConfig({ ...profData, items: pItems }));
      }
    }
  }
  return { prevProfileYaml, prevOverrideYaml };
}

export async function removeIfVirtualCreated(filePath: string, wasVirtual: boolean) {
  if (wasVirtual) {
    await unlink(filePath).catch(() => {});
  }
}

/**
 * Read client-specific runtime template defaults (`mixed-port`, `ipv6`, `tun`, `external-controller`, `secret`)
 * across Clash Verge Rev, Clash Nyanpasu, Mihomo Party, and FlClash.
 */
export async function readClientRuntimeConfigs(root: string): Promise<Array<Record<string, any>>> {
  const results: Array<Record<string, any>> = [];
  const yamlCandidates = [
    path.join(root, "clash-verge.yaml"),
    path.join(root, "clash-nyanpasu.yaml"),
    path.join(root, "work", "config.yaml"),
    path.join(root, "mihomo.yaml"),
    path.join(root, "config.yaml"),
  ];
  for (const f of yamlCandidates) {
    const raw = await readFile(f, "utf8").catch(() => "");
    if (!raw) continue;
    try {
      const d = parseConfig(raw).data;
      if (d && typeof d === "object") {
        results.push(d);
        if (d.controledMihomoConfig && typeof d.controledMihomoConfig === "object") {
          results.push(object(d.controledMihomoConfig));
        }
      }
    } catch { /* ignore invalid */ }
  }
  // FlClash config.json (`patchClashConfig`)
  const flJsonRaw = await readFile(path.join(root, "config.json"), "utf8").catch(() => "");
  if (flJsonRaw) {
    try {
      const parsed = object(JSON.parse(flJsonRaw));
      if (parsed.patchClashConfig && typeof parsed.patchClashConfig === "object") {
        results.push(object(parsed.patchClashConfig));
      }
      results.push(parsed);
    } catch { /* ignore */ }
  }
  return results;
}
