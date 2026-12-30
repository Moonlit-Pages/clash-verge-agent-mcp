import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { execFile } from "node:child_process";
import { constants as fsConstants, existsSync } from "node:fs";
import { access, chmod, copyFile, lstat, mkdir, open, readdir, readFile, realpath, rename, stat, unlink, writeFile } from "node:fs/promises";
import { homedir, platform, tmpdir } from "node:os";
import path from "node:path";
import { redactText } from "./redact.js";
import { parseConfig, serializeConfig, validateConfig, type Finding } from "./schema.js";
import {
  detectClientKind,
  discoverClientDataDir,
  parseMihomoPartyOverrideAsSeq,
  readNormalizedManifest,
  registerMihomoPartyOverrides,
  removeIfVirtualCreated,
  resolveItemAbsolutePath,
  serializeSeqToMihomoPartyOverride,
  type ClientKind,
  type NormalizedProfileItem,
} from "./drivers.js";

export const hash = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");
export const safeStringEqual = (a: string, b: string) => {
  const aa = Buffer.from(a), bb = Buffer.from(b);
  return aa.length === bb.length && timingSafeEqual(aa, bb);
};
export const clip = <T>(arr: T[], n: number) => arr.slice(0, n);
const stamp = (d: Date) => d.toISOString().replace(/[-:.]/g, "");
const message = (e: unknown) => redactText(e instanceof Error ? e.message : e, 800);

export interface Paths { root: string; profiles: string; cli: string; config: string; verge: string; backups: string; }
export function resolvePaths(input?: string): Paths {
  const root = path.resolve(input || process.env.CLASH_VERGE_DIR || discoverClientDataDir());
  const vergeFile = !existsSync(path.join(root, "verge.yaml")) && existsSync(path.join(root, "nyanpasu.yaml"))
    ? path.join(root, "nyanpasu.yaml")
    : path.join(root, "verge.yaml");
  return { root, profiles: path.join(root, "profiles"), cli: path.join(root, "config.yaml"), config: path.join(root, "config.yaml"), verge: vergeFile, backups: path.join(root, "agent-backups") };
}

async function exists(p: string) { try { await access(p, fsConstants.R_OK); return true; } catch { return false; } }
async function isPlainFileOrMissing(p: string) {
  try { const s = await lstat(p); return s.isFile() && !s.isSymbolicLink(); } catch (e: any) { return e.code === "ENOENT"; }
}

async function readConsistentRegularBytes(file: string): Promise<Buffer> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const before = await lstat(file);
    if (!before.isFile() || before.isSymbolicLink()) {
      throw new Error("Target is not a regular non-symlink file.");
    }
    const bytes = await readFile(file);
    const after = await lstat(file);
    if (
      after.isFile()
      && !after.isSymbolicLink()
      && before.size === after.size
      && before.mtimeMs === after.mtimeMs
      && (before.ino === 0 || before.ino === after.ino)
    ) {
      return bytes;
    }
  }
  throw new Error("CONFLICT: configuration file was modified concurrently during read; retry after background write completes.");
}

export class Vault {
  readonly paths: Paths;
  readonly journalFile: string;
  constructor(paths: Paths = resolvePaths()) {
    this.paths = paths;
    this.journalFile = path.join(paths.root, "agent-mcp.json");
  }
  async ensureDir() {
    await mkdir(this.paths.backups, { recursive: true, mode: 0o700 });
    const rp = await realpath(this.paths.backups), root = await realpath(this.paths.root);
    if (!rp.startsWith(root + path.sep)) throw new Error("Backup directory escapes app root.");
    await chmod(this.paths.backups, 0o700).catch(() => {});
  }
  async atomic(file: string, bytes: string | Buffer, mode = 0o600) {
    const tmp = `${file}.agent-${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
    const handle = await open(tmp, "wx", mode);
    try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
    try { await rename(tmp, file); } catch (e) { await unlink(tmp).catch(() => {}); throw e; }
  }
  clientKind(): ClientKind {
    return detectClientKind(this.paths.root);
  }
  async workspaceIntegrityDigest(): Promise<{ fileCount: number; workspaceSha256: string }> {
    const records: string[] = [];
    const scanFlatDir = async (relDir: string) => {
      const absDir = path.join(this.paths.root, relDir);
      const dirSt = await lstat(absDir).catch(() => null);
      if (!dirSt || !dirSt.isDirectory() || dirSt.isSymbolicLink()) return;
      const entries = (await readdir(absDir).catch(() => [] as string[])).sort();
      for (const name of entries) {
        if (!/\.(?:ya?ml|json|js)$/i.test(name)) continue;
        const full = path.join(absDir, name);
        const bytes = await readConsistentRegularBytes(full).catch(() => null);
        if (bytes) records.push(`${relDir}/${name}:${bytes.length}:${hash(bytes)}`);
      }
    };
    for (const topManifest of ["profiles.yaml", "profile.yaml", "override.yaml", "config.json"]) {
      const full = path.join(this.paths.root, topManifest);
      const bytes = await readConsistentRegularBytes(full).catch(() => null);
      if (bytes) records.push(`${topManifest}:${bytes.length}:${hash(bytes)}`);
    }
    await scanFlatDir("profiles");
    await scanFlatDir("override");
    return {
      fileCount: records.length,
      workspaceSha256: hash(records.join("\n")),
    };
  }
  async readProject(pid: string): Promise<{ data: Record<string, any>; text: string; sha: string; doc?: unknown }> {
    const manifest = await readNormalizedManifest(this.paths.root);
    if (!await isPlainFileOrMissing(manifest.manifestPath)) throw new Error("Manifest is not a regular file.");
    const item = manifest.items.find((i) => i.uid === pid);
    if (!item || !item.file || /[\\/]|(^|[.]{2})($|[.]{2})/.test(item.file) || (!item.file.endsWith(".yaml") && !item.file.endsWith(".yml"))) throw new Error("Project is not a regular YAML profile.");
    const file = resolveItemAbsolutePath(this.paths.root, item);
    if (!await isPlainFileOrMissing(file)) throw new Error("Profile source is not a regular file in profiles directory.");
    const bytes = await readConsistentRegularBytes(file);
    const parsed = parseConfig(bytes.toString("utf8"));
    return { data: parsed.data, sha: hash(bytes), text: bytes.toString("utf8") };
  }
  async relatedProfile(companionId: string): Promise<{ id: string; item: any; data: Record<string, any>; text: string; sha: string }> {
    const manifest = await this.profileIndex();
    const item = manifest.items.find((i: any) => i.uid === companionId) as NormalizedProfileItem | undefined;
    if (!item || !item.file || /[\\/]/.test(item.file) || (!item.file.endsWith(".yaml") && !item.file.endsWith(".yml"))) throw new Error("Unknown or unsafe companion profile.");
    const file = resolveItemAbsolutePath(this.paths.root, item);
    if (!await isPlainFileOrMissing(file)) throw new Error("Companion profile is not a regular file.");
    if (item.virtual && !await exists(file)) {
      const emptyData = item.type === "merge" ? {} : { prepend: [], append: [], delete: [] };
      return { id: companionId, item, text: "", data: emptyData, sha: hash("") };
    }
    const text = (await readConsistentRegularBytes(file)).toString("utf8");
    const data = item.dialect === "mihomo-party-override" && (item.type === "rules" || item.type === "groups" || item.type === "proxies")
      ? parseMihomoPartyOverrideAsSeq(text, item.type)
      : parseConfig(text).data;
    return { id: companionId, item, text, data, sha: hash(text) };
  }
  async profileIndex(): Promise<{ clientKind: ClientKind; manifestPath: string; items: any[]; current?: string; raw: string }> {
    return await readNormalizedManifest(this.paths.root);
  }
  async withLock<T>(work: () => Promise<T>): Promise<T> {
    await this.lock();
    try { return await work(); } finally { await this.unlock(); }
  }
  async lock() {
    await this.ensureDir();
    const f = path.join(this.paths.backups, "mcp.lock");
    let handle;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        handle = await open(f, "wx", 0o600);
        break;
      } catch (e: any) {
        if (e.code === "EEXIST" && attempt === 0 && await this.reclaimStaleLock(f)) continue;
        throw new Error(e.code === "EEXIST" ? "Another configuration operation is active. If the owner is dead, inspect mcp.lock before removing it." : message(e));
      }
    }
    if (!handle) throw new Error("Another configuration operation is active. If the owner is dead, inspect mcp.lock before removing it.");
    try { await handle.writeFile(JSON.stringify({ pid: process.pid, at: Date.now(), host: "local-operation" })); } finally { await handle.close(); }
  }
  private async reclaimStaleLock(file: string): Promise<boolean> {
    try {
      const info = JSON.parse(await readFile(file, "utf8"));
      const ownerPid = info?.pid;
      if (!Number.isInteger(ownerPid) || ownerPid <= 0 || ownerPid === process.pid) return false;
      try {
        process.kill(ownerPid, 0);
        return false;
      } catch (err: any) {
        if (err?.code !== "ESRCH") return false;
      }
      await unlink(file);
      return true;
    } catch {
      return false;
    }
  }
  async unlock() { await unlink(path.join(this.paths.backups, "mcp.lock")).catch(() => {}); }
  async withState<T>(work: () => Promise<T>): Promise<T> {
    return this.exclusive(work);
  }
  async readJournal() {
    try { return JSON.parse(await readFile(this.journalFile, "utf8")); }
    catch (e: any) { if (e.code === "ENOENT") return { version: 1, pending: null, backups: [], applied: null }; throw e; }
  }
  async writeJournal(fn: (j: any) => void) {
    const j = await this.readJournal();
    fn(j);
    await this.atomic(this.journalFile, JSON.stringify(j, null, 2) + "\n");
  }
  async exclusive<T>(fn: () => Promise<T>): Promise<T> {
    await this.lock();
    try {
      const j = await this.readJournal();
      if (j.pending) throw new Error("An interrupted apply was found. Inspect and recover it before another mutation.");
      return await fn();
    } finally { await this.unlock(); }
  }

  async validateCandidate(text: string, allowSourceChanges = false, signal?: AbortSignal) {
    let data: Record<string, any>;
    try { data = parseConfig(text).data; } catch (e) { throw new Error(`YAML_SYNTAX: ${message(e)}`); }
    const findings: Finding[] = validateConfig(data);
    const core = await this.coreCheck(data, signal);
    if (core !== "not_configured") findings.push({ code: "CORE_VALIDATED", level: "info", message: "The configured local mihomo executable accepted this complete candidate." });
    else if (process.env.CLASH_VERGE_ALLOW_STATIC_VALIDATION !== "1") findings.push({ code: "CORE_NOT_CONFIGURED", level: "error", message: "Configure CLASH_VERGE_MIHOMO_BIN for a real core deep-test. --no-core is only for offline development, not admission." });
    if (data["proxy-providers"]) findings.push({ code: "CORE_PROVIDER_CHECK", level: "warning", message: "Provider membership is resolved by the core at runtime; an offline deep-test alone is insufficient." });
    return { valid: !findings.some((f) => f.level === "error"), findings, summary: { mode: data.mode ?? "rule", proxies: data.proxies?.length ?? 0, groups: data["proxy-groups"]?.length ?? 0, rules: data.rules?.length ?? 0, ipv6: data.ipv6, tun: Boolean(data.tun?.enable) } };
  }
  async coreCheck(data: any, signal?: AbortSignal, name = `candidate-${process.pid}-${randomBytes(7).toString("hex")}.yaml`): Promise<string> {
    const bin = process.env.CLASH_VERGE_MIHOMO_BIN;
    if (!bin) return "not_configured";
    if (!path.isAbsolute(bin)) throw new Error("CLASH_VERGE_MIHOMO_BIN must be an absolute executable path.");
    // Deep-test needs real geo lookups. Stage any local geodata from app root into agent-mcp-core so offline mihomo -t never stalls trying to download MMDB/geosite.dat!
    const dir = path.join(this.paths.root, "agent-mcp-core");
    await mkdir(dir, { recursive: true, mode: 0o700 });
    for (const geoFile of ["Country.mmdb", "geoip.metadb", "ASN.mmdb", "geosite.dat", "geoip.dat"]) {
      const srcGeo = path.join(this.paths.root, geoFile);
      const dstGeo = path.join(dir, geoFile);
      const srcSt = await stat(srcGeo).catch(() => null);
      if (srcSt?.isFile()) {
        const dstSt = await stat(dstGeo).catch(() => null);
        if (!dstSt || dstSt.size !== srcSt.size || Math.abs(dstSt.mtimeMs - srcSt.mtimeMs) > 1000) {
          await copyFile(srcGeo, dstGeo).catch(() => {});
        }
      }
    }
    const file = path.join(dir, name);
    try {
      const serialized = serializeConfig(data);
      await this.atomic(file, serialized);
      const env: NodeJS.ProcessEnv = { ...process.env, NO_PROXY: "*", no_proxy: "*", HTTP_PROXY: "", HTTPS_PROXY: "", ALL_PROXY: "", http_proxy: "", https_proxy: "", all_proxy: "" };
      delete env.CLASH_VERGE_MIHOMO_BIN;
      const out = await runProcess(bin, ["-t", "-d", dir, "-f", file], Number(process.env.CLASH_VERGE_CORE_TIMEOUT_MS || 15000), env, signal).catch((e) => {
        if (e.name === "AbortError") throw new Error("TIMEOUT: core validation exceeded its deadline.");
        throw new Error(`CORE_UNAVAILABLE: executable could not validate the candidate (${message(e).slice(0, 240)}).`);
      });
      if (!out.ok) throw new Error(`CORE_REJECTED: ${redactText(out.stderr || out.stdout, 1800)}`);
      return "passed";
    } finally { await unlink(file).catch(() => {}); await unlink(`${file}.bak`).catch(() => {}); }
  }
  async gcPreviews(ttlMs = Number(process.env.CLASH_VERGE_PREVIEW_TTL_MS || 7 * 24 * 60 * 60 * 1000)): Promise<number> {
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) return 0;
    const j = await this.readJournal();
    const backups: any[] = Array.isArray(j.backups) ? j.backups : [];
    const cutoff = Date.now() - ttlMs;
    const expired = backups.filter((b) => b && b.previewOnly === true && b.id !== j.active && typeof b.at === "number" && b.at < cutoff);
    if (!expired.length) return 0;
    const expiredIds = new Set<string>(expired.map((b) => String(b.id)));
    for (const b of expired) {
      await unlink(path.join(this.paths.backups, `${b.id}.yaml`)).catch(() => {});
      await unlink(path.join(this.paths.backups, `${b.id}.json`)).catch(() => {});
      if (Array.isArray(b.bundle)) {
        for (const it of b.bundle) {
          await unlink(path.join(this.paths.backups, `${b.id}.${it.index}.yaml`)).catch(() => {});
        }
      }
    }
    await this.writeJournal((state) => {
      state.backups = (state.backups ?? []).filter((b: any) => !expiredIds.has(String(b?.id)));
    });
    return expired.length;
  }
  async candidateSnapshot(text: string, label: string, pid: string, meta: Record<string, unknown> = {}) {
    await this.ensureDir();
    await this.gcPreviews().catch(() => 0);
    const id = `b-${stamp(new Date())}-${randomBytes(3).toString("hex")}`;
    if (meta.kind === "selection-snapshot") await this.atomic(path.join(this.paths.backups, `${id}.json`), text);
    const result = meta.kind === "selection-snapshot" ? { valid: true, findings: [], summary: { kind: "selection-snapshot" } } : await this.validateCandidate(text);
    if (meta.kind !== "selection-snapshot") await this.atomic(path.join(this.paths.backups, `${id}.yaml`), text);
    await this.writeJournal((j) => { j.backups = [({ id, label, pid, sha: hash(text), at: Date.now(), validated: result.valid, ...meta, originalBackup: meta.originalBackup || null, active: false }), ...(j.backups ?? [])].slice(0, 40); });
    return { id, sha: hash(text), validation: result };
  }
  async bundleSnapshot(items: Array<{ targetId: string; companion?: string; baseSha: string; text: string }>, effectiveYaml: string, label: string, pid: string, extraFindings: Finding[] = [], signal?: AbortSignal) {
    await this.ensureDir();
    await this.gcPreviews().catch(() => 0);
    const id = `b-${stamp(new Date())}-${randomBytes(3).toString("hex")}`;
    const result = await this.validateCandidate(effectiveYaml, true, signal);
    const findings = [...result.findings, ...extraFindings];
    const valid = !findings.some((f) => f.level === "error");
    const validation = { ...result, valid, findings };
    const bundleItems: Array<{ index: number; targetId: string; companion: string | null; baseSha: string; sha: string }> = [];
    for (let idx = 0; idx < items.length; idx++) {
      const it = items[idx];
      await this.atomic(path.join(this.paths.backups, `${id}.${idx}.yaml`), it.text);
      bundleItems.push({ index: idx, targetId: it.targetId, companion: it.companion ?? null, baseSha: it.baseSha, sha: hash(it.text) });
    }
    const combinedSha = hash(bundleItems.map((x) => `${x.targetId}:${x.sha}`).join("|"));
    await this.writeJournal((j) => {
      j.backups = [({
        id, label, pid, sha: combinedSha, at: Date.now(), validated: valid,
        kind: "bundle", bundle: bundleItems, originalBackup: pid, active: false,
      }), ...(j.backups ?? [])].slice(0, 40);
    });
    return { id, sha: combinedSha, bundle: bundleItems, validation };
  }
  async writeBundleApplied(items: Array<{ index: number; targetId: string; baseSha: string; text: string }>, backupId: string, record: Record<string, any> = {}) {
    const manifest = await readNormalizedManifest(this.paths.root);
    const manifestPath = manifest.manifestPath;
    const manifestBefore = manifest.raw;
    const resolved: Array<{ index: number; targetId: string; item: NormalizedProfileItem; file: string; wasVirtual: boolean; old: Buffer; oldHash: string; text: string; newHash: string }> = [];
    const seenTargets = new Set<string>();
    for (const it of items) {
      if (seenTargets.has(it.targetId)) throw new Error(`Duplicate target ${it.targetId} in bundle.`);
      seenTargets.add(it.targetId);
      const item = manifest.items.find((i) => i.uid === it.targetId);
      if (!item) throw new Error(`Unknown bundle target '${it.targetId}'.`);
      const file = resolveItemAbsolutePath(this.paths.root, item);
      const fileExists = await exists(file);
      const wasVirtual = Boolean(item.virtual && !fileExists);
      const old = wasVirtual ? Buffer.alloc(0) : await readFile(file);
      const oldHash = hash(old);
      if (oldHash !== it.baseSha) throw new Error("PREVIEW_CHANGED: one or more bundle targets changed since preview. Generate a new preview.");
      await this.atomic(path.join(this.paths.backups, `${backupId}.${it.index}.original`), old);
      const diskText = item.dialect === "mihomo-party-override" && (item.type === "rules" || item.type === "groups" || item.type === "proxies")
        ? serializeSeqToMihomoPartyOverride(it.text, item.type)
        : it.text;
      resolved.push({ index: it.index, targetId: it.targetId, item, file, wasVirtual, old, oldHash, text: diskText, newHash: hash(diskText) });
    }
    const previous = await this.readJournal();
    const tx = { kind: "bundle", targets: resolved.map((r) => ({ index: r.index, targetId: r.targetId, file: r.file, expectedSha: r.oldHash, wasVirtual: r.wasVirtual })), manifest: manifestPath, manifestSha: hash(manifestBefore), backupId, at: Date.now(), ...record };
    await this.writeJournal((j) => { j.active = backupId; j.pending = tx; });
    const written: typeof resolved = [];
    try {
      if (hash(await readFile(manifestPath, "utf8")) !== hash(manifestBefore)) throw new Error("CONFLICT: manifest changed while bundle was being applied.");
      for (const r of resolved) {
        const curDiskHash = r.wasVirtual && !(await exists(r.file)) ? hash("") : hash(await readFile(r.file));
        if (curDiskHash !== r.oldHash) throw new Error(`CONFLICT: ${r.targetId} changed while bundle was being prepared.`);
      }
      for (const r of resolved) {
        await mkdir(path.dirname(r.file), { recursive: true, mode: 0o700 });
        await this.atomic(r.file, r.text);
        written.push(r);
        if (hash(await readFile(r.file)) !== r.newHash) throw new Error(`WRITE_VERIFY_FAILED: ${r.targetId}`);
      }
      let mpMeta: { prevProfileYaml?: string; prevOverrideYaml?: string } = {};
      if (manifest.clientKind === "mihomo-party") {
        mpMeta = await registerMihomoPartyOverrides(this.paths.root, record.pid ?? manifest.current, resolved.map((r) => r.item), (f, c) => this.atomic(f, c));
        if (mpMeta.prevProfileYaml !== undefined) await this.atomic(path.join(this.paths.backups, `${backupId}.mp-profile.original`), mpMeta.prevProfileYaml);
        if (mpMeta.prevOverrideYaml !== undefined) await this.atomic(path.join(this.paths.backups, `${backupId}.mp-override.original`), mpMeta.prevOverrideYaml);
      }
      const combinedSha = hash(resolved.map((x) => `${x.targetId}:${x.newHash}`).join("|"));
      await this.writeJournal((j) => {
        j.pending = null;
        j.applied = { backupId, pid: record.pid ?? resolved[0]?.targetId, clientKind: manifest.clientKind, sha: combinedSha, bundle: resolved.map((x) => ({ index: x.index, targetId: x.targetId, sha: x.newHash, wasVirtual: x.wasVirtual })), at: Date.now() };
      });
      return { backupId, sha: combinedSha, targets: resolved.map((x) => ({ index: x.index, targetId: x.targetId, sha: x.newHash })) };
    } catch (e) {
      try {
        for (const r of [...written].reverse()) {
          if (r.wasVirtual) {
            await removeIfVirtualCreated(r.file, true);
          } else {
            const now = await readFile(r.file);
            if (hash(now) === r.newHash) await this.atomic(r.file, r.old);
            else if (hash(now) !== r.oldHash) throw new Error(`Recovery conflict on ${r.targetId}: file changed again.`);
          }
        }
        await this.writeJournal((j) => { j.pending = null; j.applied = previous.applied; j.active = previous.active ?? null; });
      } catch (rollback) { throw new Error(`${message(e)}; rollback failed: ${message(rollback)}. Retain app-data copy; see pending journal.`); }
      throw new Error(`SAFE_EXIT: ${message(e)}; previous files restored. Runtime was not reloaded.`);
    }
  }
  async writeApplied(pid: string, text: string, backupId: string, record: Record<string, any> = {}) {
    const manifest = await readNormalizedManifest(this.paths.root);
    const manifestPath = manifest.manifestPath;
    const manifestBefore = manifest.raw;
    const item = manifest.items.find((i) => i.uid === pid);
    if (!item) throw new Error("Profile filename is unsafe.");
    const targetFile = resolveItemAbsolutePath(this.paths.root, item);
    const fileExists = await exists(targetFile);
    const wasVirtual = Boolean(item.virtual && !fileExists);
    const old = wasVirtual ? Buffer.alloc(0) : await readFile(targetFile);
    const oldHash = hash(old);
    await this.atomic(path.join(this.paths.backups, `${backupId}.original`), old);
    const diskText = item.dialect === "mihomo-party-override" && (item.type === "rules" || item.type === "groups" || item.type === "proxies")
      ? serializeSeqToMihomoPartyOverride(text, item.type)
      : text;
    const newHash = hash(diskText);
    const previous = await this.readJournal();
    const tx = { pid, file: targetFile, manifest: manifestPath, expectedSha: oldHash, manifestSha: hash(manifestBefore), wasVirtual, backupId, at: Date.now(), ...record };
    await this.writeJournal((j) => { j.active = backupId; j.pending = tx; });
    try {
      const curDiskHash = wasVirtual && !(await exists(targetFile)) ? hash("") : hash(await readFile(targetFile));
      if (curDiskHash !== oldHash || hash(await readFile(manifestPath, "utf8")) !== hash(manifestBefore)) throw new Error("CONFLICT: source changed while preview was being prepared. Generate a new preview.");
      await mkdir(path.dirname(targetFile), { recursive: true, mode: 0o700 });
      await this.atomic(targetFile, diskText);
      const writtenSha = hash(await readFile(targetFile));
      if (writtenSha !== newHash) throw new Error("WRITE_VERIFY_FAILED");
      if (manifest.clientKind === "mihomo-party" && item.dir === "override") {
        const mpMeta = await registerMihomoPartyOverrides(this.paths.root, manifest.current, [item], (f, c) => this.atomic(f, c));
        if (mpMeta.prevProfileYaml !== undefined) await this.atomic(path.join(this.paths.backups, `${backupId}.mp-profile.original`), mpMeta.prevProfileYaml);
        if (mpMeta.prevOverrideYaml !== undefined) await this.atomic(path.join(this.paths.backups, `${backupId}.mp-override.original`), mpMeta.prevOverrideYaml);
      }
      await this.writeJournal((j) => { j.pending = null; j.applied = { backupId, pid, clientKind: manifest.clientKind, sha: writtenSha, wasVirtual, at: Date.now() }; });
      return { backupId, pid, sha: writtenSha };
    } catch (e) {
      try {
        if (wasVirtual) {
          await removeIfVirtualCreated(targetFile, true);
          await this.writeJournal((j) => { j.pending = null; j.applied = previous.applied; });
        } else {
          const now = await readFile(targetFile);
          if (hash(now) === oldHash) { await this.writeJournal((j) => { j.pending = null; }); }
          else if (hash(now) === newHash) { await this.atomic(targetFile, old); await this.writeJournal((j) => { j.pending = null; j.applied = previous.applied; }); }
          else throw new Error("Recovery conflict: profile changed again.");
        }
      } catch (rollback) { throw new Error(`${message(e)}; rollback failed: ${message(rollback)}. Retain app-data copy; see pending journal.`); }
      throw new Error(`SAFE_EXIT: ${message(e)}; previous file restored. Runtime was not reloaded.`);
    }
  }
  async rollbackConfig(id: string, txn: string, apply: (text: string, targetId: string) => Promise<void>) {
    if (!/^b-[a-zA-Z0-9-]+$/.test(id) || !/^[a-zA-Z0-9_-]{8,}$/.test(txn)) throw new Error("Invalid rollback ticket.");
    await this.exclusive(async () => {
      const j = await this.readJournal();
      const entry = j.backups.find((b: any) => b.id === id);
      const issuedHere = j.applied?.backupId === id && j.applied?.sha === entry?.appliedSha;
      if (!entry || !entry.validated || !entry.originalBackup || entry.txn !== txn || !issuedHere || j.active !== id) throw new Error("Rollback requires an applied, issued transaction ID for this backup.");
      const restoreMpManifestsIfSaved = async () => {
        const mpProfOrig = path.join(this.paths.backups, `${id}.mp-profile.original`);
        const mpOvOrig = path.join(this.paths.backups, `${id}.mp-override.original`);
        if (await exists(mpProfOrig)) {
          await this.atomic(path.join(this.paths.root, "profile.yaml"), await readFile(mpProfOrig, "utf8"));
        }
        if (await exists(mpOvOrig)) {
          const rawOv = await readFile(mpOvOrig, "utf8");
          if (rawOv) await this.atomic(path.join(this.paths.root, "override.yaml"), rawOv);
          else await unlink(path.join(this.paths.root, "override.yaml")).catch(() => {});
        }
      };
      if (entry.kind === "bundle" && Array.isArray(entry.bundle)) {
        const appliedBundleItems: any[] = j.applied?.bundle ?? [];
        const appliedMap = new Map<string, { sha: string; wasVirtual: boolean }>(
          appliedBundleItems.map((x: any) => [String(x.targetId), { sha: String(x.sha), wasVirtual: Boolean(x.wasVirtual) }]),
        );
        const items: Array<{ index: number; targetId: string; activeFile: string; wasVirtual: boolean; current: Buffer; original: Buffer }> = [];
        for (const it of entry.bundle) {
          const activeFile = await this.profileFilePath(it.targetId);
          const current = await readFile(activeFile);
          const expectedInfo = appliedMap.get(it.targetId);
          if (!expectedInfo || hash(current) !== expectedInfo.sha) throw new Error("Rollback_CONFLICT: profile changed since apply; restore the full app backup instead.");
          const original = await readFile(path.join(this.paths.backups, `${id}.${it.index}.original`));
          if (hash(original) !== it.baseSha) throw new Error("Original artifact digest mismatch.");
          if (!expectedInfo.wasVirtual && original.length > 0) {
            const check = await this.validateCandidate(original.toString("utf8"));
            if (!check.valid) throw new Error("Original backup no longer passes validation.");
          }
          items.push({ index: it.index, targetId: it.targetId, activeFile, wasVirtual: expectedInfo.wasVirtual, current, original });
        }
        const restored: typeof items = [];
        try {
          for (const it of [...items].reverse()) {
            if (it.wasVirtual) {
              await unlink(it.activeFile).catch(() => {});
              restored.push(it);
            } else {
              await this.atomic(it.activeFile, it.original);
              restored.push(it);
              if (hash(await readFile(it.activeFile)) !== hash(it.original)) throw new Error(`Rollback write verification failed on ${it.targetId}`);
            }
          }
          await restoreMpManifestsIfSaved();
          for (const it of [...items].reverse()) {
            if (!it.wasVirtual) await apply(it.original.toString("utf8"), it.targetId);
          }
        } catch (e) {
          for (const it of restored) await this.atomic(it.activeFile, it.current).catch(() => {});
          throw new Error(`Rollback failed; previous configuration restored where possible: ${message(e)}`);
        }
        await this.writeJournal((j) => { const b = j.backups.find((x: any) => x.id === id); b.applied = false; b.rollbackTxn = txn; b.rolledBackAt = Date.now(); j.active = null; });
        return;
      }
      const targetId = entry.targetId || entry.pid;
      const activeFile = await this.profileFilePath(targetId);
      const current = await readFile(activeFile);
      const currentHash = hash(current);
      if (!entry.appliedSha || currentHash !== entry.appliedSha) throw new Error("Rollback_CONFLICT: profile changed since apply; restore the full app backup instead.");
      const original = await readFile(path.join(this.paths.backups, `${id}.original`));
      if (hash(original) !== entry.originalSha) throw new Error("Original artifact digest mismatch.");
      const wasVirtual = Boolean(j.applied?.wasVirtual && original.length === 0);
      if (wasVirtual) {
        await unlink(activeFile).catch(() => {});
        await restoreMpManifestsIfSaved();
      } else {
        const candidate = await this.validateCandidate(original.toString("utf8"));
        if (!candidate.valid) throw new Error("Original backup no longer passes validation.");
        await this.atomic(activeFile, original);
        if (hash(await readFile(activeFile)) !== hash(original)) {
          await this.atomic(activeFile, current); throw new Error("Rollback write verification failed; safety copy restored.");
        }
        await restoreMpManifestsIfSaved();
        try { await apply(original.toString("utf8"), targetId); }
        catch (e) {
          await this.atomic(activeFile, current);
          try { await apply(current.toString("utf8"), targetId); } catch (inner) { throw new Error(`Rollback apply failed; files restored, runtime reapply failed: ${message(inner)}`); }
          throw new Error(`Rollback core rejected; previous runtime configuration restored: ${message(e)}`);
        }
      }
      await this.writeJournal((j) => { const b = j.backups.find((x: any) => x.id === id); b.applied = false; b.rollbackTxn = txn; b.rolledBackAt = Date.now(); j.active = null; });
    });
  }
  async profileFilePath(pid: string): Promise<string> {
    const manifest = await readNormalizedManifest(this.paths.root);
    const item = manifest.items.find((i) => i.uid === pid);
    if (!item) throw new Error(`Unknown profile '${pid}'.`);
    return resolveItemAbsolutePath(this.paths.root, item);
  }
  async profileFilename(pid: string): Promise<string> {
    const manifest = await readNormalizedManifest(this.paths.root);
    return manifest.items.find((i) => i.uid === pid)?.file ?? "";
  }
}

function parseYaml(raw: string) { return parseConfig(raw); }
export interface ProcessResult { ok: boolean; stdout: string; stderr: string; code: number | null; }
export function runProcess(command: string, args: string[], timeout: number, env: NodeJS.ProcessEnv, signal?: AbortSignal): Promise<ProcessResult> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("Aborted", "AbortError"));
    execFile(command, args, { timeout, env, maxBuffer: 1024 * 1024, windowsHide: true, shell: false }, (error, stdout, stderr) => {
      if ((error as any)?.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER" || (error as any)?.killed) return reject(new Error("Core test terminated: timeout or output limit."));
      if ((error as any)?.code === "ENOENT" || (error as any)?.code === "EACCES") return reject(error);
      resolve({ ok: !error, code: error?.code as number ?? 0, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
    }).on("error", reject);
    if (signal) signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
  });
}

export async function pathIsSafeForTest(): Promise<boolean> { return isPlainFileOrMissing(tmpdir()); }
