import { isIP } from "node:net";
import path from "node:path";
import { clip, hash, runProcess, type Vault } from "./safety.js";
import { serializeConfig, validateConfig } from "./schema.js";
import { ControllerError, MihomoClient } from "./client.js";
import { redact, redactText } from "./redact.js";
import { readFile, realpath } from "node:fs/promises";
import { parseConfig, object } from "./schema.js";

export type ToolName = "get_status" | "list_profiles" | "read_config" | "validate_config" | "preview_change" | "apply_change" | "rollback_change" | "set_proxy" | "set_mode" | "set_network_switch" | "inspect_connections" | "inspect_rules" | "update_subscription" | "adapter_status";
export const toolNames: ToolName[] = ["get_status", "list_profiles", "read_config", "validate_config", "preview_change", "apply_change", "rollback_change", "set_proxy", "set_mode", "set_network_switch", "inspect_connections", "inspect_rules", "update_subscription", "adapter_status"];

const enc = (s: string) => encodeURIComponent(s);
const pid = (v?: string) => { if (v !== undefined && !/^[A-Za-z0-9_-]{1,96}$/.test(v)) throw new Error("Invalid profile ID."); return v; };
const confirmation = (v: string | undefined) => { if (!v) throw new Error("CONFIRMATION_REQUIRED: inspect the preview and send its confirmation token in a separate call."); return v; };
const clamp = (n: number | undefined, fallback = 100, max = 200) => Math.max(1, Math.min(max, Math.trunc(n ?? fallback)));
function endpoint(v: { controller?: string; unix_socket?: string }) {
  return v.controller || (v.unix_socket ? `unix:${v.unix_socket}` : process.env.CLASH_VERGE_CONTROLLER || process.env.CLASH_VERGE_UNIX_SOCKET && `unix:${process.env.CLASH_VERGE_UNIX_SOCKET}` || "127.0.0.1:9097");
}
function client(v: { controller?: string; unix_socket?: string }, signal?: AbortSignal): MihomoClient {
  return new MihomoClient({ endpoint: endpoint(v), secret: process.env.CLASH_VERGE_SECRET, timeout: 5000, signal });
}
function names<T extends { name?: string }>(items: T[]) {
  const output = new Set<string>(); for (const item of items) if (typeof item.name === "string" && !output.has(item.name)) output.add(item.name); return [...output];
}
function safeHeaders(value: Record<string, any>, keys: string[]) { return Object.fromEntries(keys.filter((k) => typeof value[k] === "string" && !/[\r\n]/.test(value[k])).map((k) => [k, value[k]])); }
async function profile(v: { profile?: string }, out: any) {
  const index = await out.profileIndex(); const id = pid(v.profile);
  const current = id || index.current;
  if (!current || !index.items.some((i: any) => i.uid === current)) throw new Error("Unknown profile; call list_profiles.");
  return { id: current, item: index.items.find((i: any) => i.uid === current) };
}
function source(v: any) { return { type: "file" as const, profile: v.id, digest: v.sha }; }
async function runtime(v: Vault, target: { controller?: string; unix_socket?: string }, signal?: AbortSignal) {
  const c = client(target, signal);
  const [version, configs] = await Promise.all([c.get("/version"), c.get("/configs")]);
  if (!version || typeof version.version !== "string" || !configs || !Number.isInteger(configs["mixed-port"])) throw new Error("Unexpected local mihomo response; refusing to mutate.");
  return { version: { version: version.version, meta: version.meta }, configs };
}
const R = (result: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(redact(result)) }] });
const timeoutSignal = (signal?: AbortSignal) => (signal ? AbortSignal.any([signal, AbortSignal.timeout(Number(process.env.CLASH_VERGE_TOOL_TIMEOUT_MS || 55000))]) : AbortSignal.timeout(Number(process.env.CLASH_VERGE_TOOL_TIMEOUT_MS || 55000)));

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
    if (own.aborted && !(e instanceof ControllerError)) return { content: [{ type: "text" as const, text: "TIMEOUT: tool deadline reached; inspect state before retrying." }], isError: true };
    return { content: [{ type: "text" as const, text: redactText(e instanceof Error ? e.message : e, 2000) }], isError: true };
  }
}

async function dispatch(name: ToolName, v: Record<string, any>, out: Vault, signal: AbortSignal): Promise<any> {
  const index = () => out.profileIndex();
  if (name === "list_profiles") {
    const i = await index();
    return { current: i.current, profiles: i.items.map((p: any) => ({ uid: p.uid, name: p.name, type: p.type, current: p.uid === i.current, selected: Array.isArray(p.selected) ? p.selected.length : 0, autoUpdate: p.option?.allow_auto_update ?? null })) };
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
    const c = client(v, signal);
    const rules = await c.get("/rules"), proxies = await c.get("/proxies"), groups = await c.get("/group");
    return { source: "runtime", profile: selected, config: { mode: (await c.get("/configs")).mode, rules: rules.rules ?? [], groups: Array.isArray(groups.proxies) ? groups.proxies : [] }, names: Object.values(proxies.proxies ?? {}).map((p: any) => p.name), hint: "Rendered runtime view. Redacts endpoint/password/header detail." };
  }
  if (name === "get_status") {
    let rt: any; try { rt = await runtime(out, v, signal); } catch (e) { return { controllerAvailable: false, error: redactText(e instanceof Error ? e.message : e), configurationEditable: true }; }
    const verge = parseConfig(await readFile(out.paths.verge, "utf8").catch(() => "{}")).data;
    const rules = await client({ controller: v.controller, unix_socket: v.unix_socket }, signal).get("/rules");
    return { controllerAvailable: true, version: rt.version, mode: rt.configs.mode, ipv6: rt.configs.ipv6, tunActive: rt.configs.tun?.enable ?? false, systemProxy: typeof verge.enable_system_proxy === "boolean" ? verge.enable_system_proxy : null, mixedPort: rt.configs["mixed-port"], ruleCount: rules.rules?.length, switches: safeHeaders(verge, ["enable_system_proxy", "enable_tun_mode", "enable_auto_launch", "enable_proxy_guard"]) };
  }
  if (name === "validate_config") {
    if (v.profile) { const p = await profile(v, out); return await out.validateCandidate((await out.readProject(p.id)).text, true, signal); }
    if (v.file) throw new Error("Use raw_yaml or a profile ID, not a path.");
    if (typeof v.raw_yaml !== "string") throw new Error("Provide raw_yaml or profile.");
    return await out.validateCandidate(v.raw_yaml, false, signal);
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
      let initial = await out.readJournal();
      if (isApply) {
        if (!v.preview_id || !v.confirm_preview) throw new Error("APPLY_REQUIRES_CONFIRMATION: pass exact preview_id and confirm_preview; each is single-use.");
        const j = await out.readJournal(); const preview = j.backups.find((b: any) => b.id === v.preview_id);
        const baseCheck = await out.validateCandidate(base.text, true);
        const originalValid = baseCheck.valid || baseCheck.findings.filter((f) => f.level === "error").every((f) => ["CORE_NOT_CONFIGURED", "CORE_UNAVAILABLE", "CORE_REJECTED"].includes(f.code));
        const ticket = `${preview?.id}:${String(v.confirm_preview).slice(0, 80)}`;
        if (!preview?.previewOnly || !preview.validated || j.previewUsed?.includes(ticket)) throw new Error("PREVIEW_INVALID: confirmation expired, unissued, or already used. Preview again.");
        await out.writeJournal((j) => { j.previewUsed = [...(Array.isArray(j.previewUsed) ? j.previewUsed : []), ticket]; });
        const targetId = preview.targetId || String(preview.pid);
        if (!/^[A-Za-z0-9_-]+$/.test(targetId)) throw new Error("Unsafe preview target.");
        const targetBase = targetId === p.id ? base : await out.relatedProfile(targetId);
        if (preview.baseSha !== targetBase.sha) throw new Error("PREVIEW_CHANGED: base profile no longer matches preview. Generate a new preview, do not force apply.");
        const candidateText = await readFile(path.join(out.paths.backups, `${preview.id}.yaml`), "utf8");
        let check = await out.validateCandidate(candidateText, preview.wholeProfile === true, signal);
        if (preview.wholeProfile === false) {
          const hostId = preview.effectiveBaseId && preview.effectiveBaseId !== targetId ? preview.effectiveBaseId : (indexData.current && indexData.current !== targetId ? indexData.current : undefined);
          const effective = await synthesizeEffectiveConfig(out, indexData, hostId, targetId, preview.companionKind, parseConfig(candidateText).data);
          if (effective) check = await out.validateCandidate(effective, true, signal);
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
          const file = path.join(out.paths.profiles, absolute);
          changed = await readFile(file);
          if (adapter !== "none") {
            const cmd = process.env.CLASH_VERGE_ADAPTER_BIN;
            if (!cmd || !path.isAbsolute(cmd)) throw new Error("CLASH_VERGE_ADAPTER_BIN must be an absolute path.");
            const r = await runProcess(cmd, [targetId, hash(changed)], 15000, { ...process.env, NO_PROXY: "*" }, signal);
            if (!r.ok || !r.stdout.includes(hash(changed))) throw new Error("Application adapter did not confirm profile application. The file is written; runtime may be stale. Check the app and use restore ticket.");
            appResult = { applied: true, adapter: adapter, digest: hash(changed), pid: targetId, confirmation: r.stdout.slice(0, 1000) };
          }
          await out.writeJournal((j) => { j.backups.find((b: any) => b.id === preview.id).state = adapter === "none" ? "awaiting-app-apply" : "applied"; });
          return { ok: true, applied: adapter !== "none", preview_id: preview.id, rollback_ticket: preview.txn, source: source({ id: targetId, sha: hash(changed) }), application: appResult, ...(adapter === "none" ? { note: "Preview is confirmed and saved to the profile. Restart/reload through the Clash Verge Rev UI or a separately configured reliable adapter before validating live behavior; no adapter was configured." } : {}) };
        } catch (e) {
          // A failed app reload is recoverable using the exact applied original, not a global app reset.
          try {
            if (changed) {
              const original = await readFile(path.join(out.paths.backups, `${preview.id}.original`));
              const file = path.join(out.paths.profiles, await out.profileFilename(targetId));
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
      let text = base.text;
      let diffBaseText = base.text;
      let targetId = p.id;
      let wholeProfile = true;
      let baseSha = base.sha;
      let guard: string[] = [];
      let companionKind: "rules" | "proxies" | "groups" | "merge" | undefined;
      if (v.companion && !v.raw_yaml) {
        const kind = v.companion;
        if (!["rules", "proxies", "groups"].includes(kind)) throw new Error("Only prepend/append/delete companions are edited by this rooted path. Pass raw_yaml with companion:'merge' for explicit merge overlay review.");
        const cid = p.item.option?.[kind]; if (typeof cid !== "string") throw new Error("This profile has no linked companion of that kind.");
        const companion = await out.relatedProfile(cid);
        targetId = cid; wholeProfile = false; baseSha = companion.sha; diffBaseText = companion.text; companionKind = kind;
        guard = companion.data.delete ?? []; text = applyPatch(companion.text, v.patch ?? { set: {} });
      }
      else if (v.companion === "merge" && v.raw_yaml !== undefined) {
        const cid = p.item.option?.merge; if (typeof cid !== "string") throw new Error("This profile has no linked companion of that kind.");
        const companion = await out.relatedProfile(cid);
        targetId = cid; wholeProfile = false; baseSha = companion.sha; diffBaseText = companion.text; companionKind = "merge";
      }
      else if (!v.companion && ["rules", "proxies", "groups", "merge"].includes(p.item.type)) {
        wholeProfile = false; companionKind = p.item.type;
        if (companionKind !== "merge") guard = base.data.delete ?? [];
      }
      else if (v.profile_based_on) {
        if (!/^b-[A-Za-z0-9-]+$/.test(v.profile_based_on)) throw new Error("Invalid backup identifier.");
        text = await readFile(path.join(out.paths.backups, `${v.profile_based_on}.yaml`), "utf8");
      }
      if (v.profile_based_on && v.raw_yaml !== undefined && v.patch) throw new Error("Use only one of profile_based_on, raw_yaml or patch.");
      if (v.companion && (v.action || v.profile_based_on || (v.raw_yaml !== undefined && v.companion !== "merge"))) throw new Error("Companion edits accept a rooted patch only (or raw_yaml for companion='merge'), not actions or another backup.");
      if (!wholeProfile && v.companion && v.companion !== "merge" && !v.patch) throw new Error("Pass a rooted companion patch.");
      if (v.patch && !v.companion) text = applyPatch(text, v.patch);
      else if (v.action) text = applyAction(text, v.action, v.domain, v.target, v.group, v.ips);
      if (v.action && v.patch) throw new Error("Choose action or patch, not both.");
      if (v.action && (v.profile_based_on || v.raw_yaml || !wholeProfile)) throw new Error("Actions must modify the selected profile directly; use a reviewed raw edit or rooted patch.");
      if (v.raw_yaml !== undefined) {
        const parsedRaw = parseConfig(v.raw_yaml).data;
        if (companionKind === "merge") {
          for (const k of Object.keys(parsedRaw)) {
            if (["external-controller", "external-controller-tls", "external-controller-unix", "external-controller-pipe", "secret"].includes(k.toLowerCase())) {
              throw new Error(`TOP-LEVEL_PROTECTED: ${k} cannot be modified through a merge companion.`);
            }
          }
        }
        for (const f of validateConfig(parsedRaw)) if (f.code === "MODE_NOT_SAFE") throw new Error("MODE_MUTATION_REJECTED: not a permitted persistent mode.");
        text = v.raw_yaml;
      }
      if (v.raw_yaml !== undefined && v.profile_based_on) throw new Error("Use exactly one of raw_yaml or profile_based_on.");
      if (v.patch && (v.raw_yaml !== undefined || v.profile_based_on)) throw new Error("Choose patch, raw_yaml, or profile_based_on separately.");
      let inlineWrapper: string | undefined;
      if (!wholeProfile) {
        const inner = parseConfig(text).data;
        if (companionKind !== "merge") {
          if (Array.isArray(inner.delete) && inner.delete.length !== guard.length) throw new Error("Deleting existing rule/group entries expands beyond a rooted edit; use a complete reviewed profile instead.");
          if (inner.delete !== undefined && JSON.stringify(inner.delete) !== JSON.stringify(guard)) throw new Error("Existing delete selectors must not be altered; use explicit profile-level review.");
        }
        const hostId = p.id === targetId ? (indexData.current && indexData.current !== targetId ? indexData.current : undefined) : p.id;
        inlineWrapper = await synthesizeEffectiveConfig(out, indexData, hostId, targetId, companionKind, inner);
      }
      const b = await out.candidateSnapshot(text, isApply ? "initially empty backup" : (v.label || "reviewed configuration change"), p.id, { previewOnly: true, baseSha, originalBackup: isApply ? null : targetId, targetId, wholeProfile, companionKind, effectiveBaseId: p.id });
      const effectiveValidation = inlineWrapper ? await out.validateCandidate(inlineWrapper, true, signal) : b.validation;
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
    const target = await client({ controller: v.controller, unix_socket: v.unix_socket }, signal).get("/configs");
    if (!target || typeof target.mode !== "string") throw new Error("Cannot verify live controller before rollback.");
    await out.rollbackConfig(v.backup_id, v.txn, async (_text, targetId) => {
      if (process.env.CLASH_VERGE_ADAPTER_MODE === "app-confirm") {
        const bin = process.env.CLASH_VERGE_ADAPTER_BIN;
        if (!bin || !path.isAbsolute(bin)) throw new Error("Missing rollback adapter executable.");
        const file = path.join(out.paths.profiles, await out.profileFilename(targetId));
        const digest = hash(await readFile(file));
        const r = await runProcess(bin, ["rollback", v.backup_id, digest], 15000, { ...process.env, NO_PROXY: "*" }, signal);
        if (!r.ok || !r.stdout.includes(digest)) throw new Error("Adapter did not confirm rollback reload.");
      }
    });
    return { rolledBack: true, backup_id: v.backup_id, liveReload: process.env.CLASH_VERGE_ADAPTER_MODE === "app-confirm" };
  }
  if (name === "set_proxy") {
    confirmation(v.confirm);
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal);
    const [proxies, config] = await Promise.all([c.get("/proxies"), c.get("/configs")]);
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
  if (name === "set_mode") {
    confirmation(v.confirm);
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal); const before = await c.get("/configs");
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
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal);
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
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal); const limit = clamp(v.limit);
    if (v.close_id !== undefined) {
      confirmation(v.confirm);
      if (typeof v.close_id !== "string" || !/^[a-zA-Z0-9_-]{4,160}$/.test(v.close_id)) throw new Error("Invalid connection ID.");
      const snapshot = await c.get("/connections"); const target = (snapshot.connections ?? []).find((x: any) => x.id === v.close_id);
      if (!target) throw new Error("Connection is no longer active.");
      await c.delete(`/connections/${enc(v.close_id)}`);
      return { closedId: v.close_id, scope: "single_connection_only", liveApplied: true };
    }
    const snapshot = await c.get("/connections"); const host = v.host?.replace(/\.$/i, "").toLowerCase();
    if (v.host !== undefined && !ensureDomain(v.host)) throw new Error("Invalid host filter.");
    let rows = snapshot.connections ?? [];
    if (host) rows = rows.filter((x: any) => x.metadata?.host?.toLowerCase() === host || x.metadata?.sniffHost?.toLowerCase() === host || ((x.metadata?.destinationIP === v.resolvedIp || x.metadata?.destinationIP === v.ip) && Boolean(v.resolvedIp || v.ip)));
    if (v.rule) rows = rows.filter((x: any) => x.rule === v.rule);
    return { closeableCount: snapshot.connections?.length ?? 0, matched: rows.length, connections: clip(rows, limit).map((x: any) => ({ id: String(x.id), host: x.metadata?.host || x.metadata?.sniffHost || null, destination: x.metadata?.destinationIP || null, destinationPort: x.metadata?.destinationPort || null, process: x.metadata?.process || x.metadata?.processPath || null, network: x.metadata?.network || null, type: x.metadata?.type || null, rule: x.rule || null, rulePayload: x.rulePayload || null, chains: Array.isArray(x.chains) ? x.chains : [], startedAt: x.start || null })), truncated: rows.length > limit, note: "Active connections only. Existing connections may continue on a previous selector; no live connections closed." };
  }
  if (name === "inspect_rules") {
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal); const limit = clamp(v.limit);
    const result = await c.get("/rules"); const rules = result.rules ?? [];
    if (!Array.isArray(rules) || rules.some((r: any) => typeof r.type !== "string" || typeof r.proxy !== "string")) throw new Error("Unexpected rules response.");
    const query = typeof v.domain === "string" ? v.domain.toLowerCase().replace(/\.$/, "") : undefined; if (v.domain && !ensureDomain(v.domain)) throw new Error("Invalid domain.");
    const offset = Math.max(0, Math.trunc(v.offset || 0));
    const matched = query ? rules.filter((r: any) => jsonRuleMatches(r, query)) : rules;
    return { passive: true, matched: matched.length, total: rules.length, truncated: matched.slice(offset, offset + limit).length < matched.length && offset + limit < matched.length, rules: clip(matched.slice(offset, offset + limit).map((r: any) => ({ index: r.index, type: r.type, payload: r.payload, proxy: r.proxy, extra: r.extra ? { hitCount: r.extra.hitCount, disabled: r.extra.disabled, hitAt: r.extra.hitAt } : null })), limit), note: "Rule index/order comes from runtime where available. Match previews are conservative recommendations, not verdicts for a connection. No connection table enumeration or rule modifications." };
  }
  if (name === "update_subscription") {
    confirmation(v.confirm);
    const p = await profile(v, out); if (p.item.type !== "remote" || v.type !== "remote") throw new Error("Only a remote profile can be updated.");
    // Never echo a URL or read credentials into the result. Fetching a URL is outside this tool's protocol.
    const action = v.action === "healthcheck" ? "healthcheck" : "update";
    const c = client({ controller: v.controller, unix_socket: v.unix_socket }, signal); const before = await c.get("/providers/proxies");
    const provider = v.provider;
    if (typeof provider !== "string" || !provider || !before.providers?.[provider]) throw new Error("PROVIDER_NAME_REQUIRED: use the controller's provider name, not the subscription URL.");
    if (!p.item.option?.rules && !p.item.option?.proxies && !p.item.option?.groups) throw new Error("No linked remote profile provider is evident.");
    const beforeTarget = (await c.get("/proxies")).proxies ?? {};
    const providerMatches = p.item.name === provider || Object.values(beforeTarget).some((x: any) => x.name === provider);
    if (!providerMatches) throw new Error("Only a controller-visible provider matching this profile name can be refreshed; provider names are never inferred from credentials.");
    const previous: [string, string][] = Object.values(beforeTarget).filter((x: any) => x?.type === "Selector" && typeof x.name === "string" && typeof x.now === "string").map((x: any) => [x.name, x.now]);
    const snapshot = await out.candidateSnapshot(JSON.stringify(previous), "provider update selection snapshot", p.id, { kind: "selection-snapshot" });
    if (action === "healthcheck") await c.get(`/providers/proxies/${enc(provider)}/healthcheck`);
    else await c.put(`/providers/proxies/${enc(provider)}`, {});
    if (!(await out.profileFilename(p.id))) throw new Error("Not a saved profile provider update.");
    const after = (await c.get("/proxies")).proxies ?? {}; const restored: string[] = [];
    for (const [group, value] of previous) {
      const g = after[group];
      if (g?.type === "Selector" && g.all?.includes(value) && (value === group || beforeTarget[value]?.type !== "Selector")) {
        await c.put(`/proxies/${enc(group)}`, { name: value }); if ((await c.get(`/proxies/${enc(group)}`)).now === value) restored.push(group);
      }
    }
    const missing = previous.filter(([group, value]) => after[group]?.all?.includes(value) === false).map(([group]) => group);
    return { updated: action === "update", healthcheck: action === "healthcheck", liveApplied: true, provider, profile: p.id, selectionBackup: snapshot.id, restoredGroups: restored, missingSelections: missing, priorSelections: previous.length, note: "Provider update may change names, egress and credentials. Inspect missingSelections. Existing connections may retain old endpoints." };
  }
  if (name === "adapter_status") {
    const supported = process.env.CLASH_VERGE_ADAPTER_MODE || "none";
    return { mode: supported, configured: Boolean(process.env.CLASH_VERGE_ADAPTER_BIN), contract: "External application adapter is opt-in; mihomo API and configuration editing stay separate. No unverified Tauri IPC methods are called." };
  }
  throw new Error("Unknown tool.");
}

function ensureDomain(value: string) {
  if (!value || value.length > 253 || value.includes("*") || value.includes("/")) throw new Error("Invalid domain.");
  try { return new URL(`http://${value}`).hostname.toLowerCase() === value.toLowerCase() && !value.includes(":") ? value.toLowerCase() : null; } catch { return null; }
}
function jsonRuleMatches(r: any, q: string): boolean {
  const t = String(r.type).toUpperCase(), p = String(r.payload).toLowerCase().replace(/\.$/, "");
  if (t === "DOMAIN" || t === "DOMAIN-REGEX") return t === "DOMAIN" ? q === p : safeRegex(p, q);
  if (t === "DOMAIN-SUFFIX") return q === p || q.endsWith(`.${p}`);
  if (t === "DOMAIN-KEYWORD") return q.includes(p);
  if (t === "DOMAIN-WILDCARD") return new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$").test(q);
  return false;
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
function applyAction(text: string, action: string, domain: string, target: string, group: string, ips: string[]) {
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
  } else throw new Error("Unknown action; use domain_direct, domain_node, offload_process, or lan_guard.");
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
async function synthesizeEffectiveConfig(out: Vault, indexData: { items: any[]; current?: string }, hostId: string | undefined, targetId: string, overrideKind: string | undefined, overrideData: Record<string, any>): Promise<string | undefined> {
  const hostItem = (hostId ? indexData.items.find((i: any) => i.uid === hostId && ["local", "remote"].includes(i.type)) : undefined)
    || indexData.items.find((i: any) => ["local", "remote"].includes(i.type) && Object.values(i.option ?? {}).includes(targetId));
  if (!hostItem) return undefined;
  const host = await out.readProject(hostItem.uid);
  let wrapper: Record<string, any> = JSON.parse(JSON.stringify(host.data));
  const loadLayer = async (kind: "rules" | "proxies" | "groups" | "merge") => {
    const cid = hostItem.option?.[kind];
    if (cid === targetId) return overrideData;
    if (typeof cid !== "string") return kind === targetId && overrideKind === kind ? overrideData : undefined;
    try { return (await out.relatedProfile(cid)).data; } catch { return undefined; }
  };
  const rulesLayer = await loadLayer("rules");
  if (rulesLayer) wrapper = applySeqCompanion(wrapper, "rules", rulesLayer);
  const proxiesLayer = await loadLayer("proxies");
  if (proxiesLayer) wrapper = applySeqCompanion(wrapper, "proxies", proxiesLayer);
  const groupsLayer = await loadLayer("groups");
  if (groupsLayer) wrapper = applySeqCompanion(wrapper, "proxy-groups", groupsLayer);
  const globalMergeItem = indexData.items.find((i: any) => i.uid === "Merge" && i.type === "merge");
  if (globalMergeItem) {
    const gm = globalMergeItem.uid === targetId ? overrideData : await out.relatedProfile(globalMergeItem.uid).then((r) => r.data).catch(() => undefined);
    if (gm) wrapper = applyMergeOverlay(wrapper, gm);
  }
  const mergeLayer = await loadLayer("merge");
  if (mergeLayer) wrapper = applyMergeOverlay(wrapper, mergeLayer);
  return serializeConfig(wrapper);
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
async function probeOrigin(port: number, host: string, signal: AbortSignal) {
  const probe = path.join(process.cwd(), "adapters", "loopback-probe.mjs");
  const r = await runProcess(process.execPath, [probe, String(port), host], 9000, { ...process.env, NO_PROXY: "*", HTTP_PROXY: "", HTTPS_PROXY: "", ALL_PROXY: "" }, signal);
  if (!r.ok || !r.stdout.includes('"ok":true')) throw new Error("Router probe could not return a verified egress sample; preview a domain rule and inspect the connection before claiming success.");
}
async function probeBaseline(port: number, host: string, signal: AbortSignal) {
  const probe = path.join(process.cwd(), "adapters", "loopback-probe.mjs");
  const r = await runProcess(process.execPath, [probe, String(port), host], 9000, { ...process.env, NO_PROXY: "*", HTTP_PROXY: "", HTTPS_PROXY: "", ALL_PROXY: "", http_proxy: "", https_proxy: "", all_proxy: "" }, signal);
  if (!r.ok || !r.stdout.includes('"ok":true')) throw new Error("Baseline egress not measured; this unattached session cannot claim no change for other traffic.");
}
export function runSummary(name: ToolName, args: Record<string, any>) {
  return { name, mayModifyFiles: ["preview_change", "apply_change", "rollback_change", "set_network_switch", "update_subscription"].includes(name), canModifyLive: ["apply_change", "rollback_change", "set_proxy", "set_mode", "set_network_switch", "inspect_connections", "update_subscription"].includes(name), args: redact(args) };
}
