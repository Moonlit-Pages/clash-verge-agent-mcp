import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { callTool, runSummary, toolNames, type ToolName } from "./intent.js";
import { resolvePaths, Vault } from "./safety.js";

export function createServer(vault = new Vault(resolvePaths())) {
  const server = new McpServer({ name: "clash-verge-agent-mcp", version: "0.1.1" });
  const readConfig = z.object({
    profile: z.string().optional(), controller: z.string().optional(), unix_socket: z.string().optional(),
  });
  const companionFields = {
    profile: z.string().optional(), controller: z.string().optional(), unix_socket: z.string().optional(),
  };
  const preview = z.object({
    profile: z.string().optional(), companion: z.enum(["merge", "script", "rules", "proxies", "groups"]).optional(), action: z.enum(["domain_direct", "domain_node", "offload_process", "lan_guard"]).optional(),
    domain: z.string().optional(), target: z.string().optional(), group: z.string().optional(), ips: z.array(z.string()).optional(),
    patch: z.object({ set: z.record(z.string(), z.unknown()).optional(), unset: z.array(z.string()).optional() }).optional(),
    raw_yaml: z.string().optional(), profile_based_on: z.string().optional(), label: z.string().max(160).optional(), validateApply: z.boolean().optional(),
  });
  const specs: Record<ToolName, { title: string; description: string; input: z.ZodObject<any>; destructive: boolean; readOnly: boolean; }> = {
    get_status: { title: "Control-plane status", description: "Read local mihomo mode, capture switches and runtime version. Never returns controller credentials or proxy endpoints.", input: readConfig, destructive: false, readOnly: true },
    list_profiles: { title: "List Clash profiles", description: "Read profile metadata without source URLs or passwords.", input: z.object({}), destructive: false, readOnly: true },
    read_config: { title: "Read selected configuration", description: "Read local profile sections, a linked companion, or live rendered rules and groups. Secrets are omitted; runtime view is not a copy of persistent YAML.", input: readConfig.extend({ source: z.enum(["original", "full"]).optional(), companion: z.enum(["merge", "script", "rules", "proxies", "groups"]).optional(), sections: z.array(z.string()).max(20).optional(), include_connection_overrides: z.boolean().optional() }), destructive: false, readOnly: true },
    validate_config: { title: "Validate YAML and policy", description: "Parse, check daily-use constraints, and run the configured mihomo deep-test on a candidate. Does not write or activate.", input: z.object({ profile: z.string().optional(), raw_yaml: z.string().optional() }), destructive: false, readOnly: true },
    preview_change: { title: "Dry-run a configuration change", description: "Generate a validated, backed-up candidate and a redacted diff. Confirmation is separate. Raw YAML is treated as untrusted data, never executed. Does not activate a profile.", input: preview, destructive: false, readOnly: false },
    apply_change: { title: "Confirm and save a reviewed profile", description: "Requires the exact single-use preview_id and confirm_preview from a separate preview call. Writes a typed profile file, never a subscription URL or live config.yaml. Adapter reload is opt-in; unconfigured returns applied:false. DESTRUCTIVE: may change routed traffic; ask the user before calling.", input: z.object({ profile: z.string().optional(), preview_id: z.string(), confirm_preview: z.string() }), destructive: true, readOnly: false },
    rollback_change: { title: "Restore one reviewed backup", description: "Restore the file and optionally reload only if the current file still matches appliedSha. DESTRUCTIVE: requires explicit user permission and confirm plus the issued backup_id and txn.", input: readConfig.extend({ backup_id: z.string(), txn: z.string(), confirm: z.string() }), destructive: true, readOnly: false },
    set_proxy: { title: "Change one explicit selector", description: "Live selector change on a named group. May affect all traffic selecting that group, not just one domain. No established traffic is closed. DESTRUCTIVE: confirm before use.", input: readConfig.extend({ group: z.string(), target: z.string(), domain: z.string().optional(), confirm: z.string(), selector_only: z.boolean().optional() }), destructive: true, readOnly: false },
    set_mode: { title: "Temporarily switch rule or direct", description: "Temporary live switch. Global mode rejected. May route existing traffic differently; never call without consent. Requires temporary:true and confirm.", input: readConfig.extend({ mode: z.enum(["rule", "direct", "global"]), temporary: z.literal(true), confirm: z.string() }), destructive: true, readOnly: false },
    set_network_switch: { title: "Back up and toggle capture switches", description: "Writes the native Clash Verge switch setting with a backup; cannot enable a system proxy or create a TUN interface itself. Requires confirm and, for enabling capture, an explicit scope. DESTRUCTIVE.", input: readConfig.extend({ switch: z.enum(["system_proxy", "tun"]), enable: z.boolean(), scope: z.enum(["explicit_offload"]).optional(), processes: z.array(z.string()).max(5).optional(), confirm: z.string() }), destructive: true, readOnly: false },
    inspect_connections: { title: "Inspect or close one connection", description: "Page active connections with host/rule filters. Only an individually named close_id can close a connection, with confirm; no bulk close endpoint is offered. DESTRUCTIVE only for close_id.", input: readConfig.extend({ host: z.string().optional(), resolvedIp: z.string().optional(), ip: z.string().optional(), rule: z.string().optional(), limit: z.number().optional(), close_id: z.string().optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    inspect_rules: { title: "Inspect runtime rules", description: "Read ordered runtime rules and hit sketches. Domain matching preview is limited to explicit domain rules.", input: readConfig.extend({ domain: z.string().optional(), limit: z.number().optional(), offset: z.number().optional() }), destructive: false, readOnly: true },
    update_subscription: { title: "Refresh a remote provider", description: "Refresh an already configured local provider on the live controller, not a subscription URL request from this server. DESTRUCTIVE: changes node availability and possible egress; confirm first.", input: readConfig.extend({ type: z.literal("remote"), provider: z.string(), action: z.enum(["update", "healthcheck"]).optional(), confirm: z.string() }), destructive: true, readOnly: false },
    adapter_status: { title: "Report native application adapter", description: "Report opt-in Tauri-sidecar automation status without calling an unverified IPC method.", input: z.object({}), destructive: false, readOnly: true },
  };
  for (const name of toolNames) {
    const s = specs[name];
    server.registerTool(name, { title: s.title, description: s.description + " May write files: " + ["preview_change", "apply_change", "rollback_change", "set_network_switch"].includes(name) + ". Destructive or live-change capable: " + s.destructive + ".", inputSchema: s.input, annotations: { readOnlyHint: s.readOnly, destructiveHint: s.destructive, idempotentHint: false, openWorldHint: false } }, async (args, extra) => {
      const r = await callTool(name, args as Record<string, any>, vault, extra.signal);
      const raw = r.content?.[0]?.text;
      let validated = raw;
      try { if (raw) validated = JSON.stringify(runSummary(name, JSON.parse(raw))); } catch { /* error messages stay redacted */ }
      return { ...r, content: [{ type: "text" as const, text: validated ?? "No result." }] };
    });
  }
  return server;
}
