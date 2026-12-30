import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { callTool, runSummary, toolNames, type ToolName } from "./intent.js";
import { resolvePaths, Vault } from "./safety.js";

export function createServer(vault = new Vault(resolvePaths())) {
  const server = new McpServer({ name: "clash-verge-agent-mcp", version: "2.8.0" });
  const readConfig = z.object({
    profile: z.string().optional(), controller: z.string().optional(), unix_socket: z.string().optional(), named_pipe: z.string().optional(),
  });
  const actionEnum = z.enum(["domain_direct", "domain_node", "offload_process", "lan_guard", "upsert_group", "remove_group", "upsert_proxy", "remove_proxy", "prepend_rules", "remove_rules", "configure_dns", "upsert_ruleset", "remove_ruleset", "upsert_chained_proxy", "remove_chained_proxy"]);
  const recipeEnum = z.enum(["service_egress", "tun_safe_guard", "cloudflare_human_friendly", "browser_privacy_shield", "multi_provider_federation", "travel_region_mode", "tiktok_multiplatform", "dev_toolchain_friendly", "meta_copilot_unlock"]);
  const recipeSpecSchema = z.object({
    services: z.array(z.string().min(1).max(64)).min(1).max(12).optional(),
    group_name: z.string().min(1).max(80).optional(),
    target_group: z.string().min(1).max(80).optional(),
    create_group: z.boolean().optional(),
    block_tiktok_quic: z.boolean().optional(),
    browsing_group: z.string().min(1).max(80).optional(),
    residential_group_name: z.string().min(1).max(80).optional(),
    remove_conflict_rules: z.array(z.string().min(1).max(200)).max(30).optional(),
    prefer_ipv4_dns: z.boolean().optional(),
    quic_policy: z.enum(["reject_domains", "reject_all", "off"]).optional(),
    quic_domains: z.array(z.string().min(1).max(253)).max(50).optional(),
    quic_geosites: z.array(z.string().min(1).max(64)).max(15).optional(),
    block_webrtc_stun: z.boolean().optional(),
    stun_ports: z.array(z.number().int().min(1).max(65535)).max(16).optional(),
    federation_group_name: z.string().min(1).max(80).optional(),
    primary_group_name: z.string().min(1).max(80).optional(),
    backup_group_name: z.string().min(1).max(80).optional(),
    backup_profile: z.string().min(1).max(96).optional(),
    primary_proxies: z.array(z.string().min(1)).optional(),
    backup_proxies: z.array(z.string().min(1)).optional(),
    primary_providers: z.array(z.string().min(1)).optional(),
    backup_providers: z.array(z.string().min(1)).optional(),
    primary_filter_regex: z.string().max(240).optional(),
    backup_filter_regex: z.string().max(240).optional(),
    primary_group_type: z.enum(["url-test", "fallback", "select"]).optional(),
    backup_group_type: z.enum(["fallback", "url-test", "select"]).optional(),
    max_backup_nodes: z.number().int().min(1).max(40).optional(),
    allow_insecure_backup: z.boolean().optional(),
    route_domains: z.array(z.string().min(1).max(253)).max(100).optional(),
    host_country: z.string().min(2).max(2).optional(),
    international_group: z.string().min(1).max(80).optional(),
    eu_relay_group_name: z.string().min(1).max(80).optional(),
    eu_relay_filter_regex: z.string().max(240).optional(),
    us_via_eu_group_name: z.string().min(1).max(80).optional(),
    us_via_eu_filter_regex: z.string().max(240).optional(),
    block_quic_udp443: z.boolean().optional(),
    group_type: z.enum(["fallback", "url-test", "select", "load-balance"]).optional(),
    proxies: z.array(z.string().min(1)).optional(),
    use: z.array(z.string().min(1)).optional(),
    filter_regex: z.string().max(240).optional(),
    url: z.string().max(400).optional(),
    interval: z.number().int().min(5).max(86400).optional(),
    timeout: z.number().int().min(100).max(60000).optional(),
    lazy: z.boolean().optional(),
    extra_domains: z.array(z.string().min(1).max(253)).max(100).optional(),
    preserve_google_direct: z.boolean().optional(),
    configure_dns: z.boolean().optional(),
    doh_fallbacks: z.array(z.string().min(1).max(400)).max(8).optional(),
    ipv6: z.boolean().optional(),
    processes: z.array(z.string().min(1).max(80)).max(20).optional(),
    extra_direct_cidrs: z.array(z.string().min(3).max(64)).max(32).optional(),
    configure_fake_ip_filter: z.boolean().optional(),
    direct_cn_mirrors: z.boolean().optional(),
    disable_ipv6_blackhole: z.boolean().optional(),
    protect_ssh_port_22: z.boolean().optional(),
    us_group: z.string().min(1).max(80).optional(),
    create_us_group: z.boolean().optional(),
    us_group_type: z.enum(["fallback", "url-test", "select"]).optional(),
    us_filter_regex: z.string().max(240).optional(),
    isolate_meta_ai_group: z.boolean().optional(),
    meta_ai_group: z.string().min(1).max(80).optional(),
    meta_group_type: z.enum(["select", "fallback", "url-test"]).optional(),
    meta_proxies: z.array(z.string().min(1)).max(30).optional(),
    enable_meta_ai: z.boolean().optional(),
    enable_copilot: z.boolean().optional(),
    offload_whatsapp: z.boolean().optional(),
    offload_meta_static_cdn: z.boolean().optional(),
    block_meta_quic: z.boolean().optional(),
    residential_isp_proxy: z.union([
      z.string().min(3).max(400),
      z.object({
        server: z.string().min(1).max(253),
        port: z.number().int().min(1).max(65535),
        username: z.string().max(200).optional(),
        password: z.string().max(200).optional(),
        protocol: z.enum(["socks5", "http", "both"]).optional(),
        mode: z.enum(["direct_and_chain", "chain_only", "direct_only"]).optional(),
        transit_dialer: z.string().max(80).optional(),
        name_prefix: z.string().max(36).optional(),
        allow_loopback_landing: z.boolean().optional(),
      }),
    ]).optional(),
  });
  const groupSpecSchema = z.object({
    name: z.string().min(1).max(120),
    type: z.enum(["select", "url-test", "fallback", "load-balance", "relay"]),
    proxies: z.array(z.string().min(1)).optional(),
    use: z.array(z.string().min(1)).optional(),
    include_all: z.boolean().optional(),
    filter: z.string().max(240).optional(),
    exclude_filter: z.string().max(240).optional(),
    filter_regex: z.string().max(240).optional(),
    url: z.string().max(400).optional(),
    interval: z.number().int().min(5).max(86400).optional(),
    timeout: z.number().int().min(100).max(60000).optional(),
    tolerance: z.number().int().min(0).max(10000).optional(),
    lazy: z.boolean().optional(),
    strategy: z.enum(["consistent-hashing", "round-robin", "sticky-sessions"]).optional(),
    dialer_proxy: z.string().min(1).max(120).optional(),
    position: z.enum(["prepend", "append"]).optional(),
  });
  const chainedProxySpecSchema = z.object({
    name: z.string().min(1).max(80),
    dialer_proxy: z.string().min(1).max(80).optional(),
    front_group_spec: groupSpecSchema.optional(),
    landing_node: z.record(z.string(), z.unknown()).optional(),
    existing_landing_proxies: z.array(z.string().min(1)).optional(),
    landing_filter_regex: z.string().max(240).optional(),
    group_type: z.enum(["select", "fallback", "url-test", "load-balance"]).optional(),
    expose_group: z.object({
      name: z.string().min(1).max(80),
      type: z.enum(["select", "fallback"]).optional(),
      fallback_to: z.string().min(1).max(80).optional(),
    }).optional(),
    route_domains: z.array(z.string().min(1).max(253)).max(100).optional(),
    expose_group_name: z.string().max(80).optional(),
    remove_front_group_name: z.string().max(80).optional(),
    allow_loopback_landing: z.boolean().optional(),
  });
  const rulesetSpecSchema = z.object({
    name: z.string().min(1).max(64),
    url: z.string().max(500).optional(),
    target: z.string().min(1).max(120).optional(),
    behavior: z.enum(["domain", "ipcidr", "classical"]).optional(),
    format: z.enum(["yaml", "text", "mrs"]).optional(),
    interval: z.number().int().min(300).max(604800).optional(),
    no_resolve: z.boolean().optional(),
  });
  const patchSchema = z.object({ set: z.record(z.string(), z.unknown()).optional(), unset: z.array(z.string()).optional() });
  const changeItem = z.object({
    companion: z.enum(["merge", "rules", "proxies", "groups"]).optional(),
    action: actionEnum.optional(),
    domain: z.string().optional(),
    target: z.string().optional(),
    group: z.string().optional(),
    ips: z.array(z.string()).optional(),
    group_spec: groupSpecSchema.optional(),
    group_names: z.array(z.string().min(1)).max(50).optional(),
    proxy_spec: z.record(z.string(), z.unknown()).optional(),
    chained_proxy_spec: chainedProxySpecSchema.optional(),
    ruleset_spec: rulesetSpecSchema.optional(),
    rules: z.array(z.string().min(1)).max(500).optional(),
    dns: z.record(z.string(), z.unknown()).optional(),
    preserve_provider_dns: z.boolean().optional(),
    patch: patchSchema.optional(),
    raw_yaml: z.string().optional(),
  });
  const preview = z.object({
    profile: z.string().optional(),
    companion: z.enum(["merge", "script", "rules", "proxies", "groups"]).optional(),
    action: actionEnum.optional(),
    recipe: recipeEnum.optional(),
    recipe_spec: recipeSpecSchema.optional(),
    domain: z.string().optional(),
    target: z.string().optional(),
    group: z.string().optional(),
    ips: z.array(z.string()).optional(),
    group_spec: groupSpecSchema.optional(),
    group_names: z.array(z.string().min(1)).max(50).optional(),
    proxy_spec: z.record(z.string(), z.unknown()).optional(),
    chained_proxy_spec: chainedProxySpecSchema.optional(),
    ruleset_spec: rulesetSpecSchema.optional(),
    rules: z.array(z.string().min(1)).max(500).optional(),
    dns: z.record(z.string(), z.unknown()).optional(),
    preserve_provider_dns: z.boolean().optional(),
    patch: patchSchema.optional(),
    raw_yaml: z.string().optional(),
    profile_based_on: z.string().optional(),
    changes: z.array(changeItem).min(1).max(8).optional(),
    label: z.string().max(160).optional(),
    validateApply: z.boolean().optional(),
  });
  const specs: Record<ToolName, { title: string; description: string; input: z.ZodObject<any>; destructive: boolean; readOnly: boolean; }> = {
    get_status: { title: "Control-plane status", description: "Read local mihomo mode, capture switches and runtime version (via loopback HTTP, Unix socket, Windows named pipe, or safe local auto-discovery). Never returns controller credentials or proxy endpoints.", input: readConfig, destructive: false, readOnly: true },
    list_profiles: { title: "List Clash profiles", description: "Read profile metadata without source URLs or passwords.", input: z.object({}), destructive: false, readOnly: true },
    read_config: { title: "Read selected configuration", description: "Read local profile sections, a linked companion, or live rendered rules and groups. Secrets are omitted; runtime view is not a copy of persistent YAML.", input: readConfig.extend({ source: z.enum(["original", "full"]).optional(), companion: z.enum(["merge", "script", "rules", "proxies", "groups"]).optional(), sections: z.array(z.string()).max(20).optional(), include_connection_overrides: z.boolean().optional() }), destructive: false, readOnly: true },
    validate_config: { title: "Validate YAML and policy", description: "Parse, check daily-use constraints, and run the configured mihomo deep-test on a candidate. Does not write or activate.", input: z.object({ profile: z.string().optional(), raw_yaml: z.string().optional() }), destructive: false, readOnly: true },
    preview_change: { title: "Dry-run a configuration change", description: "Generate a validated, backed-up single edit, multi-companion bundle, or declarative policy recipe (service_egress / tun_safe_guard) with full Clash Verge render synthesis and a redacted diff. Confirmation is separate. Raw YAML is treated as untrusted data, never executed. Does not activate a profile.", input: preview, destructive: false, readOnly: false },
    apply_change: { title: "Confirm and save a reviewed profile", description: "Requires the exact single-use preview_id and confirm_preview from a separate preview call. Atomically writes a single profile/companion or a multi-companion bundle, never a subscription URL or live config.yaml. Adapter reload (external binary or opt-in mihomo-reload) is opt-in; unconfigured returns applied:false. DESTRUCTIVE: may change routed traffic; ask the user before calling.", input: readConfig.extend({ preview_id: z.string(), confirm_preview: z.string() }), destructive: true, readOnly: false },
    rollback_change: { title: "Restore one reviewed backup", description: "Restore the single file or multi-file bundle and optionally reload only if current files still match appliedSha. DESTRUCTIVE: requires explicit user permission and confirm plus the issued backup_id and txn.", input: readConfig.extend({ backup_id: z.string(), txn: z.string(), confirm: z.string() }), destructive: true, readOnly: false },
    set_proxy: { title: "Change one explicit selector", description: "Live selector change on a named group. May affect all traffic selecting that group, not just one domain. No established traffic is closed. DESTRUCTIVE: confirm before use.", input: readConfig.extend({ group: z.string(), target: z.string(), domain: z.string().optional(), confirm: z.string(), selector_only: z.boolean().optional() }), destructive: true, readOnly: false },
    select_fastest_proxy: { title: "Benchmark and select fastest node in a Selector", description: "Concurrently probes real latency across a named Selector group (with optional filter_regex, e.g. '🇺🇸|家宽'). Defaults to dry_run:true returning Top 5 candidates & dead nodes; pass dry_run:false and confirm to switch, optionally pairing scoped drain_domains (1..5 suffixes, never bulk close-all).", input: readConfig.extend({ group: z.string().min(1).max(120), filter_regex: z.string().max(240).optional(), url: z.string().max(400).optional(), timeout: z.number().int().min(300).max(15000).optional(), dry_run: z.boolean().optional(), drain_domains: z.array(z.string().min(1).max(253)).min(1).max(5).optional(), max_close: z.number().int().min(1).max(50).optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    select_optimal_proxy: { title: "4D score and select optimal node (Latency + ASN + Security + Reliability)", description: "4-Dimensional node optimizer combining (1) live concurrent latency probing, (2) ASN.mmdb & live exit-IP residential ISP vs datacenter hosting reputation, (3) protocol cryptographic/MITM security grade (auto-excluding skip-cert-verify:true & weak ciphers by default), and (4) historical reliability & P95 jitter from agent-reliability.json. Supports prefer='balanced'|'residential'|'lowest_latency', dry_run:true Top 5 breakdown, and confirm switch + scoped drain_domains.", input: readConfig.extend({ group: z.string().min(1).max(120), prefer: z.enum(["balanced", "residential", "lowest_latency"]).optional(), filter_regex: z.string().max(240).optional(), url: z.string().max(400).optional(), timeout: z.number().int().min(300).max(15000).optional(), resolve_server_dns: z.boolean().optional(), probe_active_exit: z.boolean().optional(), exit_probe_url: z.string().max(400).optional(), exit_ips: z.record(z.string(), z.string()).optional(), exclude_insecure_grade_f: z.boolean().optional(), dry_run: z.boolean().optional(), drain_domains: z.array(z.string().min(1).max(253)).min(1).max(5).optional(), max_close: z.number().int().min(1).max(50).optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    set_mode: { title: "Temporarily switch rule or direct", description: "Temporary live switch. Global mode rejected. May route existing traffic differently; never call without consent. Requires temporary:true and confirm.", input: readConfig.extend({ mode: z.enum(["rule", "direct", "global"]), temporary: z.literal(true), confirm: z.string() }), destructive: true, readOnly: false },
    set_network_switch: { title: "Back up and toggle capture switches", description: "Writes the native Clash Verge switch setting with a backup; cannot enable a system proxy or create a TUN interface itself. Requires confirm and, for enabling capture, an explicit scope. DESTRUCTIVE.", input: readConfig.extend({ switch: z.enum(["system_proxy", "tun"]), enable: z.boolean(), scope: z.enum(["explicit_offload"]).optional(), processes: z.array(z.string()).max(5).optional(), confirm: z.string() }), destructive: true, readOnly: false },
    configure_tun_posture: { title: "Inspect, preview, apply or roll back TUN posture", description: "Two-phase backup-guarded management for Clash Verge TUN posture in config.yaml (strict_route, auto_route, auto_detect_interface, stack, mtu, dns_hijack, route_exclude_address). action='inspect' is read-only; 'preview' generates single-use tokens; 'apply' & 'rollback' require confirm.", input: z.object({ action: z.enum(["inspect", "preview", "apply", "rollback"]).optional(), strict_route: z.boolean().optional(), auto_route: z.boolean().optional(), auto_detect_interface: z.boolean().optional(), stack: z.enum(["system", "gvisor", "mixed", "mips"]).optional(), mtu: z.number().int().min(576).max(9000).optional(), dns_hijack: z.array(z.string().min(3).max(80)).max(8).optional(), route_exclude_address: z.array(z.string().min(3).max(64)).max(64).optional(), preview_id: z.string().optional(), confirm_preview: z.string().optional(), backup_id: z.string().optional(), txn: z.string().optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    inspect_connections: { title: "Inspect, close one, or drain domain connections", description: "Page active connections with host/rule filters. Supports closing a single close_id or draining pooled connections for up to 5 explicit domain suffixes via drain_domains (capped by max_close<=50, never bulk-all), both requiring confirm. DESTRUCTIVE only for close_id or drain_domains.", input: readConfig.extend({ host: z.string().optional(), resolvedIp: z.string().optional(), ip: z.string().optional(), rule: z.string().optional(), limit: z.number().optional(), close_id: z.string().optional(), drain_domains: z.array(z.string().min(1).max(253)).min(1).max(5).optional(), max_close: z.number().int().min(1).max(50).optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    inspect_rules: { title: "Inspect runtime rules", description: "Read ordered runtime rules and hit sketches. Evaluates domain, ip, network (tcp/udp), dst_port/src_port, and process_name across explicit rules, compound AND/OR/NOT (Logic) rules, GEOSITE (geosite.dat), GEOIP (geoip.dat & Country.mmdb), IP-ASN (ASN.mmdb), and cached YAML/text/.mrs binary RULE-SET files to report firstMatch.", input: readConfig.extend({ domain: z.string().optional(), ip: z.string().optional(), network: z.enum(["tcp", "udp"]).optional(), dst_port: z.number().int().min(1).max(65535).optional(), src_port: z.number().int().min(1).max(65535).optional(), process_name: z.string().max(120).optional(), include_geosite: z.boolean().optional(), include_geoip: z.boolean().optional(), include_ruleset: z.boolean().optional(), limit: z.number().optional(), offset: z.number().optional() }), destructive: false, readOnly: true },
    inspect_geodata: { title: "Inspect local GeoSite, GeoIP and MMDB databases", description: "Read-only query over local geosite.dat, geoip.dat, Country.mmdb and ASN.mmdb: verify category/country existence, search names, list domain/CIDR entries, or reverse-lookup GEOSITE/GEOIP categories, Country ISO code, and Autonomous System (ASN/Org) for a domain or IP.", input: z.object({ kind: z.enum(["geosite", "geoip", "mmdb"]).optional(), query: z.string().max(120).optional(), category: z.string().max(120).optional(), domain: z.string().max(253).optional(), ip: z.string().max(120).optional(), limit: z.number().int().min(1).max(200).optional(), offset: z.number().int().min(0).optional() }), destructive: false, readOnly: true },
    query_dns: { title: "Query core DNS resolver", description: "Read-only DNS resolution probe through the local mihomo controller (/dns/query) to verify domestic/fallback split and anti-poisoning behavior.", input: readConfig.extend({ name: z.string().min(1).max(253), type: z.enum(["A", "AAAA", "CNAME", "TXT", "HTTPS", "MX", "NS"]).optional() }), destructive: false, readOnly: true },
    test_delay: { title: "Measure proxy or group delay", description: "Read-only health and latency check via the local mihomo controller for a named proxy node or proxy group.", input: readConfig.extend({ target: z.string().min(1).max(160), kind: z.enum(["auto", "proxy", "group"]).optional(), url: z.string().max(400).optional(), timeout: z.number().int().min(200).max(15000).optional() }), destructive: false, readOnly: true },
    verify_route: { title: "Verify live route via local mixed-port", description: "Read-only stateless probe through the local loopback mixed-port (HTTP/HTTPS HEAD or GET without credentials/redirects) correlated with /connections to confirm actual rule match and outbound proxy chain.", input: readConfig.extend({ url: z.string().max(500).optional(), domain: z.string().max(253).optional(), path: z.string().max(300).optional(), method: z.enum(["HEAD", "GET"]).optional(), timeout: z.number().int().min(500).max(20000).optional() }), destructive: false, readOnly: true },
    read_logs: { title: "Read redacted Clash Verge logs", description: "Read-only log inspector: reads recent log files under CLASH_VERGE_DIR/logs (source='file') or samples the live mihomo /logs stream over Pipe/Unix/HTTP for a bounded window (source='stream'), with full credential redaction.", input: readConfig.extend({ source: z.enum(["file", "stream"]).optional(), duration_ms: z.number().int().min(300).max(8000).optional(), file: z.string().max(120).optional(), lines: z.number().int().min(1).max(300).optional(), level: z.enum(["debug", "info", "warning", "error"]).optional(), keyword: z.string().max(120).optional() }), destructive: false, readOnly: true },
    inspect_runtime_metrics: { title: "Sample live traffic, memory & process usage", description: "Read-only telemetry sampler over the local controller (/traffic, /memory, /connections): reports real-time up/down Bps, core memory in-use MB, and top processes/outbounds by traffic.", input: readConfig.extend({ sample_ms: z.number().int().min(300).max(5000).optional() }), destructive: false, readOnly: true },
    subscription_quota: { title: "Read cached subscription traffic & expiry", description: "Read-only quota inspector reading cached subscription-userinfo metadata from profiles.yaml (used/total/remaining GB, percentage, expiry date) without making outbound HTTP requests or exposing subscription URLs.", input: z.object({ profile: z.string().optional() }), destructive: false, readOnly: true },
    audit_routing: { title: "Batch-audit domain routing & DNS resolution", description: "Read-only batch routing tracer: resolves up to 30 domains through mihomo /dns/query and evaluates each (domain + resolved IP + optional network/dst_port, e.g. network='udp', dst_port=443 for QUIC HTTP/3 tracing) across explicit rules, compound AND/OR/NOT rules, GEOSITE, GEOIP, MMDB IP-ASN, and YAML/text/.mrs RULE-SETs to report firstMatch and target summary.", input: readConfig.extend({ domains: z.array(z.string().min(1).max(253)).min(1).max(30), resolve_ip: z.boolean().optional(), network: z.enum(["tcp", "udp"]).optional(), dst_port: z.number().int().min(1).max(65535).optional() }), destructive: false, readOnly: true },
    flush_dns_cache: { title: "Flush fake-ip and/or DNS cache", description: "Guarded runtime cache flush (/cache/fakeip/flush and/or /cache/dns/flush) after DNS or rule updates so stale fake-ip mappings do not linger. Requires confirm.", input: readConfig.extend({ cache: z.enum(["fakeip", "dns", "both"]).optional(), confirm: z.string() }), destructive: true, readOnly: false },
    selector_snapshot: { title: "Manage named runtime selector snapshots", description: "Save, list, delete, or restore named combinations of live Selector group choices and rule/direct mode (stored in agent-scenes.json without touching persistent YAML). GLOBAL mode is rejected; action='restore' requires confirm and safely skips disappeared nodes.", input: readConfig.extend({ action: z.enum(["list", "save", "restore", "delete"]).optional(), name: z.string().max(64).optional(), description: z.string().max(160).optional(), restore_mode: z.boolean().optional(), confirm: z.string().optional() }), destructive: true, readOnly: false },
    list_backups: { title: "Audit previews, backups and file drift", description: "Read-only view of the local agent-mcp.json journal: pending previews, active rollbackable transaction, workspaceIntegrity SHA-256 boundary digest, and whether target files drifted on disk since apply.", input: z.object({ limit: z.number().int().min(1).max(40).optional(), include_previews: z.boolean().optional() }), destructive: false, readOnly: true },
    diff_backup_versions: { title: "Semantic diff across backup snapshots & live workspace", description: "Read-only semantic transaction inspector comparing backup_id's before-vs-after apply delta (transaction_delta), original-vs-current disk, applied-vs-current drift, or two backups (backup_vs_backup): reports rule additions/removals/reordering (index shifts), proxy-group changes, zero-credential proxy changes, DNS/TUN/Sniffer setting diffs, and rollbackReadiness.", input: z.object({ backup_id: z.string().min(3).max(96), other_backup_id: z.string().min(3).max(96).optional(), compare_mode: z.enum(["transaction_delta", "original_vs_current", "applied_vs_current", "backup_vs_backup"]).optional(), max_items: z.number().int().min(5).max(200).optional() }), destructive: false, readOnly: true },
    diff_runtime: { title: "Compare disk config vs live runtime", description: "Read-only drift inspector comparing the synthesized disk profile + companions against the live mihomo controller (/configs, /rules, /proxies) to detect un-reloaded disk edits, temporary runtime mode/TUN switches, and degraded automatic fallback/url-test groups.", input: readConfig, destructive: false, readOnly: true },
    audit_companions: { title: "Audit companion health & self-heal references", description: "Read-only resilience audit across groups/rules/merge companions after subscription updates: detects dangling node/group/DNS-#fragment references, shadowed dead rules, and dropped provider DNS policies, returning similarity-ranked replacement suggestions and ready-to-preview self-healing arguments.", input: z.object({ profile: z.string().optional() }), destructive: false, readOnly: true },
    audit_ip_leak: { title: "Audit IP / DNS / TUN leak vectors", description: "Read-only IP leak & egress exposure auditor: scans common IP-check / STUN / leak-test sites for subscription DIRECT rule bypasses (such as DOMAIN-SUFFIX,whatismyip.com,DIRECT), inspects TUN strict-route vs soft-route interface-binding risk, checks DNS fake-ip & fallback anti-poisoning posture, and returns ready-to-preview companion fix arguments.", input: readConfig.extend({ target_group: z.string().max(80).optional(), extra_domains: z.array(z.string().min(1).max(253)).max(20).optional() }), destructive: false, readOnly: true },
    audit_captcha_friction: { title: "Audit Cloudflare Turnstile / CAPTCHA friction vectors", description: "Read-only anti-CAPTCHA friction auditor: detects split-egress mismatches between default browsing traffic and challenge domains (challenges.cloudflare.com / *.challenges.cloudflare.com / arkoselabs / hcaptcha / recaptcha), checks dual-stack IPv4/IPv6 token drift, identifies low-friction residential/ISP nodes in the profile, and returns ready-to-preview cloudflare_human_friendly arguments.", input: readConfig.extend({ browsing_group: z.string().max(80).optional() }), destructive: false, readOnly: true },
    audit_tiktok_access: { title: "Audit TikTok PC & Android TTNet routing, HK ban & DNS-poisoning traps", description: "Read-only TikTok multi-platform auditor (PC Web + Android TTNet/Cronet): traces all 22 TikTok, ByteDance Overseas HTTP-DNS (ttoversea.net / ttdns2.com), Gecko WebView (bytegecko-i18n.com), and CDN domains; detects Hong Kong/Macau/India regional ban leaks, IP-CIDR 127.0.0.1 DNS-poisoning rule-order hijacks (on musical.ly / ttoversea.net), TLS sniffer & QUIC UDP:443 buffering risks, domestic Douyin separation, and returns tiktok_multiplatform preview args + Android SIM/FlClash guide.", input: readConfig, destructive: false, readOnly: true },
    audit_meta_copilot_access: { title: "Audit Meta AI (meta.ai) & Microsoft 365/Bing Copilot unlock posture for China users", description: "Read-only deep auditor for https://meta.ai/ and https://copilot.cloud.microsoft/ (online or offline-static): checks Meta AI 4-layer protection (CN/HK geo-block, pure-IP AS32934 / 57.144.220.154 Chrome Secure-DNS escape, mvfst QUIC UDP:443 leak, '?hatch_aymh_complete=1' facebook/instagram redirect alignment, datacenter hosting ASN / crowded US-01 '送中' risk, and WhatsApp residential quota offload) + Microsoft Copilot full-chain alignment ('.microsoft' brand TLD vs subscription 'microsoft.com,DIRECT' Teams/Graph WebSocket CN-IP leak, Office/Entra auth, and Windows Update DIRECT quota guard), returning meta_copilot_unlock preview args & browser checklist.", input: readConfig.extend({ us_group: z.string().max(80).optional() }), destructive: false, readOnly: true },
    audit_travel_readiness: { title: "Audit pre-trip offline & cross-border travel readiness", description: "Read-only pre-flight travel readiness check: detects single/China-transit entry server SPOFs (which fail abroad when domestic entry servers block foreign source IPs), checks multi-provider backup federation, domestic-only bootstrap DNS, and local offline geodata completeness.", input: z.object({ profile: z.string().max(96).optional() }), destructive: false, readOnly: true },
    audit_process_egress: { title: "Profile per-process proxy quota consumption & misrouted domestic/P2P apps", description: "Read-only process traffic & quota-drain auditor: aggregates active /connections (with optional sample_ms live throughput window) by stripped executable basename (never exposing user directory paths); identifies BitTorrent/P2P clients (DMCA & account-ban risk), domestic IM/cloud-drive apps, OS updaters, game downloaders, and >1x high-multiplier node burns, returning minimal PROCESS-NAME,<proc>,DIRECT preview arguments.", input: readConfig.extend({ sample_ms: z.number().int().min(0).max(5000).optional(), min_proxy_mb: z.number().min(0).optional(), limit: z.number().int().min(1).max(100).optional(), extra_offload_processes: z.array(z.string().min(1).max(120)).max(20).optional() }), destructive: false, readOnly: true },
    audit_service_matrix: { title: "Panoramic geo-unlock & split-egress matrix across 12 flagship AI/streaming services", description: "Read-only full-stack unlock matrix scanning OpenAI/ChatGPT, Anthropic/Claude, Google/Gemini, Meta AI (meta.ai), Microsoft 365 & Bing Copilot (copilot.cloud.microsoft), YouTube, TikTok (Web & TTNet), Netflix, Disney+, Spotify, Meta Social, and GitHub/Copilot in parallel: checks matched rules, active exit regions, residential ISP status, geo-ban conflicts (e.g. HK/CN exit on OpenAI/Claude/Gemini/Meta AI/Microsoft Copilot/TikTok), main-vs-CDN split-egress, and QUIC UDP:443 policy.", input: readConfig.extend({ services: z.array(z.string().min(1).max(40)).max(15).optional() }), destructive: false, readOnly: true },
    audit_sni_privacy: { title: "Audit ECH (Encrypted Client Hello), DNS Type-65 HTTPS passthrough & SNI privacy", description: "Read-only modern TLS & DNS privacy auditor: probes live DNS Type-65 (HTTPS / SVCB 'ech=') record passthrough via /dns/query, detects plaintext upstream DNS that strips ECH parameters, checks Mihomo sniffer 'override-destination:true' collisions with ECH outer public SNIs (e.g. cloudflare-ech.com), inspects QUIC Initial cleartext SNI exposure, and audits outer tunnel uTLS client-fingerprint hygiene.", input: readConfig.extend({ probe_domain: z.string().max(253).optional() }), destructive: false, readOnly: true },
    audit_dev_toolchain_proxy: { title: "Audit developer CLI / IDE / Docker / WSL2 proxy friction & dual-stack IPv6 blackholes", description: "Read-only developer toolchain & dual-stack IPv6 auditor (works live or offline-static): inspects dns.fake-ip-filter coverage for Docker/WSL2/mDNS/NTP (*.lan, *.local, host.docker.internal), verifies private loopback/container CIDR DIRECT protection, checks Git SSH (TCP:22) alignment & TLS sniffer port-22 collisions, audits overseas registries (GitHub, npm, PyPI, Docker Hub, crates.io, Go) & AI coding APIs vs domestic mirrors, and detects IPv6 Happy Eyeballs AAAA blackholes on IPv4-only proxy exits — returning dev_toolchain_friendly preview args.", input: readConfig.extend({ target_group: z.string().max(80).optional(), check_ipv6_aaaa: z.boolean().optional(), extra_dev_domains: z.array(z.string().min(1).max(253)).max(15).optional() }), destructive: false, readOnly: true },
    audit_ruleset_supply_chain: { title: "Audit external rule-providers supply chain, cache integrity & overlap", description: "Read-only external rule-set supply-chain & cache health auditor (online or offline-static): inspects all declared rule-providers and './ruleset/' caches (.mrs v1 binary, YAML, text) for non-HTTPS/authenticated/unsafe URLs, missing or stale caches, 0-entry / HTML-error-page corrupted upstream payloads, oversized plaintext rulesets hurting router/mobile RAM, orphaned unreferenced providers, undeclared RULE-SET references, and >=50% duplicate entry overlap across rule-sets.", input: readConfig.extend({ max_stale_hours: z.number().min(1).max(8760).optional(), max_text_ruleset_mb: z.number().min(0.1).max(64).optional() }), destructive: false, readOnly: true },
    audit_rule_efficiency: { title: "Profile rule hit efficiency, shadowed dead rules & companion compaction", description: "Read-only rule topology & hit-efficiency analyzer (online with live /rules hitCount telemetry or offline-static): detects exact duplicate rules, mathematically shadowed dead rules (subsumed by earlier broader DOMAIN-SUFFIX, DOMAIN-KEYWORD, local geosite.dat GEOSITE rootDomain, IPv4/IPv6 IP-CIDR subnet, or MATCH), distinguishes high-severity companion target conflicts from safe redundant companion bloat, measures weighted average scan depth & buried hot rules, and returns suggestedPreviewArgs to compact redundant companion rules with 100% identical routing behavior.", input: readConfig.extend({ deep_index_threshold: z.number().int().min(50).max(5000).optional(), min_hot_hits: z.number().int().min(1).max(100000).optional(), max_items: z.number().int().min(5).max(150).optional() }), destructive: false, readOnly: true },
    audit_proxy_security: { title: "Audit proxy encryption strength, MITM cert-skip & anti-probing hygiene", description: "Read-only cryptographic & anti-probing security auditor across all profile/provider proxy nodes (zero server/password exposure): flags critical 'skip-cert-verify:true' TLS MITM risks, plaintext HTTP/SOCKS5 endpoints, deprecated weak stream ciphers (rc4-md5, aes-*-cfb, non-AEAD VMess alterId>0), missing uTLS client-fingerprint (Go JA3/JA4 exposure), and checks whether any active group currently routes through a Grade-F node.", input: readConfig.extend({ include_all_nodes: z.boolean().optional() }), destructive: false, readOnly: true },
    diagnose_connection_stall: { title: "Diagnose connection stalls, QUIC blackholes & dead-node hangs", description: "Read-only multi-signal stall root-cause analyzer: fuses real-time active leaf latency probing, active /connections socket inspection (one-way 0-byte QUIC UDP:443 blackholes, TCP hangs & stale post-switch connection pools), and redacted kernel warning/error logs (TLS/x509 failures, dial timeouts, DNS resolution errors) to pinpoint root causes and minimal safe fixes.", input: readConfig.extend({ domain: z.string().max(253).optional(), browsing_group: z.string().max(80).optional(), sample_logs_ms: z.number().int().min(250).max(4000).optional(), delay_timeout: z.number().int().min(500).max(8000).optional() }), destructive: false, readOnly: true },
    inspect_node_reliability: { title: "Inspect or reset passive node reliability & jitter ledger", description: "Reads the local redacted reliability ledger (agent-reliability.json, zero endpoints/credentials) accumulated across test_delay, select_fastest_proxy, and select_optimal_proxy runs: reports probe successRate, consecutiveTimeouts, P50/P95 latency, jitterMs, and flapping nodes. action='reset' requires confirm.", input: z.object({ action: z.enum(["inspect", "reset"]).optional(), profile: z.string().max(96).optional(), all_profiles: z.boolean().optional(), confirm: z.string().optional() }), destructive: false, readOnly: false },
    compare_profiles: { title: "Compare two profiles & migration readiness", description: "Read-only comparison between two local/remote profiles: summarizes node counts, regional coverage, shared/missing proxy groups, DNS setup, and whether current companion rules/groups can migrate cleanly onto target_profile.", input: z.object({ base_profile: z.string().optional(), target_profile: z.string().min(1).max(96) }), destructive: false, readOnly: true },
    export_policy_bundle: { title: "Export zero-credential portable policy blueprint", description: "Read-only exporter that distills the active profile's companion groups, routing rules, HTTPS rule-providers, and anti-poisoning DNS settings into a 100% credential-free portable blueprint (stripping subscription URLs, airport entry domains in nameserver-policy, tokenized DoH URLs, and generalizing static node names into region + residential ISP semantic selectors).", input: z.object({ profile: z.string().max(96).optional(), label: z.string().max(140).optional() }), destructive: false, readOnly: true },
    import_policy_bundle: { title: "Import and auto-rebind portable policy blueprint via 2-phase preview", description: "Rebinds a clash-verge-policy-blueprint/v1 blueprint onto the target machine/client (Clash Verge Rev, Clash Nyanpasu, Mihomo Party, or FlClash): matches semantic region & residential ISP node slots against the target subscription + ASN.mmdb, remaps differing primary Selector names (e.g. Proxy -> 🚀 节点选择), preserves target provider DNS, and validates via real mihomo -t to return single-use preview_id & confirm_preview.", input: z.object({ blueprint: z.union([z.string(), z.record(z.string(), z.unknown())]), profile: z.string().max(96).optional(), group_overrides: z.record(z.string(), z.object({ filter_regex: z.string().max(240).optional(), proxies: z.array(z.string().min(1)).optional() })).optional(), auto_preview: z.boolean().optional() }), destructive: false, readOnly: false },
    export_standalone_profile: { title: "Compile self-contained Mihomo YAML for mobile or soft-router", description: "Compiles the effective layered desktop profile (base + rules/groups/proxies companions + merge overlay + DNS/TUN posture) into a single self-contained Mihomo YAML tailored for target_platform ('mihomo_generic', 'android_cmfa', 'ios_stash', or 'openwrt_openclash'), validates via real mihomo -t, strips desktop IPC/secrets & incompatible .exe PROCESS-NAME rules, and returns a 100% credential-redacted preview. Optionally writes to sandboxed agent-exports/<export_filename> (0600, never arbitrary paths) only when write_to_exports:true with explicit confirm.", input: z.object({ profile: z.string().max(96).optional(), target_platform: z.enum(["mihomo_generic", "android_cmfa", "ios_stash", "openwrt_openclash"]).optional(), strip_desktop_process_rules: z.boolean().optional(), strip_controller_secrets: z.boolean().optional(), include_redacted_yaml: z.boolean().optional(), write_to_exports: z.boolean().optional(), export_filename: z.string().min(5).max(70).optional(), redact_exported_file: z.boolean().optional(), confirm: z.string().optional() }), destructive: false, readOnly: false },
    diff_subscription_update: { title: "Snapshot and diff subscription node-pool updates", description: "Captures redacted pre-update subscription baselines (agent-sub-snapshots.json, zero URLs/credentials) and compares post-update node pools: reports added/removed nodes, precious residential/home ISP node gains/losses, rate-multiplier changes (e.g. 1x -> 2x), regional deltas, and automatically bridges audit_companions self-healing preview args when renames leave dangling references.", input: z.object({ action: z.enum(["snapshot", "diff", "list", "delete"]).optional(), profile: z.string().max(96).optional(), baseline_id: z.string().max(120).optional(), label: z.string().max(140).optional(), save_if_missing: z.boolean().optional() }), destructive: false, readOnly: false },
    update_subscription: { title: "Refresh a remote provider", description: "Refresh an already configured local provider on the live controller, not a subscription URL request from this server. Automatically snapshots pre/post node inventory to report added/removed/residential/multiplier diffs and companion self-heal suggestions. DESTRUCTIVE: changes node availability and possible egress; confirm first.", input: readConfig.extend({ type: z.literal("remote"), provider: z.string(), action: z.enum(["update", "healthcheck"]).optional(), confirm: z.string() }), destructive: true, readOnly: false },
    sync_runtime_ui: { title: "Hot-reload core and synchronize desktop UI runtime view", description: "Synthesizes the effective profile + companions, preserves all live Selector node selections across PUT /configs?force=true, verifies zero-drift liveRuleCount parity, optionally flushes Fake-IP cache, and syncs the desktop client's runtime preview file (clash-verge.yaml / clash-nyanpasu.yaml / work/config.yaml) with automatic backup so UI rule counts and runtime config view match the kernel immediately. Requires confirm.", input: readConfig.extend({ sync_preview_file: z.boolean().optional(), flush_fakeip: z.boolean().optional(), confirm: z.string() }), destructive: true, readOnly: false },
    adapter_status: { title: "Report native application adapter", description: "Report opt-in reload adapter status (none, mihomo-reload, ui-sync, or external app-confirm binary).", input: z.object({}), destructive: false, readOnly: true },
  };
  for (const name of toolNames) {
    const s = specs[name];
    server.registerTool(name, { title: s.title, description: s.description + " May write files: " + ["preview_change", "apply_change", "rollback_change", "set_network_switch", "configure_tun_posture", "selector_snapshot", "import_policy_bundle", "export_standalone_profile", "diff_subscription_update", "sync_runtime_ui", "inspect_node_reliability"].includes(name) + ". Destructive or live-change capable: " + s.destructive + ".", inputSchema: s.input, annotations: { readOnlyHint: s.readOnly, destructiveHint: s.destructive, idempotentHint: false, openWorldHint: false } }, async (args, extra) => {
      const r = await callTool(name, args as Record<string, any>, vault, extra.signal);
      const raw = r.content?.[0]?.text;
      let validated = raw;
      try { if (raw) validated = JSON.stringify(runSummary(name, JSON.parse(raw))); } catch { /* error messages stay redacted */ }
      return { ...r, content: [{ type: "text" as const, text: validated ?? "No result." }] };
    });
  }

  const registerJsonResource = (name: string, uri: string, title: string, description: string, toolName: ToolName, toolArgs: Record<string, any> = {}) => {
    server.registerResource(name, uri, { title, description, mimeType: "application/json" }, async (u, extra) => {
      const r = await callTool(toolName, toolArgs, vault, extra.signal);
      return {
        contents: [{
          uri: u.toString(),
          mimeType: "application/json",
          text: r.content?.[0]?.text ?? "{}",
        }],
      };
    });
  };

  registerJsonResource("control_plane_status", "clash-verge://status", "Control-plane status", "Redacted live mihomo controller & Clash Verge switch status.", "get_status");
  registerJsonResource("profiles_manifest", "clash-verge://profiles", "Profiles manifest", "Redacted list of Clash Verge profiles and active selection.", "list_profiles");
  registerJsonResource("companions_audit", "clash-verge://companions/audit", "Companion integrity audit", "Read-only audit of current profile companions (dangling references & self-heal check).", "audit_companions");
  registerJsonResource("backups_journal", "clash-verge://backups", "Backups & drift journal", "Read-only summary of pending previews, active rollback transaction, and disk drift.", "list_backups");

  server.registerPrompt("route-services", {
    title: "Route services to a dedicated fallback group with anti-poisoning DNS",
    description: "Guided review-first workflow using the service_egress recipe, verify_route, and query_dns.",
    argsSchema: {
      services: z.string().describe("Comma-separated services, e.g. chatgpt,google,meta,linkedin"),
      node_filter: z.string().describe("Regex matching desired nodes, e.g. 🇺🇸|US|OpenAI"),
      group_name: z.string().optional().describe("Target fallback group name (default: US-Fallback)"),
    },
  }, ({ services, node_filter, group_name }) => {
    const svcList = services.split(",").map((s) => s.trim()).filter(Boolean);
    const grp = group_name?.trim() || "US-Fallback";
    return {
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: `Follow a strict review-first workflow for Clash Verge Rev:\n1. Call get_status, list_profiles, and inspect_geodata to verify the active profile and GEOSITE categories for [${svcList.join(", ")}].\n2. Call preview_change with recipe="service_egress" and recipe_spec={ services: ${JSON.stringify(svcList)}, group_name: ${JSON.stringify(grp)}, filter_regex: ${JSON.stringify(node_filter)}, configure_dns: true }.\n3. Show me the diff, any DNS_OVERRIDE_SHADOWED / SCRIPT_LAYER_UNVERIFIED warnings, and stop for my explicit confirmation before calling apply_change.\n4. After reload, verify using query_dns, test_delay(target=${JSON.stringify(grp)}), and verify_route.`,
        },
      }],
    };
  });

  server.registerPrompt("diagnose-domain", {
    title: "Diagnose why a domain is not routing or resolving as expected",
    description: "Read-only multi-layer diagnosis across DNS, GeoSite/GeoIP/Rule-Set, live connections, and runtime drift.",
    argsSchema: {
      domain: z.string().describe("Target domain hostname, e.g. chatgpt.com"),
    },
  }, ({ domain }) => ({
    messages: [{
      role: "user",
      content: {
        type: "text",
        text: `Perform a read-only routing and DNS diagnosis for '${domain}':\n1. Call get_status and diff_runtime to check mode, TUN/system_proxy state, un-reloaded disk changes, and degraded automatic groups.\n2. Call query_dns(name=${JSON.stringify(domain)}, type="A") and inspect_geodata(domain=${JSON.stringify(domain)}) + inspect_geodata(ip=<resolved IP>).\n3. Call inspect_rules(domain=${JSON.stringify(domain)}) to identify firstMatch across explicit rules, GEOSITE, and RULE-SET.\n4. Call verify_route(domain=${JSON.stringify(domain)}) and inspect_connections(host=${JSON.stringify(domain)}) to compare actual live rule match and outbound chains, then report findings without mutating configuration.`,
      },
    }],
  }));

  server.registerPrompt("heal-after-update", {
    title: "Audit subscription changes and self-heal companion references",
    description: "Compares pre/post subscription update node pools (added/removed/residential/multiplier changes) and prepares a safe companion self-healing preview.",
    argsSchema: {
      profile: z.string().optional().describe("Optional profile UID (defaults to current profile)"),
    },
  }, ({ profile }) => ({
    messages: [{
      role: "user",
      content: {
        type: "text",
        text: `Check subscription lifecycle diff and companion resilience${profile ? ` for profile '${profile}'` : ""}:\n1. Call diff_subscription_update(${profile ? `{ action: "diff", profile: ${JSON.stringify(profile)} }` : `{ action: "diff" }`}) and audit_companions(${profile ? `{ profile: ${JSON.stringify(profile)} }` : "{}"}).\n2. Summarize added/removed nodes, residential/home ISP node changes, rate-multiplier changes, and any dangling node/group/DNS references.\n3. If companionHealth.suggestedSelfHealPreviewArgs is available, run preview_change with it, show the diff, and wait for my confirmation before calling apply_change.`,
      },
    }],
  }));

  server.registerPrompt("optimize-daily-browsing", {
    title: "One-stop anti-CAPTCHA, QUIC/WebRTC privacy & optimal residential ISP workflow",
    description: "Guided workflow chaining audit_ip_leak, audit_captcha_friction, select_optimal_proxy(dry_run:true, probe_active_exit:true), and browser_privacy_shield.",
    argsSchema: {
      browsing_group: z.string().optional().describe("General browsing Selector group name (default: Proxy)"),
    },
  }, ({ browsing_group }) => {
    const grp = browsing_group?.trim() || "Proxy";
    return {
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: `Run a full review-first daily browsing optimization for group '${grp}':\n1. Call audit_ip_leak({}) and audit_captcha_friction({ browsing_group: ${JSON.stringify(grp)} }) to detect IP-check DIRECT bypasses, TUN strict-route gaps, Cloudflare Turnstile split-egress, and IPv6 token drift.\n2. Call select_optimal_proxy({ group: ${JSON.stringify(grp)}, prefer: "residential", dry_run: true, probe_active_exit: true }) to rank Top 5 low-latency residential/ISP nodes using ASN.mmdb + live exit probing.\n3. Prepare review-only previews via preview_change for any detected friction/leak fixes (including recipe="cloudflare_human_friendly" and/or recipe="browser_privacy_shield" for QUIC UDP 443 / WebRTC STUN protection), present the diffs and Top 5 node scores, and wait for my explicit confirmation before applying or switching.`,
        },
      }],
    };
  });

  server.registerPrompt("optimize-browsing", {
    title: "Passive runtime health, degraded node alert & full-stack ISP posture check",
    description: "Chains inspect_runtime_metrics, audit_ip_leak, audit_captcha_friction, and select_optimal_proxy(dry_run:true) into a single read-only diagnostic & self-heal report.",
    argsSchema: {
      browsing_group: z.string().optional().describe("General browsing Selector group name (default: Proxy)"),
    },
  }, ({ browsing_group }) => {
    const grp = browsing_group?.trim() || "Proxy";
    return {
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: `Perform a full-stack passive health, privacy, and anti-CAPTCHA inspection for '${grp}':\n1. Call inspect_runtime_metrics({ sample_ms: 800 }) and diff_runtime({}) to inspect live traffic/memory, degraded automatic fallback groups, and un-reloaded disk drift.\n2. Call audit_ip_leak({}) and audit_captcha_friction({ browsing_group: ${JSON.stringify(grp)} }).\n3. Call select_optimal_proxy({ group: ${JSON.stringify(grp)}, prefer: "balanced", dry_run: true }) to compare the current active node against available residential ISP and low-latency candidates.\n4. Report all findings and recommended minimal preview/switch actions without mutating configuration until I confirm.`,
        },
      }],
    };
  });

  server.registerPrompt("unlock-meta-and-copilot", {
    title: "Unlock Meta AI (meta.ai) & Microsoft 365/Bing Copilot for China users",
    description: "Guided workflow diagnosing and fixing Meta AI (QUIC mvfst, AS32934 pure-IP DoH escape, datacenter/hatch_aymh geo-lock & WhatsApp quota offload) and Microsoft Copilot (.microsoft brand TLD vs subscription microsoft.com DIRECT split + Windows Update DIRECT protection).",
    argsSchema: {
      us_group: z.string().optional().describe("Target US fallback/auto group name (default: US-Fallback)"),
    },
  }, ({ us_group }) => {
    const grp = us_group?.trim() || "US-Fallback";
    return {
      messages: [{
        role: "user",
        content: {
          type: "text",
          text: `Audit and unlock https://meta.ai/ and https://copilot.cloud.microsoft/ using a strict review-first workflow:\n1. Call audit_meta_copilot_access({ us_group: ${JSON.stringify(grp)} }) and audit_service_matrix({ services: ["meta_ai", "microsoft_copilot"] }) to inspect pure-IP AS32934 catch-all, Meta mvfst QUIC suppression, datacenter ASN / '?hatch_aymh_complete=1' risk, '.microsoft' vs 'microsoft.com,DIRECT' Teams/Graph WebSocket leaks, and Windows Update DIRECT protection.\n2. Run preview_change with recipe="meta_copilot_unlock" (using suggestedPreviewArgs), show me the redacted diff, and wait for my explicit confirmation before calling apply_change / sync_runtime_ui.\n3. After I confirm apply, drain stale connections on ["microsoft", "microsoft.com", "office.com", "bing.com", "meta.ai"], verify with verify_route, and remind me of the browser Incognito datr cookie checklist.`,
        },
      }],
    };
  });

  return server;
}
