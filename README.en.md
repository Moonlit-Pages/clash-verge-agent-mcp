# Clash Verge Agent MCP

**[简体中文](README.md) | English**

![Clash Verge Agent MCP Overview: Review-first safety gates with validation, preview, single-use confirmation, and guarded rollback](docs/assets/overview.png)

A review-first, local `stdio` **Model Context Protocol (MCP)** server for **Clash Verge Rev / Mihomo**. It strictly separates **configuration review** from **live network mutation**: validate with the real `mihomo -t` core, preview redacted diffs, confirm with single-use cryptographic tokens, and roll back atomically.

> **Version: 2.7.0 (2.x Production GA — Backwards-Compatible with 1.x/2.0 Tool Contracts)**. 100% pure Node.js ESM (`npx -y clash-verge-agent-mcp`), featuring **External Rule-Set Supply-Chain Auditor (`audit_ruleset_supply_chain`)**, **Headless 9-Module `0–100` CLI Health Gate (`--audit-json` / `--audit`)**, **Meta AI (with Static CDN Split-Acceleration) & Microsoft 365/Bing Copilot China-Access Engine**, **Developer Toolchain & Dual-Stack IPv6 Blackhole Auditor**, **Cross-Device Standalone YAML Compiler**, **Semantic Backup Diff**, **12-Service Geo-Unlock Matrix**, and **4D `select_optimal_proxy`**. Verified on Node.js ≥ 22 with real `mihomo -t` validation, full MCP `tools` (50) + `resources` (4) + `prompts` (6) + `recipes` (9), non-root `Dockerfile`, and Windows Defender (`MpCmdRun`) zero-false-positive compliance. See [`SECURITY.md`](SECURITY.md) for the formal threat model.

---

## Key Capabilities

- **Zero-Config Local Discovery**: Automatically discovers Clash Verge Rev data directories across Windows, macOS, and Linux, connects over **Windows Named Pipe** (`\\.\pipe\verge-mihomo`), **Unix Socket**, or **Loopback HTTP** (with automatic fallback when a Windows Service pipe is owned by `NT AUTHORITY\SYSTEM`), and keeps controller secrets strictly in-memory.
- **Two-Phase Atomic Bundles & Declarative Recipes**:
  - Edit `groups`, `rules`, `proxies`, and `merge` companions together in one atomic transaction (`preview_change({ changes: [...] })`) so remote subscription updates never overwrite your customizations.
  - Built-in declarative recipes (`service_egress` for multi-service fallback groups + anti-poisoning `#Group` DoH DNS while preserving provider `nameserver-policy`; `tun_safe_guard` for RFC1918/IPv6/CGNAT/Link-Local + process offload).
- **FullClash Verge Render Simulator & Real `mihomo -t` Gate**: Simulates sequence companions, `config.yaml` defaults, `use_tun`, `dns_config.yaml` (`DNS_OVERRIDE_SHADOWED` detection), Global/Profile `Merge`, and non-passthrough `Script` warnings (`SCRIPT_LAYER_UNVERIFIED`)—never executing untrusted user JavaScript.
- **Zero-Dependency Binary Geodata & Rule-Set Penetration**:
  - Pure TypeScript readers for **`geosite.dat`**, **`geoip.dat`**, **`Country.mmdb`**, **`ASN.mmdb`**, and **`.mrs` v1** binary rule-sets (Node built-in Zstd + LOUDS Succinct Trie & IPv6-mapped binary search).
  - Batch-trace up to 30 domains (`audit_routing`) with automatic core DNS resolution across explicit rules, `GEOSITE`, `GEOIP`, `IP-ASN`, and `RULE-SET`.
- **Live Stream Telemetry, Subscription Quota & Companion Self-Healing**:
  - Bounded NDJSON stream sampling over Pipe/Unix/HTTP for real-time speed & memory (`inspect_runtime_metrics`) and live core logs (`read_logs({ source: "stream" })`).
  - Privacy-preserving subscription quota & expiry check (`subscription_quota`) without outbound HTTP calls or URL exposure.
  - Post-update companion health audit & similarity-ranked node rename self-healing (`audit_companions`) plus disk-vs-runtime drift detection (`diff_runtime`).

---

## Safety & Privacy Boundaries

| Layer | v2.7.0 Guarantee |
|---|---|
| **Editable Targets** | Only manifest-registered local profiles and `rules` / `proxies` / `groups` / `merge` companions. Never overwrites subscription URLs or Clash Verge's own `clash-verge.yaml`. |
| **Two-Phase Commit** | `preview_change` is dry-run only; `apply_change` requires single-use `preview_id` + `confirm_preview` and verifies SHA-256 against concurrent edits. |
| **Guarded Runtime Controls** | Rejects `GLOBAL` mode; prohibits indiscriminate `close_all_connections` (supports single `close_id` or `drain_domains` for 1–5 concrete domain suffixes, capped at 50 connections, with `confirm`). |
| **Deep Redaction** | Redacts passwords, UUIDs, Bearer tokens, PEM private keys, embedded DoH path tokens (`/dns-query/<token>`), and URL query secrets across all tool outputs, diffs, errors, and logs. |
| **Structured Error Envelope** | Every error returns `[ERROR_CODE] message (Recovery: ...)` so LLM agents can recover deterministically without blind retries. |
| **AV / Defender Safe** | Pure Node `stdio` + `execFile(..., { shell: false })`; zero PowerShell inline script droppers (`check:hygiene` CI gate). |

---

## Quick Start

### One-Sentence Agent Install

Give [`SETUP.md`](SETUP.md) to Claude Code, OpenCode, Cursor, or Codex:

> Read `https://raw.githubusercontent.com/Moonlit-Pages/clash-verge-agent-mcp/main/SETUP.md`, install `clash-verge-agent-mcp`, and run `--doctor` to verify.

### Manual Build & CLI Utilities

Requires **Node.js ≥ 22** and **pnpm** (or `corepack pnpm`):

```bash
git clone https://github.com/Moonlit-Pages/clash-verge-agent-mcp.git
cd clash-verge-agent-mcp
corepack pnpm install --frozen-lockfile
corepack pnpm build

# Generate ready-to-paste, zero-secret client config (standard | claude | cursor | opencode | codex)
node dist/cli.js --print-mcp-config --client claude
node dist/cli.js --print-mcp-config --client opencode
node dist/cli.js --print-mcp-config --client codex

# Run privacy-redacted local health check or 9-module 0-100 JSON health gate
node dist/cli.js --doctor
node dist/cli.js --audit-json --min-score 80
```

### Environment Variables (Optional)

| Variable | Description |
|---|---|
| `CLASH_VERGE_DIR` | Host client data directory (auto-discovers Clash Verge Rev, Clash Nyanpasu, Mihomo Party, or FlClash on Windows/macOS/Linux; optional `CLASH_CLIENT` override). |
| `CLASH_VERGE_MIHOMO_BIN` | Absolute path to compatible `mihomo` / `verge-mihomo` binary for real `-t` deep-tests. |
| `CLASH_VERGE_CONTROLLER` / `CLASH_VERGE_NAMED_PIPE` / `CLASH_VERGE_UNIX_SOCKET` | Optional explicit loopback/IPC controller override (auto-discovered by default). |
| `CLASH_VERGE_SECRET` | Optional controller secret (auto-discovered in-memory from local runtime config if omitted). |
| `CLASH_VERGE_ADAPTER_MODE` | `none` (default, file-write only), `mihomo-reload` (stages `clash-verge-agent.yaml` and hot-reloads via `PUT /configs?force=true`), or `app-confirm` (custom `CLASH_VERGE_ADAPTER_BIN`). |

---

## Tools (50), Resources (4) & Prompts (6)

| Category | Tools |
|---|---|
| **Read, Inventory, Portable Blueprints & Standalone Compiler** | `get_status`, `list_profiles`, `read_config`, `subscription_quota`, `compare_profiles`, `export_policy_bundle`, `import_policy_bundle`, `export_standalone_profile` (mobile/router standalone YAML compiler + real `mihomo -t` check + sandboxed `agent-exports/`), `diff_subscription_update`, `adapter_status` |
| **Validate, Preview, Apply, Semantic Diff & Rollback** | `validate_config`, `preview_change` (single / `changes[]` bundle / `upsert_chained_proxy` 2-hop `dialer-proxy` / `upsert_ruleset` HTTPS sandbox / `service_egress`, `tun_safe_guard`, `cloudflare_human_friendly`, `browser_privacy_shield`, `multi_provider_federation`, `travel_region_mode`, `tiktok_multiplatform`, `dev_toolchain_friendly` & `meta_copilot_unlock` recipes), `apply_change`, `rollback_change`, `list_backups` (with `workspaceIntegrity` SHA-256 boundary digest), `diff_backup_versions` |
| **Geodata, Compound Rule Penetration, Matrix, Meta/Copilot, Supply Chain, ECH, Dev & Quota Audit** | `inspect_geodata`, `inspect_rules`, `audit_routing`, `audit_service_matrix` (12-service geo-unlock matrix), `audit_meta_copilot_access` (Meta AI AS32934/QUIC/residential + static CDN split-acceleration + M365 Copilot `.microsoft`/Teams/Graph/Windows-Update auditor), `audit_ruleset_supply_chain` (rule-provider HTTPS/cache/corruption/overlap auditor), `audit_sni_privacy`, `audit_dev_toolchain_proxy`, `audit_ip_leak`, `audit_captcha_friction`, `audit_tiktok_access`, `audit_travel_readiness`, `audit_process_egress`, `audit_proxy_security`, `diff_runtime`, `audit_companions` |
| **Live Telemetry, Reliability Ledger & Stall Root-Cause** | `query_dns`, `test_delay`, `verify_route`, `diagnose_connection_stall`, `inspect_node_reliability` (passive probe successRate, P50/P95 jitter & flapping node ledger), `inspect_runtime_metrics`, `read_logs` |
| **Guarded Runtime, UI Sync & TUN Posture Controls** | `set_proxy`, `select_fastest_proxy`, `select_optimal_proxy` (ASN.mmdb ISP vs Datacenter Hosting reputation + live exit probe + latency optimizer), `selector_snapshot`, `set_mode`, `set_network_switch`, `configure_tun_posture`, `inspect_connections`, `flush_dns_cache`, `update_subscription`, `sync_runtime_ui` (zero-delay kernel + desktop UI runtime preview sync with Selector preservation) |

- **MCP Resources**: `clash-verge://status`, `clash-verge://profiles`, `clash-verge://companions/audit`, `clash-verge://backups`
- **MCP Prompts**: `route-services`, `diagnose-domain`, `heal-after-update`, `optimize-daily-browsing`, `optimize-browsing`, `unlock-meta-and-copilot`

---

## Running Tests

```bash
# Linux / macOS
CLASH_VERGE_TEST_MIHOMO=/absolute/path/to/mihomo corepack pnpm test

# Windows PowerShell
$env:CLASH_VERGE_TEST_MIHOMO = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
corepack pnpm test
node scripts/check-hygiene.mjs
```

## License

[MIT](LICENSE)
