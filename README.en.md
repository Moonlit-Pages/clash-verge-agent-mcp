# Clash Verge Agent MCP

**[简体中文](README.md) | English**

![Clash Verge Agent MCP v2.8.0 Overview: The Quiet Airlock — Two-Phase Atomic Transactions, 12-Service Geo-Unlock, 4D Optimal Proxy & Cross-Device Compiler, Supply-Chain & Rule Compaction](docs/assets/overview.webp)

A review-first, local `stdio` **Model Context Protocol (MCP)** server for **Clash Verge Rev and Mihomo-based clients**. Built around **"The Quiet Airlock"** safety philosophy, it strictly separates **configuration review** from **live network mutation**: synthesize the full client render pipeline, deep-test every candidate with the real `mihomo -t` binary, redact all credentials, commit with single-use cryptographic tokens, and roll back atomically.

> **Version: `2.8.0` (2.x Production GA — 100% Backwards-Compatible with 1.x/2.0 Tool Contracts)**
> - **Pure Node.js ≥ 22 ESM (Zero Python Dependencies)**: Zero-install startup via `npx -y clash-verge-agent-mcp` and non-root `Dockerfile`.
> - **Protocol Surface**: **51 Tools** · **4 Resources** · **6 Guided Prompts** · **9 Declarative Recipes** · **10-Module `--audit-json` Headless CLI Health Gate**.
> - **Multi-Client & Cross-Device**: Unified driver for **Clash Verge Rev, Clash Nyanpasu, Mihomo Party, and FlClash**, opt-in **OpenWrt LAN Gateway Read-Only Mode**, plus a real-`mihomo -t`-validated **Standalone YAML Compiler** for **Android CMFA, iOS Stash, and OpenWrt OpenClash**.
> - **Release Verification**: **39/39 real-`mihomo` integration tests passing**, `check-hygiene` zero-PII/anti-ClickFix CI gate, and **Windows Defender (`MpCmdRun`) zero-threat compliance**. See [`SECURITY.md`](SECURITY.md) for the formal threat model.

---

## System Architecture & Core Capabilities

![Clash Verge Agent MCP v2.8.0 System Architecture: AI Hosts & CLI Gate, The Quiet Airlock Zero-Secret Sandbox Engine, and Multi-Client / Cross-Device Targets](docs/assets/architecture.webp)

1. **Two-Phase Cryptographic Airlock & Semantic Transaction Diff**:
   - Edits target local profiles or companion layers (`rules`, `groups`, `proxies`, `merge`, and Mihomo Party `override/`) so remote subscription updates never wipe customizations.
   - Double-`lstat` TOCTOU read-consistency guards, zero-secret `workspaceIntegrity` SHA-256 boundary digests (`list_backups`), semantic rule-shift/group/DNS transaction comparisons (`diff_backup_versions`), and guarded `rollback_change`.
2. **12-Service Geo-Unlock Matrix & Regional Access Engines**:
   - `audit_service_matrix` scans **OpenAI/ChatGPT, Anthropic/Claude, Google/Gemini, Meta AI (`meta.ai`), Microsoft 365 & Bing Copilot, YouTube, TikTok, Netflix, Disney+, Spotify, Meta Social, and GitHub & Copilot** in parallel for geo-ban conflicts and main-vs-CDN split egress.
   - `audit_meta_copilot_access` + `meta_copilot_unlock`: 5-layer Meta AI protection (`mvfst` QUIC block, `AS32934`/`GEOIP,facebook` pure-IP catch-all against browser Secure-DNS bypass, `?hatch_aymh_complete=1` redirect alignment, WhatsApp & **`fbcdn.net` static CDN split-acceleration**, and zero-secret dual `Chain+Direct` residential ISP mounting) + full M365 Copilot `.microsoft` brand-TLD & `Teams`/`Graph` alignment overriding subscription `microsoft.com,DIRECT` leaks while preserving Windows Update `DIRECT`.
   - `audit_tiktok_access` + `tiktok_multiplatform`: hoists all 22 TikTok & ByteDance Overseas `TTNet` HTTP-DNS/Gecko domains above `127.0.0.0/8` to defeat `127.0.0.1` DNS-poisoning hijacks and HK regional blocks.
3. **4D Optimal Proxy Selector & 2-Hop `dialer-proxy` Chaining**:
   - `select_optimal_proxy` combines live latency, `ASN.mmdb` + `probe_active_exit` residential ISP vs datacenter hosting reputation, `A/B/C/F` MITM/cipher security grades, and historical P95 jitter from `inspect_node_reliability`.
   - `upsert_chained_proxy` orchestrates loop-free (`DIALER_PROXY_CYCLE`-checked) 2-hop transit-to-residential landing chains.
4. **Modern ECH / SNI Privacy, Leak Guard & Developer Toolchain Harmony**:
   - `audit_sni_privacy` probes live DNS RR Type-65 (`HTTPS` `ech=`) passthrough, plaintext DNS ECH-stripping risks, and `sniffer.override-destination` collisions with ECH outer SNIs.
   - `audit_dev_toolchain_proxy` + `dev_toolchain_friendly` resolves Docker/WSL2 `fake-ip-filter` gaps, Git SSH `TCP:22` mismatches, and **dual-stack IPv6 Happy Eyeballs AAAA blackholes** on IPv4-only exits.
   - `audit_process_egress` profiles per-executable proxy quota consumption (stripping user paths) to offload P2P/BitTorrent, domestic apps, OS updaters, and high-multiplier drains.
5. **External Rule-Set Supply Chain & Rule Hit-Efficiency Compactor (`v2.7` – `v2.8`)**:
   - `audit_ruleset_supply_chain` inspects `rule-providers` and `./ruleset/` caches for non-HTTPS sources, 0-entry / HTML error-page corrupted payloads, stale caches, oversized plaintext rulesets, and `≥50%` duplicate overlaps.
   - **`audit_rule_efficiency` (`v2.8.0`)** combines live `/rules` `hitCount` telemetry with prefix/keyword/`geosite.dat`-rootDomain/CIDR subsumption analysis to flag exact duplicates, permanently shadowed dead rules, high-severity companion target conflicts, weighted scan depth, and safe companion compaction previews (`suggestedPreviewArgs`).

---

## Quick Start & Headless 10-Module Health Gate

### Zero-Install `npx` Config

```json
{
  "mcpServers": {
    "clash-verge": {
      "command": "npx",
      "args": ["-y", "clash-verge-agent-mcp"]
    }
  }
}
```

### Build from Source & CLI Utilities

Requires **Node.js ≥ 22** and **pnpm** (or `corepack pnpm`):

```bash
git clone https://github.com/Moonlit-Pages/clash-verge-agent-mcp.git
cd clash-verge-agent-mcp
corepack pnpm install --frozen-lockfile
corepack pnpm build

# Generate zero-secret client config (standard | claude | cursor | opencode | codex)
node dist/cli.js --print-mcp-config --client claude
node dist/cli.js --print-mcp-config --client opencode
node dist/cli.js --print-mcp-config --client codex

# Run 6-check doctor or 10-module zero-PII 0-100 health gate (Markdown or pure JSON)
node dist/cli.js --doctor
node dist/cli.js --audit
node dist/cli.js --audit-json --min-score 80
```

---

## Tools (51), Resources (4), Prompts (6) & Recipes (9)

| Category | Tools |
|---|---|
| **Inventory, Portable Blueprints & Standalone Compiler (10)** | `get_status`, `list_profiles`, `read_config`, `subscription_quota`, `compare_profiles`, `export_policy_bundle`, `import_policy_bundle`, `export_standalone_profile` (`android_cmfa` / `ios_stash` / `openwrt_openclash` / `mihomo_generic`), `diff_subscription_update`, `adapter_status` |
| **Validate, Preview (9 Recipes), Apply, Semantic Diff & Rollback (6)** | `validate_config`, `preview_change` (`service_egress`, `meta_copilot_unlock`, `tiktok_multiplatform`, `dev_toolchain_friendly`, `cloudflare_human_friendly`, `browser_privacy_shield`, `tun_safe_guard`, `multi_provider_federation`, `travel_region_mode`), `apply_change`, `rollback_change`, `list_backups`, `diff_backup_versions` |
| **Matrix, Unlock, Privacy, Supply Chain & Rule Compaction Audits (17)** | `inspect_geodata`, `inspect_rules`, `audit_routing`, `audit_service_matrix` (12 services), `audit_meta_copilot_access`, `audit_tiktok_access`, `audit_sni_privacy`, `audit_ip_leak`, `audit_captcha_friction`, `audit_dev_toolchain_proxy`, `audit_process_egress`, `audit_ruleset_supply_chain`, `audit_rule_efficiency` (**new in v2.8.0**), `audit_proxy_security`, `audit_travel_readiness`, `audit_companions`, `diff_runtime` |
| **Live Telemetry, Reliability Ledger & Stall Root-Cause (7)** | `query_dns`, `test_delay`, `verify_route`, `diagnose_connection_stall`, `inspect_node_reliability`, `inspect_runtime_metrics` (with P50/P95 throughput), `read_logs` |
| **Guarded Runtime, 4D Selector, UI Sync & TUN Posture (11)** | `select_optimal_proxy`, `select_fastest_proxy`, `set_proxy`, `selector_snapshot`, `set_mode`, `set_network_switch`, `configure_tun_posture`, `inspect_connections` (with brand-TLD `drain_domains`), `flush_dns_cache`, `update_subscription`, `sync_runtime_ui` |

- **MCP Resources**: `clash-verge://status`, `clash-verge://profiles`, `clash-verge://companions/audit`, `clash-verge://backups`
- **MCP Prompts**: `route-services`, `diagnose-domain`, `heal-after-update`, `optimize-daily-browsing`, `optimize-browsing`, `unlock-meta-and-copilot`

---

## Running Tests

```bash
# Linux / macOS
CLASH_VERGE_TEST_MIHOMO=/absolute/path/to/mihomo corepack pnpm test
node scripts/check-hygiene.mjs

# Windows PowerShell
$env:CLASH_VERGE_TEST_MIHOMO = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
corepack pnpm test
node scripts/check-hygiene.mjs
```

## License

[MIT](LICENSE)
