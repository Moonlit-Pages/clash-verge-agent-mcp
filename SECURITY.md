# Security Policy & Threat Model (`v2.x`)

## Supported Versions

| Version | Supported |
|---|---|
| `2.x` | Yes (current GA line, backwards-compatible with 1.x tool contracts) |
| `1.x` | Security fixes only |
| `< 1.0.0` | No (upgrade to `>= 2.0.0`) |

## Core Security Architecture

`clash-verge-agent-mcp` is designed under the assumption that LLM agents can hallucinate parameters, misinterpret rules, or accidentally echo tool outputs into cloud transcripts. Five defense-in-depth layers enforce safety:

1. **Local-Only Control Surface**:
   - Communicates exclusively over `stdio` JSON-RPC with the MCP host, and contacts `mihomo` strictly over **Windows Named Pipe** (`\\.\pipe\*`), **Unix Domain Socket**, or **Loopback HTTP** (`127.0.0.1` / `localhost` / `[::1]`).
   - Non-loopback controller URLs, URL-embedded credentials, and path traversal characters are rejected before opening any socket.

2. **Two-Phase Cryptographic Commit & Atomic Rollback**:
   - Persistent edits are restricted to manifest-registered local profiles and `rules` / `proxies` / `groups` / `merge` companions. Subscription URLs and Clash Verge's own `clash-verge.yaml` are never overwritten.
   - `preview_change` performs full Clash Verge render synthesis + real `mihomo -t` deep-testing and issues single-use `preview_id` and `confirm_preview` tokens bound to source and candidate SHA-256 digests.
   - `apply_change` acquires an exclusive lock (with dead-PID stale lock recovery), verifies unchanged base hashes, writes atomically via temp-file + `fsync` + `rename`, and records rollback metadata.

3. **Zero Untrusted Code Execution & Anti-AV False-Positive Design**:
   - JavaScript `Script` companions are **never executed** by this server; non-passthrough scripts emit `SCRIPT_LAYER_UNVERIFIED` warnings for human review.
   - Child process execution (`mihomo -t`) uses `execFile(..., { shell: false, windowsHide: true })` with sanitized proxy environment variables.
   - Repository hygiene (`scripts/check-hygiene.mjs`) blocks ClickFix-style inline PowerShell script droppers, hardcoded secrets, and user home paths.

4. **Guarded Runtime Operations**:
   - `GLOBAL` mode is rejected (`[POLICY_REJECTED]`) in both persistent configs, runtime switches, and `selector_snapshot`.
   - Indiscriminate `DELETE /connections` (bulk close-all) is not exposed; connection teardown is limited to a single `close_id` or `drain_domains` (1–5 concrete domain suffixes, capped at 50 connections) with explicit `confirm`.

5. **Deep Credential Redaction**:
   - Passwords, UUIDs, Bearer tokens, WireGuard keys, PEM private keys, embedded DoH path tokens (`/dns-query/<token>`), and URL query secrets (`?token=...`) are redacted across all tool responses, diffs, logs, and structured error envelopes.
   - Auto-discovered local controller secrets remain strictly in-memory.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/Moonlit-Pages/clash-verge-agent-mcp/security/advisories/new) rather than public issues. Do not include real subscription URLs, node passwords, or controller secrets in reports (`node dist/cli.js --doctor` produces a privacy-redacted diagnostic summary).
