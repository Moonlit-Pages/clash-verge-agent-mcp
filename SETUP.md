# SETUP.md — Agent One-Sentence Installation Guide

> Give this file to your AI coding agent (Claude Code, OpenCode, Cursor, Codex, etc.):
> **"Install clash-verge-agent-mcp following `SETUP.md` and run `--doctor` to verify."**

## Security Rules for the Installing Agent

1. **Zero Secret Persistence**: Do **not** read `config.yaml` to copy `secret` into client JSON configs. `clash-verge-agent-mcp` automatically discovers the local Clash Verge data directory, Named Pipe / Unix Socket / Loopback controller, and `secret` in-memory at runtime.
2. **Windows Defender Safety**: Never run inline PowerShell here-string script droppers to probe the controller. Always use `node dist/cli.js --doctor` and `node dist/cli.js --print-mcp-config`.
3. **Merge Configs Safely**: Back up the user's existing MCP client config before merging the `"clash-verge"` server entry; never overwrite unrelated `mcpServers`.

## Step 1: Clone & Build (Requires Node.js >= 22)

```bash
git clone https://github.com/Moonlit-Pages/clash-verge-agent-mcp.git
cd clash-verge-agent-mcp
corepack pnpm install --frozen-lockfile
corepack pnpm build
```

*(If `pnpm` is already installed globally, `pnpm install --frozen-lockfile && pnpm build` works directly.)*

## Step 2: Generate Zero-Secret Client Config Snippet

Run the built-in config generator (uses forward-slash paths automatically on Windows to avoid JSON escaping errors):

- **Claude Code / Cursor / Claude Desktop**:
  ```bash
  node dist/cli.js --print-mcp-config --client claude
  ```
- **OpenCode**:
  ```bash
  node dist/cli.js --print-mcp-config --client opencode
  ```
- **Codex (`~/.codex/config.toml`)**:
  ```bash
  node dist/cli.js --print-mcp-config --client codex
  ```

Merge the printed JSON entry into the host client's configuration file (e.g., `~/.claude.json`, `~/.cursor/mcp.json`, or `~/.config/opencode/opencode.json`).

## Step 3: Install the Companion Skill (Recommended)

Copy `skills/clash-verge-config/SKILL.md` into your agent's skill discovery directory:
- **OpenCode**: `~/.config/opencode/skills/clash-verge-config/SKILL.md`
- **Claude Code**: `~/.claude/skills/clash-verge-config/SKILL.md`
- **Codex**: `~/.agents/skills/clash-verge-config/SKILL.md`

## Step 4: Verify Local Health (Zero-Leak Doctor)

```bash
node dist/cli.js --doctor
```

Confirm `Control Plane Ready: YES`, then ask the user to reload/restart their MCP client session.
