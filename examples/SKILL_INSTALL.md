# Skill 安装位置

- Claude Code 项目：`.claude/skills/clash-verge-config/SKILL.md`；个人：`~/.claude/skills/clash-verge-config/SKILL.md`。
- Codex：`~/.agents/skills/clash-verge-config/SKILL.md`（或在支持该目录的宿主配置中注册仓库的 `skills/clash-verge-config/`）。若宿主有原生 skill 安装器，将整个目录复制，而非只放正文。
- DeepSeek Harness：本机支持按 profile 安装带 `SKILL.md` 的插件/bundle，或使用 profile/项目已有的技能发现目录。本仓库的 `skills/clash-verge-config/` 是独立技能素材，不是自动启用的 DSH bundle；应通过实际的插件/技能注册器安装并验证技能索引后再使用。
- 将 `examples/mcp.stdio.json` 中的路径换为实际安装的绝对路径，并让用户通过自己的 secret 存储设置环境值。不要写进仓库。注册 MCP 后新建一个工具列表会话；先只执行 `get_status` 和 `list_profiles`，验证工具可用，再按需确认操作。
