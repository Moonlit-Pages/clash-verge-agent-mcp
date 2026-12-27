# 安装与接入

要求 Node ≥22（当前构建用 TypeScript 5.9、yaml 2.9.1、MCP SDK 1.32.3、zod 4.6.7，`pnpm-lock.yaml` 锁版本）、已安装 Clash Verge Rev 和与其兼容的 mihomo 可执行文件。包没有上传到 npm，也没有声称自动支持所有 OS/Tauri 版。

1. 在可信路径 clone 或解压仓库，`corepack pnpm install --frozen-lockfile && corepack pnpm build`。`corepack pnpm test` 需要 Node；测试使用本地临时目录和 loopback fixture。若使用机器上 mihomo，设 `CLASH_VERGE_TEST_MIHOMO=/ABS/PATH/mihomo`，或用测试脚本显式指向已安装内核；无内核时部分用例会因缺少内核而失败，实际 core deep-test 应以现场内核为准。
2. 将 `CLASH_VERGE_DIR` 设置到真实 Clash Verge 的 App 数据目录（见 README 按 OS 计算的路径）。`CLASH_VERGE_MIHOMO_BIN` 设置到**与 App 所用版本相同或兼容**的本机绝对路径。
3. Controller：支持**零配置进程内只读自动发现**（优先读取 `CLASH_VERGE_DIR` 下 `clash-verge.yaml` / `config.yaml` 中的 Windows Named Pipe `\\.\pipe\*`、Unix Socket 或回环 HTTP 端点与 `secret`，密钥仅驻留进程内存发往本机内核，绝不回显）；也可通过 `CLASH_VERGE_CONTROLLER`、`CLASH_VERGE_NAMED_PIPE`、`CLASH_VERGE_UNIX_SOCKET`、`CLASH_VERGE_SECRET` 显式覆盖，兜底尝试 `127.0.0.1:9097`。
4. **secret** 在受保护的进程 env/client secret 里，不入 `README`、`SKILL.md`、仓库、MCP 工具日志。服务不输出密钥；`raw_yaml` 的输入可以从同一客户端获得并直接交给 preview，但不应进入公共 transcript。
5. 新建 client session 后先 `get_status`、`list_profiles`；确认能看到 profile 和 runtime mixed-port，再做任何确认。安装命令各异，具体 host's docs 优先。

## DeepSeek Harness

此仓库不是可直接 `plugin_manager` 自动启用的 DSH bundle，不把其他 agent 的 skill 当成 DSH 的注册成品。使用本机 DSH 原生 MCP profile 配置入口时，给 stdio 客户端 `command: node`、绝对 `dist/cli.js`、独立 env 及 `CLASH_VERGE_DIR`。按 DSH 版本将 `skills/clash-verge-config/SKILL.md` 注册到当前用户 skill 目录（仅本地用户已授权目录）；如果 profile 没有技能装载入口，需要用户明确授权改 profile 或将该 skill 作为项目规则由客户端读取，不能声称自动出现。成功判据：真实 MCP tools 列表 14 个，只读调用成功，skill 目录中出现 `clash-verge-config`，而非只看到文本文件。本仓库不自动修改你正在使用的会话/profile/HANDOFF。

## 其他 Agents

- Claude Code: `~/.claude/skills/clash-verge-config/` 或项目 `.claude/skills`，MCP 用 `~/.claude.json` 项目/用户注册或 `claude mcp add ...`。
- Codex: `~/.agents/skills/clash-verge-config/` 或配置 `[[skills.config]] path=...` 的对应可用字段（需查当时版本，不编造）；MCP server 配置在它的 native config。`mcp.stdio.json` 仅是标准 JSON 示例，CLI 文件名依赖 host。
- 其他宿主使用其“stdio MCP + SKILL.md discovery”原生入口。以 `tools/list` 为验证，不靠复制插件模板宣称接入成功。

## 已配置适配器（可选、未实装平台绑定）

`CLASH_VERGE_ADAPTER_MODE=app-confirm` + 绝对 `CLASH_VERGE_ADAPTER_BIN`，由本机用户安装并批准。它必须在当前 Tauri/Verge Rev 版本中验证受信 IPC 协议、调用 App 侧的能力来重新生成/验证/应用配置；不要让 Node 服务调用任意 shell 或把 App 内部 Tauri 标识当作稳定权限。协议在 `IMPLEMENTATION.md`。`adapters/tiny-switch.mjs` 是测试证据夹具，不是原生 adapter，不能代替应用。

## 许可

本独立项目代码为 MIT。引用的项目/文档版权归原主，不收集用户数据。代理节点、服务账户、网络出口和用户上传的 YAML 由用户自行负责；服务本身没有上传/遥测流程。
