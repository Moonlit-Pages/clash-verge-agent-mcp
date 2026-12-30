# Clash Verge Agent MCP

**简体中文 | [English](README.en.md)**

![Clash Verge Agent MCP 信息图：手改 YAML 怕写错、让 Agent 直接改怕乱来；通过校验、预览、确认与回滚组成的安全闸，让配置改动可审阅、可回溯](docs/assets/overview.png)

让 AI Agent 通过 MCP 读取、审阅并受控修改 Clash Verge Rev 配置。这是一个本地 `stdio` MCP 服务：把**审阅配置**与**改变运行时网络**分开，先预览、再确认、可回溯。

> **适用版本：2.7.0（2.x 正式生产版 GA，向后完全兼容 1.x/2.0 全量工具契约）**。100% 纯 Node.js ESM（零 Python 依赖），支持 `npx -y clash-verge-agent-mcp` 零安装启动，**一套安全闸通吃 Clash Verge Rev、Clash Nyanpasu、Mihomo Party、FlClash 与家庭 OpenWrt 旁路由只读巡检**；已验证 Node.js ≥22、真实 `mihomo -t` 校验、双 `lstat` TOCTOU 读一致性防护与零内容工作区边界指纹、完整 MCP `tools`(50) / `resources`(4) / `prompts`(6) / `recipes`(9) 协议、**外部规则集供应链守卫（`audit_ruleset_supply_chain`）与 `--audit-json` 9 模块无头综合健康门禁 CLI**、**Meta AI（含静态 CDN 动静分离加速）与 Microsoft 365/Bing Copilot 中国区全链路解锁引擎**、开发者工具链与双栈 IPv6 黑洞审计、跨端单文件 YAML 编译器、历史事务语义级 Diff 以及 Windows Defender 零误报安全规范。部署前请先阅读[安全边界](#安全边界)与 [`SECURITY.md`](SECURITY.md)。

## 它能做什么

- **读取与零配置接入**：查看 Clash Verge Rev 的 profile、当前选择、原始配置片段、关联增强项、备份漂移状态、脱敏日志尾部，以及实时规则、代理组、连接和控制器状态；支持**进程内只读自动发现本地 Pipe / Unix Socket / Loopback 控制器与密钥**（免手动开启 9097 TCP 端口）。
- **只读诊断、遥测与自愈闭环**：内置 `node dist/cli.js --doctor` 隐私脱敏体检、`inspect_runtime_metrics`（实时网速 `/traffic`、内核内存 `/memory` 与进程流量 Top 榜采样）、`subscription_quota`（零联网读取订阅流量用量与到期时间）、`audit_routing`（批量域名自动解析 IP + 跨 GeoSite/GeoIP/MMDB/`.mrs` 分流全追踪）、`audit_companions`、`compare_profiles`、`diff_runtime`、`query_dns`、`test_delay`、`verify_route`、`read_logs`（支持磁盘日志与实时 `/logs` 流采样）与 `list_backups`。
- **校验**：检查 YAML 语法与规则语义；配置同版本 `mihomo` 后，对每个候选配置执行真实 `-t` 校验。
- **预览**：生成候选文件、备份和脱敏 diff，支持**声明式场景配方（`recipe: "service_egress" | "tun_safe_guard"`）**、**跨 `groups` / `rules` / `merge` 多文件原子事务（Bundle）**、面向远程订阅配套层的结构化动作（`upsert_group`、`prepend_rules`、`remove_rules`、`configure_dns`）、单域名指定节点/直连、进程分流、局域网守护、受限字段 patch、完整 YAML 和基于备份的候选，内置 Clash Verge 渲染管线模拟与 UI DNS 覆写/Script 冲突预警。
- **确认后应用**：只写入 App 清单登记的本地 profile 及其 `rules` / `proxies` / `groups` / `merge` 配套文件；支持单文件或多文件 Bundle 原子写入、冲突检测、备份日志和受保护一键回滚。
- **运行时控制**：切换已有显式 Selector、临时切换 `rule` / `direct` 模式、检查连接和规则（穿透 `GEOSITE` / `GEOIP` / 本地 `RULE-SET`）、关闭单条连接或按明确域名后缀受控排空旧连接池（`drain_domains`）、刷新已存在的本地 provider。
- **开关意图**：备份并写入 `verge.yaml` 中的系统代理 / TUN 开关；**不会**代替 App 或操作系统实际创建 TUN、安装系统代理或提权。
- **附带 Skill**：[`clash-verge-config`](skills/clash-verge-config/SKILL.md) 约束 Agent 的调用顺序、确认流程与“不影响日常上网”的检查方法。

## 安全边界

| 层面 | 2.7.0 的行为 |
|---|---|
| 编辑对象 | 只编辑 `profiles.yaml` 登记的**本地** profile、限定配套项（`rules` / `proxies` / `groups` / `merge`）及 `configure_tun_posture` 下的受控 TUN 块（`strict-route`、`route-exclude-address`、`stack` 等两阶段备份/回滚）；不改订阅 URL。 |
| 两阶段提交 | `preview_change` 只生成候选、备份与票据；`apply_change` 必须使用对应的 `preview_id` 和 `confirm_preview`，票据一次性使用。 |
| 文件安全 | 校验原文件哈希、加锁（含僵尸锁 PID 自愈）、原子替换、维护 journal 并自动 GC 过期未应用预览；回滚要求当前文件仍匹配已应用版本，避免覆盖后来的手工编辑。 |
| 生效与写盘分离 | 默认（`none`）`apply_change` 写文件后返回 `applied:false`，由用户在 UI 重载；用户也可显式启用内置 `CLASH_VERGE_ADAPTER_MODE=mihomo-reload`（将合成产物写入独立 `clash-verge-agent.yaml` 并保留控制面字段后通过 `PUT /configs?force=true` 平滑热重载，不覆盖 Clash Verge 自身的 `clash-verge.yaml`）或外部 `app-confirm` 适配器。 |
| 运行时变更 | `set_proxy` 改变整个共享 Selector，可能影响同组其他流量；`set_mode` 不接受 `global`；禁止无条件批量断流（仅允许按单个 `close_id` 或最多 5 个明确域名后缀 `drain_domains` 且上限 ≤50 条受控排空），不强杀外部进程。 |
| 数据暴露 | 工具输出与日志读取对密码、token、订阅 URL、DoH 路径内嵌 token（`/dns-query/<token>`）、URL query 密钥参数及 PEM 私钥块全量脱敏；控制器只允许本机回环、Unix socket 或 Windows Named Pipe（`\\.\pipe\*`），自动发现的密钥仅驻留进程内存。 |
| 人工确认 | 破坏性工具要求显式 `confirm` 参数，但这只是调用协议的一部分，**不能替代用户的真实授权**。 |
| 结构化错误 | 所有工具失败统一返回 `[ERROR_CODE] message (Recovery: ...)`，便于不同大模型确定性恢复，避免盲目重试。 |

仍存在以下限制：

- **TUN / 系统代理**：`set_network_switch` 只保存 App 配置位，不证明系统捕获已生效；TUN 还需要满足进程规则和显式范围条件，实际开启仍应由用户在 App 中确认。
- **重新加载**：内置可选的 `CLASH_VERGE_ADAPTER_MODE=mihomo-reload` 可通过本地控制器热推送合成配置使内核立即生效（免重启 App），但它不是 Tauri UI 进程本身的 IPC 通知；`app-confirm` 则依赖用户自行安装的外部适配器。
- **订阅**：`update_subscription` 仅刷新控制器中已存在的本地 provider，不下载、创建或重写远程订阅。
- **平台**：已验证 Node + `mihomo -t` + Windows Named Pipe / Loopback fixture；macOS / Linux 的 Unix socket 与 App 路径仍建议按目标机器复核。
- **防杀软误报（Windows Defender `ClickFix` 规避）**：在 Windows 上请始终通过标准 MCP 工具（`verify_route`、`query_dns`、`test_delay`、`read_logs`、`diff_runtime`、`audit_companions`）或 `node dist/cli.js --doctor` 完成验证，**不要**让 Agent 在 PowerShell 命令行拼接内联 here-string 写临时脚本去读 `config.yaml` 的 `secret` 并调 `curl.exe`——该命令行模式会命中 Windows Defender AMSI 的 `Trojan:Win32/ClickFix` 启发式规则。MCP 服务本身由 `node.exe` 以纯 `stdio` + `execFile(..., { shell: false })` 运行，经 Defender `MpCmdRun` 扫描零告警。

## 快速开始

### 要求

- Node.js **22 或更高版本**（本次发布验证使用 24.13.1）
- [pnpm](https://pnpm.io/)（可用 Node 自带的 Corepack：`corepack pnpm`）
- Clash Verge Rev 与一个和它兼容的 `mihomo` 可执行文件；校验与写回使用真实内核，不建议用不兼容版本代替
- 按系统准备 App 数据目录和本机控制器。默认按以下路径解析，也可以用 `CLASH_VERGE_DIR` 覆盖：
  - Windows：`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev`
  - macOS：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev`
  - Linux：`${XDG_DATA_HOME:-~/.local/share}/io.github.clash-verge-rev.clash-verge-rev`

### 构建

```bash
git clone https://github.com/Moonlit-Pages/clash-verge-agent-mcp.git
cd clash-verge-agent-mcp
corepack pnpm install --frozen-lockfile
corepack pnpm build
node dist/cli.js --print-mcp-config --client claude    # 支持 standard | claude | cursor | opencode | codex(TOML)
node dist/cli.js --doctor
node dist/cli.js --audit-json --min-score 80           # 9 模块零隐私 0-100 综合健康评分门禁（支持开机自检/CI）
```

也可以直接把一句话交给 AI Agent 自动完成安装（详见 [`SETUP.md`](SETUP.md)）：
> 读取 `https://raw.githubusercontent.com/Moonlit-Pages/clash-verge-agent-mcp/main/SETUP.md` 安装并运行 `--doctor` 验证。

若本机已安装 pnpm，可将 `corepack pnpm` 替换为 `pnpm`。构建产物 `dist/` 已被 Git 忽略，无需提交。

### 运行测试

测试使用本地临时目录与 loopback fixture，不读取真实 profile。需要兼容的 mihomo 对候选配置执行 `-t`。

```bash
# Linux / macOS
CLASH_VERGE_TEST_MIHOMO=/absolute/path/to/mihomo corepack pnpm test

# Windows PowerShell
$env:CLASH_VERGE_TEST_MIHOMO = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
corepack pnpm test
```

未设置 `CLASH_VERGE_TEST_MIHOMO` 时，测试会尝试 `/tmp/clash-mcp-core/mihomo`；找不到内核时，需要真实内核的用例会失败，这是预期的 release gate，不应跳过。

**发布前验证结果（2026-12-30）**：在 Windows、Node v24.21.0、mihomo v1.19.35（windows amd64）及 Windows Defender `MpCmdRun -ScanType 3` 扫描下运行，38/38 通过（零威胁告警，实机 `--doctor` 6/6 全绿 `Overall Healthy: YES`）。覆盖真实 `-t` 接受/拒绝、**`audit_ruleset_supply_chain`（外部 `rule-providers` 非 HTTPS 防篡改、HTML 错误页空缓存断流、孤立未引用源、悬空 `RULE-SET` 与 `≥50%` 重复重叠率巡检）**、**`--audit-json` / `--audit` 9 模块无头 0–100 健康评分门禁 CLI**、**`audit_meta_copilot_access` + `meta_copilot_unlock`（新增 `fbcdn.net`/`fbsbx.com`/`cdninstagram.com` 静态 CDN 动静分离加速 `offload_meta_static_cdn`，解决低带宽住宅家宽 SOCKS5 加载 `meta.ai` 缓慢问题）**、`audit_dev_toolchain_proxy`、`export_standalone_profile`、`diff_backup_versions`、12 大服务 `audit_service_matrix`、`audit_sni_privacy`、MCP `tools`（50 个工具）/ `resources`（4）/ `prompts`（6）/ `recipes`（9）与 `check:hygiene` 防 ClickFix 门禁。

## 接入 MCP 客户端

将构建后的 `dist/cli.js` 配置为标准输入输出 MCP 服务器。以下是通用 JSON 示例；路径替换为本机绝对路径，Windows 路径中的反斜杠需按 JSON 规则转义：

```json
{
  "mcpServers": {
    "clash-verge": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/clash-verge-agent-mcp/dist/cli.js"],
      "env": {
        "CLASH_VERGE_DIR": "/ABSOLUTE/PATH/clash-verge-app-data",
        "CLASH_VERGE_MIHOMO_BIN": "/ABSOLUTE/PATH/mihomo",
        "CLASH_VERGE_SECRET": "<local-controller-secret>"
      }
    }
  }
}
```

同样的结构位于 [`examples/mcp.stdio.json`](examples/mcp.stdio.json)。部分宿主会展开 `${VAR}`，部分不会；请优先使用客户端的密钥或环境注入功能，不要把真实密钥提交到仓库、issue 或聊天记录。

主要环境变量：

| 变量 | 说明 |
|---|---|
| `CLASH_VERGE_DIR` | 客户端 App 数据目录；省略时自动发现 Clash Verge Rev、Clash Nyanpasu、Mihomo Party 或 FlClash 默认路径（也可用 `CLASH_CLIENT` 指定 `clash-verge-rev\|clash-nyanpasu\|mihomo-party\|flclash`）。 |
| `CLASH_VERGE_MIHOMO_BIN` | 兼容的 `mihomo` 绝对路径。省略时校验会报告 `CORE_NOT_CONFIGURED`；写入前不应绕过真实内核深测。 |
| `CLASH_VERGE_SECRET` | 可选，本机控制器密钥。省略时从 `CLASH_VERGE_DIR` 的运行时配置进程内只读自动发现（永不回显）。 |
| `CLASH_VERGE_CONTROLLER` | 可选，控制器回环地址；省略时自动发现本地 Pipe / Unix Socket / 回环端口，兜底 `127.0.0.1:9097`。 |
| `CLASH_VERGE_NAMED_PIPE` | 可选，Windows Named Pipe 路径（如 `\\.\pipe\verge-mihomo`）。 |
| `CLASH_VERGE_UNIX_SOCKET` | 可选，Unix socket 的绝对路径；用于支持该控制方式的系统。 |
| `CLASH_VERGE_ADAPTER_MODE` / `CLASH_VERGE_ADAPTER_BIN` | 可选重载模式：默认 `none`（仅写盘）；`mihomo-reload`（独立文件平滑热重载并保持 Selector 选择）；`ui-sync`（热重载同时备份并同步客户端运行时预览文件 `clash-verge.yaml` / `clash-nyanpasu.yaml` / `work/config.yaml` 使桌面 UI 视图零延迟一致）；`app-confirm`（调用外部适配器）。 |

Claude Code、Codex、DeepSeek Harness 等宿主的技能目录与注册入口各不相同，请按所用版本的原生 MCP 配置接入（可用 `node dist/cli.js --print-mcp-config` 自动生成零密钥正斜杠配置），并将 [`skills/clash-verge-config`](skills/clash-verge-config/SKILL.md) 放到该宿主认可的位置。一个成功的接入至少应满足：`tools/list` 返回全部 50 个工具，且只读调用 `get_status` / `list_profiles`（或终端运行 `node dist/cli.js --doctor`）能成功。

## 推荐工作流

1. **只读盘点**：先调用 `get_status` 与 `list_profiles`，确认当前 profile、控制器版本、模式和系统捕获状态。
2. **读懂配置**：用 `read_config` 查看原配置或当前关联项；必要时用 `inspect_rules` 和 `inspect_connections` 核对运行时路径。不要假设静态规则与实际出口一致。
3. **校验与预览**：对候选运行 `validate_config`。结构化修改优先用 `preview_change` 的 action；检查 diff、警告、顺序与将被备份的文件。
4. **明确同意后应用**：向用户呈现改动及可能影响，再单独调用 `apply_change` 并传入预览返回的两个票据。不要把 `preview_change` 当成立即生效。
5. **生效与验证**：若结果返回 `applied:false`，请用户在 UI 重载后再用 `get_status` / `read_config` 核对；涉及运行时选择的修改，还应检查实际规则命中、连接链与新连接。
6. **失败处理**：遇到 `TIMEOUT` 或文件变化先重新读取状态，不盲目重试；只有确属本次已应用的备份才能用 `rollback_change`。

可以这样向 Agent 下达只读任务：

> 用 `get_status`、`list_profiles` 和 `read_config` 说明当前配置，再为 `www.example.test` 生成走指定节点的最小修改预览；先不要写入或重载。

只有在审阅预览后，才进一步授权应用。真实设备上的网络变更、开启 TUN / 系统代理、刷新 provider、关闭连接等操作，都应按[验证指南](docs/VALIDATION.md)保留恢复点和对照证据。

## 工具、资源与提示模板一览

共 50 个工具、4 个只读 MCP Resources（`clash-verge://status`、`clash-verge://profiles`、`clash-verge://companions/audit`、`clash-verge://backups`）与 6 个引导式 MCP Prompts（`route-services`、`diagnose-domain`、`heal-after-update`、`optimize-daily-browsing`、`optimize-browsing`、`unlock-meta-and-copilot`）。完整契约见[工具契约](docs/TOOLS.md)。

| 工具 | 作用 | 性质 |
|---|---|---|
| `get_status` | 控制器可用性、传输方式（http/unix/pipe）、版本、模式、TUN / 端口、文件开关 | 只读 |
| `list_profiles` | 列出 profile、当前项和关联信息 | 只读 |
| `read_config` | 读取原始片段、关联增强项或已渲染的运行时规则/组 | 只读、脱敏 |
| `validate_config` | YAML、策略检查与真实内核深测 | 只读 |
| `preview_change` | 生成单文件或多文件 Bundle 候选（支持 `upsert_ruleset` 第三方 HTTPS `.mrs`/`.yaml` 规则集沙箱挂载）、全渲染管线校验与 diff | 写预审文件，不激活 |
| `apply_change` | 用一次性票据原子应用已预览的 profile 或配套 Bundle（可选平滑热重载） | 破坏性、需确认 |
| `rollback_change` | 原子恢复指定已应用的单文件或 Bundle 备份（可选同步热恢复） | 破坏性、需确认 |
| `set_proxy` | 切换一个已有显式 Selector | 影响共享选择器、需确认 |
| `select_fastest_proxy` | 受控单组并发测速择优：支持 `filter_regex`（如仅测 `🇺🇸\|家宽`），默认 `dry_run:true` 返回 Top 5 候选与离线节点；确认后切换并可选配合 `drain_domains` 窄范围刷新旧连接池 | `dry_run:false` 时需确认 |
| `select_optimal_proxy` | 基于 `ASN.mmdb` 信誉评分（自动区分真实宽带 ISP 与机房托管 Hosting ASN，识别国内 IEPL 中转入口）与实测延迟的多维择优，支持 `balanced`/`residential`/`lowest_latency` | `dry_run:false` 时需确认 |
| `set_mode` | 临时切换 `rule` / `direct` | 影响运行时路由、需确认 |
| `set_network_switch` | 备份并写入 `system_proxy` / `tun` 开关 | 仅写 App 开关、需确认 |
| `configure_tun_posture` | 两阶段受控管理 `config.yaml` 的 TUN 深度隐私参数（`strict-route`、`route-exclude-address` 局域网排除、`stack`、`mtu`），支持 `inspect` / `preview` / `apply` / `rollback` | `apply`/`rollback` 需确认 |
| `inspect_connections` | 分页检查连接；可按单个 `close_id` 或明确域名后缀 `drain_domains` 受控排空 | 关闭/排空时为破坏性 |
| `inspect_rules` | 分页读取运行时规则并穿透 `GEOSITE` / `GEOIP` / `IP-ASN` / YAML & `.mrs` `RULE-SET` 推演 `firstMatch` | 只读 |
| `inspect_geodata` | 查询本机 `geosite.dat`、`geoip.dat`、`Country.mmdb` 与 `ASN.mmdb`（含 ASN/运营商反查） | 只读 |
| `query_dns` | 通过本地控制器 `/dns/query` 验证内核 DNS 解析与防污染分流 | 只读 |
| `test_delay` | 测量单个代理节点或整个代理组的实时延迟与存活状态 | 只读 |
| `verify_route` | 经本地 `mixed-port` 发起无状态探针并关联 `/connections` 验证真实命中链路 | 只读 |
| `read_logs` | 读取 `logs/` 磁盘日志尾部或实时采样 `/logs` 核心流（`source:"stream"`，全量脱敏） | 只读、脱敏 |
| `inspect_runtime_metrics` | 实时采样上下行网速（`/traffic`）、内核内存（`/memory`）与进程/出口流量 Top 榜 | 只读 |
| `subscription_quota` | 零联网读取远程订阅缓存的流量用量（已用/剩余/百分比）与到期日（脱敏隐藏 URL） | 只读、脱敏 |
| `audit_routing` | 批量域名分流审计：自动经内核 DNS 解析 IP 并穿透 GeoSite/GeoIP/MMDB/`.mrs` 汇总走向 | 只读 |
| `flush_dns_cache` | 清理内核 `fakeip` 与/或 `dns` 缓存（改完 DNS/分流后立即驱逐旧假 IP 映射） | 影响运行时缓存、需确认 |
| `selector_snapshot` | 保存/列出/删除或恢复命名的运行时 Selector 节点组合与 `rule`/`direct` 模式（拒绝 `GLOBAL`，不改 YAML） | `restore` 时需确认 |
| `list_backups` | 审计待确认预览、可回滚备份、工作区边界哈希与磁盘文件漂移状态（自动清理过期预览） | 只读 |
| `diff_backup_versions` | 对历史备份事务前后、备份与当前磁盘或任意两次备份做语义级 Diff（规则增删/顺序位移、策略组变更、DNS/TUN/Sniffer 键值对差异与回滚可行性预检） | 只读、脱敏 |
| `diff_runtime` | 对比磁盘合成配置与实时运行时规则/组/模式差异，检测待重载编辑与降级自动组 | 只读 |
| `audit_companions` | 巡检配套层悬空节点/组/DNS 引用、被遮蔽死规则与丢失订阅 DNS 策略，生成自愈候选 | 只读 |
| `audit_ip_leak` | 审计 IP 检测站被订阅规则强制 `DIRECT`、TUN `strict-route:false` 物理网卡绕过与 DNS 泄漏风险，生成一键修复预览参数 | 只读 |
| `audit_captcha_friction` | 审计 Cloudflare Turnstile / CAPTCHA 验证域名与主站出口撕裂、双栈 IPv4/IPv6 漂移及家宽节点利用状态，生成降低真人验证频率的网络层优化预览 | 只读 |
| `audit_tiktok_access` | 审计 TikTok PC 与 Android `TTNet`（`ttoversea.net`/`ttdns2.com`/`bytegecko-i18n.com` 等 22 域）香港锁区泄漏、`127.0.0.1` 污染劫持与 QUIC 缓冲风险，附 Android SIM/FlClash 方案 | 只读 |
| `audit_meta_copilot_access` | 专项审计中国区访问 `meta.ai`（`mvfst` QUIC、`AS32934` 纯 IP 防浏览器安全 DNS 绕过、`?hatch_aymh_complete=1` 机房/送中风控、WhatsApp 省流剥离）与 `copilot.cloud.microsoft`（`.microsoft` 品牌顶级域 vs 订阅 `microsoft.com,DIRECT` 后台裸连撕裂与 Windows Update 直连保护），生成 `meta_copilot_unlock` 预览 | 只读 |
| `audit_travel_readiness` | 出国行前连通性预检：检测国内单一中转入口境外被拦风险、主备机场联邦容灾、Bootstrap DNS 与离线地理库完整性 | 只读 |
| `audit_process_egress` | 按本地应用/进程文件名（自动剥离用户路径）统计代理 vs 直连耗流账单，揪出 BT/P2P、国内网盘/IM、后台更新与高倍率偷跑流量并生成 `PROCESS-NAME` 卸载预览 | 只读、脱敏 |
| `audit_service_matrix` | 并行扫描 OpenAI、Claude、Gemini、Meta AI、Microsoft Copilot、YouTube、TikTok、Netflix、Disney+、Spotify、Meta 社交、GitHub 十二大服务解锁状态、锁区冲突与主站/CDN 出口撕裂 | 只读 |
| `audit_sni_privacy` | 探测内核 DNS Type-65 HTTPS `ech=` 记录透传、明文 DNS 剥离风险、Sniffer `override-destination` 外层 ECH 域名碰撞与 QUIC/uTLS 隐私姿态 | 只读 |
| `audit_dev_toolchain_proxy` | 审计开发者 CLI / IDE / Docker / WSL2 代理摩擦（`fake-ip-filter` 缺口、私网/容器网段、Git SSH `22` 端口对齐与 Sniffer 冲突、双栈 IPv6 Happy Eyeballs AAAA 黑洞、国内外包镜像与 AI 编码 API），生成 `dev_toolchain_friendly` 配方预览 | 只读 |
| `audit_ruleset_supply_chain` | 审计第三方 `rule-providers` 与 `./ruleset/` 缓存供应链健康（非 HTTPS 防篡改、空文件/HTML 错误页损坏、缓存过期/缺失、大体积明文规则集内存膨胀、孤立源、悬空 `RULE-SET` 与 `≥50%` 规则重叠率） | 只读 |
| `audit_proxy_security` | 审计节点池 `skip-cert-verify:true` TLS 中间人风险、淘汰弱加密算法、uTLS 指纹缺失与当前活动组高危暴露状态（零地址/密码回显） | 只读、脱敏 |
| `diagnose_connection_stall` | 融合实时出口测速、活跃连接单向 0 字节 QUIC UDP:443 黑洞/陈旧连接池与内核错误日志，定位卡顿/断流根因并给出最小修复建议 | 只读、脱敏 |
| `inspect_node_reliability` | 查看或重置本地脱敏节点历史可靠性账本（成功率、连续超时、P50/P95 抖动与间歇性抽风节点识别） | `reset` 时需确认 |
| `compare_profiles` | 对比主备两个 Profile 的节点地区分布、策略组差异与配套层迁移兼容性 | 只读 |
| `export_policy_bundle` | 导出零凭据可移植策略蓝图（剥离订阅 URL、机场入口域名与节点密钥，将静态节点泛化为地区 + 家宽 ISP 语义槽位） | 只读、脱敏 |
| `import_policy_bundle` | 跨机/跨端（Verge/Nyanpasu/Mihomo Party/FlClash）智能重绑定策略蓝图（结合 `ASN.mmdb` 与主 Selector 自动映射生成两阶段预览） | 写预审文件，不激活 |
| `export_standalone_profile` | 将桌面端多层伴生配置编译为面向 Android CMFA / iOS Stash / OpenWrt OpenClash / 通用 Mihomo 的单文件自包含 YAML，经真核 `mihomo -t` 校验并全量脱敏预览（确认后可沙箱导出至 `agent-exports/`） | `write_to_exports:true` 时需确认 |
| `diff_subscription_update` | 订阅更新前后脱敏快照对比：新增/下线节点、家宽 ISP 节点增减、倍率变化及自动衔接 `audit_companions` 自愈预览 | 写脱敏快照 |
| `update_subscription` | 更新或健康检查已存在的本地 provider（自动附带更新前后 `subscriptionDiff` 与配套层健康度） | 会改变节点可用性、需确认 |
| `sync_runtime_ui` | 热重载内核、自动保留全部 Selector 当前节点选择并零延迟同步桌面端运行时配置视图与规则计数 | 影响运行时、需确认 |
| `adapter_status` | 报告重载适配器模式（`none` / `mihomo-reload` / `ui-sync` / `app-confirm`） | 只读 |

说明：

- `profile` 参数使用 `profiles.yaml` 中的 `uid`，不是文件名或显示名称。
- `preview_change` 支持单目标修改与 `changes: [...]` 多配套层原子 Bundle；结构化 action 包括本地 profile 动作（`domain_direct`、`domain_node`、`offload_process`、`lan_guard`）与配套层动作（`upsert_group`、`prepend_rules`、`remove_rules`、`configure_dns`）；也支持受限顶层 `patch`、完整 `raw_yaml` 和 `profile_based_on`。
- `apply_change` 的 `applied:true` 仅在可信适配器明确确认时出现；默认只完成受校验的文件写入。
- `set_proxy` 当前拒绝 `domain` 参数，**不会**承诺只影响某一个域名；它只切换整个 Selector，且不关闭旧连接。
- 完整规则、DNS、IPv6、QUIC 与 WebRTC 的影响需要独立验证，任何单个“查 IP”结果都不足以证明日常上网零影响。

## 项目结构

```text
src/                      MCP 注册、工具分派、mihomo 客户端、全套地理库/.mrs 解析、遥测与脱敏
skills/                   供 Agent 使用的 Clash Verge 配置 Skill
docs/                     安装、工具契约、实现边界和验证方法
examples/                 MCP 配置与无凭据 YAML 示例
scripts/check-hygiene.mjs 仓库隐私与防杀软误报门禁脚本
adapters/tiny-switch.mjs  可选外部适配器契约测试夹具
test/                     本地 fixture 与真实 mihomo 内核集成测试
```

进一步阅读：

- [安装与接入](docs/INSTALL.md) | [一句话自动安装 SETUP.md](SETUP.md)
- [安全白皮书与威胁模型](SECURITY.md)
- [MCP 工具契约](docs/TOOLS.md)
- [架构实现、边界与待核实项](docs/IMPLEMENTATION.md)
- [自测、回滚与真实网络验证](docs/VALIDATION.md)
- [Agent Skill](skills/clash-verge-config/SKILL.md)

## 许可

本项目代码采用 [MIT License](LICENSE)。文档中引用的 Clash Verge Rev、mihomo 及相关项目归各自权利人所有；本仓库不收集遥测，不包含真实订阅、节点凭据或控制器密钥。代理节点、账户访问与服务条款由使用者自行负责。
