# Clash Verge Agent MCP

**简体中文 | [English](README.en.md)**

![Clash Verge Agent MCP v2.8.0：让 AI 管网络，先过安全闸——两阶段原子事务、12大服务全栈解锁、四维择优与跨端编译、供应链与规则压实](docs/assets/overview.webp)

让 AI Agent（Claude Code、OpenCode、Cursor、Codex 等）通过本地 `stdio` **安全地审阅、诊断并受控治理 Clash Verge Rev 及同核 Mihomo 客户端网络配置**。核心设计哲学是**「静默气闸（The Quiet Airlock）」**：把**审阅配置**与**改变运行时网络**严格隔离——真核 `mihomo -t` 深测、全量凭据脱敏、一次性加密票据确认、秒级原子回滚。

> **当前版本：`v2.8.0`（2.x 正式生产版 GA，100% 向后兼容 1.x/2.0 工具契约）**
> - **纯 Node.js ≥ 22 ESM（零 Python 依赖）**：支持 `npx -y clash-verge-agent-mcp` 零安装启动与非 root `Dockerfile` 容器化运行。
> - **协议规模**：**51 Tools** · **4 Resources** · **6 Guided Prompts** · **9 Declarative Recipes** · **10 模块 `--audit-json` 无头健康门禁**。
> - **全平台同核生态**：一套安全闸通吃 **Clash Verge Rev、Clash Nyanpasu、Mihomo Party、FlClash** 桌面四端，支持 **OpenWrt 家庭旁路由只读巡检**，并可一键编译导出 **Android CMFA / iOS Stash / OpenWrt OpenClash** 单文件自包含 YAML。
> - **实机质量门禁**：真实 `verge-mihomo` v1.19.35 内核 **39/39 集成测试全绿**、`check-hygiene` 隐私门禁通过、**Windows Defender (`MpCmdRun`) 深度扫描零威胁告警**。部署前请参阅[安全与隐私边界](#安全与隐私边界)及 [`SECURITY.md`](SECURITY.md)。

---

## 系统架构与八大核心能力

![Clash Verge Agent MCP v2.8.0 全栈系统架构图：AI 宿主与 CLI 门禁、静默气闸零密钥核心引擎、多客户端与跨设备编译目标](docs/assets/architecture.webp)

### 1. 两阶段安全闸、双 `lstat` 一致性锁与语义级回溯
- **不碰订阅源，改动永不丢失**：所有持久化修改仅作用于本地 Profile 或关联伴生层（`rules` / `groups` / `proxies` / `merge` 及 Mihomo Party `override/`），远程订阅刷新不会覆盖您的自定义分流。
- **全渲染管线模拟 + 真核 `mihomo -t` 深测**：`preview_change` 自动模拟客户端完整合成链路（含 `dns_config.yaml` 阴影覆盖预警 `DNS_OVERRIDE_SHADOWED` 与非透传脚本预警 `SCRIPT_LAYER_UNVERIFIED`，绝不执行不可信 JS），并调用本地 `mihomo -t` 实核校验（自动暂存本地离线地理库防断网超时）。
- **防撕裂读锁与精准回溯**：采用双 `lstat` TOCTOU 一致性读锁拦截后台并发半写与符号链接逃逸；`list_backups` 提供零明文 `workspaceIntegrity` SHA-256 边界指纹，`diff_backup_versions` 支持事务前后或跨备份的**规则位移/策略组/DNS 语义级 Diff**，配合 `rollback_change` 安全回退。

### 2. 十二大 AI / 流媒体全景解锁矩阵与中国区专项突破
- **`audit_service_matrix` 全景扫描**：一次只读调用并行扫描 **OpenAI/ChatGPT、Anthropic/Claude、Google/Gemini、Meta AI (`meta.ai`)、Microsoft 365 & Bing Copilot、YouTube、TikTok、Netflix、Disney+、Spotify、Meta 社交、GitHub & Copilot** 12 大服务的命中规则、出口国家、家宽 ISP 属性、锁区冲突与**主站-CDN 出口撕裂**。
- **Meta AI & Microsoft Copilot 中国区全链路解锁（`audit_meta_copilot_access` + `meta_copilot_unlock`）**：
  - **Meta AI 五重防护与动静分离提速**：阻断 `mvfst` QUIC `UDP:443`；通过 `GEOIP,facebook` + `IP-ASN,32934` 拦截浏览器内置安全 DNS 纯 IP 绕过；统一 `?hatch_aymh_complete=1` 跳转域；自动将 `WhatsApp` 与**占页面体积 95% 的纯静态资源 CDN（`fbcdn.net`/`fbsbx.com`/`cdninstagram.com`）前置分流至高速美区专线**，而主站 HTML 与对话流走纯净家宽出口（实测静态资源首包从 `5.6s` 降至 `0.63s`）；支持可选传入独享家宽自动生成「加密中转 Chain + 直连 Direct」双通道且**全程零密码回显**。
  - **Microsoft Copilot 防后台裸连**：前置保留 Windows 系统更新直连省流量，随后将 `.microsoft` 品牌顶级域（`copilot.cloud.microsoft`）、`GEOSITE,bing`、`Teams`/`Graph` 实时对话 WebSocket、`Office` 底座与 `Entra` 登录鉴权统一至美区出口，彻底根治原订阅末尾 `DOMAIN-SUFFIX,microsoft.com,DIRECT` 导致对话后台裸连暴露国内 IP 断连的顽疾。
- **TikTok PC + Android `TTNet` 防污染劫持（`audit_tiktok_access` + `tiktok_multiplatform`）**：将 `GEOSITE,tiktok` 与 21 个字节海外 HTTP-DNS / Gecko 热更新域名（`ttoversea.net`、`ttdns2.com`、`bytegecko-i18n.com` 等）整体提权至 `IP-CIDR,127.0.0.0/8,DIRECT` 之上，根治 `127.0.0.1` DNS 污染劫持与香港锁区串流。

### 3. 四维智能节点择优与双跳链式代理编排
- **`select_optimal_proxy` 四维评分引擎**：融合 **① 实时并发测速延迟**、**② 本地 `ASN.mmdb` + 实弹远端出口探测（`probe_active_exit`）识别真家宽 ISP（如 HKT / HiNet / Comcast / AT&T）vs 云机房 Hosting（如 GTHost / Linode / Vultr / AWS）**、**③ 节点加密与防 MITM 安全等级（自动剔除 `skip-cert-verify:true` 高危节点）**、**④ 本地被动可靠性账本（`inspect_node_reliability` P95 抖动与抽风惩罚）**，支持 `prefer: "balanced" | "residential" | "lowest_latency"`。
- **原生双跳 `dialer-proxy` 编排（`upsert_chained_proxy`）**：一键编排「低延迟加密专线前置中转 → 纯净静态住宅 ISP 落地」，内置图论 `DIALER_PROXY_CYCLE` 环路拦截与 MITM 校验证书门禁。

### 4. 现代 ECH / SNI 隐私、防泄漏与节点加密审计
- **`audit_sni_privacy`（现代 TLS 隐私审计）**：实测探测内核 `/dns/query?type=HTTPS`（DNS RR Type-65 SVCB `ech=` 公钥透传）、拦截明文上游 DNS 剥离 ECH 降级风险、检测 `sniffer.override-destination: true` 误读 ECH 外层掩护域名（如 `cloudflare-ech.com`）引发的路由碰撞，并检查外层代理 uTLS 指纹。
- **`audit_ip_leak` & `audit_captcha_friction`**：排查查 IP 网站被订阅强制 `DIRECT`、TUN `strict-route` 软路由网卡绕过、Windows 多宿主 DNS（SMHNR）逃逸，以及 Cloudflare Turnstile 验证码与主站出口分裂 / IPv6 漂移导致的真人验证循环。
- **`audit_proxy_security` & `diagnose_connection_stall`**：对全量节点按 `A/B/C/F` 评级（精准区分 `dialer-proxy` 加密隧道包裹的落地节点与裸跨墙明文代理）；融合实时测速、单向 0 字节 QUIC 黑洞连接表与内核错误日志定位网页卡死根因。

### 5. 开发者工具链协同、双栈 IPv6 黑洞与进程流量账单治理
- **`audit_dev_toolchain_proxy` + `dev_toolchain_friendly`**：专为开发者排查 Docker Desktop / WSL2 `fake-ip-filter` 缺口（`host.docker.internal`、`*.local`）、私网回环网段保护、Git SSH `TCP:22` 与 `443` 路由分裂及 Sniffer 22 端口碰撞、**“本地开 IPv6 但节点仅支持 IPv4”引发的 `node`/`git`/`pip`/`cargo`/`docker` Happy Eyeballs 首包超时回退**，以及国内包镜像（`npmmirror`/`TUNA`）省流量直连与 AI 编码 API 解锁。
- **`audit_process_egress`（进程耗流画像）**：按剥离用户目录后的纯进程文件名统计代理 vs 直连耗流账单，自动揪出 **BT/P2P 下载器（防机场封号与 DMCA）**、国内网盘/IM、系统后台更新与高倍率节点偷跑流量，生成最小 `PROCESS-NAME,<proc>,DIRECT` 卸载预览。

### 6. 规则集供应链守卫与规则命中效率压实器（v2.7 – v2.8）
- **`audit_ruleset_supply_chain`**：巡检外部 `rule-providers` 与 `./ruleset/`（`.mrs` v1 / YAML / Text）的非 HTTPS 明文篡改风险、**上游 404/502 HTML 错误页污染空缓存**、超期失效缓存、大体积明文规则集内存膨胀、零引用孤立源及跨规则集 `≥50%` 重复重叠率。
- **`audit_rule_efficiency`（v2.8.0 新增）**：融合实时 `/rules` 命中统计（`hitCount`）与静态前缀/子网/本机 `geosite.dat` `rootDomain` 包含拓扑，自动检测**精确重复规则**、**被上游宽泛 `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `GEOSITE` / `IP-CIDR` / `MATCH` 永久遮蔽的死规则**，精准区分**高危伴生层冲突遮蔽（如细分直连例外被误放在宽泛代理规则下方）**与**可安全清理的同目标冗余规则**，量化加权平均规则扫描深度（`weightedAvgMatchIndex`）与深埋热点规则，并生成语义 100% 等价的一键瘦身预览参数。

### 7. 跨端零凭据策略蓝图与移动 / 软路由单文件编译器
- **`export_policy_bundle` & `import_policy_bundle`**：将当前伴生分流架构提炼为 **100% 零密钥、零机场域名**的可移植 JSON 蓝图，跨机器/跨客户端导入时自动结合目标订阅与 `ASN.mmdb` 重绑定地区与家宽节点槽位。
- **`export_standalone_profile`**：在本地内存将多层伴生配置编译为单文件自包含 Mihomo YAML，原生支持 **`android_cmfa`（剥离 `.exe` 保留 Android 包名规则）、`ios_stash`（适配原生 NEPacketTunnel）、`openwrt_openclash`（开启 LAN 网关并关闭进程扫描省路由器 CPU）与 `mihomo_generic`**，经真实 `mihomo -t` 校验后全量脱敏预览，仅在显式确认时以 `0600` 权限写入 `agent-exports/` 沙箱。

### 8. 订阅生命周期防断流、多机场联邦容灾与跨国出差自适应
- **`diff_subscription_update` & `audit_companions`**：记录订阅刷新前后脱敏快照，对比新增/下线节点、珍贵家宽节点增减与倍率异动（如 `1x → 3x`），节点改名悬空时自动给出相似度排序的一键自愈预览。
- **`audit_travel_readiness`、`multi_provider_federation` & `travel_region_mode`**：出国行前检测国内单一中转入口在境外失联的单点故障；支持跨主备机场构建 `Federated-HA` 自动容灾组；针对出差俄罗斯等严苛 DPI 地区提供 `.ru`/`.рф` 本土直连 + `EU → US` 双跳接力 + QUIC 黑洞抑制一键适配。

---

## 九大声明式场景配方（`preview_change.recipe`）

无需手写繁琐的多文件规则，调用 `preview_change({ recipe, recipe_spec })` 即可自动编译为跨 `proxies` / `groups` / `rules` / `merge` 的原子两阶段事务并经 `mihomo -t` 真核深测：

| 配方名 (`recipe`) | 适用场景 | 核心自动化编排内容 |
|---|---|---|
| `service_egress` | 多服务指定地区自动容灾分流 | 为 OpenAI/Claude/Google/YouTube/Meta/GitHub/TikTok/查 IP 等建立 `fallback`/`url-test` 组、保留 Google/Windows 更新直连例外，并同步绑定 `#Group` 防污染 DoH（自动保护宿主机场 `nameserver-policy`） |
| `meta_copilot_unlock` | 中国区解锁 `meta.ai` 与 Microsoft Copilot | 前置 Windows 更新直连省流 → 阻断 Meta `mvfst` QUIC → 建立 `Meta-AI` 组（优先家宽/冷门开放区，支持零密钥挂载独享家宽 `Chain+Direct` 双通道）→ 剥离 WhatsApp 与 **`fbcdn.net` 静态 CDN 动静分离提速** → `AS32934`/`GEOIP,facebook` 纯 IP 兜底 → 统一 `.microsoft` 顶级域 + `Teams`/`Graph`/`Office`/`Entra` 覆盖订阅 `microsoft.com,DIRECT` |
| `tiktok_multiplatform` | PC 网页 + Android `TTNet` 刷 TikTok | 将 `GEOSITE,tiktok` 与 21 个字节海外 HTTP-DNS / Gecko 域名整体提权至 `127.0.0.0/8` 之上（破除 `127.0.0.1` 污染直连劫持与香港锁区），默认阻断 TikTok QUIC 视频卡顿并绑定隧道 DoH |
| `dev_toolchain_friendly` | 开发者 CLI / IDE / Docker / WSL2 零摩擦 | 前置私网/容器网段与国内包镜像（`npmmirror`/`TUNA`/`Aliyun`）直连、对齐 Git SSH `TCP:22` 与 `443`、统一海外包源与 AI 编码 API、**无损并集**补全 `fake-ip-filter`（`host.docker.internal`/`*.local`）并关闭 `dns.ipv6` 消除双栈黑洞 |
| `cloudflare_human_friendly` | 减少 Cloudflare Turnstile 真人验证循环 | 统一全套挑战验证域名（`challenges.cloudflare.com`/`arkoselabs`/`hcaptcha`/`recaptcha`）与日常浏览主出口、关闭 `dns.ipv6` 消除双栈令牌漂移，并可选启用原生家宽组 |
| `browser_privacy_shield` | 防 QUIC 嗅探逃逸与 WebRTC STUN 漏 IP | 基于 `AND` 复合规则按需或全局抑制 `UDP:443` QUIC（平滑回退受控 TCP/TLS HTTP/2），并可选拦截 WebRTC STUN 端口（`3478`/`5349`/`19302`） |
| `tun_safe_guard` | 开启 TUN 模式前的内网与进程安全护栏 | 一键前置指定本地进程直连 + 全套 IPv4/IPv6 私网、Link-Local（`169.254.0.0/16`、`fe80::/10`）、CGNAT（`100.64.0.0/10`）`DIRECT,no-resolve` 与 Fake-IP 豁免 |
| `multi_provider_federation` | 主备双机场高可用自动容灾 | 从备用 Profile 提取健康节点（自动剔除 `skip-cert-verify:true` 风险节点并注入防死锁 Bootstrap DNS），构建 `Primary` + `Backup` → `Federated-HA` 自动故障切换与恢复组 |
| `travel_region_mode` | 跨国出差（如赴俄罗斯/阿联酋/土耳其） | 生成所在国本土域名/GeoSite 直连防 403、切换境外可达防污染 DNS、抑制跨国 DPI QUIC 黑洞，并支持一键构建「欧洲低延迟前置 → 美国干净落地」双跳链路 |

---

## 安全与隐私边界

| 防御层级 | `v2.8.0` 强制保证 |
|---|---|
| **本机与受控边界** | 默认仅连接本机 **Windows Named Pipe**（`\\.\pipe\*`）、**Unix Socket** 或 **Loopback HTTP**；可选显式开启 `CLASH_VERGE_ALLOW_LAN_READONLY=1`（强制校验 `CLASH_VERGE_SECRET` 且在底层 Socket 锁死仅发 `GET` 请求，严禁远程写盘或改路由）以只读巡检家庭 OpenWrt 旁路由。 |
| **受控写入沙箱** | 仅编辑清单登记的本地 Profile、伴生层（`rules`/`proxies`/`groups`/`merge`）及受控 TUN 姿态；单文件编译导出严格限制在 `agent-exports/`（`0600` 权限，禁路径穿越与符号链接）；绝不篡改远程订阅 URL。 |
| **两阶段一次性票据** | `preview_change` 仅产出预审快照与脱敏 Diff（`runtimeChanged: false`）；`apply_change` 必须校验一次性 `preview_id` + `confirm_preview` 与底层文件 SHA-256，防止并发写覆盖。 |
| **运行时防误伤护栏** | 严拒 `GLOBAL` 全局模式（`[POLICY_REJECTED]`）；严禁无差别 `DELETE /connections` 全量断流（仅允许关闭单条 `close_id` 或最多 5 个明确域名/单企业品牌顶级域 `drain_domains`，上限 ≤ 50 条且需 `confirm`）。 |
| **纵深凭据脱敏** | 节点密码、UUID、WireGuard 私钥、PEM 证书、Bearer Token、四段式 `host:port:user:pass` 代理凭据、内嵌 Token 的 DoH 路径（`/dns-query/<token>`）及 URL 密钥参数在所有响应、Diff、日志与错误信封中全量自动脱敏；本地控制器密钥仅驻留进程内存。 |
| **零代码执行与防杀软误报** | 永不执行用户 `Script` 伴生 JS；子进程调用（`mihomo -t`）严格采用 `execFile(..., { shell: false, windowsHide: true })`；仓库内置 `scripts/check-hygiene.mjs` CI 门禁拦截硬编码密钥、个人目录路径与 PowerShell 内联释放器模式，通过 **Windows Defender `MpCmdRun` 零误报验证**。 |

> **Windows Defender 防 `ClickFix` 误报提示**：在 Windows 上请始终直接调用内置 MCP 工具（`verify_route`、`query_dns`、`test_delay`、`audit_*`）或运行 `node dist/cli.js --doctor` / `--audit-json`，**切勿**让 Agent 在 PowerShell 命令行拼接单行 here-string 释放临时脚本去读 `config.yaml` 的 `secret` 并调 `curl.exe`。

---

## 快速开始与客户端接入

### 1. 零安装启动（`npx`）或一句话交由 Agent 自动部署

- **零安装直接接入 MCP（推荐）**：要求本机已安装 **Node.js ≥ 22** 以及 Clash Verge Rev（或 Nyanpasu / Mihomo Party / FlClash）：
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
  *(注：服务会自动发现客户端数据目录、本地控制器管道/端口、内存密钥与默认安装路径下的 `verge-mihomo` 内核；若您的 `mihomo` 安装在自定义路径，可在 `env` 中补充 `CLASH_VERGE_MIHOMO_BIN`。)*

- **一句话交给 AI Agent 源码安装**：在 Claude Code、OpenCode、Cursor 或 Codex 中发送（详见 [`SETUP.md`](SETUP.md)）：
  > 读取 `https://raw.githubusercontent.com/Moonlit-Pages/clash-verge-agent-mcp/main/SETUP.md` 安装并运行 `--doctor` 验证。

### 2. 源码构建与 10 模块无头健康门禁 CLI

```bash
git clone https://github.com/Moonlit-Pages/clash-verge-agent-mcp.git
cd clash-verge-agent-mcp
corepack pnpm install --frozen-lockfile
corepack pnpm build

# 自动生成零密钥、正斜杠转义的客户端配置（支持 standard | claude | cursor | opencode | codex[TOML]）
node dist/cli.js --print-mcp-config --client claude
node dist/cli.js --print-mcp-config --client opencode
node dist/cli.js --print-mcp-config --client codex

# 基础 6 项隐私脱敏控制面体检（可安全粘贴至 GitHub Issue）
node dist/cli.js --doctor

# 10 模块无头综合健康评分门禁（0-100 分 & A+~F 评级，支持 Markdown 或纯 JSON 输出与退出码阈值）
node dist/cli.js --audit
node dist/cli.js --audit-json --min-score 80
```

### 3. 可选环境变量

| 环境变量 | 说明 |
|---|---|
| `CLASH_VERGE_DIR` | 客户端数据目录；省略时自动发现 Clash Verge Rev / Clash Nyanpasu / Mihomo Party / FlClash 默认目录（或用 `CLASH_CLIENT` 指定客户端类型）。 |
| `CLASH_VERGE_MIHOMO_BIN` | 兼容的 `mihomo` / `verge-mihomo` 可执行文件绝对路径，用于真实 `-t` 内核深测。 |
| `CLASH_VERGE_CONTROLLER` / `CLASH_VERGE_NAMED_PIPE` / `CLASH_VERGE_UNIX_SOCKET` | 可选控制器端点覆盖；省略时自动发现本地 Named Pipe / Unix Socket / Loopback HTTP。 |
| `CLASH_VERGE_SECRET` | 可选控制器密钥；省略时从本地运行时配置只读加载至内存（永不回显）。 |
| `CLASH_VERGE_ADAPTER_MODE` | 重载适配器模式：默认 `none`（仅写盘）；`mihomo-reload`（平滑热重载并保留全部 Selector 选择）；`ui-sync`（热重载并同步桌面 UI 运行时预览文件）；`app-confirm`（外部二进制确认）。 |
| `CLASH_VERGE_ALLOW_LAN_READONLY` | 设为 `1`（须同时设置非空 `CLASH_VERGE_SECRET`）时允许对 RFC1918 私网 IP（如家庭 OpenWrt 旁路由）执行纯 `GET` 只读诊断。 |

---

## 全量协议清单：51 Tools · 4 Resources · 6 Prompts

完整输入输出字段契约详见 [`docs/TOOLS.md`](docs/TOOLS.md)，配套 Agent 行为准则详见 [`skills/clash-verge-config/SKILL.md`](skills/clash-verge-config/SKILL.md)。

### A. 只读盘点、跨端蓝图、单文件编译与订阅生命周期（10 个）

| 工具 | 作用 | 性质 |
|---|---|---|
| `get_status` | 读取控制器连通性、传输方式（`pipe`/`unix`/`http`）、内核版本、模式、TUN/系统代理与端口状态 | 只读 |
| `list_profiles` | 列出全部 Profile、当前激活项与关联伴生层元数据（自动隐藏订阅 URL） | 只读 |
| `read_config` | 读取原始 Profile 片段、关联伴生层（`rules`/`groups`/`proxies`/`merge`/`script`）或运行态规则/组 | 只读、脱敏 |
| `subscription_quota` | 零联网读取远程订阅缓存的已用/剩余流量（GB、百分比）与到期剩余天数 | 只读、脱敏 |
| `compare_profiles` | 对比主备两个 Profile 的节点规模、地区覆盖、策略组差异与伴生层迁移兼容性 | 只读 |
| `export_policy_bundle` | 导出 100% 零凭据可移植策略蓝图（剥离机场入口 DNS 与密钥，泛化地区 + 家宽 ISP 语义槽位） | 只读、脱敏 |
| `import_policy_bundle` | 跨机/跨客户端智能重绑定策略蓝图（结合 `ASN.mmdb` 与主 Selector 映射生成两阶段预览） | 写预审文件 |
| `export_standalone_profile` | 将多层伴生配置编译为 **Android CMFA / iOS Stash / OpenWrt OpenClash / 通用 Mihomo** 单文件 YAML，经 `mihomo -t` 校验并全量脱敏预览（确认后可沙箱写入 `agent-exports/`） | `write_to_exports` 需确认 |
| `diff_subscription_update` | 订阅更新前后脱敏节点池对比：新增/下线节点、家宽节点增减、倍率变化及自动衔接自愈建议 | 写脱敏快照 |
| `adapter_status` | 报告当前重载适配器模式（`none` / `mihomo-reload` / `ui-sync` / `app-confirm`） | 只读 |

### B. 校验、两阶段预览、原子提交、语义 Diff 与回滚（6 个）

| 工具 | 作用 | 性质 |
|---|---|---|
| `validate_config` | 执行 YAML 语法解析、日常安全策略静态检查与真实 `mihomo -t` 内核深测 | 只读 |
| `preview_change` | 生成单文件、跨伴生层原子 Bundle、双跳链式代理（`upsert_chained_proxy`）、HTTPS 规则集沙箱（`upsert_ruleset`）或 **9 大声明式配方**的预审快照与脱敏 Diff | 写预审文件，不激活 |
| `apply_change` | 凭一次性 `preview_id` + `confirm_preview` 原子写盘（校验源文件哈希防冲突，可选热重载） | 破坏性、需确认 |
| `rollback_change` | 校验磁盘未被外部手改后，按事务票据原子恢复单文件或 Bundle 并可选同步热恢复 | 破坏性、需确认 |
| `list_backups` | 查看本地事务日志、可回滚备份、零明文工作区边界指纹（`workspaceIntegrity`）与文件漂移状态 | 只读 |
| `diff_backup_versions` | 对历史备份事务前后、备份 vs 当前磁盘或任意两次备份做**规则增删/顺序位移、策略组与 DNS 语义级 Diff** | 只读、脱敏 |

### C. 全景解锁矩阵、专项排障、隐私安全与规则压实审计（17 个）

| 工具 | 作用 | 性质 |
|---|---|---|
| `inspect_geodata` | 查询本机 `geosite.dat`、`geoip.dat`、`Country.mmdb`、`ASN.mmdb` 类目，或按域名/IP 反查国家码与自治域运营商 | 只读 |
| `inspect_rules` | 读取有序运行时规则，穿透显式规则、`AND`/`OR`/`NOT` 复合逻辑、`GEOSITE`、`GEOIP`、`IP-ASN` 与 `.mrs`/YAML 规则集推演 `firstMatch` | 只读 |
| `audit_routing` | 批量对最多 30 个域名经内核 DNS 解析真实 IP 并跨全规则引擎追踪出口分流汇总 | 只读 |
| `audit_service_matrix` | 并行生成 **12 大 AI 与流媒体旗舰服务全景解锁矩阵**（检测锁区冲突、家宽属性、QUIC 策略与主站/CDN 出口撕裂） | 只读 |
| `audit_meta_copilot_access` | 中国区 **`meta.ai` + `copilot.cloud.microsoft` 全链路审计**（纯 IP `AS32934` 防安全 DNS 绕过、`mvfst` QUIC、家宽静态 CDN 动静分离提速、`.microsoft` vs `microsoft.com,DIRECT` 后台裸连撕裂与 Windows 更新直连保护） | 只读 |
| `audit_tiktok_access` | TikTok PC + Android `TTNet` 22 域名专项审计（香港/印度锁区、`127.0.0.1` 污染直连劫持、QUIC 卡顿与国内抖音隔离） | 只读 |
| `audit_sni_privacy` | 现代 **ECH / DNS Type-65 HTTPS `ech=` 透传审计**（明文 DNS 剥离风险、Sniffer `override-destination` 外层 ECH 域名碰撞与 uTLS 指纹） | 只读 |
| `audit_ip_leak` | 查 IP 站点订阅 `DIRECT` 旁路、TUN `strict-route` 网卡绑定逃逸、Bootstrap DNS 死锁与 Windows 多宿主 DNS 泄漏审计 | 只读 |
| `audit_captcha_friction` | Cloudflare Turnstile / CAPTCHA 验证域与主站出口分裂、IPv4/IPv6 双栈漂移及订阅家宽节点利用度审计 | 只读 |
| `audit_dev_toolchain_proxy` | 开发者 CLI / IDE / Docker / WSL2 Fake-IP 缺口、Git SSH `22` 端口对齐、**双栈 IPv6 Happy Eyeballs AAAA 黑洞**与包镜像/AI API 分流审计 | 只读 |
| `audit_process_egress` | 按进程名（剥离用户路径）统计代理耗流账单，揪出 **BT/P2P 封号风险、国内网盘/IM、系统更新与高倍率偷跑流量** | 只读、脱敏 |
| `audit_ruleset_supply_chain` | 外部 `rule-providers` 与 `./ruleset/` 供应链审计（非 HTTPS 源、HTML 错误页空缓存污染、过期/大体积明文规则集、孤立源与 `≥50%` 重叠率） | 只读 |
| `audit_rule_efficiency` | **v2.8.0 新增**：规则拓扑与命中热力剖析——检测精确重复、被宽泛后缀/关键字/`geosite.dat`/CIDR 永久遮蔽的死规则、伴生层冲突预警、加权扫描深度与一键无损瘦身预览 | 只读 |
| `audit_proxy_security` | 全节点加密强度与防 MITM `A/B/C/F` 评级（识别 `skip-cert-verify:true`、弱密码、缺失 uTLS 与双跳 `dialer-proxy` 封装等级，零地址/密码回显） | 只读、脱敏 |
| `audit_travel_readiness` | 出国行前连通性预检：单一国内中转入口境外失联风险、主备机场联邦容灾、Bootstrap DNS 与离线地理库完备度 | 只读 |
| `audit_companions` | 订阅刷新后巡检伴生层悬空节点/组/DNS 引用、被遮蔽死规则与丢失机场 DNS 策略，返回自愈预览参数 | 只读 |
| `diff_runtime` | 对比磁盘合成配置与实时内核状态，定位未重载落盘改动、临时开关漂移与全部成员超时的降级自动组 | 只读 |

### D. 实时遥测、节点可靠性账本与卡顿根因诊断（7 个）

| 工具 | 作用 | 性质 |
|---|---|---|
| `query_dns` | 经本地控制器 `/dns/query` 实测 `A`/`AAAA`/`CNAME`/`TXT`/`HTTPS`(Type-65) 解析结果 | 只读 |
| `test_delay` | 测量单个节点或整个策略组的实时连通延迟 | 只读 |
| `verify_route` | 经本地 `mixed-port` 发起无状态 HTTP/HTTPS 探针并关联 `/connections` 核验真实命中规则与出口链路 | 只读 |
| `diagnose_connection_stall` | 融合实时测速、活跃连接单向 0 字节 QUIC 黑洞/陈旧连接池与脱敏内核错误日志，定位卡顿断流根因 | 只读、脱敏 |
| `inspect_node_reliability` | 查看或经确认重置本地被动积累的节点历史可靠性账本（成功率、连续超时、P50/P95 延迟抖动与抽风节点） | `reset` 需确认 |
| `inspect_runtime_metrics` | 实时采样上下行速率（含均值、**P50/P95 分位数**与峰值）、内核内存占用与活跃进程/出口流量排行 | 只读、脱敏 |
| `read_logs` | 读取磁盘日志文件尾部或实时采样 `/logs` 内核流（全量凭据脱敏） | 只读、脱敏 |

### E. 受控运行时切换、四维择优、UI 热同步与 TUN 姿态（11 个）

| 工具 | 作用 | 性质 |
|---|---|---|
| `select_optimal_proxy` | **四维智能择优**（延迟 + `ASN.mmdb` & 实弹出口家宽/机房信誉 + 防 MITM 安全等级 + 历史稳定性），支持 `dry_run:true` Top 5 评分明细与确认切换 + 窄范围连接排空 | `dry_run:false` 需确认 |
| `select_fastest_proxy` | 并发测速挑选组内最低延迟节点（支持 `filter_regex`，默认 `dry_run:true` 返回 Top 5 与离线节点） | `dry_run:false` 需确认 |
| `set_proxy` | 显式切换指定 Selector 策略组当前节点（拒绝 `domain` 伪单域承诺，不强断无关连接） | 破坏性、需确认 |
| `selector_snapshot` | 保存、列出、删除或恢复命名的运行时 Selector 节点组合快照（拒绝 `GLOBAL`，自动跳过已下线节点） | `restore` 需确认 |
| `set_mode` | 临时在 `rule` 与 `direct` 模式间切换（强制 `temporary:true`，永久禁用 `global`） | 破坏性、需确认 |
| `set_network_switch` | 备份并切换客户端 `system_proxy` / `tun` 配置开关（开启捕获需显式进程卸载范围） | 破坏性、需确认 |
| `configure_tun_posture` | 两阶段备份/回滚管理 `tun` 深度姿态（`strict_route`、`route_exclude_address`、`stack`、`mtu`、`dns_hijack`） | `apply`/`rollback` 需确认 |
| `inspect_connections` | 分页过滤活跃连接；支持关闭单条 `close_id` 或按 1–5 个明确域名/品牌顶级域后缀 `drain_domains` 受控排空 | 关闭/排空需确认 |
| `flush_dns_cache` | 受控刷新内核 `fakeip` 与/或 `dns` 缓存，使新分流与 DNS 策略立即生效 | 破坏性、需确认 |
| `update_subscription` | 刷新本地已登记的远程 Provider（自动保存/恢复 Selector 选择并附带更新前后节点池差异报告） | 破坏性、需确认 |
| `sync_runtime_ui` | 平滑热重载内核、完整保留全部 Selector 当前节点选择，并同步桌面端运行时预览文件使 UI 规则计数零延迟一致 | 破坏性、需确认 |

### F. MCP Resources（4 个）与 Guided Prompts（6 个）

- **只读 Resources**：`clash-verge://status` · `clash-verge://profiles` · `clash-verge://companions/audit` · `clash-verge://backups`
- **引导式 Prompts**：`route-services` · `diagnose-domain` · `heal-after-update` · `optimize-daily-browsing` · `optimize-browsing` · `unlock-meta-and-copilot`

---

## 运行真核集成测试与隐私门禁

测试套件完全在系统临时沙箱与本地回环 Fixture 中运行，**绝不读取或触碰您本机的真实配置与日常网络开关**，并要求真实 `mihomo` 内核对所有合成候选执行 `-t` 校验：

```bash
# Linux / macOS
CLASH_VERGE_TEST_MIHOMO=/absolute/path/to/mihomo corepack pnpm test
node scripts/check-hygiene.mjs

# Windows PowerShell
$env:CLASH_VERGE_TEST_MIHOMO = 'C:\Program Files\Clash Verge\verge-mihomo.exe'
corepack pnpm test
node scripts/check-hygiene.mjs
```

---

## 项目结构与延伸文档

```text
src/
  index.ts / cli.ts         MCP Server (51 Tools / 4 Resources / 6 Prompts) 与 --doctor / --audit-json CLI
  intent.ts / safety.ts     中央调度器、渲染管线模拟器、双 lstat 一致性读锁、两阶段原子提交与回滚
  drivers.ts                Clash Verge Rev / Clash Nyanpasu / Mihomo Party / FlClash 四端统一驱动
  recipes.ts                9 大声明式场景配方编译器、服务目录与 ASN 家宽/机房信誉分类器
  geodata.ts / mmdb_mrs.ts  零第三方依赖纯 TS 解析器：geosite.dat / geoip.dat / MMDB / .mrs v1 二进制规则集
  service_matrix_ech.ts     12 大旗舰服务全景解锁矩阵 (audit_service_matrix) 与 ECH/SNI 隐私审计 (audit_sni_privacy)
  meta_copilot.ts           中国区 Meta AI + Microsoft Copilot 五层专项审计、静态 CDN 动静分离与双跳家宽编排
  tiktok_travel.ts          TikTok PC/Android TTNet 专项审计与出国行前连通性预检
  dev_toolchain.ts          开发者 CLI/Docker/WSL2 Fake-IP 与双栈 IPv6 Happy Eyeballs 黑洞审计
  process_profiler.ts       本地进程代理耗流画像与 P2P/网盘/高倍率节点偷跑治理
  supply_chain.ts           外部 rule-providers 规则集供应链、空缓存污染与重叠率审计
  rule_efficiency.ts        v2.8.0 规则拓扑遮蔽死规则检测、命中热力剖析与伴生层一键压实器
  export_diff.ts            跨端单文件 YAML 编译器 (Android/iOS/OpenWrt) 与历史备份语义级 Diff
  blueprint.ts / sub_diff.ts 零凭据跨端策略蓝图导出/重绑定与订阅节点池快照对比
  security_stall.ts         节点加密防 MITM A/B/C/F 评级与连接卡死多信号根因诊断
  reliability.ts / redact.ts 节点历史可靠性抖动账本、控制器边界防护与纵深凭据脱敏
skills/clash-verge-config/  配套 AI Agent 操作纪律与防误伤 Skill
docs/                       工具契约 (TOOLS.md)、安装指南 (INSTALL.md)、实现边界与验证规范
scripts/check-hygiene.mjs   仓库零密钥、零个人路径、零代理凭据与防 ClickFix 自动化门禁
test/integration.test.mjs   基于真实 mihomo 内核的全栈集成测试套件 (39 个端到端场景)
```

- **延伸阅读**：[一句话自动安装 (`SETUP.md`)](SETUP.md) · [安全白皮书 (`SECURITY.md`)](SECURITY.md) · [完整工具契约 (`docs/TOOLS.md`)](docs/TOOLS.md) · [安装指南 (`docs/INSTALL.md`)](docs/INSTALL.md) · [实现与边界 (`docs/IMPLEMENTATION.md`)](docs/IMPLEMENTATION.md) · [真网验证手册 (`docs/VALIDATION.md`)](docs/VALIDATION.md)

## 开源许可

本项目采用 [MIT License](LICENSE) 开源。文档中提及的 Clash Verge Rev、Clash Nyanpasu、Mihomo Party、FlClash、Mihomo 等项目商标与权利归各自作者所有。本服务完全在用户本地运行，**零遥测收集、零云端上传、零硬编码凭据**；用户应自行遵守所在地区法律法规及目标互联网平台的服务条款。
