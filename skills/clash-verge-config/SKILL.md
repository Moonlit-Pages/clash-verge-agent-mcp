---
name: clash-verge-config
description: 审阅和安全修改 Clash Verge Rev 的 YAML、订阅增强、代理选择与网络开关。用于单域名指定节点、临时直连诊断、排查没走代理、会话出口稳定性，先 dry-run 后按用户确认应用。
---

# Clash Verge 配置管家

## 触发与边界

用户指定 Clash Verge Rev（及同核桌面端 Clash Nyanpasu、Mihomo Party、FlClash）的本地配置、规则、策略组、DNS/IPv6、订阅、TUN、系统代理或回滚时触发。仅讨论网络配置时无需任何写入。请求涉及互联网服务的账号时只操作网络层，不做设备或浏览器指纹伪造、反检测、自动登录、绕过账户限制。指出可能不合法的服务条款风险，不把它变成保证匿名的承诺。

先读本文件；针对当前内核不确定的字段用目标版本官方文档核对。运行时信息优先于静态 YAML，但运行时页面看不到 app 的 Merge/Script/系统代理。原生 `profiles.yaml`、订阅文件、config.yaml、verge.yaml 都不能混为同一个源。

## 工具与顺序

使用 `clash-verge-agent-mcp` 的工具：

| 工具 | 用途 / 破坏性 |
|---|---|
| `get_status` `list_profiles` | 控制器、版本、模式、开关和配置 ID；只读 |
| `read_config` {source:"original"} | 读取单一 profile；{source:"full"} 是运行时规则/组，不等于持久化 |
| `read_config` {companion:"..."} | 看当前 profile 关联的 Merge/Script/Rules/Proxies/Groups；脚本不会被本服务执行 |
| `validate_config` | YAML 语法、语义、日上网约束、内核深测；只读 |
| `preview_change` | 生成不可直接生效的候选文件、备份、校验与 diff，返回两个票据 |
| `apply_change` | **破坏性、用户确认**；用上一步隔离生成的 `preview_id`/`confirm_preview`；不自动关闭连接 |
| `rollback_change` | **破坏性、用户确认**；已应用备份及票据，保护之后的手改 |
| `set_proxy` | **可能影响共享选择器的其他流量**；只切明确 Selector，检查旧连接 |
| `select_fastest_proxy` | 受控单组并发测速择优：支持 `filter_regex`（如仅挑 `🇺🇸\|家宽`），默认 `dry_run:true` 返回 Top 5 候选与离线节点列表；经用户 `confirm` 后切换，可选配合 `drain_domains` 仅刷新指定业务域名连接池 |
| `select_optimal_proxy` | 基于 `ASN.mmdb` 信誉评分（自动区分真实宽带 ISP 与机房托管 Hosting ASN）+ 实时延迟的多维择优；支持 `prefer:"balanced"\|"residential"\|"lowest_latency"`、`dry_run:true` 与受控 `confirm` 切换 |
| `set_mode` | **临时影响全部规则**；仅 rule/direct，global 被拒绝 |
| `set_network_switch` | **系统级捕获、用户确认**；只保存 verge 开关，不能代用户点 UI接管理权限 |
| `configure_tun_posture` | **两阶段备份/回滚**管理 `config.yaml` 的 TUN 姿态（`strict_route`、`route_exclude_address`、`stack`、`mtu`）；`inspect` 只读，`preview` 出票据，`apply`/`rollback` 需确认 |
| `inspect_connections` | **关闭单条或按明确域名后缀受控排空时破坏性**；支持 `close_id` 或最多 5 个明确域名后缀 `drain_domains`（上限 ≤50 条），严禁全量断流 |
| `inspect_rules` | 只读；同时穿透显式域名/CIDR、`GEOSITE`（`geosite.dat`）、`GEOIP`（`geoip.dat`/`Country.mmdb`）、`IP-ASN`（`ASN.mmdb`）与本地 YAML/text/`.mrs` `RULE-SET` 返回 `firstMatch` |
| `inspect_geodata` | 只读；查询本机 `geosite.dat`、`geoip.dat`、`Country.mmdb`、`ASN.mmdb` 类目或按域名/IP 反查国家码与 ASN/运营商 |
| `query_dns` `test_delay` | 只读；验证内核 DNS 解析分流结果、测量单节点或策略组实时延迟与存活状态 |
| `verify_route` | 只读；经本地 `mixed-port` 发起无状态探针并关联 `/connections`，一键验证真实命中规则与代理出口链 |
| `read_logs` `list_backups` `diff_backup_versions` | 只读脱敏；读取 `logs/` 日志或实时 `/logs` 流、审计备份漂移与 `workspaceIntegrity` 边界哈希，并对历史事务前后或跨备份做规则/策略组/DNS 语义级 Diff 与回滚预检 |
| `inspect_runtime_metrics` `subscription_quota` | 只读；实时采样网速/内核内存与进程流量 Top 榜、零联网查看订阅剩余流量与到期日 |
| `audit_routing` `flush_dns_cache` | `audit_routing` 只读批量解析域名 IP 并跨全引擎追踪首条命中；`flush_dns_cache` 需确认清理 `fakeip`/`dns` 缓存 |
| `selector_snapshot` | 保存/列出/删除或经用户 `confirm` 恢复运行时 Selector 节点组合与 `rule`/`direct` 模式（拒绝 `GLOBAL`，不改持久化 YAML） |
| `diff_runtime` `audit_companions` | 只读；对比磁盘合成配置与实时运行时漂移，并在订阅刷新后扫描配套层悬空节点/组/DNS 引用与死规则、生成一键自愈预览建议 |
| `audit_ip_leak` | 只读；审计常见 IP 查询站是否被订阅隐藏规则强制 `DIRECT`、TUN 是否缺少 `strict-route` 或 `dns-hijack:['any:53']`、MTU 分片风险、代理入口 Bootstrap DNS 死锁以及 Windows 多宿主并行 DNS（SMHNR）逃逸风险，自动生成 `suggestedPreviewArgs` 与 `suggestedTunPostureArgs` |
| `audit_captcha_friction` | 只读；审计 Cloudflare Turnstile / CAPTCHA 验证框与网页主出口是否撕裂、双栈 IPv4/IPv6 是否漂移以及订阅中是否存在低风控家宽原生节点（只做合法网络路由一致性与 ISP 出口优选，不篡改浏览器指纹） |
| `audit_tiktok_access` | 只读；审计 TikTok PC 与 Android `TTNet` 全套 22 个域名（含 `ttoversea.net`/`ttdns2.com`/`bytegecko-i18n.com`）是否误走香港锁区节点或被 `IP-CIDR 127.0.0.0/8` 劫持污染域名，返回 `tiktok_multiplatform` 预览参数与 Android SIM/FlClash 指南 |
| `audit_meta_copilot_access` | 只读（在线/离线双模式）；专项审计中国区访问 `meta.ai`（`mvfst` QUIC、`AS32934` 纯 IP 防安全 DNS 绕过、`?hatch_aymh_complete=1` 机房/送中风控、WhatsApp 省流剥离）与 `copilot.cloud.microsoft`（`.microsoft` 顶级域 vs 订阅 `microsoft.com,DIRECT` 后台裸连撕裂、Windows Update 直连省流），返回 `meta_copilot_unlock` 配方（支持独享家宽 Direct+Chain 双通道零密钥编排）与无痕 `datr` 排查清单 |
| `audit_travel_readiness` | 只读；出国行前检查单一国内中转入口境外失联风险、主备机场联邦容灾、Bootstrap DNS 与离线地理库完整性 |
| `audit_process_egress` | 只读脱敏；按进程文件名统计代理 vs 直连流量账单，自动揪出 BT/P2P 封号风险、国内网盘/IM、后台更新与高倍率偷跑流量并生成 `PROCESS-NAME,<proc>,DIRECT` 卸载预览 |
| `audit_service_matrix` | 只读；并行生成 OpenAI、Claude、Gemini、YouTube、TikTok、Netflix、Disney+、Spotify、Meta、GitHub 十大服务全景解锁矩阵（检查锁区冲突与主站/CDN 出口撕裂） |
| `audit_sni_privacy` | 只读；探测内核 DNS Type-65 HTTPS `ech=` 记录透传、明文 DNS 剥离 ECH 风险、Sniffer `override-destination` 外层 ECH 域名碰撞与 QUIC/uTLS 隐私姿态 |
| `audit_dev_toolchain_proxy` | 只读（在线/离线双模式）；巡检 Docker/WSL2 `fake-ip-filter` 缺口、私网/容器网段直连、Git SSH `22` 端口对齐、双栈 IPv6 Happy Eyeballs AAAA 黑洞、国内外包镜像与 AI 编码 API 分流，并生成 `dev_toolchain_friendly` 配方预览 |
| `audit_ruleset_supply_chain` | 只读（在线/离线双模式）；审计外部 `rule-providers` 与 `./ruleset/` 缓存健康（非 HTTPS 源、0 条目/HTML 错误页污染、过期/缺失缓存、明文大规则集内存膨胀、孤立未引用源、悬空 `RULE-SET` 与 `≥50%` 重复重叠率） |
| `audit_rule_efficiency` | 只读（在线含 `hitCount` 热力/离线静态双模式）；检测精确重复规则、被上游宽泛 `DOMAIN-SUFFIX`/`DOMAIN-KEYWORD`/`geosite.dat` `GEOSITE`/`IP-CIDR`/`MATCH` 永久遮蔽的死规则、高危伴生层冲突预警、加权平均扫描深度与深埋热点规则，并生成无损清理冗余伴生规则的 `suggestedPreviewArgs` |
| `audit_proxy_security` | 只读脱敏；静态审计节点池是否存在 `skip-cert-verify:true` TLS 中间人风险、淘汰弱加密算法、uTLS 指纹缺失，以及当前活动组是否正在走高危节点 |
| `diagnose_connection_stall` | 只读脱敏；融合实时节点测速、活跃连接表（单向 0 字节 QUIC UDP:443 黑洞、陈旧连接池）与内核错误日志，一键定位网页卡顿/断流根因 |
| `inspect_node_reliability` | 查看或经 `confirm` 重置本地脱敏节点历史可靠性账本（`agent-reliability.json`），联动 `select_optimal_proxy` 实现“延迟 + ASN 信誉 + 防 MITM 安全等级 + 历史稳定性”四维择优 |
| `compare_profiles` | 只读；对比两个 Profile 的节点地区分布、策略组差异及当前配套层迁移兼容性 |
| `export_policy_bundle` | 只读脱敏；将当前配套层分流架构一键导出为零凭据可移植策略蓝图（剥离机场入口域名与密钥，泛化地区与家宽 ISP 语义槽位） |
| `import_policy_bundle` | 写预审候选（需后续 `apply_change` 确认）；跨机/跨端自动结合目标订阅与 `ASN.mmdb` 重绑定节点槽位与主 Selector 名称并经 `mihomo -t` 校验 |
| `export_standalone_profile` | 将桌面端多层伴生配置编译为 Android CMFA / iOS Stash / OpenWrt OpenClash / 通用 Mihomo 的单文件自包含 YAML，经真核 `mihomo -t` 校验并全量脱敏预览；仅在显式 `write_to_exports:true` + `confirm` 时原子写入沙箱 `agent-exports/` |
| `diff_subscription_update` | 订阅更新前后脱敏快照对比（`snapshot`/`diff`/`list`/`delete`）：报告新增/下线节点、家宽 ISP 节点增减、倍率异动，并自动衔接 `audit_companions` 自愈预览 |
| `update_subscription` | **节点和出口会变、用户确认**；已配置本地 provider 刷新并自动返回 `subscriptionDiff` 与 `companionHealth`，不给订阅 URL |
| `sync_runtime_ui` | **需用户确认**；热重载内核、自动保留全部 Selector 选择并同步客户端运行时预览文件（`clash-verge.yaml` / `clash-nyanpasu.yaml` / `work/config.yaml`）使桌面 UI 视图零延迟一致 |
| `adapter_status` | 只读；报告 `none` / `mihomo-reload` / `ui-sync` / `app-confirm` 重载适配器状态 |

每次开始取 `get_status`、`list_profiles`，读相关配置和当前规则。确认谁是当前 profile、merge 是否覆盖、有无自动更新。先用内置只读工具 `verify_route`、`query_dns` 与 `audit_routing` 记录基线路由与 DNS 观察；不在无证据下报告"不会影响日常上网"。超时/错误先读状态再决定是否重试。绝不留半写的 `.tmp` 或把临时 lock 强行删。

## 三个标准流程

### 一个域名走指定节点

确认是节点而非组；target 是组时需要在组的 Selector 上切并检查同组其他域名。先在 `read_config source=full` 和 `inspect_connections` 找更早的 DNS/IP/GEOIP/REJECT 规则以及旧连接。用 `preview_change {profile, action:"domain_node",domain:"www.example.test",target:"Node-A"}`。看 diff、警告及是否保留私有网段/本地直连、IPv6/TUN 状态。给用户看新增的一条 `DOMAIN` 和同账号的域名族；确认后 `apply_change`。若返回 `applied:false`，等用户允许在 UI 重载或配置可靠的 adapter，再验证；不能当热更新。新会话用同域名测试，旧连接可能还在旧节点；只有确切 ID 且用户同意时才关该单条。DNS/IPv4 路径与服务其他子域可能不走该节点：继续查域名族、IPv6、CDN、IP 直连与 QUIC，不编造成功结论。

### 临时直连/全局诊断

用户说临时直连，首选 `preview_change action:"domain_direct",target:"DIRECT"` 仅影响该域名。确要临时全局直连用 `set_mode {mode:"direct",temporary:true,confirm}`，明确它不持久且不保证 app 下次重载保留。服务刻意拒绝 GLOBAL；建议替代方案是明确命名的 Selector 加一个受控域名族规则，而不是打开全局。恢复 `set_mode {mode:"rule",temporary:true,confirm}`，检查 configs、规则与样本，必要时再在 UI 应用持久化候选。切换到 direct 只改变内核选路，系统代理和 TUN 仍可能捕获；不能说只影响某个进程。

### 为什么不走代理

从工具读：实际 mode；按顺序过滤 `inspect_rules`；组 `now` 与实际链路；随后 `inspect_connections`，选择真实相关连接的 `rule/rulePayload/chains/destination/metadata`。DNS 路径、IPv6、UDP/QUIC、浏览器连接池/代理插件、系统代理 vs TUN 是候选项。用服务自己可见的 IP/出口、新开连接及不启用代理的对照核对，不能只看一个公共 IP 探测网站。解析域可能得到不同 IP；仅按同一时间的 DNS 映射与目的 IP 关联，不能广搜无关账号或系统历史。若规则被 Merge/Script 改后，读 companion 而非无限加更细规则。先最小修复，再复测；输出证据和不确定性，不承诺所有浏览器完全一致。

## 日上网安全与出口稳定性

默认 `mode:rule`，`MATCH,DIRECT`；国内、直连、域名族优先，非国内才明确转出。显式私有 IPv4/IPv6 与 localhost/local 规则排最前，防止内网和本地模型/代理被捕获。禁用不必要 TUN，若要开 TUN，需要用户目的、单进程放行、内核配置和退出条件；TUN/系统代理变更会失去已有直连语义。更新配置不自动 `DELETE /connections`、不杀进程；原生 Reload 可能有短暂抖动且会重建连接。持久化规则修改只在需时应用；更多选择器修改用运行时 API，少 reload。避免把 LAN 或所有国内流量导入未知出口。

为某服务固定域名族走特定节点；DNS 匹配同族，不走另一出口，保留业务所需正确解析。统一 IPv4/IPv6（是否关闭 `ipv6` 和 `dns.ipv6`，TUN `route-exclude-address`/IPv6 捕获），处理 QUIC/UDP、WebRTC 及浏览器既有连接。检查 IP、ASN、时区、语言证据与出口实际一致；语言时区不应凭空改成推断的地区，更不应伪造设备标识。固定节点可以影响会话期间的出口稳定性；节点池轮换、订阅刷新和健康检查自动换节点会打破约束。每次变更需用户确认，并接受延迟、单点故障、地区 CDN、规则复杂性和服务条款风险。边界：只做授权网络配置，不做指纹伪造。

## 硬性禁止

- 不直接写运行时 `config.yaml`（它由 App 生成）、不盲改 `profiles.yaml` 或订阅 `url`、不写写进仓库的 secret、不把完整 YAML 或异常栈未经脱敏发出去。
- 不默认开 GLOBAL；不绕过用户确认调用破坏性工具，不自动选节点/关 TUN/停防火墙、不关闭所有连接、不运行 companion 的任意 JavaScript。
- 不用错误工具的默认参数当作语义验证，不将 `preview_change` 成功视为 live applied、不将旧回滚票据用于新编辑、不在检测到文件竞争后删 lock 强写。
- 不承诺永久出口一致、永远不中断或不留 DNS/WebRTC 泄漏。不要把观测单个测速端点当作通用于所有协议和服务。
- **Windows Defender 防误报硬性约束（防 `Trojan:Win32/ClickFix` 拦截）**：**严禁**在命令行使用单行 PowerShell 内联脚本（here-string 管道写盘并立即启动 `node` / `python`）去手工读取 `config.yaml` 的 `secret` 或调用 `curl.exe` 探测控制器——这种“命令行内联释放脚本 + 读本地凭据 + 发起网络/子进程请求”的行为模式会直接触发 Windows Defender AMSI 的 `ClickFix` 启发式木马拦截！所有 DNS 查询、节点测速、出口路由验证、日志查看、漂移对比与配套层巡检**必须且只需直接调用内置的只读 MCP 工具**（`query_dns`、`test_delay`、`verify_route`、`read_logs`、`diff_runtime`、`audit_companions`、`inspect_connections`、`inspect_geodata`）或运行 `node dist/cli.js --doctor`。

## 典型失败案例

1. **旧连接仍用旧出口**：切换成功但第一个 HTTP 测试仍是旧 IP；旧 TLS 连接仍在池里。查该域名的连接时间/链，不关闭所有连接。必要时用户确认仅关已知 ID，并重新测试；不影响其他直连。
2. **DNS 没改**：规则命中节点但系统或浏览器 DoH 走了另一个出口；检查 DNS 生效路径与 DNS 类别，分别记录证据；仅设 nameserver 不自动覆盖 Firefox 私有 DNS 或系统 DoH。
3. **订阅合并压过自定义**：规则没生效，因为 Merge append 或 Script 重排；对比 live rules 与原规则，修改正确层并预览，不在顶层越插越多规则。
4. **票据无效/超时**：预览后订阅刷新改了 profile，返回 `PREVIEW_CHANGED`；重新读、预览，不复用上一步票据。`TIMEOUT` 后先查日志/哈希，可能已写。
5. **操作系统仍直连**：选择器和规则正确而实际出口没变；检查当前 app 的 `get_status`、系统代理是否真正安装、扩展/环境变量、TUN 与进程，而不是猜 port。
6. **固定 IP 很难恢复**：绑死节点后宕机，用户指定允许备选和切换条件；fallback 自动换号不满足出口一致，尤其别用在登录/支付流程。需要明确可用性与一致性取舍。
