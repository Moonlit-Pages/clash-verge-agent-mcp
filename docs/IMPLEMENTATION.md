# 架构实现、边界与待核实项

## 运行层

`src/index.ts` 给 MCP SDK 注册 23 个工具、4 个只读 `resources`（`clash-verge://status`、`clash-verge://profiles`、`clash-verge://companions/audit`、`clash-verge://backups`）与 3 个引导式 `prompts`（`route-services`、`diagnose-domain`、`heal-after-update`），区分 readOnly/destructive annotations；`cli.ts` + `doctor.ts` 提供 `node dist/cli.js --doctor [--json]` 全脱敏命令行体检与 `compare_profiles` 主备订阅对比评估；`intent.ts` 是强类型分派器、Clash Verge 渲染管线模拟器、单文件/多文件 Bundle 事务编排、`proxy-providers` / `rule-providers` 缓存感知、受控域名连接池排空、内置 `mihomo-reload` 平滑热重载和事件报告；`audit.ts` 实现 `audit_companions` 订阅更新后悬空引用/死规则巡检与相似度自愈建议；`mmdb_mrs.ts` 提供零原生依赖的 MaxMind `.mmdb`（`Country.mmdb` / `ASN.mmdb`）与 mihomo `.mrs` v1（Node 内置 Zstd + Succinct Trie / IPRange）二进制解码器；`recipes.ts` 实现声明式策略配方（`service_egress` / `tun_safe_guard`）与 `diff_runtime` 磁盘/运行时漂移巡检；`diagnostics.ts` 实现零配置本地控制器/Named Pipe/Unix Socket 自动发现以及 `query_dns` / `test_delay` / `verify_route` / `read_logs` / `list_backups` 只读诊断工具；`geodata.ts` 提供零外部依赖的 `geosite.dat` 与 `geoip.dat` 双 protobuf 解析、IPv4/IPv6 CIDR 匹配及本地 `RULE-SET` 规则匹配；`client.ts` 是本地 loopback / Unix socket / Windows Named Pipe（`\\.\pipe\*`）mihomo 客户端；`safety.ts` 实现 profile location、持锁变更（含僵尸锁 PID 自愈与过期预览 TTL GC）、内核测试、单文件及 Bundle 备份/原子替换/逆序回滚；`redact.ts` 实现输入/输出/错误/日志脱敏；`schema.ts` 实现 YAML 编辑、支持 `use`/`include-all` 的策略组静态模型；`adapters/tiny-switch.mjs` 是可选外部 adapter 契约 **fixture**。

文件布局：`profiles.yaml` 的 manifest 由 App 管理；只操作它在 `profiles/` 中登记的当前本地 profile 或相应预定义配套 `rules|proxies|groups` 文件。正文的 `original` 视图与完整运行时 `full` API 数据不是同一种对象。`get_status` 的 mixed port/mode/TUN 从 `/configs` 来；verge 开关从文件读，不把 UI 开关当已生效的 OS 设置。`config.yaml` 是 App 生成物；不直接写它。代理密码/用户名在返回 JSON 也会遮蔽（用户表示需要明文节点时，通过本地编辑器自行核对，不应经对话传 secret）。

## 提交与安全退出

1. 更改前以独立锁保护；更新 `agent-mcp.json` 且先写 journal；检查原 profile 的 SHA-256 与文件 mtime 相比是更可靠的内容快照，在写前又验证一次。正文写入临时同目录文件、`fsync`、原子 rename、重读哈希。
2. 写入前先校验候选：YAML 要严格要求 mapping、无 duplicate key；规则/组检查与依赖引用和可能的伪造键。若有 `CLASH_VERGE_MIHOMO_BIN`，**每个完整候选**都跑 `-t -d <隔离/app-dir> -f <临时文件>`，只根据退出码+解析器输出判断，不尝试脱离内核理解完整配置。没有内核默认禁用写回，开发可显式 `CLASH_VERGE_ALLOW_STATIC_VALIDATION=1`；该开关不能用于写回（写入检查仍应配置内核），**不是** release 的安全绕过。
3. `preview_change` 只落候选和备份/差异；使用 `confirm_preview` 是绑定 source SHA、候选 SHA 与预览的随机/哈希 token。`apply_change` 必须单发、不重放，且发现文件变了后 `PREVIEW_CHANGED`，不能覆盖用户编辑。前一步的 `preview_change` 失败不产生可 apply 的票据。
4. 覆盖前备份原名、哈希、原文件，写失败自动恢复原字节并清 pending。适配器 reload 不可用时，不能让成功文件写的响应变成虚假 live 成功；有确定性故障才可从已应用备份恢复。如果 adapter 完成但没有可靠确认，保留 pending/标记供恢复，避免重复提交。
5. 回滚要求原备份在 app-root backups、实际 SHA 相等、原始票证明发过、当前文件等于已应用 SHA。当前出现新编辑导致冲突而不覆盖。回滚先经同一候选校验，再写回；若重载失败则尝试恢复改动前的现有 runtime 文件并报告结果不确定。app 原生备份与插件备份不是同一份；完整重装/重置由用户控制。

持久化错误：未知软硬件权限、磁盘满、断网、应用 concurrently reload、被外部自动订阅刷新覆盖或有权限的恶意本机进程篡改不在内容校验的完全保护内。服务不读 `config.yaml` 的 secret，不从 arbitrary file path 读配置；只使用 `profiles.yaml` 所列安全文件名和 workspace 下 app-backup 引用。不要为“能改文件”修改其它目录的 ACL。

## 可复用但未绑定的层

- 上游 `clash-verge-service-ipc`（[repo](https://github.com/clash-verge-rev/clash-verge-service-ipc)，[main lib](https://github.com/clash-verge-rev/clash-verge-service-ipc/blob/main/src/lib.rs)）的 owner credentials、protocol revision 和 staged runtime 命令，需要启动 App 侧 sidecar/可信 extension，以实际版本协商，版本漂移不是本包保证。
- Tauri `tauri-plugin-mihomo` 的 command 名单见 [lib.rs](https://github.com/clash-verge-rev/tauri-plugin-mihomo/blob/43648f00f599762d7db96179d6737046cbf293b4/src/lib.rs)，运行时 reload/selector/provider 有复用点；但外部进程没有权限在没有可信 Tauri command 的扩展情况下调用它。不能通过浏览器 devtools、写 `singleton-instance.json`、抓随机 headers 来拿权限。
- `CLASH_VERGE_ADAPTER_MODE=app-confirm` 仅执行用户安装的绝对路径 `CLASH_VERGE_ADAPTER_BIN`，参数 `pid digest`（重载）或 `rollback backup_id digest`。stdout 必须含 64 位 digest 且 exit 0 才声明应用确认。该 adapter 应在本机 App 的 sidecar 侧调用经过版本核验、先验证候选/确认、无 shell 注入的入口；本仓的 fixture 只模拟应用确认并写本地标记，**不能写系统代理、创建 TUN、重启真实 App**。没有该 adapter 不是失败，返回 `applied:false` 并指导用户用 UI reload。它是 **adapter 约定不是上游公开稳定 API**；从未对具体 Verge Rev 版本实机完成。硬编码权限、Tauri command 名称和项目构建需据目标版本再核实。
- 服务自身只在本机 loopback/Unix 端点上做控制，没有 HTTP MCP server、公网监听、自动开机或修改路由/系统设置的实现。
- 原生 `LocalSocket` 的 provider 返回值与 controller HTTP 是同一个 JSON/HTTP 协议，协议手册见 [官方 API](https://wiki.metacubex.one/api/)。本机 socket 测试尚需在目标 macOS/Linux/Windows 的 app 上核实真实路径；这不是纯 Node `execFile` 跨平台保证。
- `apply_change` 当前不校验 companion 的 JavaScript 语义，不执行 JS；对 `rules|proxies|groups` 支持根键 patch，对 `merge` 支持受保护的 `raw_yaml`（拦截 `external-controller*`/`secret`），并在预览与应用时把宿主 profile 与已关联的 `rules/proxies/groups/merge` 合成后执行静态与 `mihomo -t` 校验。App 侧 `Script` 或系统开关仍可能进一步影响最终运行时，需结合人工审阅与生效后验证。

## 与 UX 目标之间的实际缺口（应当解决后再称完整 Agent）

1. 当前写回本地 profile 可修改其副本（例如当前源是 remote 时，需显式改成 local 才可写），但本服务没有原生订阅下载/指定远程覆盖更新工具；`update_subscription` 只能按现有本地控制器的 provider 名称刷新运行时并恢复可见选择。**不能声称等同在 Clash Verge UI 创建、下载、持久化远程订阅，也不能保证刷新写回原订阅设置。**
2. 稳定选域名时规则入口会优先放在显式 private subs 之后、`MATCH` 前；若用户自己的 GEOSITE/CDN 规则或 IP 路由更早命中，预览显示本规则的索引，但实际运行 `inspect_connections` 仍决定它是否被采用。当前只做一次预览不能承诺覆盖所有 DNS/IP/GEO 分支。
3. `set_proxy` 带 `domain` 的旧实验（未接入生产途径）不能代表用户实际直连端口和账号出口；本版在调用任何 API 切换之前拒绝 `domain` 参数（`DOMAIN_VERIFICATION_DISABLED`）。只对**整个已有 Selector** 切换，明确告知同组其他流量会一起变。验证单域名效果须改为用 preview 加实际连接/规则和独立的非代理观测，不能用此参数做“只改一个域名”的保证。
4. 主 package 不含 Tauri adapter；native system proxy/TUN 必须 UI 或由用户批准另行安装可信适配器。每次修改前读 `/configs` 保护当前本服务，不保证 App 用户没有手动切换 GLOBAL；服务在 UI 之外不能阻止其他操作。
5. 仅控制验证了 Linux Node + mihomo 1.19.35、fixture，Windows named pipe 和 macOS 路径/服务 IPC 未验证（**待核实**）。不要描述为所有平台已经 E2E。`editing policy` 是有意限制的静态模型，不是通用 Clash 核心；内核深测也不替代线上出口实验。
6. `mcp.lock` 记录持有者 `{ pid, at }`：若检测到锁文件存在且持有 `pid` 已终止（`ESRCH`），新操作会自动回收陈旧锁；存活进程的锁仍严格互斥。回滚按 `targetId` 精确定位目标文件（主 profile 或具体 companion），在 reload 后应用失败时采用 best-effort，但不承诺黑盒网络一定复原。

后续如果绑定 native adapter，先在同版本源码对齐 Tauri call/sidecar staged config API、唯一 owner、版本哈希、权限过滤和用户确认，再补每个 OS 的注入、断网、GUI 最后一步及真实基线 A/B。避免直接把这个 MCP 包指向 `app 内部文件副本`以绕过权限与互斥。
