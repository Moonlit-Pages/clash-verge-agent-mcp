# MCP 工具契约

统一返回：MCP `content[0].text` 是一份 **已脱敏的 JSON**（错误为 `isError:true` 的文本）。写操作拒绝时运行时不变；`TIMEOUT` 可能已写但未确认，先查 journal。下表所有“live”指 mihomo API，不等同操作系统网络生效。具体 adapter、使用建议与缺口在 [实现说明](IMPLEMENTATION.md)。

工具都有 `annotation`，但 annotations 不是权限控制。破坏性操作**单独调用**，必须获得用户同意，工具再要求 `confirm` 文本（不把凭证填进 confirm，不被日志化）。`profile` 是 manifest 的 `uid`，不是文件名/显示名称。`controller` 只允许 loopback，服务不调用公网 API；`unix_socket` 是绝对路径。secret 只从进程 env 取。

| Tool | 输入（必填 ★） | 成功返回（摘要） | 主要错误 |
|---|---|---|---|
| `get_status` | 可选 `profile,controller,unix_socket`（前两个参数实际上仅控制器覆盖） | `controllerAvailable`；`version, meta, mode, ipv6, tunActive, mixedPort, ruleCount`、文件开关（不含秘密）。控制器离线返回 `controllerAvailable:false` | `UNAVAILABLE`, `CONTROLLER_401/403`; **不返回联网明文密码**；离线不可当已断开 |
| `list_profiles` | 无 | `current` + `profiles[uid,name,type,current,selected,autoUpdate]` | `ENOENT`(未安装)，YAML 出错，manifest 非映射 |
| `read_config` | ``source=original`` 或 `full`；可选 `profile,sections,companion` | original：选段的 YAML 值、digest；full：经白名单的已渲染运行时 mode/rules/groups、nodes 名；companion 以 `rules` 等形式给当前 profile 的关联项。secret 遮蔽 | `UNKNOWN_PROFILE`, `YAML_SYNTAX`, `REMOTE...`/404 控制器；full 规则可能含快照陈旧时点 |
| `validate_config` | `profile`（检查原文件）或 `raw_yaml` | `valid,semantic findings,summary`；配置内核时 `CORE_VALIDATED`；无内核则 blocking `CORE_NOT_CONFIGURED` | `YAML_SYNTAX`, `CORE_REJECTED`, `CORE_UNAVAILABLE`, `TIMEOUT`；静态检查不等值完整语义 |
| `preview_change` | `profile` 可省；单目标、`changes: [...]` 多配套层 Bundle 或 `recipe` (`service_egress\|tun_safe_guard` + `recipe_spec`)；可选 `companion,group_spec,rules,dns,preserve_provider_dns,label,validateApply` | dry-run、单目标或 `targets[]` 候选/源 SHA、`preview_id,confirm_preview,validation,diff/diffs`；内置 Clash Verge 渲染合成及 `DNS_OVERRIDE_SHADOWED` / `SCRIPT_LAYER_UNVERIFIED` 预警 | invalid YAML → `YAML_SYNTAX`；拦截 `GLOBAL`,`UNKNOWN_MEMBER`,`DNS_CONSTRAINT`,缺失 `GEOSITE`/`GEOIP` 类目；core 失败。仅返回候选，不激活 |
| `apply_change` ★ | `preview_id,confirm_preview`，可选 `profile` | 单文件或 `bundle:true` 多配套文件原子写盘 `ok:true, applied:true|false, preview_id, rollback_ticket, source/targets, application`；默认 `applied:false,reason:no_adapter` | `APPLY_REQUIRES_CONFIRMATION`, `PREVIEW_INVALID/CHANGED`, `CONFLICT`, `SAFE_EXIT`, `TIMEOUT`; 不可复用票据 |
| `rollback_change` ★破坏性 | `backup_id,txn,confirm`，可选 `profile` | 单文件或多文件 Bundle 逆序原子恢复 `rolledBack:true,backup_id,liveReload` | 未发行票据、`Rollback_CONFLICT`、`Original ... mismatch`、重新验证失败、adapter 失败；会尝试原运行时兜底 |
| `set_proxy` ★破坏性 | `group,target,confirm`；`domain` 为可选但有特殊代价（见边界），`selector_only` 默认 true | `group,previous,selected,liveApplied:true,closedConnections:false` | 自动组/不存在成员/无效组拒绝；`CONTROLLER_401` 等；**不关闭旧连接**。`confirm` 只证明调用传了字串，不是用户意图的证明 |
| `select_fastest_proxy` | ★ `group`；可选 `filter_regex,url,timeout,dry_run(默认true),drain_domains(1..5),max_close(≤50)`；切换需 `dry_run:false` + ★ `confirm` | `dryRun:true` 返回 `recommended,top5[],deadNodes[]`；切换返回 `selected,delayMs,top5[],deadNodes[],drainedConnections` | `GLOBAL`/非 Selector 拒绝、切换缺 `confirm`、全量断流禁止 |
| `select_optimal_proxy` | ★ `group`；可选 `prefer(balanced\|residential\|lowest_latency),filter_regex,exit_ips{},resolve_server_dns,dry_run(默认true),drain_domains(1..5)`；切换需 `dry_run:false` + ★ `confirm` | 结合实时并发延迟与 `ASN.mmdb`（区分 `residential_isp` / `standard_isp` / `datacenter_hosting`，智能识别 CN IEPL 中转入口）打分返回 `recommended,top5[],deadNodes[]` | `GLOBAL`/非 Selector 拒绝、切换缺 `confirm` |
| `set_mode` ★破坏性 | `mode: rule|direct|global`, `temporary:true`, `confirm` | 临时 `mode,previous,liveApplied` | `GLOBAL` → `POLICY_REJECTED`，缺 temporary，控制器失败；会改变大量连接所走的路由，非持久化 |
| `set_network_switch` ★破坏性 | `switch: system_proxy|tun`, `enable`, `confirm`；启用需 `scope:explicit_offload`（TUN 还 `processes`） | `saved, requested, previous, runtimeVerified(on TUN), backup_id`，并警告不代做 OS 设置 | global/规则条件不足/为空、无 live 控制读取、“写入失败”；`runtimeVerified:false` 是可能的成功文件写状态，不是设置已生效 |
| `configure_tun_posture` | `action` (`inspect\|preview\|apply\|rollback`，默认 `inspect`)；预览传 `strict_route,route_exclude_address[],stack,mtu,dns_hijack[]`；应用/回滚需 ★ `confirm` + 一次性票据 | `inspect`: 当前 `tun` 姿态；`preview`: `preview_id,confirm_preview,beforeTun,afterTun`；`apply`/`rollback`: `backup_id,rollback_ticket` | 非法 CIDR/stack/mtu、票据失效、`PREVIEW_CHANGED`、`Rollback_CONFLICT` |
| `inspect_connections` | 可选 `host,resolvedIp,ip,rule,limit,profile,controller`；破坏性关闭单个 `close_id` 或按明确域名后缀受控排空 `drain_domains`(1..5, `max_close`≤50) 均需 `confirm` | 只读：matched,连接白名单字段/链/rule，truncated；close/drain：`closedId` 或 `scope:"scoped_domain_drain",closedCount,closedIds` | 不存在连接/非法 ID、TLD/通配符排空拒绝、未确认关闭。**禁止无条件全量断流**；连接表含本地进程名，勿公开报告 |
| `inspect_rules` | `domain,ip,include_geosite,include_geoip,include_ruleset,limit,offset` 及控制器覆盖参数可选 | total/matched、`geositeEvaluated,geoipEvaluated,asnEvaluated,rulesetEvaluated`、`firstMatch`、规则有序分页 | 控制器错误和非法 domain/ip；同时穿透显式域名/CIDR 规则、`GEOSITE`（`geosite.dat`）、`GEOIP`（`geoip.dat` & `Country.mmdb`）、`IP-ASN`（`ASN.mmdb`）、本地缓存 YAML/text/`.mrs` 二进制 `RULE-SET` 与 `MATCH` |
| `inspect_geodata` | 可选 `kind` (`geosite\|geoip\|mmdb`)、`query`、`category`（支持 `google@cn` 或国家码 `cn`/`us`/`private`）、`domain`（反查 `geosite`）、`ip`（IPv4/IPv6 反查 `geoip` + `Country.mmdb` / `ASN.mmdb`）、`limit,offset` | `available,kind` 及匹配的 `categories[]`、`entries[]`、`cidrs[]` 或 `countryCode,asn,asnOrg` | 无对应数据文件时返回 `available:false`；非法 domain/IP 时报错 |
| `query_dns` | ★ `name`，可选 `type` (`A\|AAAA\|CNAME\|TXT\|HTTPS\|MX\|NS`) 及控制器覆盖参数 | `name,type,status,authenticatedData,answerCount,answers[]` | 回环/字面量 IP 拒绝；控制器不可达或 `/dns/query` 失败 |
| `test_delay` | ★ `target`（节点名或组名），可选 `kind` (`auto\|proxy\|group`), `url`, `timeout` | `target,kind,url,timeout` 及 `delay`（单节点）或 `delays{}`（组） | 目标不存在、测速超时或非公开 http(s) URL |
| `verify_route` | `url` 或 `domain`（可选 `path,method:HEAD\|GET,timeout`） | `statusCode,statusLine,mixedPort,rule,rulePayload,chains[],matchedConnections[]` | 无效 URL/回环目标、`mixed-port` 未开启或探针超时（无状态、不带 Cookie、不跟随重定向） |
| `read_logs` | 可选 `source` (`file\|stream`), `duration_ms(300..8000)`, `file,lines(1..300),level(debug\|info\|warning\|error),keyword` | `available,lines[]`（磁盘文件尾部或实时 `/logs` 流窗口，全量经 `redactText` 脱敏） | 路径穿越拒绝、指定日志文件不存在或控制器离线 |
| `inspect_runtime_metrics` | 可选 `sample_ms(300..5000)` 及控制器覆盖参数 | `traffic{upAvgBps,downAvgBps,upPeakBps,downPeakBps},memory{inuseMB},connectionsSummary{topProcesses[],topOutbounds[]}` | 控制器离线 |
| `subscription_quota` | 可选 `profile` | `subscriptions[uid,name,usedGB,totalGB,remainingGB,usagePercent,expireDate,daysRemaining]`（隐藏订阅 URL） | profile 不存在 |
| `audit_routing` | ★ `domains`(1..30)，可选 `resolve_ip`(默认 `true`) 及控制器覆盖参数 | `totalDomains,engines,byTarget{},results[domain,resolvedIp,ruleIndex,ruleType,rulePayload,target]` | 非法域名或控制器离线 |
| `flush_dns_cache` ★破坏性 | ★ `confirm`，可选 `cache` (`fakeip\|dns\|both`，默认 `fakeip`) | `ok,requested,flushed[],liveApplied` | 缺确认或控制器离线 |
| `selector_snapshot` | `action` (`list\|save\|restore\|delete`，默认 `list`)、可选 `name,description,restore_mode`；`restore` 需 ★ `confirm` | `snapshots[]` 或 `saved` / `restoredSnapshot,restored{},skipped{}` | `GLOBAL` 模式拒绝、`restore` 缺确认、快照不存在 |
| `list_backups` | 可选 `limit(1..40),include_previews` | `activeBackupId,hasPendingInterruptedTx,backups[id,kind,state,activeForRollback,drifted]` | 自动清理超期未应用的 `previewOnly` 快照 |
| `diff_runtime` | 可选 `profile` 及控制器覆盖参数 | `inSync,reloadRecommended,counts,settingDrifts[],groups{onlyOnDisk,onlyInRuntime,memberMismatches,degradedAutomaticGroups},rules{headAligned,pendingOnDiskSample,onlyInRuntimeSample}` | 控制器不可达或 profile 不存在 |
| `audit_companions` | 可选 `profile` | `healthy,inventory,issues{danglingGroupMembers,danglingGroupProviders,danglingRules,shadowedRules,danglingDnsRefs,droppedProviderPolicies},suggestedPreviewArgs` | profile 不存在或非 local/remote 宿主 |
| `audit_ip_leak` | 可选 `profile,target_group,extra_domains[]` 及控制器覆盖参数 | `leakDetected,posture{tunEnabled,strictRoute,dnsEnhancedMode},vectors[],leakedSites[],suggestedPreviewArgs` | 控制器离线或非法域名 |
| `audit_captcha_friction` | 可选 `profile,browsing_group` 及控制器覆盖参数 | `frictionDetected,browsingPosture{activeBrowsingLeaf,dnsIpv6Enabled,availableResidentialNodes[]},vectors[],challengeRoutes[],suggestedPreviewArgs` | 控制器离线或 profile 不存在 |
| `compare_profiles` | ★ `target_profile`，可选 `base_profile`（默认当前 profile） | `baseProfile,targetProfile`（节点数/地区分布/DNS 摘要）及 `comparison{sharedGroups,groupsMissingInTarget,groupsAddedInTarget,companionMigration}` | 源或目标 profile 不存在、与自身对比 |
| `update_subscription` ★破坏性 | `type:"remote", provider, confirm`，可选 `action:"update"|"healthcheck"` | `updated, healthcheck, provider, restoredGroups, missingSelections` 与 selection 快照 | 未关联 profile、provider 不存在、缺确认、控制器失败；仅已存在的本地 provider。刷新可能换 endpoints，不对任意订阅 URL 发网络请求 |
| `adapter_status` | 无 | `mode,configured,contract` | 无；当前默认 `none`，不是可应用状态的保证 |

## 参数细化与边界

- `preview_change.action`：
  - 本地 profile 动作：`domain_direct`（需 domain,target=DIRECT）、`domain_node`（需 domain，target 为实际代理名且非组）、`offload_process`（target=精确进程名，添加 DIRECT 规则）、`lan_guard`（ips=显式私网 CIDR，仅放行规则）。
  - 配套层（Companion）动作（适用于 `remote` 与 `local` profile，订阅刷新不会覆盖）：
    - `upsert_group`（作用于 `groups` companion）：传入 `group_spec { name, type, proxies?, use?, include_all?, filter?, exclude_filter?, filter_regex?, url?, interval?, timeout?, tolerance?, lazy?, strategy?, position? }`，自动校验内联节点及 `proxy-providers` 存在性；当 `filter_regex` 命中本地缓存的 `proxy-providers` 节点池时自动转换为 `mihomo` 原生 `use` + `filter` 语法，并幂等更新同名组；
    - `prepend_rules` / `remove_rules`（作用于 `rules` companion）：传入 `rules: string[]`，幂等去重插入或移除规则，并在本机存在 `geosite.dat` / `geoip.dat` 时预先校验 `GEOSITE` 与 `GEOIP` 类目是否存在；
    - `configure_dns`（作用于 `merge` companion）：传入 `dns: {...}` 与可选 `preserve_provider_dns`（默认 `true`，自动保护宿主订阅中的 `nameserver-policy` / `proxy-server-nameserver` 等节点解析器配置，避免断网），并静态拦截 `respect-rules:true` 缺少 `proxy-server-nameserver` 及不存在的 `geosite:` 类目；
    - `upsert_ruleset` / `remove_ruleset`（跨 `merge` + `rules` 原子展开）：传入 `ruleset_spec { name, url, target, behavior?, format?, interval?, no_resolve? }`，严格强制公开无鉴权 `https://` URL（拦截 `http://`、回环与私网地址，报 `SECURITY_SANDBOX`），落盘路径强制锁定在 `./ruleset/<safe-name>.mrs|.yaml|.txt` 沙箱内，并在单次 Bundle 中同时更新 `merge` 的 `rule-providers` 与 `rules` 的 `RULE-SET,<name>,<target>`，经真实 `mihomo -t` 校验后两阶段提交与一键回滚。
  - 多配套层原子事务：`changes: [...]` 可在一次 `preview_change` 中组合上述动作/patch/`raw_yaml`（如同时新建代理组 + 写分流规则 + 配 DNS `#Group`），共享一张 `preview_id` 一次性原子写入或一键回滚。
  - 声明式场景配方（`recipe` + `recipe_spec`，自动编译为多配套层原子 Bundle）：
    - `recipe: "service_egress"`：传入 `services`（如 `["chatgpt", "google", "meta", "linkedin"]`，内置别名归一化与 `geosite.dat` 存在性校验）、`group_name`、`filter_regex`（或 `proxies`/`use`）、可选 `extra_domains` 与 `configure_dns`（默认 `true`），自动生成 fallback/url-test 组、前置 Google 下载/推送 DIRECT 例外 + 服务 `GEOSITE` 与非 GeoSite 鉴权/CDN 辅助域规则、并联动配置 `#<group_name>` DoH fallback 与 `fake-ip-filter`（自动保护宿主订阅 `nameserver-policy`）；
    - `recipe: "tun_safe_guard"`：传入 `processes` 与可选 `extra_direct_cidrs`、`configure_fake_ip_filter`，一键生成进程直连放行 + 全套 IPv4/IPv6 私网、Link-Local（`169.254.0.0/16`、`fe80::/10`）、CGNAT（`100.64.0.0/10`）直连守护 Bundle；
    - `recipe: "cloudflare_human_friendly"`：统一全套验证码域名后缀到日常浏览组、设置 `dns.ipv6:false` 并可选新建家宽自动容灾组；
    - `recipe: "browser_privacy_shield"`：利用 `AND,((NETWORK,UDP),(DST-PORT,443),...),REJECT` 复合规则按需对指定域名/GeoSite（`quic_policy:"reject_domains"`）或全局（`quic_policy:"reject_all"`）抑制 QUIC UDP 443（使浏览器平滑回退至受控 TCP/TLS HTTP/2），并可选拦截 WebRTC STUN UDP 端口（`3478`/`5349`/`19302`）。
- `preview_change.patch`：仅 top-level `set`/`unset`；禁止设置/删除 `mode,secret,external-controller*,proxy-providers,rules,proxies,proxy-groups,dns,tun`；需要更改规则/组/DNS 时用结构 action 或有完整审核的 raw YAML；raw 改规则建议引号可解析。`companion:"rules|proxies|groups"` 接受根键 patch，保留预存 delete 数组，diff 直接对比目标 companion 原文件，并按宿主 profile + 全部已关联 companion（含 `prepend`/`append`/`delete` 与 `merge`）合成候选执行深测；`companion:"merge"` 接受 `raw_yaml`（拒绝覆盖 `external-controller*` 与 `secret`）。空或纯注释 YAML 模板自动规范化为空映射 `{}`。Companion JS 仍需人工审阅，永不执行。`profile_based_on` 是本地备份 ID；单独使用限定库内文件。
- `set_proxy`：先校验显式 Selector、目标成员和配置，再调用本机 API；拒绝 `domain` 参数（`DOMAIN_VERIFICATION_DISABLED`），不会用未确认的直连基线或外部 IP 判断账号归属。不自动回退，不更改 profile 文件。不带 domain 的整个 Selector 切换是已有能力；服务不会证明指定域跟着该组。
- `set_network_switch` profile/file 条件不允许编辑。TUN 需 service 运行时能看到至少一个同名 `ProcessName` 的 DIRECT 规则，这条规则并不排除其他应用，也不证明 TUN 就是部分捕获；若不能排除其他流量，应拆开路由策略并单独审核后使用。这里只读 `/configs`，仅写 App 配置位，绝非内部 OS toggle；实际改 **native OS** 必须 UI。若 App 自动从 runtime 写回原值，备份 journal 不保证 Native mode。
- `apply_change` prepend 使用本地 YAML 写入备份，不自动写新的规则到 runtime；未配置 adapter 只检查 source/post write，因此调用者在 UI reload 前不应宣传网络变更。`applied:true` 也只能证明由 adapter 回报的明确业务约定，不等于能对任意系统状态作承诺。`validateApply` 为客户端保留字段，不是完全独立的 mandatory preflight；服务总是深测配置。
- `update_subscription` 先匹配 controller providers；检查 profile 是 remote 且关联 groups/proxies/rules 的本地映射，从 controller 快照保存原 Selector 映射。更新/健康检查后，仅尝试把仍存在、且之前非自动组的选择恢复；缺失名单在 `missingSelections`。**不恢复原 provider URL，不持久化全部节点/健康检查结果**。输入不接收 URL/密码。订阅源刷新或健康检查过程中断重启，用户需比对控制套件及原 App 备份；存在已有连接可能仍旧端点。

## 错误与防御性约定

- `TIMEOUT`: `AbortSignal` + SDK `extra.signal`；内部 abort 不能撤销已发送的 TCP 请求和已发的 write，但驱动终止，超时不继续重试。读默认请求 5s、工具 deadline 55s、内核测试 15s（环境可调）且套件 timeout 有上限。子进程输出超过 1 MiB/被杀视为截断失败。无无限等待承诺。
- 错误码主要文本：`CONFIRMATION_REQUIRED`, `APPLY_REQUIRES_CONFIRMATION`, `PREVIEW_CHANGED`, `PREVIEW_INVALID`, `CONFLICT`, `SAFE_EXIT`, `CORE_REJECTED`, `TIMEOUT`, `POLICY_REJECTED`, `TUN_REQUIRES_SCOPE`, `TUN_REQUIRES_DIRECT`, `INVALID_CONTROLLER`, `CONTROLLER_401`。若中途失败则先 `get_status`、读 journal（仅 operator 本地）再重试；不把失败错误当已成功。
- 敏感：`password/passwd/secret/token/authorization/uuid/auth-str/username/...` 等结构字段去敏；承载类型等推断的 proxy 对象每个值遮蔽；错误/子进程字符串经正则脱敏；用户擅自通过 `raw_yaml` 把 secret 用非识别键塞入，未做保证，别这样传。不要把预览/完整 YAML 或进程表原样发送给公共服务。源含订阅 URL 的配置返回时有限白名单，URL 不在普通列表；compressed body/file 读取未作为工具开放。
