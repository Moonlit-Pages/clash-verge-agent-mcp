---
name: clash-verge-config
description: 通过 clash-verge-agent-mcp 读取、审计和修改 Clash Verge Rev 配置，执行有确认的代理切换、DNS/IPv6 检查及可回滚演练。适用于单个域名走指定节点、临时切到直连、排查为什么没有走代理以及稳定出口会话。不要用于设备指纹伪造或绕过访问控制。
compatibility: 需安装仓库内 MCP 服务及本示例目录中的 scripts/verifier.py；不调用未经验证的 Tauri IPC。
---

# Clash Verge 配置操作

## 先读什么、何时触发

适用于用户明确要求 Clash/Clash Verge Rev 的本机配置、代理组、规则、订阅刷新、DNS/TUN 开关、规则命中及回滚。只有配置文本而没有运行服务的请求可以先做静态审阅；不声称已经生效。HTTP 代理、DNS 泄漏、WebRTC 测试、浏览器指纹审查是不同问题，需分别取证。

工具名使用 MCP 原生工具 `get_status`、`list_profiles`、`read_config`、`validate_config`、`preview_change`、`apply_change`、`rollback_change`、`set_proxy`、`set_mode`、`set_network_switch`、`inspect_connections`、`inspect_rules`、`update_subscription`、`adapter_status`。客户端暴露名称前缀时按其实际注册名调用，不猜额外工具。

## 调用顺序

1. 调 `get_status` 与 `list_profiles`，确定配置 ID、实时模式、版本、mixed-port 和开关。控制器离线时只允许读文件或报告离线，不判断运行状态。
2. `read_config` 读原配置；规则应看 `source=full` 的运行时结果。改外部订阅前同时检查 `companion=rules|groups|proxies`，不要误把重写源文件当成用户的合并覆盖。
3. 改变路由前取直接的日上网样本和领域样本。`scripts/verifier.py baseline --url URL ...` 不注入代理环境、不做 DNS 改写，记录选定的对照 URL 的已有连接观察（见脚本使用说明）。先 `inspect_connections`，再把真实应用的请求与当时的规则、链路关联。
4. 最小修改：一次性读入并创建 `preview_change`。结构化规则优先，完整 YAML 或补丁都要在预览里核对；不自动删除 REJECT 规则，不切换到 GLOBAL，不清理别人的连接。
5. 确认 `preview_id`、`confirm_preview` 与用户的变更范围。只有用户对这次具体写回授权后才调用 `apply_change`。两次调用分开；返回 `applied:false` 时真实运行时还没有被 MCP 改变。经用户允许在应用 UI 中应用或配置受信任的 adapter，再查实际状态。
6. `inspect_connections`、`inspect_rules` 及外部样本验证实际效果；保存发布用证据、回滚 ID 与票据。需要回滚时先确认原文件仍匹配并让用户确认 `rollback_change`。App 重启/重载可能影响其他连接，单独告知；不要将此包称为“只改一个 TCP 流”的热补丁。

## 标准任务

### 让某个域名走指定节点（不影响其他域名）

读取原 profile 的 `proxies` 及 `proxy-groups`，确定目标名称。若 `target` 是一个节点，可以使用 `preview_change` 的 `action=domain_node,domain=app.example, target=Node-A`；它新增单一 `DOMAIN`、排在内置局域网直连之后及宽泛规则之前。若指定的是策略组而非节点，读它成员或在目标策略组单独 `set_proxy`，不能声称“只有这个域名”已切组。若命中 DNS、IP、GEOIP、规则集先于新规则，修改不会覆盖它们；需检查并设计 DNS/X-IP 路径，不能强行堆规则。连接池可能复用改前连接；发布后等可控窗口并让用户选择是否关闭刚创建的目标连接（仅单个 ID）。

先观察同账号域名族、CDN 和 API 是否共享节点，再查证书/IP 信号。IPv6 关闭、fake-ip 或 DNS 规则只改变部分路径；不能保证外部观察一致。规则只提供域名路径约束，不保证所有调用都使用相同 SNI、同 IP、不同区域、WebRTC 或不同时区。

### 临时切到直连

先生成并执行可逆的**单域名 DIRECT 规则**；如用户明确要求全局直连诊断，调 `set_mode mode=direct temporary=true confirm=…`。只影响控制器运行时，下一次配置加载/重启可能改回。若系统代理或 TUN 在捕获流量，直连模式可能让所有应用直接访问。主服务不支持 GLOBAL，不把“全局”变通成修改系统网络开关。恢复：同一工具切回 `rule`，并检查一次实际规则、DNS、当前连接；回滚记录写在会话内，不能把不持久的变化写成永久修复。

### 排查为什么不走代理

顺序：控制器与 profile → 实时 `mode` → 命中规则、代理组 `now` 与显示已选 `fixed`（不猜字段，读工具返回）→ `chains` 与空连接 → DNS/IPv6/QUIC → 浏览器缓存、代理扩展、连接复用、进程环境变量。域名 `DIRECT` 可能是私有/国内/用户规则或 `MATCH,DIRECT`；`REJECT` 是拦截不是坏节点。无该域名 UI 主机名时，用已知 DNS 解析和同时间连接里的目标 IP 做有边界的关联，不静态认定所有 IP 匹配就是经过代理。节点选择正常但连接仍走旧出口，可能是旧连接或 UDP/QUIC，不要靠重启整个代理验证。

### 稳定一个账号的出口会话

先定服务域名族及协议、登录前/后出口基线、基准时区和 DNS 样本；选择同一节点的稳定选择器，创建域名族策略和必要 DNS 策略。用户同意后做可控新会话验证；比较的是服务本身观察到的 IP、协议及地区。不同出口节点即使用户看到同城，也可能给服务不同 ASN；不保证服务容忍切换。刷新订阅、应用配置、自动测速或更新内核均会打破稳定性，暂停对应变更；不要强行终止其他会话。

## 禁止动作

- 禁止伪装设备指纹、改浏览器内核/Hardware Concurrency/Canvas/WebGL、注入反检测脚本或绕过账号/服务/访问控制。仅做用户授权下的网络配置。
- 禁止未经确认地调用破坏性工具、关闭连接、重载、重启应用、编辑订阅 URL、提交凭据、关闭安全软件或打开全局模式。
- 禁止日志、错误、配置差异或 MCP 返回中输出节点密码、UUID、私钥、订阅令牌、Cookie、Authorization、原始 URL。仅用 redacted JSON 与哈希。
- 禁止 `curl -x` 测 TUN 走不走代理证明问题、仅凭 `ip.sb` 单点判断出口、统计仅一条连接后承诺零影响。禁止并发写入、绕过校验、直接改运行时渲染 `config.yaml` 或容器重启绕过回滚检查。
- 不可删未知策略组、LAN 放行规则或注入 `allow-lan=true`、监听公网或关闭系统安全机制。DNS/UDP 仅纳入必要的定向配置，不盲目关系统所有协议。

## 常见失败与恢复

| 失败 | 观察与处理 |
|---|---|
| `PREVIEW_CHANGED` | 用户或订阅程序改了源文件。重读，重新渲染预览；不得重放旧票据。 |
| `CONFLICT` 回滚冲突 | 保留当前文件；从 App 原生备份恢复并确认快照，不强制覆盖。 |
| `CORE_REJECTED` | 仅显示脱敏解析器诊断；修正结构，检查目标内核版本支持，禁用无效本地语法后重新预览。 |
| `TIMEOUT` | 查询是否已写（journal/app）；不重复写，按人工恢复步骤确认状态。 |
| `applied:false` | 只是文件更改，不是 live 生效。请求应用重载，不把它误报为浏览器证据已变化。 |
| 系统代理已开而所有浏览器仍直连 | 检查 app 开关 vs OS 和进程代理环境、扩展、TUN，输出实测但不改未知 OS 设置。 |
| 配置重载中断 | 查 `agent-mcp.json` 的 pending，停止修改，必要时整 app 数据恢复；不能把 load 报错当作旧连接自动恢复。 |
