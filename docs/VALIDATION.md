# 自测、回滚与“日常上网”验证

**结论先行：本地可 reproducibility 的证据覆盖控制面，生产网络的零影响必须用用户真实 App 与真实设备独立的 A/B 才能作判断。**

## 自动化：范围与实际结果

2026-12-28 的本地 Linux (Node v24.23.0, mihomo v1.19.35 compatible) `pnpm test` 10/10 pass（fixture + 真实内核 `-t`；不是真 Clash Verge GUI）。具体：

本次仓库发布前又在 Windows (Node v24.13.1, mihomo v1.19.35 windows amd64) 上设置 `CLASH_VERGE_TEST_MIHOMO` 后复验：`corepack pnpm test` 10/10 pass。两次结果都只覆盖仓库 fixture 与真实内核 `-t`，不等同于 Clash Verge GUI、原生 OS 路由或生产网络 E2E。

- YAML duplicate key、非法 flow/scalar、规则伪引用/未知 target、非法 mode；真实 mihomo 能拒绝非法原型的节点引用，服务捕获 `CORE_REJECTED` 并保留原文件。
- 由 `@modelcontextprotocol/sdk` 的 stdio Client 走真正的 `initialize/tools/list/tools/call` 14 个工具名、readOnly/destructive annotations；`get_status` 不带真实 secret，返回脱敏。
- `preview_change` 不改原字节；无单独 `confirm_preview` 拒绝；一次 apply 成功仅写卡片文件，`applied:false`；重放旧 confirmation 拒绝；原 profile 文件与 companions 各自保留/改变正确。
- 回滚通过原文件匹配检查，成功字节恢复；插入后新编辑会 `Rollback_CONFLICT` 并拒绝覆盖。
- 注入 adapter fixture `CLASH_VERGE_FIXTURE_FAIL_ON=apply` 让应用确认失败后，profile 回退到原字节，`SAFE_EXIT` 被返回；没有用旧文件当新写成功。
- mock `/proxies /group /configs /rules /connections /providers/proxies` 验证 selector，不允许 url-test，临时 direct→rule，拒绝 global，单 connection DELETE 不动其它连接，规则分页，TUN 只保存开关而 `runtimeVerified:false`、缺进程规则时不能凭 scope 打开。
- provider 刷新只调用一个已存在 provider，`PUT` 不吐 URL/secret，恢复可见 selectors；恶意目标 URL、回环外 host、超时、脱敏与错误处理有直接断言。

CI 用 Linux 通用测试；若未装 mihomo，验证 fallback/negative cases 与纯静态部分应跑，安装 core 的 release gate 需要另外配置。项目测试文件的 mock 为本地临时 HTTP 服务，数据均为虚假凭据；不向远程请求。测试未覆盖真 App、OS 路由、真实出口 DNS/WebRTC、全平台文件权限；见 README 与 IMPLEMENTATION 的缺口。早期修复过若干真实问题：MCP 应用确认需保存且可校验 applied journal、companion 的 append 错写别的字段、静态规则执行顺序问题、yaml serializer bug；回归用例包括已注入的上述场景。

## 手动、可逆的真机演练（用户先同意）

1. 给 `CLASH_VERGE_DIR` 对应 App 目录创建用户批准的备份，再在操作前 `get_status` 记录 mode、TUN/system proxy、profile、实际端口。保留原控制面证据，**不要写入真实 secret**。
2. 从 `preview_change action:domain_direct` 预览 `test.invalid` 等不用于业务测试域（实际测试域按用户确认）；检查 private rules 顺序、候选 digest、是否影响 MATCH。不要选择“全域代理”。不要用无 core 的测试绕过。
3. `apply_change` 按已获得的独立确认生成 `backup_id/txn`；在此服务默认未见 adapter 时确认为 file-write 而不是 live。用户可以通过 UI Reload 后 `read_config source:full`，核对规则是否渲染（refresh 的状态及 App 自动合并能覆盖候选）。若没有真 UI，停止并报告缺口；不要把写盘等同变更已生效。
4. 对一个该域名的真实相关流量执行 `inspect_connections`，同时记录 `inspect_rules`；使用 `scripts/verifier.py baseline --url https://example.test` 的观测是 **TLS/DNS 对照**，不是云提供的账号级 egress 取证；通过显式控制端点与站点自己的“我的 IP”核查。不要用 `curl -x` 验证 TUN，它绕过了待测路径。
5. 回滚先观察 `rollback_change` 认的 `appliedSha`、`txn`；不手改一个字节再试“强制回滚”。比较原字节（或 digest）且再看 control/live 是否一起恢复。保存结果到私有测试报告，没有敏感字段。
6. TUN 的测试须先手动可控开启一次? 由用户决定。服务校验 `ProcessName` 的 DIRECT 但不同 OS、不同版本可匹配不到；要验证实际流量、重启/router/OS 更新后重新观测，不用把 system_proxy 开关文件当全盘代理。若必须临时捕获，先约定恢复点/断网窗口/单独目标设备，失败退出不自动打 OS 动作。

## “不影响上网”的验证矩阵（记录成一对 A/B，非一句承诺）

在操作前、后分开测固定时间窗，保留同一用户、时间、SSID/接口、同服务域名；测新连接，必要时将旧连接单独标记但不要批量关闭。按下表比较观察与隔离：

| 观察项 | 直接使用 vs 配置后对照 | 通过标准 |
|---|---|---|
| 无代理的日常直连 URL（用户同意选定样本） | 不入组的本地文件/CDN/普通网站，`MATCH,DIRECT` 与 LAN 显式直连 | 真实服务出口与基线一致，TLS 可建立；无全局 mode/未变更的系统捕获开关 |
| 本地回调 / LAN / server | `127.0.0.1` 本地服务、私网目标、mDNS/localhost | 明确走 DIRECT，`inspect_connections` 无代理链；不要仅看 ping |
| DNS 与 IPv4/v6 | 对选定域 compare A/AAAA、DNS 实际端源、连接 family | 不把启用 IPv6 或直接读 AAAA 当真正出口；显示地址族、DNS 与连接出口符合约定 |
| 会话出口稳定 | 新连接 session IP/ASN，与 geo、时区和 locale 合理对照 | 固定出口一致且服务会话正常；不能在一台机器上证明服务对另外地区都可稳定 |
| QUIC/UDP/HTTPS WebRTC | 同服务真实媒体/QUIC 业务、STUN/TURN | 按业务确认候选/协议符合预期；没有以“全部关 UDP”作为唯一通过手段 |
| 应用：游戏机/下载器/其他设备 | 日常系统代理未启、TUN 未启时，按相同应用网络走法核对 | 不抓取默认系统/其他设备路由；各服务访问仍保持原路由；原设备无权限外露 |
| 无中断 | mihomo API selector/规则热更新 vs `PUT /configs` / UI reload / core replace | 只有前者可不主动重载；后者由 `reload` 短暂重建或换核引起，需单列实际掉线风险，不把测试未掉线视作普遍保证 |

检查外部连接要遵照授权，不广抓无关用户凭证。对网站地理判断和公共 IP lookup 各自有盲点（库的返回时间、共享 egress、CDN Anycast）；最好用服务账户可合法导出的 session/IP 记录、公开 TLS 端点与 DNS 共同交叉。明确“不保证绝对匿名或绝对不中断”，所有测量都记录下来，并用 [verifier.py](../scripts/verifier.py) 给对可重复 TLS 结果。**脚本不带 HTTP Cookie、不支持把私密会话数据发给任意网址；当前脚本只记录直接 TLS 握手及可选用户显式 HTTP 查询，不含自动写入配置或重启。**
