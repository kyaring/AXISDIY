# 与竞品的功能差距

对标 Tailscale 与 ZeroTier，记录本产品**当前实际具备的能力**和**仍缺的部分**。

本文所有结论直接查代码得出，不依赖 `REVIEW.md`（已标注过期）或 `PROGRESS-ANALYSIS.md` 中可能过时的表述。基准提交：`32e692b`。

---

## 一、已经具备

| 能力 | 到位程度 | 主要位置 |
|---|---|---|
| 端到端设备加密身份（Ed25519）+ 签名配置/租约信任链 | 有 | `sc_identity.py`、`sc_direct.py` |
| 默认拒绝 + 端口级 ACL（TCP/UDP/ICMP echo），内核 nft 超时集合 | 有 | `sc_direct.py:160-206` |
| 标签式策略语言（`tag:` / `device:` / `*`） | 有 | `sc_policy.py`、`POLICY.md` |
| 多租户账户隔离（账户级硬边界） | 有 | `sc_policy.py:160-163` |
| 子网路由（需审批，RFC1918 IPv4） | 有 | `sc_subnet.py`、`SUBNET-STATUS.md` |
| 出口节点 / 全流量 SNAT | 有 | `sc_exit.py`、`EXIT-NODE.md` |
| 内网 DNS（`<name>.axis` A 记录） | 有，仅 A | `sc_dns.py`、`DNS.md` |
| 中继兜底（默认关闭） | 有 | `axis_relay.inc`、`RELAY-FEASIBILITY.md` |
| UDP/TCP 打洞 | 有（UDP + 显式 TCP + 实验性自动 TCP） | `AXIS-DIRECT-UPSTREAM.md` |
| REST API v1 + Webhook | 有 | `API.md`、`sc_api.py` |
| 设备生命周期（一次性 token、退役、状态确认） | 有 | `sc_web.py`、`sc_direct.py` |
| 规模到 100 台（单机隔离实验） | 有实测 | `SCALE.md` |

---

## 二、仍缺的部分

按「挡住客户的严重程度」排序。

### 1. 客户端平台覆盖 —— 最大缺口

**现状**：只有 Linux x86_64 有实测和发行包。

| 平台 | 状态 |
|---|---|
| Linux x86_64 | 有实测、有发行包 |
| Linux aarch64 | 有交叉构建，**无实机验收** |
| Windows / macOS / Android / iOS | **全部无发行包** |

**为什么难**：客户端不是单二进制，依赖 Python3、cryptography、iproute2、nftables、TUN 与网络管理权限（`PLATFORMS.md:9`）。`axis-client` 直接 import `fcntl`，没有任何平台分支，天然只能在 POSIX/Linux 跑。

**影响**：非 Linux 用户完全接不进来。功能再全也无法被使用。

### 2. 身份接入 —— 企业准入门槛

**现状**：无 SSO / OIDC / LDAP / SAML / OAuth，**无 MFA / TOTP / WebAuthn**。

账户是纯本地体系：SQLite 账户表 + `scrypt` 口令（`sc_web.py:31-32`）。全仓检索 `oidc|saml|ldap|oauth|sso|totp|mfa|webauthn` 只命中一处「下一步建议」，即未实现。

**影响**：企业采购第一问是「能否对接我们的 IdP」，现状答不能。

### 3. 访问控制粒度

**现状**：策略的授权主体是**设备**，不是用户。

- 选择器只有 `tag:` / `device:` / `*`（`sc_policy.py:21-24`）
- 没有用户 ACL、没有组继承、没有自动组
- 协议只支持 `tcp` / `udp`（`sc_policy.py:52`）
- 账户角色只有 `admin` / `user` 两级

**对比**：Tailscale 可写「销售组的设备能访问生产环境」；我们只能枚举设备对。

### 4. DNS

**现状**：只有 A 记录。

| 缺什么 | 说明 |
|---|---|
| AAAA | 非 A 查询一律返回 NOERROR 空应答（`sc_dns.py:112-128`） |
| PTR | 不支持反向解析 |
| 搜索域 | 无 |
| 自动挂载 | **不自动改写 `resolv.conf`**，需人工写 `/etc/resolv.conf.head`（`DNS.md:31`） |
| 上游可配 | 写死 `1.1.1.1` / `8.8.8.8`（`sc_dns.py:146`） |
| DNSSEC | 无 |

**对比**：距离 MagicDNS 差一个量级。

### 5. NAT 穿透

**现状**：有 UDP 打洞 + 显式 TCP 候选 + 实验性自动 TCP。

**缺什么**：

- 无生日悖论（birthday paradox）端口预测
- 无 UPnP / NAT-PMP
- 无 ICE 框架
- **对称 NAT 明确失败，且不回退中继**（`sc-tasks/9-auto.md:17,19`）
- 自动 TCP 首次建连实测约 **123 秒**（`sc-tasks/9-auto.md:35`）

**对比**：竞品在打洞失败时会自动落到中继，我们直接失败。

### 6. 中继

**现状**：默认关闭，需 `AXIS_SC_RELAY=1` 显式开启。

| 项 | 现状 | 竞品 |
|---|---|---|
| 默认可用 | 否 | 是（DERP / planet 根服务器） |
| 区域选择 | 无（单 hub） | 全球多区域自动选点 |
| 带宽 | 单 hub 共用 **128 KiB/s** 硬上限 | 按需 |
| 公平调度 | 无保证 | 有 |
| 元数据 | hub 可见通信方/时间/大小 | DERP 同样可见，但多区域分散 |

来源：`RELAY-FEASIBILITY.md:5,9`。

### 7. 出口节点是简化版

**现状**：可用，但选择逻辑是确定性的。

- 一台设备获批多个出口时，**按配对接口名字典序**取最小的一组（`EXIT-NODE.md:7`）
- 不是按延迟或可用性测量
- **出口离线不会自动切换**
- 每设备最多 4 组配对

**对比**：Tailscale 的 exit node 支持「推荐 / 强制」和按延迟选择。

### 8. 可观测性

**现状**：

- 有：Web 控制台状态页、有界审计表（2000 条环形）、REST API + Webhook 事件
- **无**：Prometheus / OpenMetrics、`/metrics` 端点、OpenTelemetry、StatsD、健康检查端点、结构化日志

外部监控只能靠 Webhook 或自建脚本轮询 REST API。

另外：**API 调用不入审计**，只有页面操作有记录（`API.md:74`）。

### 9. 容器 / K8s

**现状**：完全空白。无 Dockerfile、无 K8s operator、无 Helm chart。

这是设计取向的结果：引擎需要 `/dev/net/tun`、nftables、`CAP_NET_ADMIN`，天然反容器。但现代部署默认期待容器化。

### 10. 高可用

**现状**：控制面**单活单点**。

- Web 与 agent 都是单进程（`SC-RELEASE.md:19-20`）
- 状态在本地 SQLite 单文件
- 会话在进程内存，**重启即失效**（`MANAGEMENT.md:16`）
- 无多活、无 leader 选举、无故障自动切换

故障时的行为是降级而非接管：已有节点保留最后确认配置继续传输，新设备入网与撤销不可用。

### 11. 性能数据不足

**现状**：

- 只有单条链路单次吞吐：**1 流 10.36 Mbps / 4 流 38.38 Mbps**（`bench/README.md:16-19`）
- 未采集引擎 CPU，未确定单流瓶颈
- **未做全网并发吞吐压测**
- 100 台就绪需 184 秒（`SCALE.md:28-32`）
- 中继未做百台并发压测

### 12. 设备审批与密钥轮换

**现状**：

- 有一次性 token，**但设备拿到 token 即入网**，没有 pending 设备的人工指纹审批界面
- 设备 Ed25519 身份密钥**无过期、无轮换机制**
- 无预授权 / 白名单

**对比**：两家竞品都有 device approval 与密钥过期策略。

---

## 三、建议优先级

| 优先 | 事项 | 理由 |
|---|---|---|
| 1 | Windows / macOS 客户端 | 决定能否真正被使用 |
| 2 | SSO / OIDC | 企业准入硬门槛 |
| 3 | 用户级 ACL | 规模化后的必需品 |
| 4 | DNS 补齐（自动挂载、AAAA、可配上游） | 用户感知最强 |
| 5 | Prometheus 指标 + 健康检查 | 运维必需，工作量小 |
| 6 | 容器 / K8s | 现代部署的默认预期 |
| 7 | 中继增强（区域、带宽、公平调度） | 兜底能力的关键 |
| 8 | 出口按延迟选择 + 自动切换 | 体验缺口 |
| 9 | 设备审批 + 密钥轮换 | 安全合规 |
| 10 | 控制面高可用 | 规模化后必需 |

**前两项不做，「对标竞品」这个说法站不住。**

---

## 四、已知需要注意的地方

- `REVIEW.md` 已标注过期（那一轮被打回），其中的「已上线」措辞不要直接引用
- `SINGLE-USER.md:3` 自述「以下命令和组件均为拟实现设计」，其中的「设备指纹人工批准」不能当作已实现能力
- 出口节点增减配对时客户端会重建 TUN 和路由，**期间可能短暂使用本机原有上行**（`HANDOVER.md`）
- 跨主机公网吞吐未验证
