# 交接说明：axis-console 审核整改

写给接手的开发者。本文只讲**现在是什么状态、哪里坏了、怎么继续**，不复述项目背景。

## 一、当前状态

| 项 | 值 |
|---|---|
| 线上版本 | 上次交接记录为 `611c6dd`（已被审核打回）。本次未核对线上进程。 |
| 待复审分支 | `deva/review-fixes`，出口代码提交 `b1111d5848afd89dd98830d76f0977ecdd70b1f8` |
| 工作树 | `/opt/dev/worktrees/deva/review-fixes` |
| 正式仓库 | `/home/orca/projects/axis-console`，分支 `main` |
| 本次验收 | 真实 AXIS 加密出口、veth 快速验收、94 项单测、Web 和 REST API 专项 |

出口载荷已达到本地复审条件。改动已提交到上述分支，尚未合并或部署。

## 二、审核打回的 6 条，现在的处理情况

| # | 审核发现 | 状态 |
|---|---|---|
| 1 | 出口条目混进子网 ACL，`KeyError: 'prefix'` | ✅ 已修 |
| 2 | 普通 TCP/UDP 不选中出口；原验收脚本误报成功 | ✅ 已验证普通 TCP/UDP 的载荷、出口 SNAT 和回包（见第三节） |
| 3 | 创建 API 令牌/Webhook 后拿不到凭据 | ✅ 已修（改为当次 200 响应展示） |
| 4 | 入网与授权不产生 Webhook 事件 | ✅ 已修（与业务同事务入队） |
| 5 | 单账户策略超限会中断所有账户续租 | ✅ 已修（保存时拦截 + 编译时按账户隔离） |
| 6 | 出口配对上限写成了全局 4 组 | ✅ 按设备计算，审批时拦截第 5 组，保留待批准申请 |

本次重点复核出口节点。其余条目的修复状态沿用上次交接记录。

## 三、出口节点验收

旧版 `test_exit_network.py` 在宿主命名空间创建了发送和接收套接字。即使模拟消费端的路由查询选中出口，这两个套接字的流量也没有进入待测路径。快速验收现在在消费端发起未绑定源地址的请求，在模拟 WAN 接收，失败时输出两端 helper 日志及内核规则。


- 使用方出口默认路由需要指定 overlay 源地址，并保留控制连接、加密传输和已授权子网的原路由。
- 出口设备上，返回使用方的业务流量与本机生成的 IPIP 封装包目的地址相同。回程策略按上行入接口匹配，因此封装包可以沿 mesh 发出。
- 真实客户端的 ACL 曾拒绝出口配对的外层 IPIP。现在同一笔 nftables 更新安装带超时的配对授权、出口转发规则和网关 NAT。子网和出口可以同时使用同一对 mesh 端点。

快速验收还覆盖了 mesh 接口 `rp_filter=1`、新接口默认值为 `2` 的情况。Linux 将 `1` 定义为严格模式、`2` 定义为宽松模式，实际使用 `all` 与接口设置的较大值。TUN 的 MTU、UP 状态及接口设置由路由安装步骤统一配置并检查命令结果。

### 实测与复查

固定代码提交的双 NAT 验收通过发行包注册设备、在管理页申请和批准出口，随后由客户端应用签名租约。在纯出口、子网与出口并存、再次批准三种状态下，TCP 和 UDP 各完成一次完整往返。模拟 WAN 从网关第一跳收到六份独立载荷，观察到的源地址均为出口上行地址 `10.8.1.2`，每次响应都在使用方核对。混合租约下和单独撤销出口后，已授权子网的 HTTPS 均可用。

验收核对了撤销、外部路由规则冲突、客户端停止和签名租约自然到期后的出口接口、专用路由和规则、NAT 表。在停止和失败后，转发与反向路径设置恢复到原值。重新批准后客户端恢复通信。

- 本机证据目录为 `/opt/dev/reports/axis-console-exit-b1111d5/`。`manifest.json` 记录提交及引擎摘要，`evidence/acceptance.json` 记录请求、源地址和回复。`exit` 与 `regression.exit` 分别记录加密验收和其余回归的退出码。
- 迁移单测使用当场生成的临时旧版身份，私有命名空间销毁时一并清理。出口验收运行方法见 [EXIT-NODE.md](EXIT-NODE.md)。
- 本轮验证使用本机 Linux x86_64 的隔离网络和真实引擎。跨主机公网吞吐仍待验证。

## 四、上次交接记录的线上环境

| 机器 | 关键点 |
|---|---|
| WJY（本机） | 有生产防火墙 `table inet filter`，`forward` 链 policy **drop 且无规则**，netns 出不去；`/etc/nftables.conf` 管着 caddy 等服务，**不要改** |
| OCI | 无 forward drop，可用 nft 配 NAT；`default.rp_filter=2` |
| 两台客户端 | 都跑在**宿主网络栈**（未隔离），应用出口租约需要独立 netns，`Client.apply` 在宿主网络栈上会拒绝该配置 |

`axis-client` 默认使用宿主网络栈。线上启用出口前，两端需要各自的独立网络命名空间。

## 五、代码导航

```
sc_web.py         控制台路由（含 dispatch_api、account()、各 POST 分支）
sc_api.py         API 令牌、作用域、Webhook 队列与投递
sc_api_routes.py  /api/v1/* 路由表
sc_policy.py      标签/规则 → 设备对授权展开
sc_exit.py        出口节点路由规则与 SNAT
sc_dns.py         内网 DNS 解析器（127.0.0.53，端口冲突自动退避）
sc_devices.py     设备状态、累计流量、审计
sc_subnet_runtime.py  TUN + IPIP helper（子网与出口共用）
```

测试：同名 `test_*.py`。`test_exit_network.py` 可在自有 user/net/mount namespace 中运行。固定提交的加密验收入口为 `run-acceptance.py --kind exit`。

## 六、开发约定

- 代码改动在 `/opt/dev/worktrees/deva/<任务名>` 里做，共享仓库写操作用 `/opt/dev/bin/dev-git`（带 flock）
- 提交署名用真实入口身份
- 部署走 `/opt/axis-release-<commit>` 目录下的 `switch` 脚本，先 `prepare` 再 `install`
- **部署后必须单独确认回切定时器已停**——这个环节已经出过三次纰漏，其中一次距触发只剩 9 分钟

## 七、未完成/未验证的项（不限于本次）

- 出口节点未在真实公网验证吞吐
- Windows / macOS / 移动端**无发行包**，aarch64 无实机验收
- `sc_exit_nodes.requested` 是死字段，pending 申请无过期
- Webhook 允许私网地址，存在 SSRF 面
- 流量累计在「计数回退后恢复」时可能虚高
- 内网 DNS 在宿主已有 DNS 占 `*:53` 时无法通过 `resolv.conf` 接入（协议不支持指定端口）
