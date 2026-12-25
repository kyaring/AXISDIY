# 交接说明：axis-console 审核整改

写给接手的开发者。本文只讲**现在是什么状态、哪里坏了、怎么继续**，不复述项目背景。

## 一、当前状态

| 项 | 值 |
|---|---|
| 线上运行 | `611c6dd`（**已被审核打回**） |
| 待合并分支 | `deva/review-fixes` @ `5b3d711`（在 `/opt/dev/worktrees/deva/review-fixes`） |
| 正式仓库 | `/home/orca/projects/axis-console`，分支 `main` |
| 测试 | 90 项单测 + Web 端到端 + REST API 专项，全绿 |

**`5b3d711` 尚未合并到 main，也尚未部署。** 是否合并取决于下面的出口节点结论。

## 二、审核打回的 6 条，现在的处理情况

| # | 审核发现 | 状态 |
|---|---|---|
| 1 | 出口条目混进子网 ACL，`KeyError: 'prefix'` | ✅ 已修 |
| 2 | 普通 TCP/UDP 不选中出口；原验收脚本误报成功 | ⚠️ 路由已修，**载荷仍未跑通** |
| 3 | 创建 API 令牌/Webhook 后拿不到凭据 | ✅ 已修（改为当次 200 响应展示） |
| 4 | 入网与授权不产生 Webhook 事件 | ✅ 已修（与业务同事务入队） |
| 5 | 单账户策略超限会中断所有账户续租 | ✅ 已修（保存时拦截 + 编译时按账户隔离） |
| 6 | 出口配对上限写成了全局 4 组 | ✅ 已修（改为每设备 4 组） |

**除第 2 条的载荷部分，其余都已修复并通过测试。**

## 三、出口节点：唯一的阻塞项

### 已经查明的两个真 bug（都已修）

**A. TUN 接口创建后没有置 UP**

helper 建完 TUN 就走，`sc_subnet_runtime.supervise()` 里没有 `ip link set up`。子网条目靠 `install()` 补这一步，出口条目没有对应工序，所以包只进队列不流动。

修复位置：`sc_subnet_runtime.py` 的 `pairs` 构建循环。

**B. `rp_filter` 丢弃 IPIP 包**

OCI 上 `net.ipv4.conf.default.rp_filter = 2`（strict），新建接口继承该值。严格反向路径校验会让来自 overlay 的 IPIP 包全部被丢。**接口级的值优先于 `all`**，只设 `all.rp_filter=0` 无效。

在 OCI 上做过对照实验，证据明确：

```
B rp_filter: 2 / 0          # 接口级=2，all=0 不生效
RECV OK 10.78.0.2 48        # 手动把接口 rp_filter 设为 0 后立即收包成功
```

这也解释了为什么同一份代码在 WJY 上能通、在 OCI 上不通：**两台机器的内核默认值不同，而此前只在 WJY 上验证过。**

修复位置：`sc_subnet_runtime.py`，对 TUN、mesh、all 三个键都设 `rp_filter=0`。

### 还没解决的

修完上面两条后，`test_exit_network.py` 仍然报「接收端 0 包」。**未能证明出口节点可用。**

排查到这一步为止的事实：

- 路由规则正确：普通 TCP/UDP 选中出口 TUN
- NAT 规则能正确生成并装入内核
- 两端 helper 存活、TUN 处于 UP
- helper 日志中只有 `HELPER-TX`，**没有 `HELPER-RX`**，即封装包发出去了但对端 raw socket 收不到
- 单独用阻塞 recv 做的 raw IPIP 收发实验是成功的；关掉 `rp_filter` 后立即成功

### 卡点与建议的第一步

**测试脚本把 helper 的 stdout 重定向到了 `sp.DEVNULL`**（`test_exit_network.py` 的 `start_helper`），所以我加的诊断打印全部看不到，最后几轮调试是在盲调。

接手后第一步应该是：**把 helper 输出接到文件，再跑一次**，直接看 `HELPER-RX` 有没有打印、以及 `_accepts()` 的判据实际收到什么地址。

### 必须知道的验证边界

**离线命名空间里的 veth 拓扑，不等于真实的 axis0 加密隧道。** 之前有两轮"验证通过"是假象——脚本只断言 nft 输出里出现 `counter` 字样，接收端实际是 0 包 0 字节。

复审要求（来自审核报告）：
- 用普通客户端发起 TCP、UDP 请求
- 接收端校验载荷内容
- 校验源地址已被 SNAT 成出口地址
- 确认回包到达客户端

## 四、环境事实（排查时容易踩）

| 机器 | 关键点 |
|---|---|
| WJY（本机） | 有生产防火墙 `table inet filter`，`forward` 链 policy **drop 且无规则**，netns 出不去；`/etc/nftables.conf` 管着 caddy 等服务，**不要改** |
| OCI | 无 forward drop，可用 nft 配 NAT；`default.rp_filter=2` |
| 两台客户端 | 都跑在**宿主网络栈**（未隔离），而出口节点要求独立 netns，否则会在 `Client` 初始化时直接抛错 |

`axis-client` 默认不与宿主机网络隔离，所以线上现在跑不了出口节点——**这是设计前提，不是 bug**。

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

测试：同名 `test_*.py`。`test_exit_network.py` 是真实命名空间端到端脚本，需要 root。

## 六、开发约定

- 代码改动在 `/opt/dev/worktrees/deva/<任务名>` 里做，共享仓库写操作用 `/opt/dev/bin/dev-git`（带 flock）
- 提交署名用真实入口身份
- 部署走 `/opt/axis-release-<commit>` 目录下的 `switch` 脚本，先 `prepare` 再 `install`
- **部署后必须单独确认回切定时器已停**——这个环节已经出过三次纰漏，其中一次距触发只剩 9 分钟

## 七、未完成/未验证的项（不限于本次）

- 出口节点载荷端到端（本文第三节）
- 出口节点未在真实公网验证吞吐
- Windows / macOS / 移动端**无发行包**，aarch64 无实机验收
- `sc_exit_nodes.requested` 是死字段，pending 申请无过期
- Webhook 允许私网地址，存在 SSRF 面
- 流量累计在「计数回退后恢复」时可能虚高
- 内网 DNS 在宿主已有 DNS 占 `*:53` 时无法通过 `resolv.conf` 接入（协议不支持指定端口）
