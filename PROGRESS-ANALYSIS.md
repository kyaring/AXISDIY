# AXIS 当前进度与发布边界

唯一正式仓库：`/home/orca/projects/axis-console`；代码及文档以 main 为准，工作树仅用于实施。历史快照可查 Git 历史，不再把不同阶段的“下一步”混列为当前状态。

本文于 2026-12-21 更新到 `main` = `f20c08b`。此前版本（2026-12-19）作为历史快照保留在 Git 历史中。

## 一、当前状态

| 能力 | 状态 | 依据 |
|---|---|---|
| Linux 双端 direct 组网（虚拟 IP 互访） | 已验收 | 两台真实主机历史验收，见 [DIRECT-REDEPLOY.md](DIRECT-REDEPLOY.md) |
| WAN 容量 20 / 50 / 100 台 | 已验收（单机隔离环境） | [SCALE.md](SCALE.md) |
| 自动 TCP（实验性，默认关闭） | 已验收（隔离环境） | [TCP-REPAIR.md](TCP-REPAIR.md) |
| 显式 TCP / UDP / 子网 | 已验收（隔离环境） | [JOINT-VALIDATION.md](JOINT-VALIDATION.md) |
| hub 中继兜底 | 默认关闭；隔离双 NAT 兜底、撤权和切回直连通过 | [中继验收记录](RELAY-FEASIBILITY.md) |
| Web 控制台设备状态与自助操作 | 已上线（b0b6f77） | [DIRECT-REDEPLOY.md](DIRECT-REDEPLOY.md) |
| REST API v1 与 Webhook | 已上线（503f214） | [API.md](API.md) |
| 策略语言（标签 + 规则） | 已上线（73280c0） | [POLICY.md](POLICY.md) |
| 出口节点（全流量 + NAT） | 已上线（7bead31） | [EXIT-NODE.md](EXIT-NODE.md) |
| 内网 DNS（`<名称>.axis`） | 已实现，待上线 | [DNS.md](DNS.md) |
| 性能基线 | 单次样本，未做重复统计 | [bench/README.md](bench/README.md) |
| 冷启动测量工具 | 已重写，新口径尚无生产实测 | [COLDSTART.md](COLDSTART.md) |

## 二、20 / 50 / 100 台容量

`--wan-capacity 20|50|100` 选择档位，按整个部署的 C 数量计算，hub 另计。大于 17 台使用 `AXISWN6` 名单格式，新引擎可读旧名单，旧引擎拒绝 AXISWN6；加入第 18 台前须升级 hub 和现有 C。入库事务内拒绝超额设备，token 保留；退役一台可补一台。升级条件见 [SCALE.md](SCALE.md)。

隔离实测（同一台 Linux 主机，整组就绪值）：

| 配置档位 | 同时在线 | 满额后拒绝 | 全组就绪 | 实验组内存 |
|---:|---:|---:|---:|---:|
| 20 | 20 | 第 21 台 | 11.38 s | 0.96 GiB |
| 50 | 50 | 第 51 台 | 27.84 s | 2.04 GiB |
| 100 | 100 | 第 101 台 | 184.24 s | 3.82 GiB |

就绪耗时含分批拉起进程与同机资源竞争，不是跨机部署的性能上限。

## 三、性能与冷启动

- 真实链路单次测量：wjy 发起、OCI 发送，单流 10.36 Mbps、四流 38.38 Mbps，CPU 为压测程序采样，未采集引擎 CPU。
- 冷启动：历史观测从重启到 TCP connect 约 11.2–12.8 秒；新脚本按配置、接口、hub、直连、HTTP 分别计时，尚无生产实测值。

两项都只有单次或少量样本，未达到“同条件三次取中位数”的口径。

## 四、发布边界（未验收项）

1. **真实异地与运营商 NAT**：没有成功率数据；已测条件为 IPv4、端口保持、观察映射对 peer 可用、两端时钟大致同步。
2. **新旧客户端混合**：只验证了旧引擎被拒绝的路径，不等于完整混合版本验收。
3. **中继兜底**：开关默认关闭；隔离实验已验收，尚缺生产部署与百台并发中继数据。
4. **百台并发传输**：只验证了同时在线与单对业务互访，未测全网并发吞吐。
5. **aarch64 与 Windows/macOS/移动端**：前者仅交叉构建，后者无发行包，见 [PLATFORMS.md](PLATFORMS.md)。

线上 WJY C、OCI Web、S agent 与 OCI 测试 C 已升级至 6fb1413，验证记录见 [部署记录](DIRECT-REDEPLOY.md)。

## 五、审核记录

- [sc-tasks/13-review-increment.md](sc-tasks/13-review-increment.md)：20/50/100 台与中继增量审核，含逐项复核与证据边界。
- [sc-tasks/9-review.md](sc-tasks/9-review.md) 与 [sc-tasks/9-review-status.md](sc-tasks/9-review-status.md)：卡9 原报告及当前状态补核。

没有为了通过实验放宽认证、放开未授权流量或修改宿主 TCP 参数。
