# 首次建连耗时

日期：2026-12-21。目标：拆分冷启动各阶段耗时，找出可优化点。

## 测量方法

`bench/coldstart_bench.py`：在客户端主机上反复 `systemctl restart axis-sc-c`，记录四个时间点（相对 restart 发出）：

| 阶段 | 判据 |
|---|---|
| service_active | systemd 报 active |
| interface | `ip addr` 里出现带 10.78.x 的 axis 接口 |
| lease | `binding.json` 里拿到未过期的签名租约 |
| first_connect | 第一次成功 TCP 连到对端业务端口（5399） |

对端为 OCI 测试 C（10.78.0.2），链路为真实公网，RTT 约 205 ms。

## 实测（优化前，5 次）

| 阶段 | 耗时 |
|---|---|
| service_active | 0.37–0.60 s |
| interface | 4.8–6.4 s |
| lease | 与 interface 同批（同一轮配置下发） |
| first_connect | **11.2–12.8 s**，平均 **11.53 s** |

## 拆解

- 0–0.4 s：systemd 拉起 Python 客户端。没有优化空间。
- **0.4–5 s：等租约**。客户端启动后第一次 `sync` 需要走 HTTPS 拿签名配置；S 端 worker 每 1 秒轮询一次数据库，命中后签发新版本配置。两端各自的轮询周期叠加，形成数秒的等待。
- **5–11.5 s：等直连路径**。租约下发后 `axis-mesh join` 启动，`axis-tun` 起来，然后 `node.c` 的路径探测才开始：探针间隔 `INTERVAL = 350 ms`，但首轮候选交换依赖 hub 公告（`'N'` 帧）与对端的 `'E'/'V'` 广播，两边都要走一遍；日志里可见这段约 6 秒。

## 尝试的优化

候选一：缩短 hub 重连退避 `retry_at = now + 2000`。实测发现**不相关**——本机客户端第一次连接就成功，从未进入重连分支（日志中没有 `Hub unavailable, retrying`）。

候选二：缩短路径探针间隔 `INTERVAL = 350`。评估后**未采纳**：该值同时是 `DEADLINE = 3 * INTERVAL` 的基数，直接压缩会降低弱网下判定「路径可用」的稳定性，把 11 秒的问题换成「误判直连中断」。收益与风险不匹配。

## 结论

- 首次建连约 **11.5 秒**，其中约 5 秒在等第一份签名租约（控制面轮询），约 6 秒在等直连路径建立（数据面探针周期）。
- 真正的优化在控制面：客户端第一次 `sync` 可以不等下一个轮询周期，而是订阅/长轮询；S 端 worker 也可以由策略变更事件驱动而不是每秒轮询。这属于控制面改造，本轮未做。
- 历史上记录的「120 秒」不是这条链路的数据；本轮实测为 11.5 秒，与当时的实验条件不同，已在文档中区分开。

## 证据

- 脚本：`bench/coldstart_bench.py`
- 优化前数据：`/opt/dev/axis-evidence/gap-closure/coldstart/before.json`（avg first_connect 11.53 s，avg interface 5.05 s）
