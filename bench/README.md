# 性能基准

## 工具

- `bench/tcp_bench.py`：单端 TCP 吞吐工具，服务端只按客户端请求的字节数发送，客户端按时间窗口统计接收量并采样进程 CPU/RSS。
  ```sh
  python3 -B bench/tcp_bench.py serve 10.78.0.2 5201
  python3 -B bench/tcp_bench.py run 10.78.0.2 5201 --seconds 10 --streams 1,4 --out result.json
  ```
- 输出字段：`streams`、`mbps_total`（多流合计）、`cpu_percent`（客户端进程树）、`rss_mb`、`connect_s`（每流的 TCP 建连耗时）、`per_stream`。

## 已测结果（真实公网链路）

环境：wjy（家庭宽带，10.78.0.1）→ OCI 测试 C（Oracle Cloud，10.78.0.2），AXIS direct 路径，UDP 数据面，2026-12-21。

| 流数 | 合计吞吐 | 客户端 CPU | 客户端 RSS | 建连耗时 |
|---|---|---|---|---|
| 1 | 10.36 Mbps | 4.9% | 13.2 MB | 0.173 s |
| 4 | 38.38 Mbps | 14.8% | 13.3 MB | 0.174 s |

原始数据：`/opt/dev/axis-evidence/gap-closure/bench/real-link-01.json`。

## 数据解释

wjy 发起 TCP 连接，OCI 发送负载，吞吐数值表示 OCI 到 wjy 的接收速率。CPU 和 RSS 来自 wjy 上的 Python 压测程序。AXIS 引擎是独立进程，本实验没有采集其 CPU，也没有确定单流瓶颈。连接耗时是在已有组网上建立 TCP 连接所需的时间。数据来自单条链路的一次测试。

## 复现步骤

1. 对端 `python3 -B bench/tcp_bench.py serve <对端虚拟IP> 5201`。
2. 需要管理员在 Web 上临时授予 `<本端> → <对端> tcp 5201`（与正常业务授权同一套 ACL，不额外放宽）。
3. 本端 `python3 -B bench/tcp_bench.py run <对端虚拟IP> 5201 --seconds 10 --streams 1,4 --out result.json`。
4. 测完在 Web 上撤销该授权。
