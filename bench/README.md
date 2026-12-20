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

## 读数与边界

- 单流约 10 Mbps，4 流合计约 38 Mbps，接近线性；单流疑似受单条 TCP 连接的窗口/时延乘积（RTT ~205 ms）限制，而非加密或 CPU。
- RTT 205 ms 说明该路径经跨洲公网，吞吐上限受 BDP 约束；换成同城链路应显著提高，但未测。
- 客户端 CPU 在 4 流时约 15%，说明瓶颈不在本端加密开销。
- 这是单次功能验收数据，不是峰值承诺；未测反向、未测 UDP 直传吞吐、未测多客户端并发。
- 该端口（5201）测完即撤销授权，不留在线上策略里。

## 复现步骤

1. 对端 `python3 -B bench/tcp_bench.py serve <对端虚拟IP> 5201`。
2. 需要管理员在 Web 上临时授予 `<本端> → <对端> tcp 5201`（与正常业务授权同一套 ACL，不额外放宽）。
3. 本端 `python3 -B bench/tcp_bench.py run <对端虚拟IP> 5201 --seconds 10 --streams 1,4 --out result.json`。
4. 测完在 Web 上撤销该授权。
