# 中继兜底可行性结论

日期：2026-12-21。目标：评估「直连失败时由 S（hub）中继业务流量」，并把可行部分落到代码与实验证据。

## 结论

上游 AXIS v13 **有完整的中继实现**，我们在 direct-only 改造里把它整段禁用了：
`hub.c` 中转发 F 帧的分支被删、`transport.c:queue()` 对所有 F/X 帧直接杀连接、`node.c` 发出与接收 F 帧的两处逻辑被替换成 TCP 直连分支。

- 中继**不破坏端到端加密**：业务载荷是 C↔C 的 AXIS 会话加密，hub 只持有自己那一行的密钥，解不开内层；但 hub 能看到「谁发给谁」的路由头和包大小、时序——这比原 README 写的「只看到成员地址与流量时序」多一条通信关系图，必须写进文档。
- 中继**不需要每对 peer 的状态**：按 32 字节 node id 查成员表，再找该成员当前的控制连接，写入它的出站队列即可；核心状态只有 `Stream` 和一个 `SLOTS=100` 的静态数组。
- 中继**唯一的流控是「队列满静默丢 F 帧」**，没有令牌桶、没有 ECN、没有 per-peer 配额。恢复中继就必须接受「无声黑洞」这一体验，或另做限额。

## 本轮已落地

1. 新增 roster 级开关 `relay_fallback`（`transport.c`），默认关闭，通过环境变量 `AXIS_RELAY_FALLBACK=1` 打开。
2. `hub.c`：允许中继时恢复 F/X 转发分支（改写发送者 id 防伪造，与上游一致）；未允许时仍按原样拒绝。
3. `node.c`：允许中继时恢复接收 F 帧并投递；未允许时保持 direct-only 行为不变。
4. `transport.c:queue()`：只在中继开启且位于 hub 侧时才允许排队 F/X 帧，客户端侧仍然拒绝，避免把 C 变成转发器。
5. `transport.c:wan()`：hub 侧始终绑定 UDP 端口（中继与 STUN 观察都需要），不再依赖 `relay` 变量。
6. `sc_direct.py`：`Mesh` 新增 `relay` 状态并传给引擎；hub 进程始终启用，C 进程按签名租约里的 `relay` 字段启用；租约新增 `relay: true` 字段（参与签名）。
7. 新增实验脚本 `test_relay_lab.py`，复用 direct 双 NAT 拓扑，在直连建立前验证载荷能否经 hub 送达。

## 实验发现（重要）

`test_relay_lab.py` 在直连尚未建立时发送数据，结果是**载荷未能送达**，两端日志都只有 `awaiting authenticated direct path`、`axis-tun ... tun reads 1 / tx 0 pkts`。

原因不在转发本身，而在上游设计：

- 中继要求对端 `l->known` 为真，也就是已经收到 hub 的 `'N'` 公告。公告在登录时发出，本实验室里这一步是正常的。
- 真正缺失的是**数据加密的会话**：`axis-tun` 的 `no key` 计数为 1、`initiations sent 0`，说明它在没有可用路径时**根本不发起与对端的会话握手**；而 C↔C 的会话端点（`axis_device_add_peer` 的路径参数）仍然由直连候选驱动。
- 换句话说：直连路径不存在时，C 端根本没有可用于加密载荷的 peer 会话，即使帧被中继到对端也解不开。上游的「relay 模式」是把整条连接都改成 relay（`relay=1` 时不打洞、不发 STUN），**不是**「直连失败后动态回退」的混合模式。

这解释了为什么上游只有 `--relay-only` 这一个开关，而没有「direct + fallback」：**动态回退需要改动 C 端的会话建立路径**，让它在中继可用时也能与对端协商密钥。

## 待决策

要在 direct 优先的前提下做到「打洞失败仍能连」，需要改 `mesh/native/lan.c` 与 `node.c` 的会话建立逻辑：

- 在 `axis-tun` 侧，让 `axis_device_add_peer` 的端点可以指向 hub（当前必须是可直连地址）；
- 或在 `node.c` 里建立一条「经 hub 的虚拟路径」，让对端的握手报文像直连报文一样经由 F 帧转发。

这是对上游核心数据面路径的改动，风险高于本轮其它修复，且会影响所有设备的密钥协商行为。**本轮不擅自改动**，等你确认后再做，或按下面替代方案处理。

## 替代方案（不推荐但成本低）

不恢复 F 帧中继，而是在 S 上额外跑一个受同一套签名租约约束的 TCP/UDP 转发服务（例如把 C 的虚拟 IP 端口映射到 hub 上），端侧策略不变。缺点：失去「端到端加密直连 + 中继」的统一模型，转发层需要单独审计。

## 证据位置

- 代码：`axis_peer_tcp.py`（`patch_hub` / `patch_node_frame` / `relay_fallback` 注入）、`axis_direct_patch.py`（声明与 `env_flag`）、`sc_direct.py`（`relay` 状态与租约字段）
- 引擎：`/opt/dev/axis-evidence/switch-check/engine12/axis-mesh`，SHA256 `32dde3f74ceeffa5ed3a821bcc39e03532c509f4f57382a54df73f8c6284dc04`
- direct 回归：`/opt/dev/axis-evidence/gap-closure/direct-lab-relay/`，退出码 0（中继关闭时行为不变）
- 中继实验（未通过）：`/opt/dev/axis-evidence/gap-closure/relay-01/`，`result.txt` 记录 `probe_ok=False`


## 第二次尝试（2026-12-21 晚）

按用户决定继续改数据面：让会话端点不再依赖直连候选。

- 已改：`node.c` 收到对端公告（boot 变化）时，`install()` 的 reset 参数由 1 改为 0，避免把 peer 会话端点置空；端点始终保留在本地 loopback 桥，帧经 hub 中继后由对端解密。
- 结果：仍然失败，且现象更明确——`tun reads 1/2` 正常、`no key` 计数出现、`initiations sent 1`，但 **`keys installed 0`**，说明对端没有回应握手；两端都没有任何 UDP 出站（`tx 0 pkts`），因为中继模式下直连 socket 本就不发。
- 结论：只改端点还不够，`axis-tun` 在 relay 模式下不发数据报（依赖 hub 通道承载），而 hub 通道在 direct 模式进程里没有挂上「把 peer 加密帧送进 hub 流」的旁路。要打通需要让 `axis-tun` 与引擎共享一条本地套接字，把加密后的数据报交给 `node.c` 的 F 帧路径；这是一处新的进程间通道，不是参数级改动。

因此本轮不再继续加深改动，`RELAY-FEASIBILITY.md` 与 `test_relay_lab.py` 保留了失败复现，供后续实现时作为验收脚本。
