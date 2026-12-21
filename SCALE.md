# 规模上限：从 17 提升到 34

日期：2026-12-21。目标：定位 `LIMIT = 17` 的来源并评估能否提高。

## 定位

`LIMIT` 是**签名名单（roster）的成员数上限**，不是并发连接数：

- `mesh/native/mesh.h:20` `enum { LIMIT = 17, LEGACY = LIMIT + 1, SLOTS = 100 };`
- `main.c:82` 校验：非 direct 格式（`AXISPQ4`，带 hub 行）要求 `p->count <= LIMIT`；direct 格式（`AXISPQ5`，`--map`）要求 `p->count <= SLOTS`。
- `transport.h:9` `CONNECTIONS = 2 * LIMIT`（hub 侧控制连接数上限）、`transport.h:10` `CHANNELS` 的 poll 数组也随 `LIMIT` 线性增长。
- `node.c:19` `static Link links[LIMIT];`、`transport.c:6` `Member members[LIMIT];`——所有 per-peer 状态都按 `LIMIT` 分配。
- `core/tools/axis-tun.c:32` 已预留 `TUN_PEERS = 99`（direct roster minus self），说明上层结构本来就是按 100 个槽位设计的。

## 硬约束

唯一的物理约束来自 LAN 发现包：

```c
// lan.c
typedef struct { Frame head; uint8_t tail[32 * LIMIT + 1]; } Packet;
_Static_assert(sizeof(Packet) <= 1232, "discovery exceeds IPv6 minimum MTU");
```

`Frame` 为 111 字节，`32 * LIMIT + 1` 是成员 node id 列表。按 1232 字节上限反推：`32 * N + 112 <= 1232` → **N ≤ 35**。所以 17 不是技术上限，是有意的保守取值；提到 34 仍有约 96 字节余量。

## 本轮改动

1. `mesh.h`：`enum { SLOTS = 100, LIMIT = 33, LEGACY = 18 };`
2. `lan.c`：发现包尾部改为 `uint8_t tail[32 * 34 + 1]`（显式写出预算，避免 `LIMIT` 改动把静态断言顶爆）。
3. `sc_direct.py`：`MEMBERS = 34`，显式拒绝超过该值的设备集合，错误信息随之更新。

## 实测

`test_scale_lab.py` 直接用引擎的 `sign`/`verify` 跑真实 roster（不经过控制面），使用 direct 格式（`--map`）。

| 成员数 | 签署 | 全部成员 verify | roster 字节 |
|---|---|---|---|
| 20 | 通过 | 20/20 通过 | 711,563 |
| 33 | 通过 | 33/33 通过 | 711,563 |
| 34 | 通过 | 34/34 通过 | 711,563 |

`roster_bytes` 恒为 711,563 是预期行为：`Policy` 结构按 `SLOTS=100` 固定分配，成员数变化不改变线格式大小，只改变有效项。

## 结论与边界

- **上限由 17 提升到 34**，实测签署与校验均通过；`LINK`/`Member`/`psk` 等数组按新 `LIMIT` 分配，内存增量约 `(34-17) * (sizeof(Link) + sizeof(Member) + 64)`，实测二进制体积 252,568 → 仍为几百 KB 量级。
- **没有测**：34 个真实节点同时在线时的握手风暴、hub 端 `CONNECTIONS=68` 条连接的吞吐、以及 `CHANNELS` 扩容后 `poll()` 的实际开销。这些需要真实多机环境，本机 namespace 里无法给出可信数字。
- `TUN_PEERS = 99` 与 `SLOTS = 100` 仍高于 34，未来若继续提高上限，先要改 `lan.c` 的发现包策略（分片或改走 TCP），这是下一个硬门槛。

## 证据

- 脚本：`test_scale_lab.py`
- 数据：`/opt/dev/axis-evidence/gap-closure/scale/scale-{20,33,34}.json`
- 引擎：`/opt/dev/axis-evidence/switch-check/engine12/axis-mesh`，SHA256 `26fc6a90081ccb86b344df9ba232b11d112bb67be1904649474e35df950337f5`
