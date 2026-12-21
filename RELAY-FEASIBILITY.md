# WAN 直连优先与可选 hub 中继

S agent 的环境变量 `AXIS_SC_RELAY=1` 开启中继，默认关闭。Web 服务无需设置此变量。S agent 和两端 C 均需本次适配后的引擎和 zipapp。中继使用现有的 hub TCP 控制连接，C 的虚拟地址及端侧业务授权沿用 direct 模式。

客户端有可用的认证直连路径时走直连。没有可用路径时，客户端可以把内层端到端握手和数据报通过本地 UDP 桥交给 Mesh，再经 hub 传递。hub 依据已经认证的源连接和名单中的目的设备判断是否允许转发，重写外层发送者标识。只接受 F 类型业务帧。hub 能看到通信设备、时间和大小。端口、协议、方向仍由两端 ACL 执行。

中继权限从同账户有效端口授权派生，回包需要两个方向的设备对许可。S 在签名租约里标明允许中继，并向本机 hub 发布带截止时间的设备对；C 校验签名后发布本地策略。策略以原子替换更新，最多约 250 ms 后重读；停止续租后按单调时钟过期。子网专用授权自身并不产生中继许可。

单 hub 共用每秒 131072 字节的固定窗口预算，按外层解包后的转发帧长度计数。超额帧直接丢弃。现有每条输出队列另有 256 KiB 上限。此实现面向小流量保底，没有每用户公平带宽保证。

## 复验

```sh
python3 -B -m unittest test_relay_policy test_sc_direct test_sc_subnet test_control test_sc_web
AXIS_SC_RELAY=1 unshare -Urnm python3 -B test_direct_lab.py "$ENGINE" "$NEW_RELAY_DIR"
unshare -Urnm python3 -B test_direct_lab.py "$ENGINE" "$NEW_DIRECT_DIR"
```

开启中继的隔离测试在设备入网前阻断 C 到 C 的 UDP，验证业务回包、hub 接收计数、撤权和重新授权。解除阻断后等待两端分别报告认证直连，再抓取双向 C 到 C 加密数据包。随后再次中断已建立的直连并验证回包。关闭中继的测试要求相同的中断导致业务失败。原生策略单测直接编译发布所用的 C 代码，检查设备对许可、过期拒绝和共享限额。

功能提交 c213452。29 项单测通过。证据目录 `/opt/dev/worktrees/deva/relay-evidence.hgsqR6`：recovery 和 default 的隔离实验均退出 0；roster-20、roster-50、roster-100 校验了三档名单。本轮没有进行百台并发中继业务压测，也没有更新生产服务。
