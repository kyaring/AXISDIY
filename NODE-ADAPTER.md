# AXIS v13 隔离节点适配器

控制端调用 `node_adapter.apply(root, node, desired)`，字段见 ADAPTER-CONTRACT.md。调用经专用目录的 Unix socket 下发完整期望状态。每个节点绑定启动时指定的主机地址和 UDP 端口。测试目录和其中所有进程属于同一个受信任的本地用户。

节点用官方 axis init 生成独立 profile，核对公开卡片的完整 fingerprint，为每对节点生成共享签名配对文件，调用 peer remove 和 peer add 重建授权集。节点启动同包 axis-tun，检查引擎仍在运行且命名空间出现指定地址，随后等待控制端确认。等待 5 秒超时或客户端断开后，节点根据内存中的上一版公开期望状态重新应用配置。确认成功后 apply 返回 None。本地模式的确认仅覆盖本地引擎，端到端可达性由验收脚本单独检查。

## 复现

下载官方 v13 的 axis-linux-amd64.zip 和 SHA256SUMS，核验压缩包摘要并解压。保留 axis 和 axis-tun 的同级位置。在本工作树中运行：

```sh
unshare -Urnm python3 -B test_node_lab.py /绝对路径/axis-linux-amd64/axis
```

需要 Linux 非特权用户命名空间、TUN、iproute2、util-linux 和 ping。脚本在外层隔离网络创建网桥，四个节点分别使用独立网络和挂载命名空间及临时 /run。用例经真实 TUN 发送 ICMP，依次检查三节点六方向、加入第四节点的十二方向、缺少确认导致回退后的 n1 到 n4、撤销后剩余六方向及 n1 到 n4 不可达。每方向发送三包，ping 返回成功即判定可达。本次上述检查全部通过。临时目录退出时清理，私有 profile 始终只在节点目录内生成和使用。

## SSH 配送与接管实验

在清单顶层指定 `"transport": "ssh"`。每个 nodes 条目包含已固定的 AXIS fingerprint、management 与 tunnel。management 含 host（IP）、port、user、identity、known_hosts。tunnel.host 为节点隧道 IP。控制器对 management 建立固定主机密钥的独立 SSH 连接。节点目录中的 probe-targets.json 将允许的对端名称映射到包含上述五个字段的隧道 SSH 配置，其中身份及 known_hosts 路径相对于发起探测的机器，应使用绝对路径。主机密钥由管理员预配。

节点启动命令在原参数末尾加 `--ssh`。管理公钥使用 authorized_keys 的 `restrict,command="python3 -B /绝对路径/ssh_material.py ROOT NODE AXIS"`。探测公钥的强制命令末尾另加 `probe-only`。四个固定 SSH 命令分别处理公开材料、配置握手、发起探测和应答。节点本地 AXIS 进程签发配对材料并验证收到的对端材料。控制器仅中转公开卡片和配对文件。私有 profile 由节点代理持有。

有对端的变更节点在并行暂存后，由授权对端检查目标路由的出口为 v13 的 axis0，并新建 SSH 连接回传本次随机挑战。所有探测通过后才发送 confirm。单节点引导、撤销以及移除最后一个对端后没有可供探测的授权隧道，这些状态使用管理通道确认。连接禁用复用、密码登录和身份代理。代理在未收到确认的 30 秒后或连接中断时恢复前一配置。跨节点确认期间断连可能造成部分节点已经提交，控制器会重新配送上一版并记录补偿结果。进程崩溃后自动恢复尚未覆盖。

在具备 OpenSSH 客户端及 sshd、用户/挂载/网络命名空间和 TUN 的 Linux 环境中运行：

```sh
unshare -Urnm python3 -B test_ssh_lab.py /绝对路径/axis-linux-amd64/axis
```

实验在单机创建独立节点根目录与网络/挂载命名空间，以空目录覆盖兄弟节点根目录。两个临时 sshd 的主机密钥、客户端密钥、探测身份和账户均为本次实验创建。测试调用 Control.enroll 和 Control.retry，先移除一个隧道地址的主机密钥固定记录，检查双方回退并保留已确认快照，再恢复记录并验证加入成功。测试还保留一个可应答的旧 SSH master，移除固定记录后验证新探测失败；暂存撤销后持续 31 秒不发送确认，在仍保持旧管理连接时用新隧道 SSH 验证回退，最后通过控制器撤销节点。物理跨机部署和长时间故障恢复仍需独立验证。
