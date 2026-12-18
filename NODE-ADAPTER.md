# AXIS v13 隔离节点适配器

控制端调用 `node_adapter.apply(root, node, desired)`，字段见 ADAPTER-CONTRACT.md。调用经专用目录的 Unix socket 下发完整期望状态。每个节点绑定启动时指定的主机地址和 UDP 端口。测试目录和其中所有进程属于同一个受信任的本地用户。

节点用官方 axis init 生成独立 profile，核对公开卡片的完整 fingerprint，为每对节点生成共享签名配对文件，调用 peer remove 和 peer add 重建授权集。节点启动同包 axis-tun，检查引擎仍在运行且命名空间出现指定地址，随后等待控制端确认。等待 5 秒超时或客户端断开后，节点根据内存中的上一版公开期望状态重新应用配置。确认成功后 apply 返回 None。进程重启恢复、独立 SSH 接管和跨机器卡片传输尚未实现。当前确认仅覆盖本地引擎，端到端可达性由验收脚本单独检查。

## 复现

下载官方 v13 的 axis-linux-amd64.zip 和 SHA256SUMS，核验压缩包摘要并解压。保留 axis 和 axis-tun 的同级位置。在本工作树中运行：

```sh
unshare -Urnm python3 -B test_node_lab.py /绝对路径/axis-linux-amd64/axis
```

需要 Linux 非特权用户命名空间、TUN、iproute2、util-linux 和 ping。脚本在外层隔离网络创建网桥，四个节点分别使用独立网络和挂载命名空间及临时 /run。用例经真实 TUN 发送 ICMP，依次检查三节点六方向、加入第四节点的十二方向、缺少确认导致回退后的 n1 到 n4、撤销后剩余六方向及 n1 到 n4 不可达。每方向发送三包，ping 返回成功即判定可达。本次上述检查全部通过。临时目录退出时清理，私有 profile 始终只在节点目录内生成和使用。
