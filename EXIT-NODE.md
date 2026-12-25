# 出口节点

在管理中心「出口节点（全流量）」中填写出口设备和使用方设备的 ID。两台设备须属于同一账户，并各自运行在独立的网络命名空间中。管理员批准后，使用方的普通 IPv4 TCP、UDP 连接经出口设备访问外部网络。外部服务看到的源地址是出口上行接口的地址。

每台设备最多参与四组已批准配对，作为出口或使用方都占一组。达到上限后，新申请保留为待批准，撤销已有配对即可再批准。若一个使用方有多个出口，客户端按配对接口名排序，使用第一组作为默认出口。

## 数据面

- 使用方在专用路由表里安装指向出口 TUN 的默认路由，并指定本机 overlay 地址为首选源地址。策略只匹配本地产生的 TCP、UDP。已授权子网、mesh 对端、控制服务和已知传输端点保留原路由。引擎绑定的 UDP 传输端口也走主表，因此 peer 的公网地址变化后仍可发出加密包。
- 两端的 helper 在出口 TUN 与 mesh 之间收发 IPIP。客户端在同一次 nftables 更新中安装租约 ACL 和出口 NAT。外层包需要匹配 mesh 接口、双方地址和有效租期。内层流量按出口 TUN、使用方地址、转发方向和连接状态检查。
- 出口设备开启 IPv4 转发，在专用表 `inet axis_exit` 对发往默认上行接口的业务包做 `masquerade`。从上行接口返回、经 conntrack 还原目的地址的包走回程 TUN。出口设备自己生成的 IPIP 包按主表送往 mesh。
- 策略使用优先级 17960–18019。撤销、租约过期、应用失败和客户端停止时，客户端清理自己安装的接口、路由规则和 NAT 表，并按仍然生效的配置恢复命名空间的转发设置。

## 验证

从工作树运行下面的快速测试可在私有命名空间中创建 veth、TUN 和模拟 WAN。命令需要 Linux 支持非特权 user namespace，以及 iproute2、nftables 和可用的 `/dev/net/tun`。

```sh
PATH="/usr/sbin:$PATH" unshare -Urnm --propagation private sh -ec '
    mount -t tmpfs tmpfs /run
    exec python3 -B test_exit_network.py
'
```

要验证发行包，请指定包含本修订的 Git 提交、已安装的 AXIS 引擎和一个尚不存在的证据目录。

```sh
PATH="/usr/sbin:$PATH" python3 run-acceptance.py HEAD /opt/axis-sc-c/axis /tmp/axis-exit-evidence --kind exit
```

这项验收启动签发租约的服务端和真实客户端，经加密的 `axis0` 发送普通 TCP、UDP 请求。接收端位于出口上行的第一跳，在模拟运营商再次做 NAT 之前，能校验出口本身改写的源地址。每次请求使用独立载荷，两端分别校验请求和响应。证据目录里的 `evidence/acceptance.json` 记录各轮观测，`manifest.json` 记录源码提交与引擎摘要。

覆盖纯出口、子网与出口并存、撤销后的纯子网流量、路由冲突后的恢复、停止和租约自然过期。真实公网吞吐仍待实测。
