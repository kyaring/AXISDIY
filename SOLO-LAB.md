# 单人版第一阶段

在 Linux amd64 上准备 user/net/mount namespace、veth、bridge、TUN、nftables、iproute2、util-linux、OpenSSL、curl、unzip 和 Python 3。工作树内执行以下命令。下载和解压在临时目录完成。

```sh
set -eu
work=$(mktemp -d)
base=https://github.com/Zichao-xu/AXIS/releases/download/v13
(
  cd "$work"
  curl -fsSLO "$base/SHA256SUMS"
  curl -fsSLO "$base/axis-linux-amd64.zip"
  sha256sum --ignore-missing -c SHA256SUMS
  echo 'e04cf819b106f979b7c87e57d27c88c686da4663dca2ccff9a6741911a5ece00  axis-linux-amd64.zip' | sha256sum -c -
  unzip -q axis-linux-amd64.zip
)
unshare -Urnm python3 -B test_solo_lab.py "$work/axis-linux-amd64/axis"
```

脚本复用 node_adapter.isolated 的 namespace 所有权检查，并核对 mount namespace 所有权，再在私有 /run 创建六个网络命名空间。家庭和移动端各用独立的 NAT 网关，只允许 LAN 发起连接及其返回流量。两个客户端的唯一 peer 都指向 192.0.2.1:51820，各自仅安装对端隧道地址的 /32 路由。VPS 的两个 peer 均省略 Endpoint。VPS 上 nft forward 链默认丢弃，允许移动端到家庭端 TCP 8443 及已建立连接的返回流量，对 9443 回送 TCP reset。模拟外网 HTTP 服务返回它从 TCP socket 看到的来源地址。

## 650a800 工作树实测

官方 v13 压缩包通过 SHA256SUMS 校验。上述实验退出码为 0。

| 观察项 | 实测 |
| --- | --- |
| 家庭默认路由、模拟外网见源地址，启动前和测试后 | default via 10.8.1.1 dev eth0，192.0.2.2 |
| 移动默认路由、模拟外网见源地址，启动前和测试后 | default via 10.8.2.1 dev eth0，192.0.2.3 |
| 家庭本地访问 9443 | HTTPS /proof 返回 axis-home-proof |
| 移动端访问 8443 | 使用本次实验的证书作为信任锚，校验 home.test 主机名，/proof 返回 axis-home-proof；家庭端看到 10.77.0.3 |
| 移动端访问 9443 | curl 退出码 7，VPS 拒绝规则累计 5 包、300 字节（含重试） |
| VPS 8443 正向、返回计数 | 9 包 / 2254 字节，7 包 / 3476 字节 |
| 引擎握手 | 两客户端各 initiations sent 1、keys installed 1；VPS initiations sent 0、keys installed 2，观察到两个 NAT 地址 |

计数以每次实测为准。脚本要求正向、返回及拒绝计数均大于零，并核对两个来源地址与前后默认路由。运行结束关闭服务和引擎、删除临时身份与证书；实验网络随命名空间释放。
