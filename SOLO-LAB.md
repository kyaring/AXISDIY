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


## 第二阶段：Linux 自助入网

沿用上文下载、校验和解压的官方 v13 二进制。在工作树执行：

```sh
unshare -Urnm python3 -B test_solo_lab.py "$work/axis-linux-amd64/axis" --enroll
```

脚本临时构建双 NAT 网络，在 VPS 上启动 HTTPS 控制服务，分别从家庭和移动命名空间运行以下 CLI。手工复现时先准备相同网络、VPS 转发和 nft 规则，以及可信证书和匹配私钥。证书 SAN 包含控制地址 192.0.2.1，两客户端分别通过独立可信途径安装公有证书。每台主机使用独立的私有状态目录，保留该目录以恢复身份。以下 shell 函数在各自的隔离节点内定义，变量 `state`、`axis`、`ca` 分别是本地状态目录、官方二进制和信任证书的绝对路径：

```sh
solo() { python3 -B solo_enroll.py --root "$state" --axis "$axis" --ca "$ca" --url https://192.0.2.1:8444 "$@"; }
```

1. 管理员在 VPS 执行 `solo init`，前台启动 `solo serve 192.0.2.1 "$ca" "$tls_key"`。第二个本地终端执行 `solo invite home 300`，以私密渠道将单次邀请交付家庭节点。移动端使用角色 mobile。邀请输出可直接送至私密交付程序，避免 shell 跟踪、终端录屏和日志收集。
2. 客户端执行 `solo identity`，将完整 64 位十六进制指纹经独立可信渠道交管理员。使用 Bash 的 `IFS= read -rs token` 静默输入邀请，再执行 `printf '%s\n' "$token" | solo register` 和 `unset token`。客户端发起 TLS 请求，验证证书及主机名。身份私钥和随机拉取凭据留在节点私有目录。
3. 管理员在 VPS 本地执行 `solo create-user lab-owner` 创建所有者；核验两台设备后分别执行 `solo bind-owner home lab-owner "$fingerprint"` 及对应的 mobile 命令。升级已有部署前停止运行中的 VPS 引擎，沿用原状态目录、角色、公卡和租约，完成绑定后重新启动。管理员执行 `solo approve home "$fingerprint"`，mobile 同理。CLI 用 AXIS 对收到的公卡重新计算完整指纹，匹配后才调用官方 pair。两个角色分别固定为 10.77.0.2 和 10.77.0.3，VPS 使用 10.77.0.1。
4. VPS 执行 `solo vps-apply`，两客户端各执行 `solo pull`。命令用官方 peer add 构建本地配置并原子替换；状态目录的 version 是已批准节点数。各节点前台执行 `solo run` 启动 axis-tun。更新运行中配置时先结束本地引擎，再启动新配置。CLI 为按需拉取，开机进程托管和定时拉取由操作者安排。
5. 家庭节点按实验脚本启动 8443 HTTPS，移动节点用家庭服务自己的信任证书校验 home.test，访问 /proof。服务端私钥、SQLite（含配对材料）、节点状态和 AXIS 配置均需私密保存。邀请与客户端认证凭据在 SQLite 中仅存 SHA-256 摘要。SQLite 写事务对过期检查、注册插入及邀请删除统一提交。

实验在同一邀请的两个并发 HTTPS 注册中要求恰好一个成功，另行验证重复、过期、错误指纹及待批准拉取。随后重启控制服务、重启移动端引擎、断开并恢复移动端 eth0，再检查原身份和家庭 HTTPS。验证范围包括进程重启与网络重连，模拟主机共享 Linux 内核；实际整机重启和 systemd 部署需要另外验证。
