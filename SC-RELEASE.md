# Linux S/C 安装与发行

自动TCP是实验性可选功能，当前要求 `axis-peer-tcp-v3` 引擎和显式 `--peer-tcp-auto`；仅指定端口不会自动启用。已有仅端口配置需重新选择，显式候选与UDP模式保留。真实异地、性能和新旧Python客户端混合未验收，不应据本机隔离结果承诺生产兼容。最新修复、证据和固定提交验收脚本见 [TCP-REPAIR.md](TCP-REPAIR.md)。

在发行方工作树执行以下任一构建。自部署使用第一行，固定服务地址的发行使用第二行。输出为两个可分别安装的 Python zipapp 和 SHA256SUMS，目标机无需工作树。

```sh
python3 -B sc-release.py dist/self
python3 -B sc-release.py dist/hosted --builtin-server https://s.example.org
```

通过受信渠道交付对应角色文件与校验清单。在接收目录执行 `sha256sum --ignore-missing -c SHA256SUMS` 并确认所需文件显示 OK。S 安装 `install -m755 axis-server /usr/local/bin/axis-server`，C 安装 `install -m755 axis-client /usr/local/bin/axis-client`。两端均需 Python 3、cryptography、iproute2、TUN 和校验过的 v13 引擎。按[引擎校验步骤](SOLO-LAB.md)取得 axis 与同目录 axis-tun，并置于 PATH。S 网络进程另需 nftables。

## 服务端

准备仅服务账户及网络代理可访问的数据库目录、Web 账户可读的 TLS 证书与密钥，以及网络代理独占的持久目录。以下示例由相应账户分别前台启动。首次运行 Web 时通过服务环境提供至少 16 字符的 AXIS_ADMIN_PASSWORD。将示例域名、IP、目录替换成实际值。TCP 8443 和 UDP 51820 要能从客户端到达。

```sh
axis-server --sc --root /var/lib/axis-sc/web --cert /etc/axis-sc/cert.pem --key /etc/axis-sc/key.pem --bind 0.0.0.0 --port 8443 --public-origin https://s.example.org:8443
axis-server --sc-agent --root /var/lib/axis-sc/web --network-state /var/lib/axis-sc/network --axis /usr/local/bin/axis --endpoint 192.0.2.1:51820
```

Web 使用低权限账户。网络代理和设备同步进程需有管理所在网络命名空间和 TUN 的权限。自部署的 public-origin 填浏览器及设备可达的 HTTPS 源地址。固定地址发行的 S 与 C 使用同一构建，Web 的 public-origin 与内置源地址须一致。私有 CA 须导入设备信任库。

## 设备

浏览器访问服务首页注册，到设备页领取一次性 token，复制启动命令到新设备终端。自部署显示 `axis-client up --server https://s.example.org:8443 --token`，固定地址发行显示 `axis-client up --token`。运行后在提示处粘贴 token。为每台设备单独领取，保持同步进程运行。重启时用同一系统账户运行 `axis-client up`。管理员按设备、方向、协议和目标端口授权。

卸载前在管理员页撤销设备，等待 VPS 和在线设备确认，离线设备恢复连接后完成清理。核对 axis0 和隧道路由已清理后删除该机安装的 axis-client；单独处理其私有身份目录。卸载 S 前先撤销全部设备并等待确认，然后停止网络代理和 Web 并移除 axis-server。

[当前预览部署及验收](sc-tasks/6-preview-acceptance.md) · [卡 5 验收记录](sc-tasks/5.md) · [实施索引](sc-tasks/README.md)

## WAN 设备容量

Linux direct 版支持 20、50、100 三档配置；容量按整个部署的 C 数量计算。升级现有部署和具体实测范围见 [WAN 容量说明](SCALE.md)。

可选 hub 中继由 S agent 配置，见 [中继部署与验收](RELAY-FEASIBILITY.md)。
