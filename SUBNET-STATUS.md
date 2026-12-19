# 卡10：IPv4 子网代理

> 本文的 v1 构建、独立分支及原实验记录属于历史基线。主分支已整合 TCP；当前构建能力、自动模式显式开关及自动 TCP＋子网返修验收以 [TCP 返修记录](TCP-REPAIR.md) 为准，早期组合以 [联合验收](JOINT-VALIDATION.md) 为准。

基线 main：15dac3e6ed51af5eba566ec35642d2e897e8b238。
本实现位于独立 deva/axis-subnet；不包含另一路 axis-direct 的后续 TCP 修改。

## 使用方式

仅运行在 C 自有、独立的网络 namespace 中；需要 iproute2、nftables、
/dev/net/tun、CAP_NET_ADMIN、CAP_NET_RAW，以及现有固定版本 axis-mesh。
不需要内核 ipip 模块；不修改密码算法、认证库、上游 peer_send/source_check。

1. 出口 C 已有到实验 LAN 的非默认路由。在原有 up 参数上增加
   `--subnet 172.20.10.0/24`（可重复）。声明保存在私有状态目录 subnets.json，
   重启重新声明不会恢复管理员已经撤销的批准。
2. 管理员在 /admin 的“IPv4 子网”区批准或撤销声明。
3. 属主在 /devices 的“IPv4 子网”区选择消费者设备 ID、tcp/udp 和端口，授权或撤销。
   两个设备必须同属主、有效且未退休；批准本身不授予任何消费者访问权。
4. Web 管理中心原有 required/deadline/status 与设备应用版本显示端侧确认。
   表单返回“已提交”不代表所有端侧已应用。
5. 保留原源地址。仅在隔离 LAN 的目标主机配置返回消费者 overlay 的路由，例如
   `ip route add 10.78.0.0/16 via 172.20.10.1`；产品不会自动修改 LAN 主机或路由器。
   不对生产路由器作任何操作。

限制为 RFC1918 IPv4 LAN 与 TCP/UDP 目标端口；拒绝默认路由、非规范前缀、
已声明网段之间的重叠、整个 overlay 地址池覆盖及控制地址覆盖。
当前不支持公网子网、IPv6 LAN、ICMP 业务或跨属主授权。
子网授权用于转发到 LAN 主机，不隐式开放出口 C 本机的 LAN 地址服务；
C 本机服务继续使用原有 overlay /32 授权。
本次验收使用同步升级的 S/C 发布包；未覆盖混合新旧 Python 客户端。
撤销保留声明供原设备重新审批，不提供子网向新设备自动移交接口。

## 接口与信任边界

- POST /api/subnet：复用 challenge、Ed25519 设备持钥证明及单次 nonce。
  签名域为 subnet，字段为 device、prefix、challenge、public_key；
  signature 和消息序列化仍由现有 sc_identity 提供。
  device 来自已验证公钥对应的数据库设备，而不是信任请求内设备编号。
- POST /admin/subnet-approve、/admin/subnet-revoke：已有 Web 管理员会话与 CSRF。
- POST /subnet-grant、/subnet-revoke：已有属主会话与 CSRF；
  字段 consumer、prefix、proto、port。服务端重新校验两端属主。
- 新增 sc_subnets、sc_subnet_consumers、sc_subnet_protected。
  sc_policy.desired 推进原有策略流水线；已撤销的消费者授权不会因重新批准而复活。
- 签名 direct-lease 增加 config_version、policy_version、subnets；
  每条 subnets 包含 consumer/gateway 的 overlay IPv4、prefix、proto、port。
  C 对外层同步版本和签名 config_version 一致性作检查，沿用版本回退拒绝、
  固定签名者、接收者及单调时钟租约检查。签名算法、密钥格式和验证库未改。
- 每次续租都重新过滤退休/撤销设备、属主变化和控制地址冲突。
  HTTP 控制地址和 Mesh 协调器 IPv4 地址写入受保护地址表；
  历史控制地址保守保留，避免配置更换期间路由覆盖。
- 应用失败关闭原 Mesh 与子网 helper；只有隧道、路由和限时 ACL 安装成功才返回原有 ack。

## 数据路径

现有 Mesh 在 core/tools/axis-tun.c 的 source_check（固定上游约664行）
通过 axis_aip_lookup 检查认证 peer 的 /32 源身份；node.c 的 outgoing
将已有密文送入 peer_send 或直连 UDP。本实现不改变这些接口或扩大 AllowedIPs。

C 用独立 axsn* TUN 承载授权 LAN 报文，并在原有认证 /32 之间增加
IPv4-in-IPv4（协议号 **4**）封装。Python helper 的 raw socket 绑定实际 Mesh 接口；
外层源/目的仍是原来的 overlay /32，业务始终通过已有加密直连路径。
内层保留消费者源地址及 LAN 回包源地址。S 没有隧道、不转发业务。

端侧防护：

- nft 的外层限时集合仅许可签名消费者/出口 pair，且绑定 Mesh 接口；
  其他接口到本机 overlay 的协议4报文拒绝。
- helper 根据认证外层对端以及签名前缀校验内层方向和源/目的地址，
  再注入专用 TUN。
- 内层 nft 精确约束消费者源 IP、批准前缀、TCP/UDP、端口；
  回程必须匹配同一授权及 established/reply，不存在无条件 established 放行。
- gateway 启用 forwarding 时，额外拒绝无关 LAN/underlay 转发；
  撤销和停止恢复保存的 namespace forwarding/rp_filter 设置。
- 消费者仅安装批准前缀的主路由；出口仅安装
  from LAN-prefix/to consumer-/32 的回程策略。保留原默认路由与 Mesh /32 路由。
  自有策略使用 priority/table 17840–17929、protocol 186；
  查询使用 ip -N，避免协议名称映射影响清理。
  检测已有同范围策略或本地路由冲突时关闭数据面，不覆盖它们。
- helper 受父进程生命周期和单调租约截止时间约束。
  helper 退出时非持久 TUN 自动消失，相关路由一起删除。
  主同步进程暂停也不延长 nft 集合的60秒租约。
  若 helper 本身也被暂停，内核授权仍会到期；TUN 清理需其恢复或进程退出。
- 改动授权时先关闭旧 ACL，再清理并重建自有路由/隧道，最后开启新 ACL。
  同一租约续同步不会延长单调截止时间。
- MTU 为 Mesh MTU 减20字节。没有引入 SNAT 或控制连接数据回退。

## 可复现验收

普通操作测试，不运行旧测试脚本中的源地址伪造场景。
测试创建用户/网络/挂载 namespace，所有 LAN、NAT 和服务都在实验 namespace 中。
证据目录须不存在；脚本保留日志、数据库、状态、pcap、确认和 acceptance.json，
其中状态含实验身份材料，目录保持0700，不应把实验私钥提交仓库。

先依 AXIS-DIRECT-UPSTREAM.md 构建固定引擎，也可使用本次已有固定构建：
/opt/dev/scratch/axis-card9/engine-final/axis-mesh
SHA256：b31bc942b1854750bee8ea65d1cee0b77e04625a5c76e203457aae28b96f938a。
构建识别为 axis-sc-direct-v1 / axis-peer-tcp-v1。

```sh
cd /opt/dev/worktrees/deva/axis-subnet
python3 -m unittest -v test_sc_subnet test_sc_direct

# 后台执行；请给每轮使用新的持久证据目录，输出也重定向到持久日志。
unshare -Urnm python3 -B test_subnet_network.py \
  /opt/dev/scratch/axis-card9/engine-final/axis-mesh \
  /opt/dev/scratch/axis-subnet/reproduce-udp

SC_SUBNET_TCP=1 unshare -Urnm python3 -B test_subnet_network.py \
  /opt/dev/scratch/axis-card9/engine-final/axis-mesh \
  /opt/dev/scratch/axis-subnet/reproduce-tcp
```

TCP 变体只在两台实验 NAT 上配置明确 DNAT，并禁止 C-C UDP，使正常业务必须走
已有显式 peer TCP；此测试不声称自动 TCP 打洞或任意 NAT 都可达。

实际通过与失败记录在本文末尾补充。未覆盖性能基准、多出口大规模、
递归子网、复杂策略路由、IPv6 LAN、碎片压力及真实生产路由器兼容性。
单进程 helper 为功能适配，不承诺线速。现有 Mesh 的17成员上限仍适用。


## 验收记录与修复

持久证据根目录：/opt/dev/scratch/axis-subnet/，未提交实验身份或私钥。

- unit-final.log：15 项单元测试通过，覆盖持钥声明/退休拒绝、
  同属主授权、控制覆盖、默认路由/重叠拒绝、期限和协议规则、清理竞态。
- lab-07、tcp-03：分别以 UDP 与显式 TCP 承载完成全流程，退出码0；
  acceptance.json 记录源地址10.78.0.2及逐项检查。
  revoke-confirmations.json 记录三个端侧均 confirmed。
- 后续 lab-08、tcp-04 复跑额外检查客户端正常退出，
  TCP 轮次还保存到期后的内核授权集合为空的 JSON；最终结果见下方。
- 测试中的 TCP echo 进程在撤销后发生 TimeoutError 是预期的已有连接阻断，
  由测试父进程检查其退出及路由清理；不应误认为验收脚本失败。
- 最终命令与验收结果以 .exit 和 acceptance.json 为准，
  所有此前失败轮次均保留，不将失败轮次列为通过。

真实修复记录：内核 ipip 不可用后改为用户态 TUN；
协议名 ipip 在本机映射94，改用数值4；
并行验收曾遇 SQLite 读取锁，改为有限重试并串行执行；
iproute2 将策略 protocol186 映射名称导致漏清理，改为数值查询；
helper 到期与显式删除 TUN 的竞争改为“确认设备已不存在后成功”，
仍存在设备时的真实清理错误继续报错。


最终收尾复跑结果：

| 证据 | 结果 |
|---|---|
| /opt/dev/scratch/axis-subnet/lab-08.exit | 0，UDP 直连承载 |
| /opt/dev/scratch/axis-subnet/lab-08/acceptance.json | passed，包含11项业务/生命周期检查 |
| /opt/dev/scratch/axis-subnet/tcp-04.exit | 0，显式 TCP 直连承载、C-C UDP 已阻断 |
| /opt/dev/scratch/axis-subnet/tcp-04/acceptance.json | passed，同样11项检查 |
| tcp-04/home-expired-set.json、mobile-expired-set.json | 两端 sn_peers 无 elem，内核租约已到期 |
| lab-08/revoke-confirmations.json、tcp-04/revoke-confirmations.json | 三个端侧均 confirmed |
| tcp-04/home/network/mesh.log、mobile/network/mesh.log | TCP direct authenticated |
| unit-final.log | 15 tests，OK |

两轮均核对原默认路由与普通外网 HTTP 基线不变；
最终轮次不再出现 TUN 删除竞争错误。所有 C 的正常停止返回码均为0。
只修改本工作树，未合并、推送或修改生产服务。
