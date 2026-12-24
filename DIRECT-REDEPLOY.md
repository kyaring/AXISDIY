# AXIS 线上 direct 重部署记录

日期：2026-12-19。用户明确要求清除旧线上 S/C 并重新部署；本轮已按该要求执行，旧 S/C 数据库、身份、状态和旧服务配置已清除，不保留旧设备身份。新数据库从 Web 注册重新创建。

## 已部署配置

- OCI S：`/opt/axis-sc-preview/axis-server`（`--sc --mode direct`），`axis-sc-s`（`--sc-agent --mode direct --endpoint 141.148.224.55`），`axis-sc-s` 隔离网络通过 pasta 转发 TCP/UDP 42421；引擎 `/opt/axis-sc-s/axis`，能力 `axis-peer-tcp-v3`。
- OCI 测试 C：`/opt/axis-sc-proof/axis-client`（`--mode direct --server https://141.148.224.55:18445`），引擎 `/opt/axis-sc-proof/axis`。
- wjy C：`/opt/axis-sc-c/axis-client`（`--mode direct --server https://141.148.224.55:18445`），引擎 `/opt/axis-sc-c/axis`。
- Web 入口保持 `https://141.148.224.55:18445/`，管理员 `/admin/login`。使用原 TLS 证书/CA；管理员账号及密码环境文件沿用既有部署（不是本轮新建）。
- S/C 均以隔离 user/network namespace 运行，`/run/axis` 每服务独立挂载；未修改路由器或宿主机防火墙。

## 本轮修复的部署缺口

1. direct hub 原代码只绑定签名公网地址；隔离 namespace 内没有该地址，绑定失败。已让 hub 优先绑定签名地址，绑定失败时回退到通配地址并保留 42421 端口，公网由 pasta 转发。修复已提交 main。
2. direct 模式启动参数和 drop-in 需要显式 `--mode direct --server https://141.148.224.55:18445`，已配置；旧的 legacy 参数和旧服务 drop-in 已替换。
3. OCI 时钟无 NTP，曾落后 wjy 约 116 秒，导致 C 将 60 秒签名租约判为过期；已将 OCI 时钟校到当前时间后重新测试。后续部署需保持两端时钟同步。

## 验收结果

- OCI `axis-sc-preview`、`axis-sc-s`、`axis-sc-proof`、`axis-sc-proof-data` 均 active；wjy `axis-sc-c`、`axis-sc-c-network` active。
- S namespace 中 `axis` 监听 `0.0.0.0:42421`（TCP/UDP），S namespace 无 TUN/axis0，证明 S 不承载业务转发。
- Web 注册 alice 并领取两个一次性 token，分别在 wjy 与 OCI 测试 C 上入网；设备地址为 `10.78.0.1/32` 与 `10.78.0.2/32`，均为 direct 配置。
- 随后按要求新增普通账户 `test`，将两台设备归属转入 `test`（设备名 `wjy-c`、`oci-proof-c`）；`test` 视角的 `/devices` 与 `admin` 视角的 `/admin` 均可见两台设备及授权。原 `alice` 账户保留但无设备。
- 管理员通过真实 HTTPS 会话授予 wjy(1) → OCI 测试 C(2) TCP 18081；两端 `sc_direct_status` 确认配置，wjy 路由到 `10.78.0.2`，nft `grants_v2` 有精确 TCP 18081 授权。
- wjy C namespace 实际访问 `http://10.78.0.2:18081/` 返回 `AXIS SC two-host proof; source=10.78.0.1`；两台设备 Mesh 日志显示 IPv4 direct 路径建立。
- Web 公网访问返回 HTTP 200；本机 OCI 与 wjy 时钟校时后已无租约时钟漂移问题。

## 证据与边界

本轮操作未将数据库、身份私钥或 token 写入仓库或交付卡；临时 token 文件已清理。线上仍是 OCI 同机测试 C + wjy C 的两节点验证，不代表三台独立物理设备或真实运营商网络验收。自动 TCP 仍默认关闭，当前使用 UDP direct 数据面。历史 legacy 服务的旧数据库和旧身份已按要求清除；旧非 SC 服务（axis-three、axis-solo-*）已在 2026-12-20 清理，见下节。

部署代码基线：main `5acaae3`（含 hub 端口回退修复）；引擎 SHA256 `35ed05492285e462c2d4370b5e7524cda37cecd1dd1e520d1a2625474b157491`。

## 宿主机虚拟 IP 访问（2026-12-20）

用户要求 C 端像内网一样从宿主机直接使用虚拟 IP。wjy C 已从隔离 network namespace 切到宿主机网络栈：

- wjy `axis-sc-c.service` 直接执行 `/usr/bin/python3 /opt/axis-sc-c/axis-client up --service --mode direct --server https://141.148.224.55:18445 ...`，不再经过 `enter`/`pasta`；`axis-sc-c-network`、`axis-sc-c-ns` 已停止并 disable（原 unit 备份在 `/opt/axis-sc-c/host-mode-backup/`）。`/var/lib/axis-sc-c` 身份与状态未清除。
- 引擎 TUN 模板 `axis%d` 在宿主已有 legacy `axis0`（10.252.95.1/32）时自动创建 `axis1`（10.78.0.1/32），并安装 `10.78.0.2 dev axis1` 路由；legacy `axis0` 与 `axis-solo-*`、`axis-three` 服务保持运行。
- `sc_direct.py` 改为按本机虚拟地址识别 mesh 接口；nft `inet axis_direct` 只匹配该精确接口（不再使用 `axis*` 通配），不会影响宿主其他 axis 接口；授权对端对额外放行双向 ICMP echo。OCI 测试 C 保持在原 namespace，只更新了同一份 `axis-client` 以应用新 ACL。
- 代码基线 main `f81d358`；client zipapp SHA256 `35a3100801f400d5b0bd3bb7c63d1037e6873b86aec89e0b531877a92f11984e`。

验收：wjy 宿主机 `ip addr` 显示 `axis1 10.78.0.1/32`；`ping 10.78.0.2` 成功（2/3，约 204 ms，首次丢包为路径重打洞）；`curl http://10.78.0.2:18081/` 返回 `AXIS SC two-host proof; source=10.78.0.1`；OCI 测试 C 侧 `ping 10.78.0.1` 2/2 成功；mesh 日志 `10.78.0.2 IPv4 direct`；`nft list table inet axis_direct` 无 axis0 规则；Web 入口 HTTP 200；配置版本持续刷新。

边界：wjy 宿主 `inet filter input` 仍为 policy drop，从对端新发起到 wjy 宿主服务的入站 TCP 仍需宿主防火墙放行对应端口（已建连、ICMP 由现有规则/本表放行）；本测试仍为 OCI 测试 C + wjy C 两节点。


## 旧 legacy 清理（2026-12-20）

按用户确认，旧 `axis-three`（10.252.95.x）与 `axis-solo-*`（10.77.0.x）全部清理：

- OCI 测试 C（`axis-sc-proof`）与 `axis-sc-proof-data` 也切到 OCI 宿主机网络栈；`axis-sc-proof-network`、`axis-sc-proof-ns` 停止并 disable；proof-data 直接监听 `10.78.0.2:18081`。原 unit 备份在 `/opt/axis-sc-proof/host-mode-backup/`。
- 管理 SSH 从旧 `10.252.95.2` 迁到新组网 `10.78.0.2`：wjy `/root/.ssh/config` 的 `oci-ams-axis` 已改；OCI root `authorized_keys` 的 wjy 密钥限制改为 `from="10.78.0.1"`；管理员通过 Web 新增授权 wjy→OCI 测试 C TCP 22（与 TCP 18081 并列）。已验证 `ssh oci-ams-axis` 走 `10.78.0.2` 可用。
- wjy 与 OCI 的 `axis-three`、`axis-solo-engine/network/ns/home-proof` 均停止并 disable；原 unit 备份在 `/opt/axis-sc-c/legacy-backup/` 与 `/opt/axis-sc-proof/legacy-backup/`，`/etc/axis-three`、`/opt/axis-solo-enroll` 文件保留未删。HWSG 侧旧节点未触碰。
- 清理后宿主 `axis0` 名字释放，两端 C 重启后接口均回到 `axis0`（wjy 10.78.0.1/32，OCI 10.78.0.2/32），nft `inet axis_direct` 只匹配精确 `axis0`。
- 验收：wjy 宿主 `ping 10.78.0.2` 3/3、`curl http://10.78.0.2:18081/` 返回 `source=10.78.0.1`；OCI 侧 proof-data active 并监听 `10.78.0.2:18081`；Web HTTP 200；`test` 用户 `/devices` 仍显示 2 台设备；旧服务均 inactive/disabled。

## 线上升级至 6fb1413

WJY C 与 OCI Web、S agent、测试 C 已分段重启。两台设备均报告新版容量能力，验收时配置版本与已应用版本相等。旧部署沿用 17 台兼容额度，中继关闭。通过 10.78.0.2 的 SSH 可登录，18081 回包源为 10.78.0.1，WJY 记录 IPv4 direct。公网登录页 HTTP 200，TLS 校验通过。两端回切定时器已停止，旧程序保存在各机 /opt/axis-release-6fb1413。运行引擎 SHA256 为 a2f7d9458cd0d554ace64907a66f325a49f9fe658188a79ea9a33fcf93032ea6。

## 线上升级至 b0b6f77（Web 控制台基础功能）

WJY C 与 OCI Web、S agent、测试 C 已分段重启至 b0b6f77。旧库就地迁移后新旧服务端均可回读：2 台设备、50 档、设备表 11 列。运行引擎 SHA256 为 `fbc4c5953bc9643563459d9b83754cb782662e5e903efe9e49b7a020a23de4eb`，zipapp 为 `24cd014ddf4c204bda6886e7655dfdad54d518a71b7c7da6855bfe09a6923fd6`（客户端）与 `a2ec398b1714a2c4c2c535546f0a2f5669ff9ef75c1c5e25aa727f0d32c2c829`（服务端）。

验收：两台设备心跳分别在 3 秒和 1 秒内，rx/tx 计数已在真实链路上增长；10.78.0.2 的 SSH 与 18081 回包正常（源 10.78.0.1）；公网登录页 HTTP 200 且 TLS 校验通过。回切定时器已解除，旧程序保存在 `/opt/axis-release-b0b6f77`。

时间同步：OCI 原无任何 NTP 客户端，与 WJY 相差约 35 秒。已从 Debian 13 官方源安装 chrony 4.6.1-3+deb13u2 并 enable，接入 4 个公共 NTP 源，`NTPSynchronized=yes`，系统时间偏差约 12 微秒，与 WJY 相差 1 秒内。安装前已核对：OCI 仅有 `table inet axis_direct`（policy accept，output 只对 axis0 做 drop），不存在阻断 NTP 的全局规则，也没有 iptables；主机无 RTC。WJY 的 systemd-timesyncd 已启用。

## 线上升级至 ca3996b（流量累计修正）

两端已升级至 ca3996b，引擎 SHA256 `541178af8ad433e51548876d02081911e615b290c6831b9d6a9c2482b43d11e8`。修复点：Mesh 接口重建后统计计数归零，原先用 MAX 保留最大值会让流量永久卡住；改为「设备累计总量 + 校正基准」，计数变小视为接口重建并累加。

实测 12 秒窗口内两台设备流量单调增长：wjy-c 156378→191739 字节，oci-proof-c 798835→897243 字节。回切定时器已解除，旧版本保存在 `/opt/axis-release-ca3996b` 的 `old-*`。

## 线上升级至 e1dff44（会话失效与审计上限）

两端升级至 e1dff44，引擎 SHA256 `37e4b9c120914f3aad3ba33a9fae1b1783bba7d125aede1c9eb5d2dcaba081ff`。修复两处：管理员禁用、降级或重置密码后立即清除该账户的在线会话（原先要等会话自然过期）；审计表限制保留 2000 条，避免长期运行无限增长。

过程中还修正了一个实现陷阱：在请求已持有写事务时再次进入 `Accounts.transaction()` 会造成锁等待，表现为请求挂起；现改为 `current()` 只校验 cookie，账户状态在调用方事务内读取。

线上核对：`AUDIT_KEEP=2000` 已生效，账户状态为 admin/alice/test 三角色正常，回切定时器已解除。

## 线上升级至 8daaf61（控制台权限边界）

两端升级至 8daaf61，引擎 SHA256 `b71ca69b0d29e9b79ba0b9f5907890a609769b7f47cedb3c1bfe620c512728fa`。线上排查用独立临时实例（独立端口 18455、独立状态目录）完成，不触碰生产库；实例与探针脚本验收后已清理。

修复两处权限缺陷：

- 任一管理员都能禁用、降级或重置引导管理员 `admin`，会锁死所有账户管理入口。现在 `admin` 仅能由自己管理。
- 设备改名与用户自助移除原先只按设备 ID 匹配，管理员可改他人设备名称，用户可移除他人账户的设备。现在改名严格限本人；移除保留「本人自助」与「管理员走 /admin/retire 并留痕」两条路径。

排查中同时确认的既有行为：禁用与降级后在线会话立即失效（e1dff44 修复生效）、畸形输入返回 400 而非 500、越权返回 403/404 不泄露设备存在性。

## 线上升级至 a12e0bd（WAL 回收）

两端升级至 a12e0bd，引擎 SHA256 `e220701d0d6d00ee4884ae255ad6fe655c82005124b6cb80eac25a15f34e090c`。

根因：`Accounts` 初始化时建立了一个 `check_same_thread=False` 的常驻连接 `_wal`，只用于设置一次 journal_mode 后再也没有使用，也从不关闭。SQLite 对 WAL 做 TRUNCATE checkpoint 要求没有活跃连接，这条常驻句柄一直把 WAL 顶在约 4 MB，checkpoint 无法回收。

修复：`journal_mode` 与 `journal_size_limit=8 MiB` 改由一次性连接设置后立即关闭，不再保留句柄。单测 `WalReclaimTests` 断言 `wal_checkpoint(TRUNCATE)` 的 busy 为 0 且 WAL 收缩到页大小以内。

上线后 OCI 的 `control.db-wal` 已完全回收，数据完好（3 账户、2 设备、1 条容量、2 条授权）。业务连测 10 次全部 200。

排查中顺带确认：`10.78.0.2:18081` 响应时间在 0.36 与 1.1–1.5 秒之间波动，根因是测试桩 `axis-sc-proof-http.py` 使用单线程 `HTTPServer` 且 `request_queue_size=5`，连接不能立即 accept 时内核重传 SYN；服务端同机自测仅 0.0006–0.037 秒，排除产品问题。

另修正流程漏洞：此前解除回切定时器的命令接在 `&&` 链末尾，链路中途失败会导致定时器仍在 10 分钟后触发回滚。本次已单独停用并 disable，两端均确认无残留 timer。
