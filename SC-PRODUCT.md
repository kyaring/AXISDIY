# AXIS S/C 产品规格

S/C 安装入口已实现，见[安装与发行](SC-RELEASE.md)及[卡 5 验收记录](sc-tasks/5.md)。文档分支起点为 80fa955，开发基线为 561e674。[单人部署构想](SINGLE-USER.md)及基线 SOLO-LAB.md 中固定 home/mobile 拓扑是原型。产品以动态用户和设备为单位。现有 namespace 实验只验证特定拓扑，真实多设备验收待执行。

S 运行在自部署或发行方 VPS，提供 HTTPS 注册、身份登记、配置同步和受信任的数据转发。用户在 Web 注册后进入自己的设备页，领取短时一次性 token。管理员在隔离视图管理用户、地址池、授权和撤销，服务端逐请求校验角色和资源归属。

C 是独立 Linux 客户端。自部署使用 `axis-client up --server URL --token`；多用户发行包内置受信任的 HTTPS 地址，使用 `axis-client up --token`。运行后在提示处输入一次性 token，避免命令历史、日志或诊断保留凭据。每台设备本地生成独立身份，持钥重连。S 只接收公开身份材料，返回所属网络、稳定地址及授权配置。

设备主动出站连接 VPS。两端代理按配置版本自动应用并确认；页面分别显示期望版本、已应用版本及转发结果。撤销以 VPS 确认阻断为生效依据，离线设备清理单独跟踪。日常入网、授权和撤销无需 SSH 或人工重启。网络代理仅在应用 TUN、路由和转发规则时使用所需网络权限；Web 服务使用独立低权限账户。

见[实施卡与复现入口](sc-tasks/README.md)。

新增显式 `--mode direct`（卡8）：S 只做签名配置和 Mesh 会合协调；C-C UDP 打洞，端侧认证来源与端口 ACL、60秒签名租约、10秒续期。直连不可用时可由 S 侧中继兜底：`AXIS_SC_RELAY=1` 显式开启，默认关闭，仅承载小流量，隔离双 NAT 已验收，见 [中继部署与验收](RELAY-FEASIBILITY.md)。默认 legacy 数据面仍保留。构建和独立部署见 [direct 模式](AXIS-DIRECT-UPSTREAM.md)，能力边界与测试见[卡8](sc-tasks/8.md)。

## 显式 TCP 候选与 TCP 业务

S 管理中心可为同账户设备分别授权 TCP/UDP 目标端口。C 使用 `axis-client up --mode direct --peer-tcp-port 42422 --peer-tcp-file /persistent/tcp-candidates`；每行填写内层 IPv4、外层 IPv4、端口。配置持久保存，文件变更后 down/up；`--peer-tcp-disable` 清除配置。`axis-client status` 查看配置意图和保存租约有效期，不代表 TCP 路径在线。应先升级所有 C 再下发新四元组授权。

显式候选模式要求高 roster 索引 listener 可达。自动 TCP 默认关闭，必须显式使用 `--peer-tcp-port 42422 --peer-tcp-auto` 才启用实验性数据端口观察和双方同时打开；需升级 `axis-peer-tcp-v3` 引擎。旧的仅含端口配置不会隐式迁移为自动模式，需要用户重新明确选择。支持条件、时钟要求和失败边界见[自动TCP说明](sc-tasks/9-auto.md)。已有 TCP/UDP 流同样受端侧撤销和租约到期约束。
