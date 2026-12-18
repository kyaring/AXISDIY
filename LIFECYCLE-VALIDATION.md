# 卡 7 实现与复现记录

基线 974dd0f；普通 deva 身份在 /opt/dev/worktrees/deva/axis-direct 开发。用户命名空间内的 UID 0 仅为隔离实验身份，没有宿主提权或部署。

## 命令

```sh
cd /opt/dev/worktrees/deva/axis-direct
unshare -Urnm sh -c 'ip link set lo up && python3 -B test_lifecycle.py /opt/dev/scratch/axis-direct-lifecycle-03'
TMPDIR=/opt/dev/scratch unshare -Urnm python3 -B test_solo_lab.py /opt/dev/scratch/axis-direct-engine/axis-linux-amd64/axis --sc
git diff --check
```

lifecycle 测试目标目录必须不存在，每次复现使用新目录。官方 v13 zip 校验 SHA256：
e04cf819b106f979b7c87e57d27c88c686da4663dca2ccff9a6741911a5ece00。

## 结果

- /opt/dev/reports/axis-direct-lifecycle-03.log：退出码 0；真实 HTTPS 注册、签名、失钥再注册、重复 up 拒绝、并发 down、up/down/up 身份稳定、持久停止与 --service、Web CSRF 与单会话退出均通过。
- /opt/dev/reports/axis-direct-network-01.log：退出码 0；官方 Engine 实际 up/down/up，隧道与路由清理，稳定身份恢复，双 NAT 授权数据转发、拒绝端口/来源、故障撤销重试。
- /opt/dev/reports/axis-direct-network-02.log：退出码 0；额外验证 bob1 断网 logout 返回未确认并删除本地身份及 network；bob2 在线 logout 返回数据面已确认，进程停止。
- 网络日志中的预期 curl 拒绝和注入的 CalledProcessError 为拒绝权限/故障恢复测试，不是最终失败。
- sc-release.py 包含 sc_lifecycle；上述网络实验实际构建、校验并运行独立发行包。

## 使用与边界

`axis-client down --state DIR` 停止本实例同步和 Engine，保留身份。显式 `axis-client up --state DIR` 清除停止状态并恢复；缺失私钥必须提供新 token。
`axis-client logout --state DIR` 先停止实例，在线签名请求撤销并短轮询数据面结果，随后清除本机身份与 network；输出区分 server_data_plane_confirmed 与实际完成的 local_cleanup。未确认时管理员仍需在 S 核实撤销；不保存私钥用于后台重试。

状态目录必须归当前 UID 所有且 0700。两把 flock 分别控制命令与运行实例，不 unlink 锁文件，不按 PID 发送信号。停止超时 35 秒报错并保留身份。Engine finally 覆盖正常、权限异常和 SIGTERM 退出；不修改共享 Engine 的服务器行为。

systemd 的 ExecStart 使用 `axis-client up --service ...`，建议 Restart=on-failure；停止标记使自动重启不能恢复数据面。管理员显式 up 才恢复。没有修改或重启宿主 systemd；真实 systemd 管理器/整机重启尚未验收。停止标记与原子身份文件同属持久状态目录，不承诺断电后未 fsync 的目录项持久性。

本轮未部署、未修改生产服务、反代或路由器。UDP Mesh 无中继与端侧 ACL、TCP 外层直连、子网分别留给卡 8–10；当前数据面仍是历史 S 转发拓扑，不能宣称已实现直连。
