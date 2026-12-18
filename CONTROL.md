# 隔离控制器

使用 Linux、Python 3.10+ 和管理员独占的实验目录。先创建 root 并写入 inventory.json，例如 `{"nodes":{"alpha":{"fingerprint":"lab-alpha"},"beta":{"fingerprint":"lab-beta"}},"reserved_routes":["192.168.0.0/16"]}`。示例指纹仅供测试，部署方应通过独立渠道预置真实指纹。控制器读取清单，不探测主机路由。每一项保留网络需显式登记。

构造 `Control(root)`，以 `enroll({"name":"alpha","address":"10.42.0.1","endpoint":"localhost:29513","fingerprint":"lab-alpha","peers":[]}, "operator")` 建立首个节点，再添加 peers 含 alpha 的 beta。每次 enroll 替换该节点完整授权并更新反向授权。preview 返回将应用的逐机完整配置。地址仅接受 IPv4 /32 或 IPv6 /128 主机路由。revoke 删除两端授权，并向被撤销节点发送禁用配置。

control.sqlite 保存期望版本、逐机最后确认配置、状态与 audit 表。state 和变更调用返回快照。以 operations[name] 中所有节点状态均为 confirmed 判断该操作当前是否收敛。offline 表示待同步，rolled_back 表示该机恢复上次确认配置，rollback_failed 表示须核查现场。其他节点可能已应用新版本。retry(name, actor) 重发该操作涉及节点的最新未确认配置。进程中断后可用同一命令继续。适配器须允许幂等重放和恢复旧版本。目录锁串行化变更。审计仅存操作名、节点名、版本、结果与 actor 的 SHA-256 摘要。

运行 `python3 -B -m unittest test_control`。测试使用临时目录与模拟适配器。实际适配器接口见 ADAPTER-CONTRACT.md。
