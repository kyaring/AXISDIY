# 线上 direct 切换尝试记录（未成功，已回退 legacy）

本次按用户要求尝试把 OCI S 与 wjy C 从 legacy 转发切到 direct，最终**没有切换成功**，已恢复 legacy 服务与真实业务。本记录不把切换尝试当作成功，也不保留迁移程序在线上启用。

## 实际发生

- 迁移准备包括：保留旧二进制、将 S/C 程序临时切到 direct 参数、启动 direct agent。
- direct agent 暴露了两个真实兼容问题：endpoint 含 `:port` 时 `socket.getaddrinfo` 失败；旧卡片材料不能直接作为 Mesh 卡使用。修复后再次尝试，仍遇到 `axis-sc-preview` 启动失败和 S/C 状态不一致。
- 判断风险后立即停止 direct 尝试，恢复旧版 `axis-server`、legacy `axis` 引擎和 legacy systemd 参数，将 `sc_mode` 恢复为 `legacy`，恢复所有 OCI/wjy 服务并复测业务。
- 恢复后 OCI：axis-sc-preview、axis-sc-s、axis-sc-proof、axis-sc-proof-data、axis-three 均 active；wjy：axis-sc-c、axis-three active。实际业务 `http://10.78.0.2:18081/` 返回 `AXIS SC two-host proof; source=10.78.0.1`。设备版本仍为 4、地址仍为 10.78.0.1/32。
- 尝试期间保留了旧程序文件与旧的 `identity.conf.pub`；未删除控制数据库、未修改路由器。新 direct 引擎与发行包仍只在离线证据目录，不作为线上当前版本。

## 代码现状

main 上有 legacy→direct 迁移代码、身份卡转换辅助函数与单元测试，均未在真实双节点完成端到端验收；direct 线上切换仍视为未完成。新增迁移说明见 [DIRECT-MIGRATION.md](../DIRECT-MIGRATION.md)。线上当前继续运行 legacy，不能向用户宣称已完成 direct 切换。

## 后续要求

需要先在隔离双 NAT 环境构造 legacy 注册材料与两台真实 C，跑通完整迁移、S 状态转换、失败回退和旧服务恢复，再允许线上切换。不得用清库或重新注册冒充保留设备身份的迁移。
