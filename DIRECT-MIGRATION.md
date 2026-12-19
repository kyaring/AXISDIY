# legacy 到 direct 的在线迁移

当前线上是 legacy 服务器转发模式。`direct` 使用 AXIS v13 Mesh 的签名成员表和本地 `node.pq` 身份，而 legacy 使用 standalone profile 的 `PQIdentity`。两者字节布局不同：legacy `pq_identity` 为 7520 字节，Mesh `SigningKey` 为 7488 字节；不能直接复制或沿用。

实现方式：

1. 在 C 节点本地从 `network/identity.conf` 提取 7520 字节 `PQIdentity` 到私有文件 `network/legacy-identity.pq`。私钥不离开节点。
2. 新 v3 引擎的 `migrate-card` 从原身份派生同一 ML-DSA-44/Ml-KEM-768 公钥，签发新 Mesh 成员卡；`migrate-key` 按字段转换成 Mesh `SigningKey`，保留原 seed、DSA 私钥、KEM 私钥和公钥。
3. S 端对已有设备比较迁移卡与数据库登记材料，不匹配时拒绝。设备身份、地址、授权仍使用原 S/C 记录；不删除控制数据库。
4. 只有显式 `AXIS_MIGRATE_DIRECT=1` 的 S agent 启动才允许现有数据库从 legacy 切 direct；普通重启不会自动切换。切换前保留旧服务和可回退程序，切换时先停旧数据面，再以 direct 引擎启动。

已完成本地验证：`migrate-card` 生成 9937 字节卡，`migrate-key` 生成 7488 字节私有身份，原始 7520 字节身份提取和节点公钥一致性检查通过；direct 双 NAT 隔离回归通过。线上实际切换、双节点握手与回退仍需执行后记录；本文件不表示已切换。

已补充身份材料核验：旧 standalone 公卡与迁移后的 Mesh 公卡必须具有相同节点 key 和 ML-DSA/ML-KEM 公钥，地址必须匹配；S 端仅在核验通过后替换材料并清除旧配对缓存。
