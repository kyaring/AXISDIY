# 卡9自动TCP候选实现与验收

当前返修入口：`axis-client up --mode direct --peer-tcp-port 42422 --peer-tcp-auto ...`，自动模式默认关闭并明确为实验性。下文 v2 验收是历史记录，不代表 v3 返修已经通过；最终结果见返修记录。显式 `--peer-tcp-file` 保留旧模式；禁用使用 `--peer-tcp-disable`。配置持久化，down/up复用。引擎能力升级为 `axis-peer-tcp-v2`，新适配器拒绝旧引擎。

## 数据端口观察与协调

C通过独立HTTPS连接访问 `/api/tcp-observe`。该连接先SO_REUSEADDR和bind到数据端口，再connect到S；TLS继续校验证书。请求使用现有设备签名、一次性挑战和防重复证明，S只登记连接的实际IPv4/源端口，不接受请求正文自报端点。该请求不是原控制连接，不从UDP或控制连接源端口推断TCP候选。

C每10秒进行一次观察，避免同步轮询造成过多同源端口连接和数据库写入。S租约进程对SQLite BUSY/LOCKED重试；失败不延长已有端侧租约。

S的 `sc_tcp_candidates(device,ip,port,expires)` 观察有效30秒，签名租约字段 `tcp_candidates` 携带同账户存活成员的 `(overlay,outer,port,expires)`。C验证既有签名、recipient、期限、版本后原子更新 `network/tcp-auto.candidates`，原生引擎按秒读取。此定位提示不替代官方AXIS会话认证。

双方在UTC每4秒边界尝试固定本地端口connect；自动模式没有listener，每个peer最多一个活动socket。失败握手3秒结束，避免跨过下轮统一尝试。需要两端时钟大致同步。TCP connect发起者与AXIS认证发起者分离：双方发SYN，只有低roster索引主动发起AXIS认证，高索引等官方控制握手；既有预期公钥/成对PSK、记录序号、重密钥和策略digest验证保持。显式模式仍低索引dial高索引listener。

## NAT边界

已验证的成功条件以验收日志为准：Linux netfilter masquerade、端口保持、两侧初始未映射入站INPUT丢弃、无DNAT，允许已建立映射的同时打开流量。观察到S的映射必须对peer目标仍可用；端点依赖映射、端口重写、拒绝同时打开的防火墙不保证支持。重试可能等待NAT旧连接状态清理，不能保证快速或所有NAT成功。自动模式仅IPv4，暂不混合自动和显式成员。

观察连接失效后候选过期不再用于新的正常同步拨号；数据授权独立受60秒签名租约及nft超时限制。已有认证TCP连接可以继续使用到连接失败或授权失效，不依赖观察刷新维持业务。TCP失败允许已有直接UDP机制；从不回退hub业务中继。

## 整合接口

保留 `peer_send(member_index,bytes,length)` 与 `tunnel_fd(member_index)`。子网工作继续在其独立树实施，不在此处改变/32来源约束。新增Python字段和候选观察表不改变四元组授权及撤销流程。发行包通过现有模块收集逻辑包含变更，无新依赖。

## 证据

持久根目录 `/opt/dev/axis-evidence/`。`auto-01`完成首轮自动双NAT业务，外层UDP阻断，无DNAT；日志含HTTPS/UDP、权限、撤销、租约、重连、S零转发及清理断言。`auto-02`改变NAT INPUT条件后失败，不能作为支持证明。最终版本结果另在卡9记录。`card9-simopen-rerun`独立socket试验两方向成功及阻断SYN失败，不能单独替代产品验收。

## 最终产品验收（2026-12-19）

- `build-auto-final.exit=0`；引擎 `/opt/dev/axis-evidence/engine-auto-final/axis-mesh`，SHA256 `1b8d07b90904a0bb59a906ee12858ff5433969dc26ed3e59a9b0c6ec95168d40`。上游归档SHA256与固定规范一致。编译存在既有警告，不宣称无警告。
- `auto-final-02.exit=0`：正常发行包S/C入口，仅数据端口CLI，无人工候选、无DNAT、外层UDP阻断；`tcp-observations.json`确认三成员实际观察端口42422，`peer-payload.txt`确认双向源/目标均42422；`nat1-rules.txt`、`nat2-rules.txt`断言无DNAT。HTTPS校验证书与持久连接、UDP往返、未授权端口拒绝、断网恢复、TCP阻断无中继、已有HTTPS撤销、新连接拒绝、重新授权、ACL安装失败恢复、暂停续租62秒阻断已有/新HTTPS和UDP、续租恢复、生命周期清理均通过。专门持有控制库写锁7秒后租约进程继续运行；日志也记录BUSY重试后完成业务。
- `explicit-final-02.exit=0`：显式候选兼容回归，同样完成以上业务、权限、撤销、租约与恢复断言。
- 单元测试 `python3 -m unittest test_sc_direct test_sc_web test_sc_network test_control test_lifecycle`：13项通过；`git diff --check`通过。
- 自动最终组首次抓到SYN为11:19:57.472，首个带数据TCP包为11:22:00.026，约123秒。此实现不承诺即时建连；NAT状态清理可造成分钟级等待。

失败证据全部保留：`auto-02`在移除NAT INPUT丢弃规则的旧实现上未建立业务，超时退出1；`auto-final`遇SQLite写锁导致租约进程退出，已加入BUSY/LOCKED重试并通过`auto-final-02`；`udp-final-02`测试端SQLite查询遇临时写锁，已仅对BUSY/LOCKED重试查询，未删除业务断言。断网与故障注入可能产生HTTPS BrokenPipe或临时数据库锁日志，不据此宣称日志全无异常。

- `udp-final-03.exit=0`：最终代码原UDP外层回归，HTTPS/UDP、权限拒绝、已有流撤销、断网恢复、ACL失败恢复、暂停续租62秒内核阻断、续租恢复和清理全部通过。三组均验证S无隧道且转发计数0；日志末尾恢复原公网基线。未操作生产或路由器，未合main或push。
