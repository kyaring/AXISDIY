# AXIS 直连组网进度与卡点分析

唯一正式仓库为 `/home/orca/projects/axis-console`，以 main 为代码及文档基线；开发工作树仅为临时实施位置。

本记录依据主代理此前只读核查，是阶段性快照；不是新的测试或部署结果。

## 后续核验更新

主代理已核对 TCP 分支提交 `34769963cf0a924c7591979aa6a2363bcef7a63b` 的最终日志与退出文件：build-auto-final、auto-final-02、explicit-final-02、udp-final-03 均为 0，三组网络日志均包含完整业务、权限、撤销、租约恢复及清理断言。整合后亲自重跑 13 项单元测试通过。此核验没有重新运行三组网络实验。

自动 TCP 已实现正常产品入口，在记录的 IPv4、端口保持且观察映射对 peer 可用条件下通过。首次建连约 123 秒，要求时钟大致同步，不保证任意 NAT 或快速重连。最终代码缩短自动拨号窗口为 3 秒、观察间隔为 10 秒，并对数据库 BUSY/LOCKED 重试；不能据此认定早期所有连接失败均已找到单一根因。详细证据与限制见 [卡9自动TCP验收](sc-tasks/9-auto.md)。

当前计划五项实现及约定隔离验收已完成。子网提交 3c47387 与 TCP 基线整合后，主代理亲自解决四处冲突，重跑20项单测、真实HTTPS权限回归，以及UDP/显式TCP各承载TCP与UDP的子网四格实验；两个网络实验退出0，acceptance.json均为passed。详见[联合验收](JOINT-VALIDATION.md)。自动TCP与子网组合尚未专门实测，真实异地、性能及混合版本仍未覆盖；没有切换生产 OCI/wjy。下面保留先前接手快照与失败分析，不应把旧的“正在运行”描述当作最新状态。

## 先前核查进度

清单完成 2/5：身份生命周期、UDP 打洞及端侧权限已完成；TCP 自动建链仍在验收；子网代理尚未完成网络验收；两路联合回归未开始。

仓库已提交基线为 `15dac3e6ed51af5eba566ec35642d2e897e8b238`。主代理接手工作树 `/opt/dev/worktrees/deva/axis-integration` 存在未提交修改。子网分支已提交基础为 `f5422a1`，其后仍有未提交实现。未将这些工作合入主分支或部署生产。

## 已取得的证据

- 主代理运行 `python3 -B -m unittest test_sc_direct test_control`，13 项通过。
- 两次固定上游引擎构建退出 0，存在编译警告。
- 自动 TCP 首轮 `auto-01` 退出 1，在初始业务 probe 等待超时。候选文件存在，抓包有 SYN，但未完成业务；原因尚未定案。
- 诊断轮 `auto-02` 已输出：校验证书的 HTTPS 持久连接、UDP 业务、未授权端口拒绝、双向 C—C TCP 抓包、断网恢复、已有 HTTPS 流撤销及重新授权通过。
- 同轮还输出：各端确认、ACL 安装失败关闭及恢复、暂停续租后已有 HTTPS、新 HTTPS 和 UDP 被内核授权超时阻断。
- 最后核查时尚无 `auto-02.exit`，因此不认定整轮通过。实验为专用隔离网络；不代表真实宽带/热点均可穿透。

证据根目录：`/opt/dev/axis-evidence/main-tcp/`。
关键文件：`auto-01.log`、`auto-01.exit`、`auto-02.log`、`auto-02/home/network/mesh.log`、`auto-02/mobile/network/mesh.log`、各轮 `peer.pcap`。这些是主机本地实验产物，不提交运行身份、数据库或凭据。

## TCP 当前卡点及原因判断

确认的问题：租约恢复附近，home 的 mesh 日志重复出现：

```text
peer TCP connect failed for member 1: Cannot assign requested address
```

产品自动模式绑定固定 TCP 源端口，再对候选地址发起连接。错误来自 connect 路径，提示连接四元组复用或旧 socket 状态冲突。TIME_WAIT 是待核查的可能原因，不是已证实结论；需要在问题发生时读取该实验命名空间的 socket 状态及连接时间线，区分端口占用、旧连接残留与重试时序。

当前自动拨号采用本地时钟周期和固定源端口，连接建立、关闭及重试协调仍需实证验证。不能用放宽认证、清空无关防火墙或宣称重跑成功来解决。

服务端另有 BrokenPipeError，表示写响应时连接已经断开。目前仅为伴随现象，尚无证据证明是主因。初始 auto-01 超时与恢复阶段故障是否同源也未确定。

## 子网进度与缺口

子网工作树 `/opt/dev/worktrees/deva/axis-subnet` 的未提交修改涉及 axis-client、sc-release.py、sc_direct.py、sc_subnet.py、sc_views.py、sc_web.py、test_solo_lab.py，并新增 sc_subnet_runtime.py、test_subnet_network.py。

因此不能再称其只有数据库模块；但代码存在不等于完成服务接线或验收。SUBNET-STATUS.md 仍描述早期状态，已落后于文件现状。

待验证：设备签名声明、管理员审批与消费者授权、签名配置下发、隔离 LAN 回程、前缀 ACL、撤销已有流与路由清理、失联租约和重启幂等。保持现有 peer /32 身份边界。

## 下一步执行顺序

1. 在独立实验中捕获 TCP 恢复失败时的 socket 状态及时间线，确认具体原因。
2. 修复连接生命周期或协调逻辑，重跑初始连接、down/up、断网和租约恢复，保留失败记录。
3. 完成子网产品接线并进行真实隔离 LAN 验收。
4. 整合两路固定提交，执行外层 TCP/UDP × 内层 TCP/UDP 四格测试，覆盖权限、撤销、到期及默认路由保持。
5. 更新任务卡和准确验收记录，检查后合入主分支；本记录不授权或表示已经切换生产直连。
