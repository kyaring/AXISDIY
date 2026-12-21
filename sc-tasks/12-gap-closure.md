中继后续实现和当前验收口径见 [WAN 中继](../RELAY-FEASIBILITY.md)。下文保留此前发行基线的复审记录。

# S/C 复审记录

本文件记录 25ff462 的历史复审。后续 20、50、100 台 WAN 扩容的当前状态见 [容量验证](../SCALE.md)。

基线 25ff462。当前交付为 Linux 双端 direct 组网。历史实机部署和本次仓库修订分别验收。

| 审核项 | 修订与验收边界 |
|---|---|
| WAN 容量 | 恢复上游带 hub 名单，保留 17 个设备名额。在兑换事务内拒绝超额设备。无 hub 的格式不计入产品容量。见 SCALE.md。 |
| 授权 | TCP、UDP、双向 ICMP echo 均引用带内核超时的集合。启动前先阻断新隧道流量，重配时用实际接口保留默认拒绝，停止进程后清理。 |
| 中继 | 发行代码恢复 direct-only；实验和未通过的中继测试保留在 Git 历史。见 RELAY-FEASIBILITY.md。 |
| 宿主模式 | 宿主 C 支持虚拟 IP 访问。子网转发要求专用网络命名空间；宿主路径跳过子网清理和全局 sysctl 恢复。 |
| 性能 | OCI 发送、wjy 接收，单次单流 10.36 Mbps、四流 38.38 Mbps。CPU 为压测程序采样。瓶颈未定位。见 bench/README.md。 |
| 首次业务 | 历史测量仅覆盖已注册设备重启至 TCP 连接。新工具分开观察配置更新、接口、hub、确立的 direct 路径及 HTTP 200。旧数据不能推导各阶段占比。见 COLDSTART.md。 |
| 发行 | 显式选择架构与 musl 目标；ARM 仍缺实机业务验收。见 PLATFORMS.md。 |
| Web 与部署 | 两个角色视图有历史验收。设备曾通过数据库调整归属，产品没有经验证的在线迁移流程。租户名单元数据隔离、第三台异地设备和生产时钟持续同步仍待验证。HWSG 不在旧服务清理范围。 |

复审入口为 test_sc_direct.py、test_scale_lab.py 和 test_direct_lab.py。复验使用临时状态目录和独立网络命名空间。运行中的发布版本见 DIRECT-REDEPLOY.md；仓库修订需单独安排上线。

## 本轮验证

功能提交 `4481630`。干净检出执行 26 项单测通过，双 NAT direct 回归和独立 namespace 子网 UDP 回归均退出 0。direct 回归检查了停止续租后的 UDP 和 ICMP 阻断、撤权及直连恢复。17 台带 hub 名单通过校验，第 18 台签署被拒。x86_64、aarch64 静态构建均成功，x86_64 能启动并报告能力版本。

证据目录 `/opt/dev/worktrees/deva/audit-evidence.lNDdwq`。复核 `17.log`、`18.log`、`clean-run.log`、`subnet.log` 及对应退出码。原生引擎 SHA256 为 `2e3dbc522634b4735e49e2c0fd48605720133ca9505f9cabb5f65214f8362458`。旧的本地草稿 sc-tasks/9-review.md 仍由原作者保留，本文件为当前受版本控制的复审记录。
