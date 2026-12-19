# AXIS 当前进度与发布边界

唯一正式仓库：`/home/orca/projects/axis-console`；代码及文档以 main 为准，工作树仅用于实施。历史快照可查 Git 历史，不再把不同阶段的“下一步”混列为当前状态。

## 当前返修

审核范围为 sc-tasks/9-review.md。主代理直接实施，未委派新任务。修复项为正式 TCP 失败日志、自动模式显式开关、固定端口连接生命周期、自动 TCP＋子网回归和证据整理；详细版本及原始证据对应见 [返修记录](TCP-REPAIR.md)。

已通过的返修实验：21项首轮单元测试，增加旧引擎拒绝后为22项；真实HTTPS权限回归；自动TCP、显式TCP、UDP、自动TCP＋子网四组网络实验。所有实验仅限自建 Linux namespace。持续断网超过连接超时的补充轮也已完整退出0，本轮恢复2.37秒，四元组忙和FIN-WAIT-1采样均为0。约定的本机隔离返修与验收已完成；这不代表生产升级或任意NAT/性能保证。

诊断原始 socket 时间线确认此前阻塞为 FIN-WAIT-1、Send-Q=2。保留证据现位于 `/opt/dev/axis-evidence/repair-tcp/prior-diagnostics/`，原诊断目录已按审核要求清理。TIME_WAIT 是此前假设，不是本次观察到的根因。

## 发布范围

自动 TCP 默认关闭，需要 `--peer-tcp-auto` 显式选择并使用 v3 引擎；旧的仅端口配置不会静默启用自动模式。IPv4、端口保持且观察映射对 peer 可用、两端时钟大致同步是已测条件。不保证所有 NAT；本轮首次建连仍约120秒，不承诺即时接入。

真实异地与运营商 NAT、吞吐/CPU性能、新旧 Python 客户端混合未验收；旧引擎拒绝测试不能代替完整混合版本验收。线上 OCI S 与 wjy C 未切换到返修版。

原显式 TCP/UDP 子网联合回归记录见 [JOINT-VALIDATION.md](JOINT-VALIDATION.md)，其提交、引擎和测试计数与本轮分开。没有为了通过测试放宽认证、放开未授权流量或修改宿主 TCP 参数。
