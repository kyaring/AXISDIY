# 自动 TCP 返修与验收

本轮按 `sc-tasks/9-review.md` 返修，由主代理直接实施。唯一正式仓库 `/home/orca/projects/axis-console`，线上 OCI/wjy 未升级。

## 根因与修复

原始 socket 时间线确认：本地 `10.8.2.2:42422` 到 `192.0.2.2:42422` 曾处于 FIN-WAIT-1、Send-Q=2。TIME_WAIT 是此前待核查的假设，不是本次记录到的阻塞状态。原始时间线及哈希已迁至 `/opt/dev/axis-evidence/repair-tcp/prior-diagnostics/`；manifest 保留来源映射，指定诊断目录已删除。

- 正式引擎记录 socket/bind/connect/poll 错误、成员、时间、连续次数；EADDRNOTAVAIL 分类为 local_tuple_busy，不计作对端故障。
- 自动连接设置 TCP_USER_TIMEOUT=5000ms；失败、超时或监督进程结束的自动 transport 采用 RST 关闭，短暂等待后重拨，避免重复占用未关闭的连接。显式模式保留原有关闭行为；正常内层业务传输不主动中断。
- 自动模式默认关闭，必须显式 `--peer-tcp-auto`，并与数据端口一起持久化。旧的仅端口配置要求重新明确选择，不会静默启用。UDP/显式TCP入口保留。
- 新适配器要求 `axis-peer-tcp-v3`；旧 v2 引擎拒绝路径有单元测试。
- 增加自动 TCP＋子网实验、每端 socket 采样、四元组忙计数及恢复时间断言。没有修改宿主 TCP 参数、密码算法或认证库。

## 提交、构建与证据对应

统一证据根：`/opt/dev/axis-evidence/repair-tcp/`。当前引擎 `engine/axis-mesh`，SHA256：

```text
d6bddc187acd5ce3fa78e3f57825492aaa5cec930329e721db0cf341761a0c6f
```

构建退出0，有既有编译警告。固定上游为 5ca205db17a9e54ab84880f65a8f98a51dd68493。

| 阶段 | 源码快照/计数 | 证据 | 结果 |
|---|---|---|---|
| 初始修复 | 3793065，21项单测 | 当轮命令输出 | 通过 |
| 自动TCP | 3793065 | run-auto/exit、test.log、evidence/tcp-lifecycle.json | 0，完整通过 |
| 显式TCP | 3793065 | run-explicit/exit、test.log | 0，完整通过 |
| 原UDP外层 | 3793065 | run-udp/exit、test.log | 0，完整通过 |
| 自动TCP＋子网 | 3793065 | run-subnet-auto/exit、evidence/acceptance.json、evidence/tcp-lifecycle.json | 0，完整通过 |
| 持续断网恢复 | be10b0f，断网超过5秒 | run-auto-long/exit、test.log、evidence/recovery-times.json | 0，完整通过 |
| 内核关闭实验 | test_tcp_close.py，be10b0f | close.exit、close/result.json | 0，通过 |
| HTTPS角色/会话/凭据回归 | 同一返修工作树 | web.exit、web.log | 0，通过 |
| 最终单元回归 | 6d805ed，22项 | unit-final.log | 通过 |

13项、20项是历史TCP/联合基线的测试计数，不属于本表的新测试集。内核关闭实验先验证业务8字节完整收发，再丢弃关闭报文：普通关闭观察约8秒仍未释放；5秒用户超时约5.46秒释放；RST约0.014秒释放。

自动TCP第一组两端四元组忙计数0、FIN-WAIT-1采样0；自动TCP＋子网同样两端为0。自动组首次业务约120.30秒、短断网恢复约0.05秒；持续断网补充轮首次业务3.04秒、断网超过超时后恢复2.37秒，低于9秒断言目标；该轮完整退出0，两端四元组忙计数及FIN-WAIT-1采样也为0。以上是单次功能验收数据，不是吞吐或稳定性能承诺。

## 复现与执行环境

```sh
python3 -B run-acceptance.py COMMIT /absolute/axis-mesh /new/evidence --kind auto
python3 -B run-acceptance.py COMMIT /absolute/axis-mesh /new/evidence --kind explicit
python3 -B run-acceptance.py COMMIT /absolute/axis-mesh /new/evidence --kind udp
python3 -B run-acceptance.py COMMIT /absolute/axis-mesh /new/evidence --kind subnet-auto
```

COMMIT 必须是包含本脚本的明确提交；证据目录必须不存在。脚本检查 git、tar、unshare、ip、nft、openssl、curl、tcpdump、ss 和 v3 引擎，验证 namespace 可用，然后 `git archive` 导出干净代码，避免 root/user namespace 直接访问其他用户私有工作树的问题。Python环境需既有 cryptography 依赖，Linux需 TUN；网络实验全部在一次性 namespace。长任务后台执行、日志落盘；manifest 记录源码SHA、引擎SHA、执行UID。不得在生产主机网络直接套用实验网络规则。

实验目录包含临时身份时必须为0700。当前四组已完成实验保留白名单日志/计数/结果与哈希，删除 lab 中的身份、token、数据库及TLS私钥。运行脚本已加入同样的自动整理流程；失败也保留日志和白名单证据，不保存凭据副本。

## 发布边界

仅限Linux、IPv4、观察映射对peer可用、允许同时打开且时钟大致同步的已测NAT条件；任意NAT不保证成功，失败不回退hub中继。首次建连仍可能分钟级，保持实验性显式启用。真实异地运营商网络、吞吐/CPU、多出口规模、新旧Python客户端混合未测试，不作相应承诺。旧引擎拒绝单测不等于完整混合版本回归。子网保持RFC1918 IPv4及手工LAN回程要求。
