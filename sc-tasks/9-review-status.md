# 卡9 审核转交（原报告纳入版本库时补核）

原报告：`sc-tasks/9-review.md`，作者 Claude（Haiku 5.5），2026-12-19，此前为未跟踪文件，本次一并纳入版本库。
补核时间：2026-12-21，基线 `main` = `a6f4f05`。补核只读代码与仓库内记录，未重新跑网络实验。

原报告共 11 项。下表是各项在当前代码与文档中的状态，避免读者按 2026-12-19 的日期误判。

| # | 问题 | 当前状态 | 依据 |
|---|---|---|---|
| 1 | 连接失败静默 | 已修 | `axis_tcp_lifecycle.inc:9` 常驻 `peer_tcp time=… class=… errno=… consecutive=`；`EADDRNOTAVAIL` 单列为 `local_tuple_busy` |
| 2 | 未确认 FIN 占用四元组 | 已修 | `TCP_USER_TIMEOUT=5000ms`、`SO_LINGER{RST}` 异常关闭、关闭窗口内跳过拨号均在 `axis_tcp_lifecycle.inc` |
| 3 | 根因描述未更新 | 已修 | `PROGRESS-ANALYSIS.md:11` 已改为 FIN-WAIT-1、Send-Q=2，并注明 TIME_WAIT 只是此前假设 |
| 4 | 自动 TCP × 子网未验收 | 已具备入口，缺本轮证据 | `run-acceptance.py:15` 已有 `subnet-auto` 组（`SC_SUBNET_AUTO=1`） |
| 5 | 真实异地与新旧客户端混合 | 仍为缺口 | 无异地 NAT 成功率数据；混合版本只验证了拒绝路径（能力标识 `axis-peer-tcp-v3`） |
| 6 | 性能无专项数据 | 部分完成 | `bench/` 有单链路吞吐与冷启动，但为单次样本，未达原报告“同条件三次取中位数” |
| 7 | 进度文档矛盾 | 部分处理 | `SUBNET-STATUS.md:3` 已标注历史基线并指向现行记录；`PROGRESS-ANALYSIS.md` 仍是 2026-12-19 快照，未更新到百台/中继增量 |
| 8 | 提交号与哈希缺失 | 已部分落地 | `JOINT-VALIDATION.md:9` 已列基线 `bc4c4d2` 与子网提交 `3c47387…`；增量的引擎哈希在 `SCALE.md`、`bench/README.md` |
| 9 | 执行环境要求未写入流程 | 已修 | `run-acceptance.py` 用 `git archive` 导出干净目录并要求能力标识（原写 v2，现为 v3） |
| 10 | 证据卫生 | 需人工确认 | 诊断副本在 `/opt/dev/axis-evidence/repair-tcp/prior-diagnostics/`，属主机侧，仓库内无法处置 |
| 11 | 自动模式发布策略 | 已修 | `sc-tasks/9-auto.md:3` 与 `axis-client` 均标注实验性、默认关闭、须显式 `--peer-tcp-auto` |

## 与当前增量的关系

原报告的问题 5、6 与 `sc-tasks/13-review-increment.md` 的 D2、D3 属同一类：**覆盖缺口被写成了具名结论**。两处需一并处理，不要在文档里留下“已验证”的印象。

## 需要人决定的两项

1. `PROGRESS-ANALYSIS.md` 仍是 2026-12-19 的状态快照，未反映 20/50/100 台容量与中继兜底增量。是更新到当前，还是标注为历史并链接最新记录，需要定一个口径。
2. 问题 10 的证据目录在主机上，需在该主机清理或明确标注为历史证据；仓库侧只能记录位置。
