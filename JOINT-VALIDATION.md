# TCP 与子网整合验收

整合基线：主分支 bc4c4d2，子网分支提交 3c47387a5f4a9738fa9860544d748fe7e7d95997。主代理在独立工作树亲自解决四处冲突：保留 TCP 自动观察与子网声明两种签名接口、候选及子网配置字段、签名配置版本、SQLite BUSY/LOCKED 重试。没有改动生产部署。

## 提交与产物对应（原联合验收阶段）

| 项目 | 对应值 |
|---|---|
| 整合前主分支 | bc4c4d2 |
| 子网分支 | 3c47387a5f4a9738fa9860544d748fe7e7d95997 |
| 整合提交 | 4d077d0 |
| 引擎 | /opt/dev/axis-evidence/engine-auto-final/axis-mesh（v2） |
| 引擎 SHA256 | 1b8d07b90904a0bb59a906ee12858ff5433969dc26ed3e59a9b0c6ec95168d40 |
| UDP | /opt/dev/axis-evidence/joint-subnet/udp.exit = 0；udp/acceptance.json |
| 显式 TCP | /opt/dev/axis-evidence/joint-subnet/tcp.exit = 0；tcp/acceptance.json |
| HTTPS | /opt/dev/axis-evidence/joint-subnet/web.exit = 0 |
| 单元测试 | 4d077d0 整合阶段20项；之前TCP阶段13项，不能混算 |

本表是原联合验收记录；v3返修、自动TCP＋子网及新计数见 [返修记录](TCP-REPAIR.md)。

## 检查结果

- 整合后 20 项单元测试通过，相关 Python 编译检查与差异空白检查通过。
- 独立 namespace 运行 test_sc_web.py，退出 0：注册登录、用户及设备隔离、CSRF、token 生命周期、并发与脱敏通过。
- 主代理亲自运行的 UDP 与显式 TCP 子网联合网络回归均退出 0，两个 acceptance.json 均为 passed，覆盖文末四格组合。审批、回程、权限、既有流撤销、确认、断网与重启恢复、内核租约到期、路由和 TUN 清理均完成。撤销场景中业务子进程的 TimeoutError 是预期阻断，由父测试断言确认；不是隐藏失败。

## 复现

使用已核验的 v2 引擎 `/opt/dev/axis-evidence/engine-auto-final/axis-mesh`，其构建与摘要记录在 sc-tasks/9-auto.md。Python 运行入口需 Linux 非特权 user/net/mount namespace、TUN、iproute2、nftables、OpenSSL、curl、tcpdump 及既有 Python 依赖。实验使用当前用户创建的独立 namespace，不触碰物理 LAN 或路由器。

在仓库的开发工作树中执行，证据目录必须不存在：

```sh
unshare -Urnm python3 -B test_subnet_network.py /opt/dev/axis-evidence/engine-auto-final/axis-mesh /opt/dev/axis-evidence/joint-subnet/udp
SC_SUBNET_TCP=1 unshare -Urnm python3 -B test_subnet_network.py /opt/dev/axis-evidence/engine-auto-final/axis-mesh /opt/dev/axis-evidence/joint-subnet/tcp
```

两组须串行后台运行并保存退出码。当前运行日志为 `/opt/dev/axis-evidence/joint-subnet/{udp,tcp}.log`，退出文件为同名 `.exit`，逐项结果为各实验目录的 `acceptance.json`。目录包含临时实验身份，保留受限权限，不提交实验数据库、密钥或 token。

## 验收边界

子网仅支持 RFC1918 IPv4 LAN、同属主消费者和 TCP/UDP 端口授权，保留源地址，实验目标 LAN 主机显式配置回程路由。外层 UDP 和显式 TCP 各自承载 HTTPS/TCP 与 UDP，即四格组合。显式 TCP 组使用测试端口映射，不是新的自动 TCP 子网打洞证明。自动 TCP 本身的条件和123秒首次建连限制仍以卡9记录为准。

子网分支原记录使用 v1 引擎；本整合回归使用 v2 引擎。混合新旧客户端、真实宽带/移动热点、性能和生产升级未在本次覆盖。
