# S/C 软件与控制台升级记录

部署代码：d9ca009（基于返修 main 663f933），本记录随文档提交，不表示改变运行模式。

## 实际变更

- OCI AMS：更新 `/opt/axis-sc-preview/axis-server`，重启 axis-sc-preview 与 axis-sc-s；保留原数据库、证书和管理员凭据。
- wjy5010u：先更新 `/opt/axis-sc-c/axis-client` 并重启 axis-sc-c。
- OCI 同机验证 C：更新 `/opt/axis-sc-proof/axis-client` 并重启 axis-sc-proof。
- 两个 C 的 systemd 增加独立生命周期 drop-in，以 `up --service` 启动，避免已明确 down 的状态在开机时被无条件清除。
- 仅保留旧程序二进制供回退，没有复制数据库、身份或凭据。
- 修正 UI 中过时的“自动 TCP 打洞尚未集成”，显示实验性、默认关闭和显式开启说明；管理员页显示当前运行模式，转发模式下子网区域明确未启用。

## 模式边界

当前已部署网络仍是 legacy（服务器转发），此次升级没有静默切换为 direct。现有控制账户、设备身份、地址及授权保持。UDP直连、实验性自动TCP与子网能力在代码中可用，但尚未在现有生产网络激活；切换需处理既有数据面登记材料，不应通过清空数据库强行完成。

返修 v3 引擎已独立安装并核对能力，未替换现有 legacy axis/axis-tun：

- wjy `/opt/axis-sc-c/releases/d9ca009-direct/axis-mesh`
- OCI `/opt/axis-sc-s/releases/d9ca009-direct/axis-mesh`
- OCI `/opt/axis-sc-proof/releases/d9ca009-direct/axis-mesh`

各目录提供 axis-tun 符号链接；三处 `--peer-tcp-version` 均返回 axis-peer-tcp-v3。

## 实际验收

- Chromium 1440/390：注册、登录、错误提示、Tab、token复制、设备详情、管理员授权与撤销流程通过；手机管理员截图已人工查看。
- 从 wjy 经公网访问 `https://141.148.224.55:18445/`：HTTP 200、TLS校验0。
- 从 wjy 使用内存会话登录真实管理员页，确认“当前网络模式”“服务器转发”和子网未启用提示；未把密码或cookie写入工具输出或文件。
- wjy C 升级前后都是设备1、10.78.0.1/32、配置版本4。
- 升级后从 wjy 新 C 的 namespace 访问 `http://10.78.0.2:18081/`，返回 `AXIS SC two-host proof; source=10.78.0.1`。
- wjy 首次重启后的8秒探测超时；随后核对服务、设备地址并复测成功。不把首次超时抹掉，也不将服务active单独当作业务成功。
- OCI Web/S/验证C、原axis-three、旧solo控制服务均active，新建不复用的OCI管理SSH成功。未更改路由器。

## 产物与证据

| 产物 | SHA256 |
|---|---|
| axis-server | 3d8e0b8b525dc1f457fc15efa80aa8f5b45a4fb8ae597fa068c4a2dc3d081300 |
| axis-client | bb6b1d0a7b7a69b3146958622c222f95145f0f4a876d23f52951ba08bdb25d23 |
| axis-mesh v3 | d6bddc187acd5ce3fa78e3f57825492aaa5cec930329e721db0cf341761a0c6f |

构建包及两轮浏览器测试位于 `/opt/dev/axis-evidence/ui-release/`；最终浏览器日志 browser-final.log / browser-final.exit=0，截图 screenshots-final/。证书仍为原私有 CA，浏览器须信任；本次未更换证书。

用户入口：https://141.148.224.55:18445/ 。管理员入口：https://141.148.224.55:18445/admin/login 。
