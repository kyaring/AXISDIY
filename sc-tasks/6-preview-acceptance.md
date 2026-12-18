# S/C 中文控制台与两节点预览验收

日期：2026-12-18 UTC。代码基线 b49093b，工作树 /opt/dev/worktrees/deva/axis-sc；本记录与修复同一提交。

## 已完成

- Chromium 真实鼠标事件，1440×840 / 390×840：注册、登录、错误反馈、键盘 Tab 焦点、空设备、一次性 token、剪贴板实际读回、撤回 token、用户拒绝访问管理员页、设备详情、管理员账户/设备列表、授权、撤销授权、设备撤销。夹具设备由测试数据库创建，不能替代真实设备入网。
- 修复 no-referrer 导致 Chromium 同源 POST Origin 不匹配的注册失败；保持登录/注册 Origin 检查。
- 修复手机注册输入越界、详情指纹挤压，宽设备表在卡片内横向滚动；未应用策略显示“等待同步”。
- 修复网络 namespace 内以宿主 sysfs 检测 axis0 的误报，改为当前 namespace 的 ip -j link 查询。
- HTTPS 回归 test_sc_web.py 在隔离 netns 通过：角色/设备隔离、CSRF、token、并发、脱敏。
- test_solo_lab.py --sc 隔离双 NAT 回归通过：授权数据、未授权端口拒绝、故障撤销重试、自动关闭。日志中的故障注入错误为预期。
- 两端发行包构建与 SHA256SUMS 校验通过。

## 实际部署

入口 https://141.148.224.55:18445 。OCI 原 axis-sc-preview.service 的数据库、证书、管理员凭据均保留，仅更新 /opt/axis-sc-preview/axis-server 并重启该服务。

OCI 新增 axis-sc-s{-ns,-network,}.service，目录 /opt/axis-sc-s、/var/lib/axis-sc-s；公网 UDP 51821。wjy 新增 axis-sc-c{-ns,-network,}.service，目录 /opt/axis-sc-c、/var/lib/axis-sc-c。使用独立 user/network namespace、pasta 和服务独占 /run/axis；未改路由器、未停旧管理隧道，未修改旧服务或其端口。

S 内部地址 169.254.254.254/32，仅存在独立 namespace；设备池 10.78.0.0/16，与旧 solo 10.77.0.x、axis-three 10.252.95.x 隔离。引擎沿用两端相同已安装文件：
- axis SHA256 1a899fc513e956a6006459b5d7acfab640589f7d2a95b4a8909553dc55eab703
- axis-tun SHA256 beaf45246fb2d5d639f258b51ce5a236cfaeadebda27252e6c0870044442fbed

真实 HTTPS 注册专用普通账户，领取一次性 token，经 stdin 传给新版 C，wjy 的设备公钥/身份登记及材料同步成功；密码只保存在 wjy /var/lib/deva/axis-sc-access.json（0600），无密码或 token 写入本文及命令参数。

产品只为获授权设备对下发隧道，因此 OCI 额外设置独立测试 C：axis-sc-proof{-ns,-network,}.service 与 axis-sc-proof-data.service；目录 /opt/axis-sc-proof、/var/lib/axis-sc-proof。它与 S 同机，不是第三台物理设备。wjy 地址 10.78.0.1/32，OCI 测试 C 地址 10.78.0.2/32。通过现有管理员 HTTPS 会话只授权前者到后者 TCP 18081。

真实数据返回：AXIS SC two-host proof; source=10.78.0.1。S 确认两台设备已应用下发版本。随后真实撤销授权，wjy 请求超时被拒绝；恢复授权，同一数据请求成功。证明两台物理机器间握手与数据转发，不代表三台独立物理设备、多运营商/移动热点验收。

## TLS 与运维复验

从 wjy 请求 OCI 公网地址，使用私有 CA 校验，HTTP 200、TLS 验证结果 0。证书 SAN IP:141.148.224.55，issuer AXIS SC preview CA，有效期 2026-12-18 19:47:59 至 2027-02-16 19:47:59 UTC。浏览器需信任该私有 CA；不是公共受信证书。CA 文件 /var/lib/deva/workspace/axis-sc-oci-preview-ca.crt。

新建 oci-ams-axis 管理 SSH 成功。两端旧 axis-three / axis-solo 服务保持 active。未创建凭据备份。

证据位于 wjy /var/lib/deva/axis-sc-acceptance：browser.log、https-regression.log、network-regression.log、signup/device/admin 的 1440 和 390 PNG。截图已人工审视并据此修复手机布局；不提交运行截图、测试数据库、身份私钥。发行包在 /var/lib/deva/axis-sc-release。

## 仍有边界

- 管理中心提供账户列表、设备及设备间权限管理；没有账户删除/停用/密码重置工作流。
- 三台独立物理设备、移动热点切换、真实低权限网络代理和重启整机后的恢复仍待验。
- 预览使用独立 namespace，但数据面系统服务以 root 管理；不能宣称完成低权限生产加固。
- 当前保留 OCI 同机测试端点和精确 TCP 18081 授权，便于复验。外网无法直接访问该 namespace 内的 HTTP 端点。
