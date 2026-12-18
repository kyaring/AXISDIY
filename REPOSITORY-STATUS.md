# 仓库基线与交付状态

仓库是唯一代码与进度基线；以 `main` / `origin/main` 已同步的提交为准。主仓库：`/home/orca/projects/axis-console`；保留的开发工作树：`/opt/dev/worktrees/deva/axis-sc`，分支 `deva/axis-sc`。主目录不直接编辑，后续开发仍在工作树进行并提交合入。

本次归档包含从主分支 `d432cd8` 到开发基线 `d78a589` 的已有实现，以及此前未提交的 `sc_web.py`、`sc-release.py`、`sc_views.py`、`test_sc_console.cjs` UI 工作。已有隔离实验结果见 [S/C 实施索引](sc-tasks/README.md)和[卡 5](sc-tasks/5.md)，这些是历史记录，不代表当前 UI 已验收。

## 当前验收

2026-12-18 已完成中文 UI 浏览器验收、HTTPS/隔离网络回归与 OCI S + wjy C 部署；真实注册入网、数据转发、撤销及恢复已验证。详情和边界见 [预览验收记录](sc-tasks/6-preview-acceptance.md)。以下为 b49093b 归档时的历史状态，不代表当前版本。

## 归档时未完成与未验收

当前 UI 提供登录/注册、设备列表和详情、管理员授权与撤销、一次性 token 与复制交互；发行脚本包含新视图模块。此 UI **未完成浏览器验收、未部署**，不能作为已交付版本宣称。本次仅统一源码和文档，没有执行功能测试、浏览器测试、发行构建或部署。

保留浏览器测试源码 [test_sc_console.cjs](test_sc_console.cjs)。后续复现需 Linux、Python 及项目依赖（含 cryptography）、Node.js（支持内置 fetch）、可解析的 ws 模块、Chromium、OpenSSL 与 sha256sum；在源码目录执行 `node test_sc_console.cjs`。脚本自行生成临时证书与数据、启动本机 HTTPS 服务，计划覆盖 1440/390 像素流程；脚本仍待验证，不保证通过。脚本中的固定密码仅为本地临时测试夹具，并非生产凭据。

真实多物理设备、专用 VPS、家庭宽带/移动热点、真实低权限账户分离仍待验；旧 solo 曾有一次原因未明的连接失败，详见卡 5。历史 M2 浏览器验收不能替代本轮 S/C UI 验收。

## 纳入与排除

保留真实源码、文档与可复现测试；不纳入 Python 缓存、运行数据库、私钥、环境凭据、安装包或临时浏览器产物。当前未跟踪的两个 `__pycache__/*.pyc` 保留在本地并由忽略规则排除。静态检查未发现私钥块或常见令牌格式；此检查不等同于完整安全审计。
