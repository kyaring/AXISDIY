# AXIS M2 管理页

使用 Python 3 标准库和同目录的 control.py。准备与访问主机名匹配的受信 TLS 证书链和私钥，让服务账号可以读取私钥和读写控制根目录。以下命令在工作树内用 Bash 执行。分别输入两个不同的随机密码，每个至少 16 个字符。

```bash
read -rsp '管理员密码 ' AXIS_ADMIN_PASSWORD && echo
read -rsp '只读密码 ' AXIS_READER_PASSWORD && echo
export AXIS_ADMIN_PASSWORD AXIS_READER_PASSWORD
python3 management.py --root /var/lib/axis --cert /etc/axis/fullchain.pem --key /etc/axis/key.pem
```

默认在 127.0.0.1:8443 提供 HTTPS。使用管理网地址时传入 `--bind`，端口由 `--port` 设置。浏览器打开对应 HTTPS 根路径，以 `reader` 浏览状态和审计，或以 `admin` 变更配置。建议用独立浏览器会话登录，退出时关闭该会话以清除浏览器缓存的 Basic 凭据。停止进程后在 shell 中执行 `unset AXIS_ADMIN_PASSWORD AXIS_READER_PASSWORD`。

填写设备名称、地址、端点和通过独立渠道核实的指纹。每行填写一个授权对端。选择“预览”，检查计划后选择“批准入网”。批准仅对当前会话最近一次预览有效，使用一次即失效。撤销、重试按填写的设备名称立即执行。操作后在首页查看控制层状态和审计记录。遇到超时先核对状态，确认需要后再重试。

TLS 最低版本为 1.2。管理会话在内存中保存 30 分钟，进程重启后失效。过期后刷新首页再提交表单。部署范围为受限管理网，服务串行执行控制调用。
