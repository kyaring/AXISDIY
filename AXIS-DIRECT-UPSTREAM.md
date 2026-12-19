# 固定 AXIS v13 Mesh direct 构建与接口

上游固定 5ca205db17a9e54ab84880f65a8f98a51dd68493；下载归档 SHA256
f068bcbf3d023f8b140740e9579d126f351e4c393a5c86435f71b166a7197dd6。
使用独立目录和独立二进制，不替换旧模式引擎。

```sh
work=/opt/dev/scratch/axis-card8-reproduce
mkdir -p "$work"
curl -fL https://github.com/Zichao-xu/AXIS/archive/5ca205db17a9e54ab84880f65a8f98a51dd68493.tar.gz -o "$work/upstream.tar.gz"
echo "f068bcbf3d023f8b140740e9579d126f351e4c393a5c86435f71b166a7197dd6  $work/upstream.tar.gz" | sha256sum -c -
tar -xzf "$work/upstream.tar.gz" -C "$work"
src="$work/AXIS-5ca205db17a9e54ab84880f65a8f98a51dd68493"
python3 axis_direct_patch.py "$src"
# 长任务应后台启动，日志持久保留，短轮询完成状态。
sh build-axis-direct.sh "$src" "$work/engine" > "$work/build.log" 2>&1
"$work/engine/axis-mesh" --direct-only-version
```

host build 沿用 mesh/native/build.sh 的源文件、汇编和 AXIS_MESH_ENGINE 定义；
glibc 额外启用 _GNU_SOURCE，支持 Linux x86_64/aarch64；依赖 host cc/binutils、pthread。
不需要 Zig；产物动态链接 host libc，跨发行版发布需另做兼容验证。
实测最终二进制 SHA256 2c57d99684e57fe8d8f48a4e509012e7737b0fd90d9f23c9cf1a7f2fc6bead5e；
这是本机编译结果，不承诺不同编译器产物逐位一致。

补丁对四个原始文件逐一校验固定 SHA256，全部匹配才写入：

- node.c：去除 F 数据回退和接收，直连不可用明确报告。
- hub.c：去除 F/X 转发；非法转发帧关闭控制连接。
- transport.c：queue 防御性拒绝 F/X；拒绝 relay-only 参数。
- main.c：提供 direct-only 构建识别标记，Python 适配器拒绝未标识引擎。
- transport.c 兼容修复：固定提交核心在 HELLO 需要已配置 peer 的 admission key，但 Mesh 原版直到 CONF 才加载 peers。实验记录 HELLO type=1 rc=-2；改为在 HELLO 前加载签名 roster peers 后认证通过。没有放宽身份验证。
- K/U/E/V 候选交换、登录签名、配对密钥和 AXP3/AXH3/AXR3 认证探测保留。hub_udp 仅处理32字节观察挑战，没有 UDP 数据中继。

S/C 适配在 sc_direct.py：Web Ed25519 设备身份通过签名 material 请求绑定本机 Mesh ML-DSA 卡片；S 验证卡片地址与数据库分配一致，官方 sign 验证卡片签名并发行递增 roster。C 经原有 TLS 信任链取得 roster 和租约，固定签名者，核对 recipient、签名、有效期和配置版本，再启动 join。S 启动 hub，自己不创建 TUN。

授权租约实验参数为60秒、10秒续期，与上游15秒路径活性租约独立。端侧 nftables 的超时集合原子替换，input/output 默认拒绝未授权 UDP，forward 全拒绝；回复仍需匹配未过期 grant。核心 source_check 把认证 peer 绑定到签名 /32，端侧端口规则依赖此身份绑定。同步进程停止也不会阻止内核租约到期。应用规则失败停止 Mesh/隧道。

显式入口（独立空状态目录）：

```sh
axis-server --sc --mode direct --root STATE --cert CERT --key KEY --bind S_IP --public-origin https://S_IP:8443
axis-server --sc-agent --mode direct --root STATE --network-state MESH_STATE --axis /path/axis-mesh --endpoint S_IP
axis-client up --mode direct --server https://S_IP:8443 --axis /path/axis-mesh --token
```

S 的 endpoint 是自身 IPv4/IPv6 地址，官方 hub 固定 TCP/UDP 42421。C 无需公网 endpoint 或端口转发。axis-mesh 和 axis-tun 符号链接须放一起。S 使用独立网络/挂载 namespace；C 可在独立 namespace 或宿主机网络栈运行，`/run/axis` 由服务私有挂载。宿主机运行时 C 以本机虚拟地址识别自己的 `axis*` TUN（引擎模板 `axis%d` 自动取下一个空闲编号，如已有其他 axis 接口时取 `axis1`），nft ACL 只作用于该精确接口，不会影响同宿主其他 axis 接口；授权关系内的设备对可双向 ICMP echo。旧模式仍是默认 legacy；已注册状态禁止直接切换模式。

卡8历史边界：当时仅 UDP 授权；WAN Mesh 上游限17成员，少于2成员不启动。签名 roster 中成员地址与公开密钥对成员可见，同一部署不提供 roster 元数据的租户隔离；跨用户数据授权仍默认拒绝。测试使用真实 Linux namespace、动态 masquerade、禁止未映射 WAN INPUT 的两台独立 NAT，没有 DNAT/静态端口转发。默认无 INPUT 丢弃的早期测试出现端口映射冲突；不承诺对称 NAT 或所有防火墙均可打洞。失败必须保持无中继。

卡9已增加独立认证 peer TCP 路径，配置、限制及隔离证据见 [卡9](sc-tasks/9.md)。构建须同时保留 axis_peer_tcp.py、axis_peer_tcp.inc 和 axis_tcp_lifecycle.inc；增加 transport.h 原始哈希校验。以上二进制哈希为卡8历史产物。卡9补齐 TCP/UDP 内层端口授权、已有流撤销和限时内核阻断；显式候选通过 axis-client 参数持久配置。当前返修要求 `axis-peer-tcp-v3`，自动观察与产品 simultaneous-open 必须显式 `--peer-tcp-auto` 启用（实验性），接口与NAT限制见 [自动TCP说明](sc-tasks/9-auto.md)。
