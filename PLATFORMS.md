# Linux 客户端发行范围

| 目标 | 证据 |
|---|---|
| Linux x86_64 | 两台 Linux 主机有历史 direct 业务验收。静态引擎另行验证构建及启动。 |
| Linux aarch64 | 有静态交叉构建记录，缺实机端到端组网验收。 |
| Windows、macOS、Android、iOS | 当前 S/C 客户端无已验证发行包。 |

原 Debian 13 动态产物引用 GLIBC_2.38。静态 musl 引擎可去除这项动态依赖。完整客户端仍依赖 Python、cryptography、iproute2、nftables、可用的 TUN 及网络管理权限。旧内核与各发行版须分别验证。

在已有 Zig、已打补丁的上游源码和全新输出目录的环境执行：

```sh
STATIC=1 TARGET_ARCH=x86_64 sh build-axis-direct.sh "$SRC" "$OUT/x86_64"
STATIC=1 TARGET_ARCH=aarch64 sh build-axis-direct.sh "$SRC" "$OUT/aarch64"
```

ZIG 可指定编译器绝对路径。默认构建使用宿主 C 编译器。
