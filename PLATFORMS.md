# 平台与发行兼容性

日期：2026-12-21。目标：给出准确的平台支持矩阵，并解决「host cc 编译产物只能在同一 glibc 上跑」的问题。

## 结论

| 平台 | 支持状态 | 说明 |
|---|---|---|
| Linux x86_64 | ✅ 支持 | 静态 musl 构建，实测可用 |
| Linux aarch64 | ⚠️ 构建通过，未实机运行 | 静态 musl 交叉构建成功，产物为 ARM aarch64 静态 ELF；**没有 aarch64 机器做过端到端验证** |
| Windows | ❌ 不支持 | 引擎依赖 Linux TUN（`/dev/net/tun`）、netlink、`SO_BINDTODEVICE`、nftables，移植需 Wintun + 全新数据面 |
| macOS | ❌ 不支持 | 上游有 `#ifdef __APPLE__` 分支（utun、ifconfig、route），但我们的 direct 适配（namespace、nftables、netlink）在 macOS 上不存在 |
| 移动端（iOS/Android） | ❌ 不支持 | 需要系统 VPN 扩展 API，与当前进程模型不兼容 |

## 发行兼容性问题（已解决）

用 host cc 编译时，产物动态链接 host libc。本机是 Debian 13 / glibc 2.41，产物实际需要：

```
GLIBC_2.38: __isoc23_sscanf, __isoc23_strtoll, __isoc23_scanf, __isoc23_strtol
GLIBC_2.34: pthread_rwlock_*, __libc_start_main
```

也就是说这个二进制**只能在 glibc ≥ 2.38 的发行版上启动**（Debian 13、Ubuntu 24.04 及以后），在 Debian 12（glibc 2.36）、Ubuntu 22.04（glibc 2.35）、CentOS/RHEL 8 上会直接报 `GLIBC_2.38 not found`。

解决方式：改用 zig cc 做 musl 静态构建。

```sh
zig cc -target x86_64-linux-musl ...   # 需要 zig 0.17.x
```

## 已产出的两个静态产物

| 目标 | 大小 | 状态 |
|---|---|---|
| x86_64-linux-musl | 252,568 B（stripped） | ✅ 本机实跑通过 |
| aarch64-linux-musl | 317,824 B（stripped） | ⚠️ 仅构建通过 |

x86_64 静态产物的实测：

```
$ ./musl-x86_64/axis-mesh --direct-only-version
axis-sc-direct-v1 5ca205db17a9e54ab84880f65a8f98a51dd68493
$ ./musl-x86_64/axis-mesh --peer-tcp-version
axis-peer-tcp-v3
$ ldd musl-x86_64/axis-mesh
不是动态可执行文件
```

静态产物不依赖目标机 glibc，代之以内核 ABI，所以从 CentOS 7 到 Debian 13 都能跑，只要内核提供 `/dev/net/tun`（内核 2.6.30+）与 nftables。

## 构建方式变更

`build-axis-direct.sh` 新增两个开关：

- `CC`：默认 `cc`，可设为 `zig cc`
- `STATIC=1`：加上 `-static -s`

```sh
CC="zig cc" STATIC=1 sh build-axis-direct.sh SRC OUT   # 通用静态产物
sh build-axis-direct.sh SRC OUT                        # 仅限本机 glibc 版本
```

zig 本次通过 PyPI 的 `ziglang` wheel 获取（无需 zig 官网下载，也无需 root）：

```sh
curl -O <ziglang wheel>.whl && python3 -c "import zipfile; zipfile.ZipFile('ziglang.whl').extractall('x')"
chmod +x x/ziglang/zig && x/ziglang/zig version   # 0.17.1
```

## 运行期依赖（所有 Linux 发行版通用）

- 内核：`/dev/net/tun`、netlink、`nft`（nftables ≥ 0.9）
- 用户态：`ip`（iproute2）、`nft`、Python 3.10+（客户端 zipapp）
- 需要 root 或其等价的 `CAP_NET_ADMIN`（服务以 systemd 运行）

## 未验证的部分

1. aarch64 实机端到端（构建通过、二进制格式正确，但没有设备跑过完整 direct 流程）。
2. musl 静态产物在大规模数据面下的性能是否与 glibc 版本一致（未做对比基准）。
3. 内核版本下限：代码用了 `TUN_F_USO4`、`IFF_VNET_HDR` 等，理论上 5.x 内核即可，但只在 Debian 13 的内核上测过。
