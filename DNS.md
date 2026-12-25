# 内网 DNS

每台设备有稳定名 `<主机名>.axis`，不用记 overlay IP。

## 名字从哪来

由设备名生成 DNS 标签：

| 设备名 | 主机名 |
|---|---|
| `laptop` | `laptop.axis` |
| `My Laptop!!` | `my-laptop.axis` |
| `db`（第二台同名） | `db-2.axis` |
| `书房` | `dev.axis`（非 ASCII 无法作 DNS 标签，降级） |

重名按出现顺序加后缀，长名截断到 63 字符。改设备名会改变主机名，客户端下次同步后生效。

**名字按账户隔离**：alice 的 `db.axis` 和 bob 的 `db.axis` 解析到各自地址。每台设备只收到自己账户的表。

## 怎么下发

名字表随签名配置一起下发（`config.names`），和数据面共用同一份签名信任链，不需要额外的认证机制。

## 客户端行为

- 依次尝试绑定 `127.0.0.53:53` → `127.0.0.53:5353` → `127.0.0.1:5353` → `127.0.0.1:5399`，第一个可用地址生效
- `.axis` 结尾且命中表的 A 查询直接应答（TTL 30 秒）
- 其他所有查询转发到上游（默认 `1.1.1.1`、`8.8.8.8`）
- 上游不可达时返回 SERVFAIL，不挂起

**注意**：目前只起了解析器，**没有自动改写系统的 `resolv.conf`**。要让系统真正使用它，需要把 `nameserver 127.0.0.53` 加到 `resolv.conf`，这一步会改动主机配置，没有自动执行。

## 已知边界

- 只支持 A 记录（IPv4），没有 AAAA
- 不支持 PTR（反向解析）
- TTL 固定 30 秒，不随配置变化
- 上游 DNS 固定为两家公共 DNS，不可配置
- 不校验上游应答的完整性（没有 DNSSEC）

## 端口冲突

`127.0.0.53:53` 常被局域网 DNS 占用（dnsmasq、systemd-resolved、以及本项目部署环境里的 dnsfake，后者绑定的是 `*:53`，会连 `127.0.0.53:53` 一起顶掉）。

客户端按候选列表逐个退避，**只要有一个地址可绑就提供服务**；全部失败时把原因记进状态，数据面不受影响。早期版本只尝试 53、失败即静默放弃，导致装了本地 DNS 的机器上功能等于不存在——已修正。

### 实测

| 环境 | 53 端口 | 实际绑定 |
|---|---|---|
| OCI 测试 C | 空闲 | `127.0.0.53:53` |
| WJY | dnsfake 占 `*:53` | `127.0.0.53:5353` |

## 让系统真正使用它

解析器起来后，系统默认仍走原来的 `resolv.conf`。要接进去，按宿主的解析配置管理方式选做法。

### 普通机器（dhcpcd 托管，例如 OCI Debian）

`resolv.conf` 由 dhcpcd 生成时，标准做法是写 `/etc/resolv.conf.head`——dhcpcd 会把它合并到文件开头，**DHCP 续约也不会冲掉**：

```sh
printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf.head
dhcpcd -x eth0; dhcpcd eth0     # 触发重建
```

实测结果：`getent hosts wjy-c.axis` → `10.78.0.1`，外部域名解析不受影响。

### 其它宿主

| 宿主怎么管 `resolv.conf` | 做法 |
|---|---|
| systemd-resolved | 配 `resolved.conf` 的 `DNS=`，或加 per-link `resolvectl dns` |
| NetworkManager | `nmcli con mod <conn> ipv4.dns 127.0.0.53` |
| 静态文件（无人托管） | 直接编辑 `resolv.conf` |
| 被容器/编排接管 | 由编排层下发 DNS |

**注意**：宿主已有 DNS 服务占着 `*:53` 时（如 dnsfake、dnsmasq），解析器会退避到 5353，此时 `resolv.conf` 里要写 `127.0.0.53` 并不能指定端口（DNS 协议不支持端口），实际会落到那个已有服务上。这种情况需要让现有 DNS 服务转发 `.axis` 后缀，或让客户端改用独立 netns。

## 验证

```sh
getent hosts wjy-c.axis          # 系统路径
dig @127.0.0.53 wjy-c.axis +short  # 直连解析器
```

## 一个编码陷阱（已修）

应答报文里的资源记录必须写全四个字段：`TYPE CLASS TTL RDLENGTH`。早期实现漏了 `CLASS`，导致字段整体错位两个字节——DNS 层看起来「有 1 条应答」，但 glibc 判定为无数据，`getaddrinfo` 报 `EAI_NODATA`。

排查这类问题的要点：**别只看「有没有应答」，要逐字段解包校验**。测试 `test_answer_round_trip` 现在会断言每个字段和总长度。
