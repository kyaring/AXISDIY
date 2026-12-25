# REST API 与 Webhook

控制台提供 `/api/v1/*` 接口，供自动化、监控和 CI 使用。页面端点在管理中心「API 令牌」里创建。

## 认证

请求头 `Authorization: Bearer axis_...`。令牌只在创建时显示一次，库里只存 SHA-256 摘要。

未认证的请求一律返回 **401**，包括不存在的端点——不向未认证者泄露路由是否存在。

## 作用域

| 作用域 | 允许 |
|---|---|
| `devices:read` | 读设备、读容量、读令牌列表 |
| `devices:write` | 改名、移除设备、创建与吊销令牌 |
| `accounts:read` | 读账户列表 |
| `accounts:write` | 禁用/启用账户、改角色 |
| `admin` | 全部权限，含容量修改与 Webhook 管理 |

作用域显式校验，不会因为账户是管理员而自动放大。

## 端点

| 方法 | 路径 | 作用域 |
|---|---|---|
| GET | `/api/v1/me` | 任意有效令牌 |
| GET | `/api/v1/devices` | `devices:read` |
| GET | `/api/v1/devices/{id}` | `devices:read` |
| POST | `/api/v1/devices/{id}` | `devices:write` |
| DELETE | `/api/v1/devices/{id}` | `devices:write` |
| GET | `/api/v1/tokens` | `devices:read` |
| POST | `/api/v1/tokens` | `devices:write` |
| DELETE | `/api/v1/tokens/{id}` | `devices:write` |
| GET | `/api/v1/accounts` | `accounts:read` |
| POST | `/api/v1/accounts/{owner}/disabled` | `accounts:write` |
| POST | `/api/v1/accounts/{owner}/role` | `accounts:write` |
| GET | `/api/v1/capacity` | `devices:read` |
| POST | `/api/v1/capacity` | `admin` |
| GET | `/api/v1/webhooks` | `admin` |
| POST | `/api/v1/webhooks` | `admin` |
| DELETE | `/api/v1/webhooks/{id}` | `admin` |

设备不可见或不存在一律返回 404，不区分「不存在」与「不属于你」。

## Webhook

仅接受 https 地址。投递请求头：

- `X-Axis-Event`：事件名
- `X-Axis-Signature`：`sha256=<hex>`，对**原始请求体**做 HMAC

接收方必须用原始字节校验签名，不要先反序列化再重组。

可用事件：`device.enrolled`、`device.retired`、`device.renamed`、`grant.changed`、`account.disabled`、`capacity.changed`。

失败按指数退避重试，最多 6 次，之后丢弃。队列与投递在进程内执行，不保证严格顺序。

## 示例

```sh
curl -sS https://<host>:<port>/api/v1/devices \
  -H "Authorization: Bearer $AXIS_TOKEN" | jq

curl -sS -X POST https://<host>:<port>/api/v1/devices/3 \
  -H "Authorization: Bearer $AXIS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"书房"}'
```

## 边界

- 接口与页面共用同一套数据库事务，写操作已串行化；不保证高并发下的吞吐。
- 令牌无法自助轮换，需吊销后重新创建。
- 审计只记录页面上的管理动作，API 调用暂未写入 `sc_audit`。
