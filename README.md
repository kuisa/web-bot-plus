# Website Monitor + VLESS-XHTTP

一个 Node 服务，表面是网站监控面板，实际上在同一端口上跑 VLESS + XHTTP（packet-up）节点。
客户端 v2rayN / v2rayNG / Shadowrocket / Karing / mihomo 直接导入订阅即可，不需要本地中转客户端。

## 路径分流

| 路径 | 用途 |
| --- | --- |
| `/` | 网站监控面板（public/index.html） |
| `/api/status` `GET` | 监控列表 |
| `/api/add` `POST` | 添加监控 `{name,url,interval}` |
| `/api/delete` `POST` | 删除监控 `{name}` |
| `/api/check` `POST` | 立即检查一次 |
| `/<XPATH>/<uuid>/<seq>` | VLESS-XHTTP 数据面（POST 上行 / GET 下行） |
| `/<SUB_PATH>` | 订阅（base64 的 vless:// 链接） |

`XPATH` 默认是 UUID 前 8 位，`SUB_PATH` 默认 `sub`。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `UUID` | 内置 | 节点 UUID，部署前务必改成自己的 |
| `PORT` | `3000` | 监听端口（平台注入的 PORT 优先） |
| `DOMAIN` | 空 | 域名；填了订阅里就用 443 + tls，留空自动取 IP + none |
| `XPATH` | UUID 前 8 位 | XHTTP 路径前缀 |
| `SUB_PATH` | `sub` | 订阅路径 |
| `NAME` | 空 | 节点名前缀 |
| `NEZHA_SERVER` / `NEZHA_PORT` / `NEZHA_KEY` | 空 | 哪吒探针（可选） |
| `AUTO_ACCESS` | `false` | 自动访问保活（可选，需 DOMAIN） |
| `KOMARI_ENDPOINT` | 空 | 探针服务器地址（如 `https://komari.example.com`） |
| `KOMARI_TOKEN` | 空 | 探针 token（填了才会上报） |
| `KOMARI_INTERVAL` | `10000` | 上报间隔 ms |
| `KOMARI_INFO_MIN` | `5` | basicInfo 上报间隔（分钟） |

## 部署

```bash
npm install
UUID=你的uuid DOMAIN=你的域名 PORT=3000 npm start
```

然后：

- 面板：`https://你的域名/`
- 订阅：`https://你的域名/sub` → 复制内容到 v2rayN「从剪贴板导入」

## 注意

- 平台的 HTTPS 反代需要能流式转发请求体（packet-up 是多次短 POST + 一条长 GET，绝大多数 PaaS 都行）。
- 不需要 WebSocket，不需要额外端口。
- 仅支持 TCP；UDP 不转发。
