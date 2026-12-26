# Domain: Web UI, HTTP API & Security Model

覆盖文件：`server.go`、`redact.go`、`connections.go`、`backup.go`、`web/index.html`、`web/style.css`、`web/app.js`

## 1. HTTP API 契约（`/api/*`）
除静态资源 `GET /`（`Cache-Control: no-cache`）外，全部 API 返回 JSON（`Cache-Control: no-store`），常规请求体上限 `1 MiB`（`POST /api/backup/import` 为 `16 MiB`），写操作与耗时长请求使用 `context.WithoutCancel` + 2 分钟超时，避免浏览器标签页关闭导致配置半写入。

| 分类 | 端点 | 作用 |
|------|------|------|
| 健康与状态 | `GET /api/health`、`GET /api/state` | 探活与版本（CLI/升级用）、聚合面板全量视图 |
| 订阅管理 | `POST /api/subscriptions`、`PUT/DELETE /api/subscriptions/{id}`、`POST /api/subscriptions/{id}/update`、`POST /api/subscriptions/update-all` | 增删改与单条/全量拉取更新 |
| 手动节点 | `POST /api/nodes/import`（`{links}`，多行）、`POST /api/nodes/delete`（`{subId, tag}`，仅 `manual` 组） | 粘贴分享链接添加节点、逐个删除 |
| 节点与核心 | `POST /api/favorites`、`POST /api/select`、`POST /api/core/{start\|stop\|restart}`、`POST /api/delay-test` | 收藏置顶开关、切换节点/自动选择、控制 sing-box、全量测速 |
| 连接管理 | `GET /api/connections`、`DELETE /api/connections`、`DELETE /api/connections/{id}` | 实时连接快照与累计流量、关闭全部/单个连接 |
| 设置与规则 | `PUT /api/settings`、`POST /api/rulesets/update`、`GET /api/config`、`GET /api/logs`、`GET /api/logs?since=<seq>` | 代理/DNS/分流设置、规则集更新、脱敏只读配置查看、全量/增量脱敏日志拉取 |
| 备份迁移 | `GET /api/backup`、`POST /api/backup/import` | 导出配置备份附件、校验并回滚式导入备份 |
| 内核管理 | `GET /api/kernel`、`POST /api/kernel/{check\|install\|rollback\|use-system}` | sing-box 版本查询、异步安装、回退、切回系统版 |
| 面板自升级 | `GET /api/panel`、`POST /api/panel/{check\|install\|rollback}` | sbpanel 版本查询、异步自升级与回退 |

## 2. 安全防护边界（免密设计）
面板按设计不设登录密码，限定运行于可信局域网、本机 SSH 隧道或前置认证反代之后；服务端按以下顺序强制执行四层中间件防护（`securityHeaders -> allowCIDRs -> checkHost -> protectRequest`）：
1. **响应安全头与防 XSS（`securityHeaders` + `web/app.js`）**：
   - 下发严格 CSP（`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
   - 前端所有 DOM 节点经 `h()` 以 `textContent` / `createTextNode` 构造，严禁使用 `innerHTML`。
2. **来源 IP/网段白名单（`allowCIDRs`）**：
   - 由 `SBPANEL_ALLOWED_CIDRS` 或 `--allowed-cidrs` 配置（逗号分隔单个 IP 或 CIDR，IPv4 映射地址自动解映射，留空允许全部）。
   - 直接校验 TCP 对端 `RemoteAddr`，有意忽略 `X-Forwarded-For` 等可伪造请求头；语法非法时 fail-closed 拒绝全部访问（`403`）。
   - 放行本机回环对 `GET`/`HEAD /api/health` 的探活，确保 CLI 健康检查可用。
3. **防 DNS 重绑定（`checkHost`）**：
   - 仅放行合法 IP、`localhost`/`*.localhost` 以及 `SBPANEL_ALLOWED_HOSTS` 白名单（`*` 关闭）；缺失、非法或非白名单 `Host` 一律 `403`。
4. **防跨站请求（`protectRequest`）**：
   - `Sec-Fetch-Site: cross-site` 直接拒绝（`403`）。
   - 若存在 `Origin` 头，必须为 `http`/`https` 且 `Host` 与请求 `Host` 完全一致。
   - 非 `GET`/`HEAD` 请求必须携带自定义头 `X-SBPanel: 1`。

此外，敏感信息在多条输出边界均已脱敏：`/api/config` 经 `redactConfigJSON` 自动打码；`/api/logs` 源自 `Core.lineBuffer` 内容级打码缓冲；`Core.clashRequest` 全路径经 `sanitizeError` 遮罩 `c.secret`；`singBoxChecker.Check` 经 `redactLogLine` 脱敏后再进入 `configError` 与报错响应。

## 3. 前端交互机制（`web/app.js`）
- 零构建原生 JS，5 个标签页（节点、连接、订阅、日志、设置），当前页签持久化于 `localStorage`。
- **轮询策略**：页面可见时每 3 秒拉 `/api/state`（有进行中操作 `ui.pending > 0` 时跳过重绘）；日志页每 2 秒增量拉 `/api/logs?since=<seq>`；连接页每 2 秒拉 `/api/connections` 并计算实时上传/下载速率。
- **升级衔接**：面板自升级/回退时先将目标版本写入 `sessionStorage('sbpanel-switch')`，检测到重启断连后轮询 `/api/health` 最长 180 秒，恢复后自动刷新页面并 toast 汇报切换成功或回退原因。
