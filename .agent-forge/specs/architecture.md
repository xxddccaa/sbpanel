# System Architecture — sbpanel

## 1. 场景与目标
`sbpanel` 面向无桌面环境的 Linux 服务器、容器与开发机（如云主机、DSW），通过单文件 Go 二进制提供浏览器面板与 CLI 工具，用于管理 `sing-box` 订阅、节点切换/测速、连接监控、绕过大陆分流、配置备份迁移、内核升级以及面板自升级。

## 2. 系统架构与进程模型

```text
+-----------------------------------------------------------------------+
| CLI / Service Layer (main.go, install.go, service.go, manage.go,      |
|                      cli_ops.go)                                      |
|   systemd unit (sandbox -> plain)  OR  direct detached process        |
+-----------------------------------+-----------------------------------+
                                    | launches `sbpanel serve`
                                    v
+-----------------------------------------------------------------------+
| Supervisor Process (`sbpanel serve`, panel.go)                        |
|   - picks newer binary: <data>/panel/sbpanel vs system binary         |
|   - spawns worker with fd 3 ready pipe + Pdeathsig(SIGTERM)           |
|   - trial mode (pending marker, 90s timeout) -> auto revert           |
|   - restarts worker on exit code 75                                   |
+-----------------------------------+-----------------------------------+
                                    | forks with SBPANEL_PANEL_WORKER=1
                                    v
+-----------------------------------------------------------------------+
| Panel Worker Process (`main.go:runServe`)                             |
|   - Flock(<data>/.lock) & killStaleCores()                            |
|   - HTTP Server (server.go + embed web/)                              |
|       securityHeaders -> allowCIDRs -> checkHost -> protectRequest    |
|   - App Orchestrator (app.go, serialized by applyMu)                  |
|       Store (store.go) | Config (config.go) | Rules (rules.go)        |
|       Sub (subscription.go) | ClashYAML (clash_yaml.go)               |
|       Transfer (transfer.go) | Redact (redact.go) | Backup (backup.go)|
|       ShareLink (sharelink.go) | Manual (manual_nodes.go)             |
|       Kernel (kernel.go) | PanelUpdater (panel.go)                    |
|   - Core Supervisor (core.go, connections.go)                         |
|       manages child `sing-box run`, redacted log ring, Clash API      |
+-----------------------------------+-----------------------------------+
                                    | spawns child (Setpgid=true)
                                    v
+-----------------------------------------------------------------------+
| sing-box Process                                                      |
|   - mixed inbound (HTTP + SOCKS5, default 127.0.0.1:10826)            |
|   - loopback Clash API (random free port + random 24-char secret)     |
+-----------------------------------------------------------------------+
```

## 3. 目录与文件职责表
仓库采用扁平单包结构（根目录 `package main`）加嵌入式前端 `web/`，每个文件对应单一职责，后续增量开发按职责归位。

| 路径 | 职责边界 | 说明 / 演进约束 |
|------|----------|-----------------|
| `main.go` | CLI 路由、`serve` 参数（含 `--allowed-cidrs`）、Worker 装配与优雅停机、数据目录 `Flock` | 不写业务逻辑，仅做依赖注入与生命周期串联 |
| `app.go` | 核心业务编排（订阅 CRUD、节点收藏、选择与测速、设置、事务 `mutate`、备份导入/导出、`View` 聚合与定时调度） | 通过 `applyMu` 串行化配置应用与启停，`View` 深拷贝 `excluded` / `tags` / `delays` |
| `store.go` | 内存状态快照与 `state.json` 原子落盘、历史字段迁移、`Favorites` 清理 | 唯一负责状态持久化与 `writeFileAtomic` |
| `config.go` | `sing-box` 配置生成、唯一 tag 分配、依赖剔除、`checkFingerprint` 缓存、`sing-box check` 逐节点校验与报错脱敏 | 与协议解析解耦，只消费 `State` 与 `Node.Raw` |
| `subscription.go` | 订阅拉取、格式探测（sing-box JSON / 分享链接列表 / Clash YAML）、`Subscription-Userinfo` 解析、关键词过滤与出站安全校验 | 传输与安全约束统一收口于此 |
| `clash_yaml.go` | 零依赖 Clash / Mihomo YAML（`proxies:`）解析、协议转换、`dialer-proxy` 图解析与展开字节预算防护 | 限制节点数、嵌套深度、节点总数及展开/序列化总字节数 |
| `sharelink.go` | 单条分享链接（vless/vmess/trojan/ss/hy2/tuic）转 sing-box outbound | 纯函数、无 I/O；错误信息禁止回显链接内容 |
| `manual_nodes.go` | “手动添加”组：`ImportLinks`、去重、`DeleteNode` | 复用 `App.mutate`，不改 `config.go` |
| `rules.go` | 绕过大陆 `.srs` 规则集下载、魔数校验、`sing-box check` 验证与原子替换 | 仅处理规则集生命周期 |
| `core.go` | `sing-box` 子进程托管、可中断崩溃指数退避重启、500 行带序号脱敏环形日志、可复用 Clash HTTP 客户端与全路径报错脱敏 | 所有与 `sing-box` 运行时通信统一收口于此 |
| `connections.go` | Clash API `/connections` 查询、关闭单个/全部连接、连接 ID 校验与 `sanitizeError` | 复用 `Core.clashRequest` 与 `Core.sanitizeError` |
| `redact.go` | 配置 JSON 敏感字段递归打码、配置凭据提取与日志/报错行内容级脱敏（含 `Authorization`/`Proxy-Authorization`/`Bearer`） | 供 `/api/config`、`core.go`、`config.go` 复用 |
| `backup.go` | 配置备份导出（`BackupPayload`）、大小/数量/安全性/版本校验与 `Favorites` 剪枝 | 省略宿主机运行态字段（`ClashPort`/`ClashSecret`/`RuleSetsUpdatedAt`） |
| `kernel.go` | `sing-box` 内核版本检测、ETag 缓存与资产元数据缓存、生命周期上下文绑定的异步下载校验、预检切换与回退 | 负责 `<data>/kernel/` 管理 |
| `panel.go` | Supervisor-Worker 守护协议、网页自升级检查（无 GitHub API）、试运行与自动回退 | 环境变量、fd 3、退出码 75 为跨版本兼容协议，不可破坏 |
| `panel_linux.go` / `panel_other.go` | 平台差异隔离（Linux `Pdeathsig`） | 仅放平台特定系统调用 |
| `server.go` | HTTP 路由、`//go:embed web` 托管、`securityHeaders -> allowCIDRs -> checkHost -> protectRequest` 中间件与 JSON 编解码 | 不承载业务规则，全部委托给 `App` |
| `transfer.go` | 通用 HTTP 下载（代理优先再直连）、SSRF/重定向降级防护、瞬态错误重试、URL 脱敏与读取上限 | 复用统一传输策略 |
| `random.go` | `crypto/rand` 随机密码/ID 生成 | 纯工具函数 |
| `service.go` | 安装路径布局（root/user）、`systemd` vs `direct` 服务管理器、Linux `/proc` 进程识别与清理 | 集中处理平台与进程检测逻辑 |
| `install.go` | `install` / `update` / `uninstall` 实现、systemd 沙箱降级、CLI 下载与 Semver 比较 | 仅处理安装维护生命周期 |
| `manage.go` | 终端交互菜单、`status` / `url` / `open` / `start` / `stop` / `restart` / `logs` / `listen` 与终端着色输出 | 仅处理 CLI 管理交互 |
| `cli_ops.go` | `sbpanel env [--unset]` 与 `sbpanel switch [--list\|--auto\|--fastest\|<关键词>]`、终端控制符清理与显示宽度对齐 | 通过本机面板 API（`env` 回退 `state.json`）操作 |
| `web/` | 零构建原生前端（`index.html`、`style.css`、`app.js`） | 5 个页签，经 DOM helper `h()` 渲染，严禁 `innerHTML` |
| `install.sh` | 一键安装 Shell 脚本（架构识别、`noexec` 临时目录探测、SHA-256 校验） | 需保持 `shellcheck` 通过 |
| `scripts/release-notes.sh` | 从 `CHANGELOG.md` 提取对应版本发布说明 | CI Release 专用 |
| `*_test.go` | 离线单元测试（`app_perf_test.go`、`backup_test.go`、`clash_yaml_test.go`、`cli_ops_test.go`、`connections_test.go`、`core_test.go`、`features_test.go`、`install_test.go`、`manage_test.go`、`manual_nodes_test.go`、`panel_test.go`、`redact_test.go`、`rules_test.go`、`sbpanel_test.go`、`server_test.go`、`service_linux_test.go`、`sharelink_test.go`） | 全量语句覆盖率 83%+，`-race` 下纯离线通过 |
| `.github/workflows/` | CI（lint/test-race/shellcheck/dist）与 Tag 自动 Release 流水线 | 发布 4 个 Linux 架构包及 `sha256sums.txt` |

## 4. 关键运行链路
1. **状态变更事务（`App.mutate`）**：获取 `applyMu` -> 快照旧 `State` 与旧 `config.json` -> `Store.Update` 原子写入新状态 -> `buildChecked`（循环 `sing-box check` 剔除不兼容节点，报错先经 `redactLogLine` 脱敏）-> 原子写 `config.json` -> 若运行中且配置有变化则重启 `Core` -> 若启动失败则恢复旧状态与旧配置并重启旧 `Core`。
2. **HTTP 防护与脱敏链路**：`securityHeaders` -> `allowCIDRs`（按直连 `RemoteAddr` 校验 `SBPANEL_ALLOWED_CIDRS`，忽略转发头，非法配置拒绝访问，放行本机回环 `GET`/`HEAD /api/health`）-> `checkHost` -> `protectRequest` -> handler。`/api/config` 输出经 `redactConfigJSON` 打码；`sing-box` stdout/stderr 日志经 `lineBuffer` 内容级打码；`Core.clashRequest` 全部错误路径经 `sanitizeError` 遮罩 `secret`。
3. **下载回退链路（`App.fetchWithFallback`）**：若代理运行中先经本地混合代理尝试（最多 3 次瞬态重试），失败后再直连尝试（最多 3 次瞬态重试）；所有重定向经过 `checkRedirect` 阻断非 HTTP/HTTPS、HTTPS 降级与元数据/内网/跨源回环目标；订阅更新额外支持 `auto` / `proxy` / `direct` 三种策略。
4. **Web 自升级链路**：Worker 下载并验证 `sha256sums.txt` -> 解压验证 `sbpanel version` -> 写 `<data>/panel/sbpanel` 与 `pending` 标记 -> 退出码 `75` -> Supervisor 启动新版本并等待 90s 内 fd 3 收到 `"ready\n"` -> 成功则删除 `pending`，失败/超时则恢复 `sbpanel.previous` 并写 `last-error`。
5. **配置备份迁移链路**：`GET /api/backup` 导出不含宿主机运行态字段的 `BackupPayload`；`POST /api/backup/import` 经大小/版本/结构/安全性校验并在 `applyMu` 下预检应用，递增 `importGen` 与 `nodeGen` 使在飞订阅更新和测速结果失效，失败时完整回滚状态、配置、内存缓存与核心进程。

## 5. 当前结构权衡与剩余关注点
1. **扁平单包规模**：根目录 `package main` 包含全部生产与测试源码（总计约 32,000 行），虽然便于单二进制零依赖构建，但跨文件职责需持续依赖目录表约束，避免无关逻辑堆积进 `app.go`、`clash_yaml.go` 或 `service.go`。
2. **`sing-box` 内核升级仍查询 GitHub API**：`kernel.go` 查 `SagerNet/sing-box` 版本仍请求 `api.github.com`；目前已通过 `If-None-Match` ETag 缓存、资产元数据缓存以及可选 `GITHUB_TOKEN`/`GH_TOKEN` 降低限流风险，但在共享出口 IP 无 Token 时仍可能触发匿名 403（`sbpanel` 自身升级已完全绕开 API）。
3. **免密可信网络模型**：面板按设计不设登录密码；`/api/config`、日志与报错已脱敏，但管理功能所需的 `/api/state` 与 `/api/backup` 仍返回订阅地址与节点备份数据，必须依赖监听地址、`SBPANEL_ALLOWED_CIDRS`、`Host` 校验、SSH 隧道或前置认证反向代理控制访问面。
