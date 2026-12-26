# STATE — sbpanel 当前状态快照

- **当前阶段**：已上线维护与演进期（最新正式发布标签 `v0.5.0`，主分支 `main` 已包含全量演进与审计优化）
- **架构状态**：已确认（`.agent-forge/` 随项目提交进 Git，不加入 `.gitignore`；保持 Go 纯标准库零依赖与原生前端零构建）
- **当前运行基线**：CI 已安装并校验 `sing-box 1.14.11`，流水线覆盖 `make lint`、`make test-race`、`shellcheck` 与 `make dist VERSION=ci`；单元测试语句覆盖率基线达 83%+

## 正在推进的任务
- （暂无进行中的开发任务）

## 最近完成
- `v0.5.0`（2026-12-26 正式发布）：
  - **安全加固与脱敏收口**：新增 `SBPANEL_ALLOWED_CIDRS` / `--allowed-cidrs` 来源 IP/网段白名单（直连地址校验、非法配置拒绝访问、放行本机回环 `/api/health` 探活）；`/api/config` 通过 `redact.go` 自动遮罩敏感字段；`sing-box` 原始输出日志（`stdout`/`stderr`）与 `sing-box check` 报错均完成内容级敏感凭据与认证头打码；`Core.clashRequest` 全路径统一经 `sanitizeError` 将内部 Clash API `secret` 脱敏为 `[REDACTED]`；加固订阅请求 SSRF/重定向降级与路径注入防护、`Host` 头校验。
  - **订阅格式与解析防护**：在 sing-box JSON 与单条分享链接粘贴基础上，新增明文/Base64 分享链接列表订阅以及零依赖 Clash / Mihomo YAML（`proxies:`）订阅解析（`clash_yaml.go`），并对锚点/别名/合并键展开及已序列化 `node.Raw` 实施总字节预算上限（`32 MiB`）防 OOM 放大。
  - **体验与观测增强**：新增节点收藏置顶（`POST /api/favorites`）、仅看可用节点与测速并选最快；新增 Clash API `/connections` 实时连接列表、网速计算与关闭连接（`connections.go`）；新增日志增量刷新（`GET /api/logs?since=<seq>`）；支持 `Subscription-Userinfo` 流量/到期展示与订阅排除关键词过滤。
  - **CLI 效率与备份迁移**：新增 `sbpanel env [--unset]`、`sbpanel switch [--list|--auto|--fastest|<关键词>]`、`sbpanel url` 与 `sbpanel open`（`cli_ops.go`、`manage.go`）；新增配置一键导出与校验回滚式导入备份（`backup.go`，`/api/backup` 与 `/api/backup/import`，保留收藏）。
  - **稳定性与覆盖率**：复用 Clash HTTP 客户端并持久化可中断退避重启、内核升级任务绑定退出上下文并通过 ETag 缓存 GitHub 资产元数据、修复 `App.View` 排除表深拷贝与 `listen` 切换/监督进程/日志轮转边界问题、将单元测试覆盖率提升至 83%+。
- `v0.4.0`：粘贴单条分享链接（vless/vmess/trojan/ss/hy2/tuic）加入“手动添加”节点组，见 `.agent-forge/changes/archive/2026-12-09-share-link-nodes/change.md`。

## 已知限制（已评审、已由用户确认本期不改）
- `App.mutate` 的回滚语义是既有行为：sing-box 启动失败时用旧快照整份回滚状态，会抹掉回滚窗口内并发新增的订阅；配置应用失败但不是启动失败（如“绕过大陆”规则文件缺失）时，状态已落盘不回滚。手动添加/删除节点沿用该语义。后续如要改，另开 L1/L2 变更统一处理 `mutate` 与 `AddSubscription` 的 `applyMu` 范围。

## 范围红线（来源：`ROADMAP.md`、`README.md`）
- **明确不做**：为保持轻量单文件定位，不引入复杂认证、规则引擎或特权网络栈——面板访问密码、自定义分流规则与广告屏蔽规则集、TUN 透明代理、局域网网关模式与按设备分流均归入 `ROADMAP.md`「暂不打算做」。

## 最近有效关键决策
- **ADR-004**（Active）：`sbpanel` 自身更新改用 GitHub `/releases/latest` 重定向 + `sha256sums.txt`，绕开匿名 API 60 次/小时限流（`v0.3.1`）。
- **ADR-003**（Active）：`sbpanel serve` 采用 Supervisor-Worker 双进程 + fd 3 就绪信号，支持只读系统目录下的网页自升级与试运行自动回退（`v0.3.0`）。
- **ADR-002**（Active）：移除面板密码，以 Host 白名单防 DNS 重绑定 + CSRF 校验作为免密可信网络防护边界（`v0.3.0`）；后续已在此基础上增量叠加可选 `SBPANEL_ALLOWED_CIDRS` 与 `/api/config`、日志及报错脱敏。
- **ADR-001**（Active）：保持 Go 纯标准库零第三方依赖与原生嵌入式前端零构建单二进制交付（`v0.1.0`）。
