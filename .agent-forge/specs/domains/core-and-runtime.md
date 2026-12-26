# Domain: Core Runtime, Connections & App Orchestration

覆盖文件：`core.go`、`connections.go`、`app.go`

## 1. `sing-box` 子进程托管（`Core`）
- **动态解析二进制**：`Core.binary` 为函数回调（指向 `Kernel.Active`），每次重启自动拾取最新切换的内核路径。
- **进程组隔离**：启动时设置 `Setpgid: true`，终端 `Ctrl+C` 仅发给 `sbpanel`，由其统一优雅停止 `sing-box`（`SIGTERM` 等待 10s，超时 `SIGKILL`）；systemd 下由 cgroup 兜底回收。
- **启动就绪判定**：拉起后 15s 内每 200ms 轮询 Clash API `GET /version`，连通后仍需满足 `coreStayUpTime`（1s）存活窗口才判定成功；失败即调用 `Stop()` 取消自动重启标记，交由上层回滚。
- **可中断崩溃退避重启**：运行期间若非主动停止（`wanted == true` 且 `restartGen` 未递增），以 2s 起步、最大 60s 指数退避重启；持续稳定运行超过 30s 后重置退避；`Start` / `Stop` / `Restart` 均递增 `restartGen`、关闭 `stopCh` 并清零退避延迟，立即打断等待中的重启定时器。
- **脱敏增量日志缓冲**：`lineBuffer` 线程安全保存最近 500 行（单行残片超 64 KiB 丢弃），每行写入时去除 ANSI 颜色码并经 `redactLogLineNormalized` 对配置凭据、Clash API `secret` 与 `Authorization` / `Proxy-Authorization` / `Bearer` 头做内容级打码；`NewCore` 与每次 `spawnLocked` 启动前自动调用 `refreshLogSecrets`。内部维护单调递增行序号 `nextSeq`，通过 `LogsSince(since)` 支持增量拉取。
- **可复用 Clash HTTP 客户端与全路径脱敏**：`Core` 持有复用连接池的回环 `http.Client`（`Proxy: nil`、3s 拨号超时、30s 空闲超时、单主机最大 16 空闲连接），零值 `Core` 按需惰性初始化；`terminate()` 与进程退出时调用 `CloseIdleConnections()`。`clashRequest` 为全部 Clash API 调用统一出口，其全部错误返回路径（请求序列化、`http.NewRequestWithContext`、非 2xx `*clashError`、`json.Unmarshal`）均经 `c.sanitizeError` 将 `c.secret` 替换为 `[REDACTED]`，同时保留 `*clashError` 类型及 `status` 字段。
- **Clash API 封装**：`SelectNode`（`PUT /proxies/proxy`）、`Group`（`GET /proxies/{tag}`）、`Delay`（`GET /proxies/{tag}/delay`）；测速接口对非 401/404 的 `*clashError` 仍返回 `(-1, nil)`，401/404 错误返回 `(-1, err)` 且已脱敏。

## 2. 实时连接管理（`connections.go`）
- **查询与关闭接口**：`Core.Connections`（`GET /connections`，保证 `Connections` 与 `Chains` 为非空 JSON 数组）、`Core.CloseConnection`（`DELETE /connections/{id}`）与 `Core.CloseAllConnections`（`DELETE /connections`）。
- **超时与参数校验**：`App.Connections` 使用 `5s` 查询超时，未运行或 `errCoreNotRunning` 时返回 `running: false` 及空数组；关闭连接前经 `invalidConnectionID` 拒绝空白或含控制字符的 ID。

## 3. 业务编排与事务回滚（`App`）
- **锁分层**：
  - `applyMu`：串行化所有改写 `config.json`、维护收藏/备份或启停 `Core` 的操作（`Startup`、`mutate`、`Select`、`SetFavorite`、`StartCore`、`StopCore`、`RestartCore`、`ImportBackup`、`switchKernel`、规则集替换）。
  - `mu`：保护内存运行时缓存（`excluded`、`tags`、`delays`、`updating`、`lastApply`、`nodeGen`、`importGen`、`checkedPrint`、`checkedValid`）。
  - `ruleSetMu`：防止规则集并发下载覆盖。
- **事务式变更（`mutate`）**：快照旧 `State` 与旧 `config.json` -> 更新并原子落盘 `State` -> `apply`；若触发 `startFailure`，恢复旧 `State`、回写旧 `config.json` 并重启旧 `Core`，返回带恢复提示的错误。
- **节点热切换与预检复用（`Select`）**：运行中先经 Clash API 即时切换 `proxy` selector，再更新 `State.Selected` 并通过 `applyWithOptions(ctx, false, true)` 复用与 `checkFingerprint` 匹配的已校验排除表，仅重写 `config.json` 的 `default` 字段而不重启 `Core`。
- **收藏管理（`SetFavorite`）**：在 `applyMu` 下校验目标节点存在且非 `Helper`，仅持久化 `Favorites`，不重写配置也不重启 `Core`。
- **并发测速（`TestDelays`）**：8 个 worker 并发测速全部可用非 Helper 节点，单节点超时 5s，结果缓存在内存 `delays`（不持久化）。在 `applyMu` 下采集快照与 `nodeGen`；写回时核对 `nodeGen` 与节点 `Raw` 原文，防止并发变更将测速结果归属到错误节点，重叠测速只保留较新测量值。
- **无规则自举与备份导入（`ImportBackup` / `StartCore`）**：启用 `BypassChina` 但缺少规则文件时，可先关闭 `BypassChina` 启动代理，再在锁外通过代理下载并启用规则集（`bootstrapBypassChinaRules`）。备份导入通过 `importGen` 使在飞订阅更新与自举写回失效，并强制递增 `nodeGen` 使在飞测速失效；应用失败完整回滚状态、配置、内存缓存及核心进程。
- **视图聚合（`View`）**：加锁深拷贝 `excluded`、`tags`、`delays`、`updating` 后释放锁再查询 Clash API 当前节点，避免共享 map 引用竞态。
- **定时调度（`RunScheduler`）**：每分钟巡检订阅；仅对 `IntervalHours > 0` 的订阅生效，基于 `sha256(id|attemptedAt)` 生成稳定 0~25% 延迟抖动；若上次更新失败则退避间隔收敛至最多 1 小时。

## 4. 已知运行期注意点
- 面板收到 `SIGTERM`/`SIGINT` 退出时仅调用 `core.Stop()` 停止子进程并取消退避定时器，保持 `state.CoreEnabled` 不变，确保下次启动面板自动恢复代理。
- 启动阶段持有 `<data>/.lock` 后先执行 `killStaleCores`，清理上一次异常强杀残留的同配置 `sing-box` 进程。
