# Change: 粘贴单个分享链接添加节点

- **级别**：L1（新 API、新数据字段、跨文件协作）
- **日期**：2026-12-09

## 1. 目标与不做范围
### 目标
收到别人从 v2rayN 复制的单条节点链接（如 `hy2://…`、`vless://…`）时，在网页“订阅”页粘贴即可加入，无需订阅地址。

### 不做范围
- 不解析整份订阅（Base64 的链接列表、Clash YAML），仍按原提示报“不支持”。
- 不新增 CLI 子命令（`sbpanel` CLI 无法与运行中的面板进程共享 `state.json`）。
- 不改 `config.go` 的配置生成与选择逻辑。

## 2. 方案
- **存储**：`Subscription` 新增 `kind` 字段（空 = 订阅地址，`"manual"` = 手动添加）。全局至多一个 manual 组，名称“手动添加”，`url` 为空，节点以 sing-box outbound JSON 存入 `Node.Raw`。复用 `Subscription` 后，`assignTags`、逐节点 `sing-box check`、选择、测速、`NodeRef` 全部原样可用。
- **解析**：新文件 `sharelink.go`，`parseShareLinks(text)` 支持 `hysteria2://`/`hy2://`、`vless://`、`vmess://`、`trojan://`、`ss://`、`tuic://`，输出 sing-box outbound。错误信息只含“第 N 条”与原因，绝不回显链接原文（含密钥）。
- **安全拒绝而非静默降级**：遇到会削弱校验的无法映射参数（如 hy2 `pinSHA256`）直接报错。
- **API**：`POST /api/nodes/import`（`{links}`，一次可多行）、`POST /api/nodes/delete`（`{subId, tag}`，仅 manual 组）。
- **行为**：manual 组跳过“更新 / 全部更新 / 定时更新 / 编辑”；同组重复（同 tag 且 outbound 完全相同）跳过，同 tag 不同内容自动加数字后缀；删除当前选中节点时回到自动选择。
- **前端**：“订阅”页增加“添加节点链接”表单；manual 组按节点列出并带单个删除，不显示更新/编辑。

## 3. 验证清单
- [x] `sharelink_test.go`：每种协议的字段映射、编码边界（`%3D`、Base64 变体、IPv6、无 fragment）、错误不泄露密钥。
- [x] `app` 层测试：导入、去重、重名后缀、删除、选中节点被删、更新/调度跳过 manual 组。
- [x] 真实 `sing-box check`（1.14.8）通过 hy2 / VLESS REALITY / VLESS ws / trojan grpc / ss obfs-local / tuic / vmess ws 样例生成的配置；另覆盖 hy2 跳端口、httpupgrade、h2、grpc、vmess grpc / 无 TLS。ss `v2ray-plugin` 评审后改为拒绝。
- [x] `make lint`、`make test` 全绿；同步 `specs/` 并归档本文档。
