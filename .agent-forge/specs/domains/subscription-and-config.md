# Domain: Subscription, Routing Rules, Config Generation & Redaction

覆盖文件：`subscription.go`、`clash_yaml.go`、`sharelink.go`、`manual_nodes.go`、`config.go`、`rules.go`、`redact.go`、`backup.go`、`transfer.go`

## 1. 订阅拉取与解析
- **默认 User-Agent**：`sbpanel (sing-box; SFA compatible)`，使机场面板及 `fscarmen/sing-box` 按 UA 返回 sing-box JSON。
- **格式支持**：支持直接文本或宽松 Base64（Std/URL/Raw 编码、忽略空白字符与 UTF-8 BOM）包装的三种订阅格式：
  1. **sing-box JSON**：提取代理 outbound，过滤 `direct`、`block`、`dns`、`selector`、`urltest` 非代理类型与同订阅重复 tag；使用 `json.Decoder.UseNumber()` 保留数值精度并原样压缩存入 `Node.Raw`；将同订阅其他节点 `detour` 引用的目标标记为 `Helper: true`。
  2. **分享链接列表**：明文或 Base64 编码的多行分享链接订阅，单次上限 `2000` 条；逐条解析、执行 `validateOutboundSafety`，仅对字面完全重复的节点去重，失败条目跳过并给出警告。
  3. **Clash / Mihomo YAML（`clash_yaml.go`）**：零依赖轻量 YAML 解析器提取顶层 `proxies:` 段落（单次上限 `2000` 条，支持块/流式集合、锚点 `&`、别名 `*`、合并键 `<<` 与折叠标量）；支持 `ss`、`vmess`、`vless`、`trojan`、`anytls`、`hysteria2`/`hy2`、`tuic`、`socks5`、`http`；规范化 `client-fingerprint: none`；迭代解析 `dialer-proxy` -> `detour`（处理前向引用、循环依赖、缺失/歧义目标及级联失败）。
- **出站安全与资源预算**：
  - `validateOutboundSafety` 禁止 `ssh`/`tor` 类型、宿主机路径字段（`*_path`/`*_file`/`*_dir`/`*_directory`、`certificate_path` 等；`tcp_multi_path` 仅放行布尔值）及 `obfs-local` 以外的插件；Clash 解析额外递归执行 `checkRawClashSafety` 拦截原始节点中的宿主机路径字段。
  - Clash YAML 解析强制限制 `maxClashProxies`（2000）、`maxClashYAMLDepth`（16）、`maxClashYAMLNodes`（200000）与 `maxClashYAMLExpandedBytes`（`maxSubscriptionBytes * 2` = `32 MiB`）：`clashYAMLParser.cloneYAMLValue` 在递归展开标量、字符串、map key 与合并键时累计字节数；`parseClashYAMLSubscription` 在 `convertClashProxy` 生成 `node.Raw` 及阶段二 `json.Marshal` 扩容（重命名 tag / 注入 `detour`）时累计序列化字节数；任一超限立即返回 `errClashNodesExceeded` 拒绝解析。
- **元数据与关键词过滤**：
  - `parseSubscriptionUserInfo` 解析 HTTP 响应头 `Subscription-Userinfo`（`upload`、`download`、`total`、`expire` 非负整数），忽略非法或负值。
  - `filterNodesByKeywords` 按订阅 `excludeKeywords`（大小写不敏感子串）过滤可选节点，同时保留被存活节点 `detour` 引用的前置节点（必要时将其标为 `Helper: true`）。
- **传输策略与安全**：
  - 响应体上限 `16 MiB`，超时 `30s`，支持 `auto`（先代理后直连）、`proxy`（仅代理，未运行直接报错）、`direct`（仅直连）。
  - `transfer.go` `checkRedirect` 阻断重定向环（上限 10）、非 HTTP/HTTPS 协议、HTTPS -> HTTP 降级以及元数据/链路本地/未指定/非规范数字 IPv4 与跨源回环地址。
  - 传输错误统一 `stripURL` 剥离 URL，避免订阅密钥进入日志、前端和 `state.json`。
  - 失败时保留旧节点，仅更新 `AttemptedAt` 与 `LastError`。

## 1.1 手动添加的分享链接节点
- **入口**：网页“订阅 → 添加节点链接”，`POST /api/nodes/import`，每行一条链接，单次最多 200 条。
- **支持协议**：`vless://`（TLS / REALITY；ws / grpc / http / httpupgrade 传输）、`vmess://`（v2rayN Base64 JSON）、`trojan://`、`ss://`（SIP002 与旧版，仅 `obfs-local` 插件，选项白名单 `obfs=http|tls`、`obfs-host=域名`）、`hy2://` / `hysteria2://`（salamander 混淆；`mport` 或地址里的端口范围映射为 `server_ports`）、`tuic://`。
- **拒绝而不降级**：sing-box 无法等价表达的参数直接报错（hy2 `pinSHA256`、VLESS/Trojan/VMess 的 `pcs` / `vcn`、REALITY `pqv`、各协议 `ech`、VLESS `xhttp` / 非 `none` 的 `encryption`、TCP HTTP 伪装、gRPC 自定义路径与不一致 `authority`、VMess 非 `tls`/`none` 的 `tls`、`obfs-local` 以外的 ss 插件及白名单以外选项）。REALITY `spx` 与 gRPC `mode` 忽略。
- **存储与生命周期**：落入全局唯一 `Kind == "manual"` 的“手动添加”组，忽略 tag 后完全相同即去重；跳过单个更新、全部更新、定时更新与编辑（返回 `errManualGroup`）；逐个删除，最后一个节点删除后移除整组。
- **隐私**：解析与导入错误只含“第 N 条”和固定原因，不回显链接原文；手动节点被 `sing-box check` 拒绝时仅返回固定文案 `manualRejection`（或基于节点自身 `type` 的不支持协议提示）；配置含手动节点且报错未指明 outbound 时返回固定失败提示。

## 2. 配置生成、逐节点校验与脱敏
- **稳定 Tag 分配（`assignTags`）**：仅依赖全部订阅节点，重名或撞保留字（`auto`/`proxy`/`direct`）时自动加 `<订阅名> · <tag>` 及 `#N` 后缀；同步重写同订阅节点内的 `detour` 引用，并移除节点原带的 `domain_resolver`。
- **依赖级联排除（`excludeDependents`）**：被排除节点若作为其他节点的 `detour`，依赖者自动级联标记不可用。
- **校验指纹缓存（`checkFingerprint` / `buildFromExcluded`）**：哈希全部影响校验的输入（排除 `Selected` 与 `Excluded`），仅切换选中节点时跳过重复 `sing-box check`。
- **逐节点预检与报错脱敏（`buildChecked` / `singBoxChecker.Check`）**：调用 `sing-box check -c <temp>`；失败时先剥离 ANSI 码并将临时文件路径替换为文件名，再经 `redactLogLine(message, extractConfigSecrets(config))` 对配置凭据（`uuid`、`password`、`public_key`、`private_key`、`short_id`、`clash_api.secret` 等）与 `Authorization` / `Proxy-Authorization` / `Bearer` 头做内容级打码，同时完整保留 `outbounds[N]` 索引结构供逐节点剔除与友好错误生成。
- **生成的 sing-box 结构**：
  - `inbounds`：单一 `mixed` 入站（默认 `127.0.0.1:10826`，可选用户名/密码）。
  - `outbounds`：全部可用节点 + `urltest`（`auto`，10m 间隔）+ `selector`（`proxy`，默认 `selectedTag`）+ `direct`。
  - `dns`：按 sing-box 1.12+ 格式生成 `dns-direct`；当服务器填写域名时自动补充 `local` 类型的 `dns-bootstrap` 解析器。
  - `experimental.clash_api`：监听 `127.0.0.1:<ClashPort>` + Bearer `ClashSecret`。

## 3. 脱敏策略（`redact.go`）
- 敏感键名按去除下划线/连字符的小写形式匹配（含 `password`、`uuid`、`secret`、`privatekey`、`publickey`、`peerpublickey`、`presharedkey`、`psk`、`shortid`、`auth`、`authstr`、`authorization`、`proxyauthorization`、`cookie`、`privatekeypassphrase`、`obfspassword`、`key`、`token`、`apikey`、`accesstoken`、`clientsecret`）；Hysteria v1 字符串形式 `obfs` 视作密钥打码，Hysteria v2 对象形式保留 `obfs.type`（如 `salamander`）。
- `maskSecret`：长度 `> 16` 保留首尾各 4 位，`9..16` 保留首尾各 2 位，`<= 8` 全部隐为 `***`；日志追踪最小密钥长度为 4 字符，长密钥优先替换且标记已遮罩区间避免短密钥破坏掩码。

## 4. 绕过大陆规则集与备份校验
- **规则集（`rules.go`）**：固定来自官方 `sing-geosite`（`geosite-cn.srs`）与 `sing-geoip`（`geoip-cn.srs`），落盘于 `<data>/rules/`。开启 `BypassChina` 时路由顺序：`sniff` -> `ip_is_private` 直连 -> `geosite-cn` 直连 -> `geoip-cn` 直连 -> `final: proxy`（绝不在本地提前解析境外域名）。更新经 `fetchWithFallback` 下载 -> 校验 `SRS` 魔数 -> 最小配置 `sing-box check` 预检 -> 加 `applyMu` 原子替换并按需重启 `Core`。
- **备份导出/导入（`backup.go`）**：导入前严格校验大小（`<= 16 MiB`）、单一 JSON 对象、版本号（`1`）、设置合法性、订阅 ID/URL 唯一性、节点安全性与数量上限（`200` 订阅 / `20000` 节点），错误消息绝不回显订阅 URL；过期/重复/`Helper` 收藏引用自动剪枝。
