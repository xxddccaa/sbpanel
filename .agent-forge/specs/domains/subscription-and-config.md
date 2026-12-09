# Domain: Subscription, Routing Rules & Config Generation

覆盖文件：`subscription.go`、`sharelink.go`、`manual_nodes.go`、`config.go`、`rules.go`、`transfer.go`

## 1. 订阅拉取与解析
- **默认 User-Agent**：`sbpanel (sing-box; SFA compatible)`，使机场面板及 `fscarmen/sing-box` 按 UA 返回 sing-box JSON。
- **格式支持**：sing-box JSON（支持 UTF-8 BOM）以及宽松 Base64（Std/URL/Raw 编码、忽略空白字符）包装的 sing-box JSON；遇到 HTML、Clash YAML（含 `proxies:`）、分享链接订阅（含 `://`）返回明确中文提示（分享链接提示里会指向“添加节点链接”）。
- **节点提取**：
  - 过滤 `direct`、`block`、`dns`、`selector`、`urltest` 非代理 outbound 及同订阅重复 tag。
  - 原样压缩保留 `Raw`（使用 `json.Decoder.UseNumber()` 防止重编码改变大整数/精度）。
  - 标记被同订阅其他节点的 `detour` 引用的节点为 `Helper: true`（前置节点不暴露到可选节点列表）。
- **传输策略与安全**：
  - 响应体上限 `16 MiB`，超时 `30s`，支持 `auto`（先代理后直连）、`proxy`（仅代理，未运行直接报错）、`direct`（仅直连）。
  - 传输错误统一 `stripURL` 剥离 URL，避免订阅密钥进入日志、前端和 `state.json`。
  - 失败时保留旧节点，仅更新 `AttemptedAt` 与 `LastError`。

## 1.1 手动添加的分享链接节点
- **入口**：网页“订阅 → 添加节点链接”，`POST /api/nodes/import`，每行一条链接，单次最多 200 条；一整份订阅（Base64 链接列表）不在此入口范围。
- **支持协议**：`vless://`（TLS / REALITY；ws / grpc / http / httpupgrade 传输）、`vmess://`（v2rayN Base64 JSON）、`trojan://`、`ss://`（SIP002 与旧版，仅 `obfs-local` 插件，选项白名单 `obfs=http|tls`、`obfs-host=域名`，仅在其后跟着合法选项时容忍末尾一个 `;`，落盘的是校验后的值）、`hy2://` / `hysteria2://`（salamander 混淆；`mport` 或地址里的端口范围映射为 `server_ports`）、`tuic://`。
- **拒绝而不降级**：sing-box 无法等价表达的参数直接报错，避免悄悄丢掉校验或走错传输：证书指纹/验证名（hy2 `pinSHA256`、VLESS/Trojan/VMess 的 `pcs` / `vcn`、REALITY `pqv`）、各协议的 `ech`、VLESS `xhttp` / 非 `none` 的 `encryption`、TCP HTTP 伪装、gRPC 自定义路径（`serviceName` 以 `/` 开头）、与 sing-box 实际发送值不同的 gRPC `authority`（启用 TLS 且有 SNI 时为 `SNI:端口`，否则为 `服务器:端口`；只有写成同值，或省略端口且端口为 443（https 默认端口）才放行）、VMess `tls` 取值不是 `tls`/`none`、`obfs-local` 以外的 ss 插件及其白名单以外的选项（`v2ray-plugin` 的 `cert` 等选项是文件路径，会让 sing-box 读面板主机上的文件；sing-box 的选项解析器还会在报错里引用整串选项）。REALITY `spx` 与 gRPC `mode` 忽略（sing-box 客户端没有 spiderX；Xray 服务端同时提供 Tun 与 TunMulti）。
- **存储**：落入 `Kind == "manual"` 的全局唯一“手动添加”组（名称与已有订阅冲突时加数字后缀），节点以 sing-box outbound JSON 存入 `Node.Raw`；之后的 tag 分配、`sing-box check` 预检、选择、测速与普通订阅完全一致。
- **去重**：同组内忽略 tag、其余 outbound 字段完全相同视为重复并跳过；tag 被不同节点占用时加 ` 2`、` 3` 后缀。
- **选择与测速**：`Select` 写盘前除了查 tag 表，还要确认节点仍在已存储状态里；测速任务在 `applyMu` 下取 tag、排除表与节点内容（等待进行中的配置应用结束，保证核心运行的就是所存状态），写回时再在 `applyMu` 下一次性建索引并按 outbound 原文比对（O(n)，5 万节点约 13 ms），测速期间被删除或被同名不同配置节点替换的结果丢弃；`App.nodeGen` 在已生效的节点 outbound 集合（tag 与设置，不含 selector/urltest）的指纹变化时加一（切换选中节点、内核重启不算；服务器 A→B→A 这种变了又变回的情形每一步都会递增），测速写回发现它变了就整批丢弃，并返回“节点列表在测速期间变了…请重新测速”而不是静默成功；两次重叠测速只保留测量时间较新的结果。
- **生命周期**：manual 组跳过单个更新、全部更新、定时更新与编辑（返回 `errManualGroup`）；逐个删除节点，最后一个节点删除后组一并移除；删除当前选中节点回到自动选择。
- **输入切分**：按行切分；空格只在 `#` 之后的节点名里续接上一条链接，其他位置的游离文字自成一条并报错，不会改写链接参数；切分线性并流式扫描，读到第 201 条立即停止。
- **隐私**：解析与导入错误只含“第 N 条”和固定原因，不回显链接任何内容（含协议名、传输名等关键字位置）。手动节点被 `sing-box check` 拒绝时不展示内核原文：内核会引用出错的值（method、flow、指纹等），可能被截在换行处或只有一个字符，用户也可能把密码或私有域名贴错位置，任何过滤都无法证明完整。提示固定为 `manualRejection`，唯一保留的是由节点自身 `type` 生成的“当前 sing-box 版本不支持 X 协议”；内核报错没指明具体 outbound 时，只要配置里有手动节点，导入错误与 `configError` 都改为固定的“配置检查失败”句子（缺少内核的提示是我们自己的，保持原样）；纯订阅配置保持内核原文。订阅来源节点的提示保持内核原文。

## 2. 配置生成与逐节点兼容校验
- **稳定 Tag 分配（`assignTags`）**：仅依赖全部订阅节点（不依赖排除列表），重名或撞保留字（`auto`/`proxy`/`direct`）时自动加 `<订阅名> · <tag>` 及 `#N` 后缀；同步重写同订阅节点内的 `detour` 引用，并移除节点原带的 `domain_resolver`（统一走 `route.default_domain_resolver`）。
- **依赖级联排除（`excludeDependents`）**：被排除节点若作为其他节点的 `detour`，依赖者自动级联标记不可用。
- **逐节点预检（`buildChecked`）**：调用 `sing-box check -c <temp>`；若报错指向 `outbounds[N]`，将其加入 `excluded` 并转换为友好提示，循环重试直到通过或无可用节点，避免单个新协议/旧协议节点拖垮整份订阅。
- **生成的 sing-box 结构**：
  - `inbounds`：单一 `mixed` 入站（默认 `127.0.0.1:10826`，可选用户名/密码）。
  - `outbounds`：全部可用节点 + `urltest`（`auto`，10m 间隔）+ `selector`（`proxy`，默认 `selectedTag`）+ `direct`。
  - `dns`：按 sing-box 1.12+ 格式生成 `dns-direct`；当服务器填写域名时自动补充 `local` 类型的 `dns-bootstrap` 解析器。
  - `experimental.clash_api`：监听 `127.0.0.1:<ClashPort>` + Bearer `ClashSecret`。

## 3. 绕过大陆规则集
- 规则文件固定来自官方 `sing-geosite`（`geosite-cn.srs`）与 `sing-geoip`（`geoip-cn.srs`），落盘于 `<data>/rules/`。
- 开启 `BypassChina` 时路由规则顺序：`sniff` -> `ip_is_private` 直连 -> `geosite-cn` 直连 -> `geoip-cn` 直连 -> `final: proxy`；绝不为匹配 `geoip-cn` 而在本地提前解析域名，防止境外域名 DNS 泄露。
- 更新流程：通过 `fetchWithFallback`（含最多 3 次瞬态重试）下载 -> 校验 `SRS` 魔数 -> 写入 `.new` 暂存 -> 构造最小配置经 `sing-box check` 校验 -> 加 `applyMu` 原子替换 -> 若启用绕过大陆且代理运行中则重启 `Core`。
