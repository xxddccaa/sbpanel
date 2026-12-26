# 计划

按优先级排列。有想法或需求欢迎提 issue。

## 安全

- [x] 面板 IP/网段访问控制（`SBPANEL_ALLOWED_CIDRS` / `--allowed-cidrs`）
- [x] 查看生成的配置（`/api/config`）时，密码、UUID、公钥等敏感字段自动打码（长值仅保留少量前后缀，短值隐为 `***`）；连接接口报错脱敏内部 Clash API `secret`，订阅与分享链接报错剥离地址与原文
- [x] `sing-box` 原始输出日志（`stdout`/`stderr`）、Clash API 报错与 `sing-box check` 报错敏感字段内容级打码

## 好用

- [x] 连接列表和实时网速（通过 clash API 的 `/connections`），支持关闭单个或全部连接
- [x] 日志增量刷新（`?since=<seq>`）：只拉取新增的行
- [x] 订阅排除关键词：过滤掉“剩余流量”“到期时间”这类不是节点的条目
- [x] 显示订阅的已用流量和到期时间（读取 `subscription-userinfo` 响应头）
- [x] 节点收藏置顶、仅看可用节点与测速并选最快
- [x] 终端 CLI `sbpanel env` / `sbpanel switch`

## 扩展

- [x] Base64 分享链接列表订阅（支持明文或 Base64 编码，以及单条链接粘贴添加）
- [x] Clash / Mihomo YAML 订阅（`proxies:` 节点提取）
- [x] 配置一键导出与导入备份

## 暂不打算做

为保持轻量单文件定位，不引入复杂认证、规则引擎或特权网络栈：

- 面板访问密码（改由监听地址、`SBPANEL_ALLOWED_CIDRS`、SSH 隧道或带认证的 HTTPS 反向代理控制）
- 自定义分流规则与广告屏蔽规则集
- TUN 透明代理
- 局域网网关模式、按设备分流
