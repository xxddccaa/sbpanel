package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The UA contains "sing-box" and "SFA" so that subscription servers which pick the
// format by User-Agent (fscarmen's nginx map, most airport panels) return sing-box JSON.
const defaultUserAgent = "sbpanel (sing-box; SFA compatible)"

const (
	maxSubscriptionBytes = 16 << 20
	fetchTimeout         = 30 * time.Second
)

// Outbound types that are plumbing rather than proxy servers.
var nonProxyOutboundTypes = map[string]bool{
	"direct":   true,
	"block":    true,
	"dns":      true,
	"selector": true,
	"urltest":  true,
}

// Outbound types that spawn local executables or read host files even without
// explicit *_path fields (e.g. ssh falls back to ~/.ssh keys, tor launches a local process).
var unsafeOutboundTypes = map[string]bool{
	"ssh": true,
	"tor": true,
}

// Explicit host-filesystem fields that do not rely solely on the *_path suffix.
var forbiddenOutboundKeys = map[string]bool{
	"certificate_path": true,
	"key_path":         true,
	"private_key_path": true,
	"config_path":      true,
	"ca_path":          true,
	"data_directory":   true,
	"netns":            true,
	"unix_socket":      true,
}

type subscriptionMeta struct {
	UserInfo *SubscriptionUserInfo
}

type subscriptionParseResult struct {
	Nodes    []Node
	Skipped  int
	Warnings []string
}

func fetchSubscription(ctx context.Context, sub *Subscription, proxy *url.URL) ([]byte, error) {
	body, meta, err := fetchSubscriptionWithMeta(ctx, sub, proxy)
	if err != nil {
		return nil, err
	}
	sub.UserInfo = meta.UserInfo
	return body, nil
}

func fetchSubscriptionWithMeta(ctx context.Context, sub *Subscription, proxy *url.URL) ([]byte, subscriptionMeta, error) {
	userAgent := sub.UserAgent
	if userAgent == "" {
		userAgent = defaultUserAgent
	}
	client := newHTTPClient(proxy, fetchTimeout)
	defer client.CloseIdleConnections()
	var body []byte
	var meta subscriptionMeta
	err := fetchRetry(ctx, client, sub.URL, http.Header{"User-Agent": {userAgent}},
		func(response *http.Response) error {
			data, err := readLimited(response.Body, maxSubscriptionBytes)
			if err != nil {
				return err
			}
			body = data
			meta.UserInfo = parseSubscriptionUserInfo(strings.Join(response.Header.Values("Subscription-Userinfo"), "; "))
			return nil
		})
	if err != nil {
		return nil, subscriptionMeta{}, fmt.Errorf("下载失败: %w", err)
	}
	return body, meta, nil
}

// parseSubscriptionUserInfo parses the Subscription-Userinfo header
// ("upload=...; download=...; total=...; expire=..."). Invalid or negative values
// are ignored; returns nil when no recognized field has a valid non-negative integer.
func parseSubscriptionUserInfo(raw string) *SubscriptionUserInfo {
	var info SubscriptionUserInfo
	matched := false
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		// ParseUint with 63 bits rejects signs, decimals and int64 overflow in one check.
		number, err := strconv.ParseUint(val, 10, 63)
		if err != nil {
			continue
		}
		switch key {
		case "upload":
			info.Upload = int64(number)
			matched = true
		case "download":
			info.Download = int64(number)
			matched = true
		case "total":
			info.Total = int64(number)
			matched = true
		case "expire":
			info.Expire = int64(number)
			matched = true
		}
	}
	if !matched {
		return nil
	}
	return &info
}

// parseSubscription accepts a sing-box JSON config, a Clash/Mihomo YAML config,
// or a share-link list, optionally base64 encoded.
func parseSubscription(body []byte) ([]Node, error) {
	result, err := parseSubscriptionDetailed(body)
	if err != nil {
		return nil, err
	}
	return result.Nodes, nil
}

func parseSubscriptionDetailed(body []byte) (subscriptionParseResult, error) {
	text := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(text) == 0 {
		return subscriptionParseResult{}, errors.New("订阅内容为空")
	}
	if text[0] == '{' {
		nodes, err := parseSingBoxJSON(text)
		return subscriptionParseResult{Nodes: nodes}, err
	}
	if decoded, ok := decodeBase64Loose(text); ok {
		decoded = bytes.TrimSpace(bytes.TrimPrefix(decoded, []byte("\xef\xbb\xbf")))
		if len(decoded) == 0 {
			return subscriptionParseResult{}, errors.New("订阅内容为空")
		}
		if decoded[0] == '{' {
			nodes, err := parseSingBoxJSON(decoded)
			return subscriptionParseResult{Nodes: nodes}, err
		}
		text = decoded
	}
	if looksLikeClashYAML(text) {
		return parseClashYAMLSubscription(text)
	}
	if looksLikeShareLinkList(text) {
		return parseShareLinkSubscription(string(text))
	}
	return subscriptionParseResult{}, describeUnsupportedFormat(text)
}

func looksLikeShareLinkList(text []byte) bool {
	prefix := strings.ToLower(string(text[:min(len(text), 4096)]))
	if strings.Contains(prefix, "<html") || strings.Contains(prefix, "<!doctype") {
		return false
	}
	for _, line := range strings.Split(prefix, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "proxies:") {
			return false
		}
	}
	rest := string(text)
	for len(rest) > 0 {
		line := rest
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			line, rest = rest[:end], rest[end+1:]
		} else {
			rest = ""
		}
		token, _ := nextField(line)
		if token == "" || !linkStart.MatchString(token) {
			continue
		}
		scheme, _, _ := strings.Cut(token, "://")
		switch strings.ToLower(scheme) {
		case "http", "https", "ftp", "mailto", "file", "data", "javascript":
			continue
		default:
			return true
		}
	}
	return false
}

func parseShareLinkSubscription(text string) (subscriptionParseResult, error) {
	rawNodes, failures := parseShareLinksWithLimit(text, maxSubscriptionShareLinks)
	if len(rawNodes) == 0 && len(failures) == 1 && !strings.HasPrefix(failures[0], "第 ") {
		msg := fmt.Sprintf("订阅里的分享链接数量超过上限（最多 %d 条）", maxSubscriptionShareLinks)
		return subscriptionParseResult{Warnings: []string{msg}}, errors.New(msg)
	}

	type tagIdentity struct {
		tag      string
		identity string
	}
	warnings := append([]string(nil), failures...)
	skipped := len(failures)
	nodes := make([]Node, 0, len(rawNodes))
	seenExact := map[tagIdentity]bool{}
	usedTags := map[string]bool{}
	for _, node := range rawNodes {
		outbound, err := decodeObject(node.Raw)
		if err != nil || nonProxyOutboundTypes[node.Type] || validateOutboundSafety(node.Type, outbound) != nil {
			skipped++
			warnings = append(warnings, "已拦截不安全的节点配置")
			continue
		}
		// Only drop literal duplicates (same tag and identical outbound) so airport
		// info pseudo-nodes sharing a placeholder server never hide real nodes.
		key := tagIdentity{tag: node.Tag, identity: string(outboundIdentity(node.Raw))}
		if seenExact[key] {
			continue
		}
		seenExact[key] = true
		base := node.Tag
		for n := 2; usedTags[node.Tag]; n++ {
			node.Tag = fmt.Sprintf("%s %d", base, n)
		}
		usedTags[node.Tag] = true
		if node.Tag != base {
			outbound["tag"] = node.Tag
			if updated, err := json.Marshal(outbound); err == nil {
				node.Raw = updated
			}
		}
		nodes = append(nodes, node)
	}

	result := subscriptionParseResult{
		Nodes:    nodes,
		Skipped:  skipped,
		Warnings: warnings,
	}
	if len(nodes) == 0 {
		if skipped > 0 {
			return result, errors.New(summarizeShareLinkFailures(skipped, warnings))
		}
		return result, errors.New("订阅里没有找到可用的节点")
	}
	return result, nil
}

func summarizeShareLinkFailures(skipped int, warnings []string) string {
	const maxShown = 3
	shown := warnings
	extra := 0
	if len(shown) > maxShown {
		extra = len(shown) - maxShown
		shown = shown[:maxShown]
	}
	summary := strings.Join(shown, "；")
	if extra > 0 {
		summary += fmt.Sprintf("；其余 %d 条省略", extra)
	}
	return fmt.Sprintf("分享链接订阅里没有找到可用的节点（共跳过 %d 条：%s）", skipped, summary)
}

func describeUnsupportedFormat(text []byte) error {
	lower := strings.ToLower(string(text[:min(len(text), 4096)]))
	if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") {
		return errors.New("服务器返回的是网页而不是订阅，请检查订阅地址")
	}
	return errors.New("无法识别的订阅格式，目前支持 sing-box JSON、分享链接列表和 Clash YAML")
}

func normalizeKeywords(keywords []string) []string {
	var cleaned []string
	seen := map[string]bool{}
	for _, keyword := range keywords {
		keyword = strings.TrimSpace(keyword)
		if keyword == "" {
			continue
		}
		lower := strings.ToLower(keyword)
		if seen[lower] {
			continue
		}
		seen[lower] = true
		cleaned = append(cleaned, keyword)
	}
	return cleaned
}

// filterNodesByKeywords drops selectable nodes whose tag contains any keyword
// (case-insensitive) while retaining detour helper chains needed by surviving nodes.
func filterNodesByKeywords(nodes []Node, keywords []string) ([]Node, error) {
	cleaned := normalizeKeywords(keywords)
	if len(cleaned) == 0 {
		return nodes, nil
	}
	lowerKeywords := make([]string, len(cleaned))
	for i, keyword := range cleaned {
		lowerKeywords[i] = strings.ToLower(keyword)
	}
	matches := func(tag string) bool {
		lowerTag := strings.ToLower(tag)
		for _, keyword := range lowerKeywords {
			if strings.Contains(lowerTag, keyword) {
				return true
			}
		}
		return false
	}

	byTag := make(map[string]struct{}, len(nodes))
	detourOf := make(map[string]string, len(nodes))
	for _, node := range nodes {
		byTag[node.Tag] = struct{}{}
		if outbound, err := decodeObject(node.Raw); err == nil {
			if detour, ok := outbound["detour"].(string); ok && detour != "" {
				detourOf[node.Tag] = detour
			}
		}
	}

	keep := make(map[string]bool, len(nodes))
	var queue []string
	selectableKept := 0
	for _, node := range nodes {
		if node.Helper || matches(node.Tag) {
			continue
		}
		keep[node.Tag] = true
		selectableKept++
		queue = append(queue, node.Tag)
	}
	if selectableKept == 0 {
		return nil, errors.New("关键词过滤后没有可用的节点")
	}
	for len(queue) > 0 {
		tag := queue[0]
		queue = queue[1:]
		detour := detourOf[tag]
		if detour == "" || keep[detour] {
			continue
		}
		if _, exists := byTag[detour]; exists {
			keep[detour] = true
			queue = append(queue, detour)
		}
	}

	filtered := make([]Node, 0, len(keep))
	for _, node := range nodes {
		if !keep[node.Tag] {
			continue
		}
		if !node.Helper && matches(node.Tag) {
			node.Helper = true
		}
		filtered = append(filtered, node)
	}
	return filtered, nil
}

func decodeBase64Loose(text []byte) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(text))
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		if decoded, err := encoding.DecodeString(compact); err == nil {
			return decoded, true
		}
	}
	return nil, false
}

func parseSingBoxJSON(data []byte) ([]Node, error) {
	var document struct {
		Outbounds []json.RawMessage `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("订阅不是合法的 JSON: %w", err)
	}

	var nodes []Node
	seenTags := map[string]bool{}
	detourTargets := map[string]bool{}
	var firstSecurityErr error
	for _, raw := range document.Outbounds {
		outbound, err := decodeObject(raw)
		if err != nil {
			continue
		}
		outboundType, _ := outbound["type"].(string)
		tag, _ := outbound["tag"].(string)
		if outboundType == "" || tag == "" || nonProxyOutboundTypes[outboundType] || seenTags[tag] {
			continue
		}
		if err := validateOutboundSafety(outboundType, outbound); err != nil {
			if firstSecurityErr == nil {
				firstSecurityErr = err
			}
			continue
		}
		seenTags[tag] = true
		if detour, ok := outbound["detour"].(string); ok && detour != "" {
			detourTargets[detour] = true
		}
		compact := &bytes.Buffer{}
		if err := json.Compact(compact, raw); err != nil {
			continue
		}
		server, _ := outbound["server"].(string)
		nodes = append(nodes, Node{
			Tag:    tag,
			Type:   outboundType,
			Server: server,
			Port:   jsonInt(outbound["server_port"]),
			Raw:    compact.Bytes(),
		})
	}

	selectable := 0
	for i := range nodes {
		nodes[i].Helper = detourTargets[nodes[i].Tag]
		if !nodes[i].Helper {
			selectable++
		}
	}
	if selectable == 0 {
		if firstSecurityErr != nil {
			return nil, fmt.Errorf("订阅里没有找到可用的节点（已拦截不安全配置: %w）", firstSecurityErr)
		}
		return nil, errors.New("订阅里没有找到可用的节点")
	}
	return nodes, nil
}

// validateOutboundSafety blocks outbound fields and plugins that would cause sing-box
// to read arbitrary files or execute local binaries on the panel host.
func validateOutboundSafety(outboundType string, outbound map[string]any) error {
	if unsafeOutboundTypes[strings.ToLower(strings.TrimSpace(outboundType))] {
		return fmt.Errorf("不允许 %q 类型的出站", outboundType)
	}
	return checkOutboundValue(outbound)
}

func checkOutboundValue(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			lower := strings.ToLower(strings.TrimSpace(key))
			if isForbiddenOutboundKey(lower, nested) {
				return fmt.Errorf("包含不允许的宿主机路径字段 %q", key)
			}
			if lower == "plugin" {
				if err := checkOutboundPlugin(nested); err != nil {
					return err
				}
			}
			if err := checkOutboundValue(nested); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := checkOutboundValue(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func isForbiddenOutboundKey(lower string, value any) bool {
	if lower == "tcp_multi_path" {
		// sing-box's MPTCP dial option is a boolean, not a filesystem path.
		_, isBool := value.(bool)
		return !isBool
	}
	if forbiddenOutboundKeys[lower] {
		return true
	}
	return strings.HasSuffix(lower, "_path") ||
		strings.HasSuffix(lower, "_file") ||
		strings.HasSuffix(lower, "_dir") ||
		strings.HasSuffix(lower, "_directory")
}

func checkOutboundPlugin(value any) error {
	if value == nil {
		return nil
	}
	plugin, ok := value.(string)
	if !ok {
		return errors.New("包含不允许的插件配置")
	}
	trimmed := strings.TrimSpace(plugin)
	// v2ray-plugin and other external plugins can read host files via cert/key options;
	// only obfs-local is safe as a pure in-process HTTP/TLS obfuscator.
	if trimmed != "" && trimmed != "obfs-local" {
		return fmt.Errorf("包含不允许的本地插件 %q", trimmed)
	}
	return nil
}

// decodeObject keeps numbers as json.Number so re-encoding never changes them.
func decodeObject(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("not an object")
	}
	return object, nil
}

func jsonInt(value any) int {
	number, ok := value.(json.Number)
	if !ok {
		return 0
	}
	parsed, err := number.Int64()
	if err != nil {
		return 0
	}
	return int(parsed)
}
