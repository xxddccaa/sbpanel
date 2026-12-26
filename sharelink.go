package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Share links are the one-node URIs that v2rayN and similar clients copy
// (vless://, hy2://, ...). They are converted to sing-box outbounds so a pasted
// link becomes a regular node.
//
// Link text carries the node's secrets, so no error below may echo it: url.Parse,
// strconv and json errors all quote their input and are replaced by fixed messages.

// maxShareLinks keeps one paste from creating an unbounded number of outbounds.
const (
	maxShareLinks             = 200
	maxSubscriptionShareLinks = 2000
)

var linkStart = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://`)

// splitShareLinks separates pasted text into links. Spaces only continue a link inside
// its #fragment, the one place a hand-copied node name may contain them; a stray word
// anywhere else becomes its own (invalid) entry instead of silently changing the
// link's parameters. Scanning stops as soon as the (maxShareLinks+1)th link is seen.
func splitShareLinks(text string) []string {
	return splitShareLinksWithLimit(text, maxShareLinks)
}

func splitShareLinksWithLimit(text string, limit int) []string {
	if limit <= 0 {
		limit = maxShareLinks
	}
	var links []string
	var current []string
	inFragment := false
	flush := func() {
		if len(current) > 0 {
			links = append(links, strings.Join(current, " "))
			current = current[:0]
		}
		inFragment = false
	}
	rest := strings.TrimPrefix(text, "\ufeff")
	for len(rest) > 0 {
		line := rest
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			line, rest = rest[:end], rest[end+1:]
		} else {
			rest = ""
		}
		for {
			token, remaining := nextField(line)
			if token == "" {
				break
			}
			line = remaining
			if !(inFragment && !linkStart.MatchString(token)) {
				flush()
				if len(links) > limit {
					return links
				}
			}
			current = append(current, token)
			inFragment = inFragment || strings.Contains(token, "#")
		}
		flush()
		if len(links) > limit {
			return links
		}
	}
	return links
}

// nextField returns the first whitespace-separated token and the text after it.
func nextField(text string) (string, string) {
	start := strings.IndexFunc(text, func(r rune) bool { return !unicode.IsSpace(r) })
	if start < 0 {
		return "", ""
	}
	text = text[start:]
	end := strings.IndexFunc(text, unicode.IsSpace)
	if end < 0 {
		return text, ""
	}
	return text[:end], text[end:]
}

// parseShareLinks converts every pasted link; failures are reported per link number.
func parseShareLinks(text string) ([]Node, []string) {
	return parseShareLinksWithLimit(text, maxShareLinks)
}

// parseShareLinksWithLimit converts up to limit share links; failures never echo link text.
func parseShareLinksWithLimit(text string, limit int) ([]Node, []string) {
	if limit <= 0 {
		limit = maxShareLinks
	}
	links := splitShareLinksWithLimit(text, limit)
	if len(links) > limit {
		return nil, []string{fmt.Sprintf("一次最多添加 %d 条链接", limit)}
	}
	var nodes []Node
	var failures []string
	for i, link := range links {
		node, err := parseShareLink(link)
		if err != nil {
			failures = append(failures, fmt.Sprintf("第 %d 条: %v", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, failures
}

func parseShareLink(link string) (Node, error) {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return Node{}, errors.New("不是分享链接，应该形如 vless://… 或 hy2://…")
	}
	var outbound map[string]any
	var name string
	var err error
	switch strings.ToLower(scheme) {
	case "hysteria2", "hy2":
		outbound, name, err = parseHysteria2Link(link)
	case "vless":
		outbound, name, err = parseVLESSLink(link)
	case "vmess":
		outbound, name, err = parseVMessLink(link)
	case "trojan":
		outbound, name, err = parseTrojanLink(link)
	case "ss":
		outbound, name, err = parseShadowsocksLink(link)
	case "tuic":
		outbound, name, err = parseTUICLink(link)
	default:
		return Node{}, errors.New("暂不支持这种链接，目前支持 vless、vmess、trojan、ss、hy2、tuic")
	}
	if err != nil {
		return Node{}, err
	}
	return nodeFromOutbound(outbound, name)
}

func nodeFromOutbound(outbound map[string]any, name string) (Node, error) {
	outboundType, _ := outbound["type"].(string)
	server, _ := outbound["server"].(string)
	port, _ := outbound["server_port"].(int)
	tag := strings.TrimSpace(name)
	if tag == "" {
		tag = outboundType + " " + net.JoinHostPort(server, strconv.Itoa(port))
	}
	outbound["tag"] = tag
	raw, err := json.Marshal(outbound)
	if err != nil {
		return Node{}, errors.New("无法生成节点配置")
	}
	return Node{Tag: tag, Type: outboundType, Server: server, Port: port, Raw: raw}, nil
}

// ---- helpers ----

// params holds query parameters with lower-cased keys, so "allowInsecure" and
// "allowinsecure" from different clients are the same switch.
type params map[string]string

func (p params) get(names ...string) string {
	for _, name := range names {
		if value := p[strings.ToLower(name)]; value != "" {
			return value
		}
	}
	return ""
}

func (p params) truthy(names ...string) bool {
	switch strings.ToLower(p.get(names...)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// parseParams splits the query itself instead of using url.ParseQuery: that one turns
// a literal "+" into a space (breaking base64 passwords) and rejects the unencoded
// ";" that shadowsocks plugin options usually contain.
func parseParams(raw string) (params, error) {
	result := params{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		decodedKey, keyErr := url.QueryUnescape(key)
		decodedValue, valueErr := url.QueryUnescape(strings.ReplaceAll(value, "+", "%2B"))
		if keyErr != nil || valueErr != nil {
			return nil, errors.New("链接参数里有无法解码的内容")
		}
		decodedKey = strings.ToLower(decodedKey)
		if _, seen := result[decodedKey]; !seen {
			result[decodedKey] = decodedValue
		}
	}
	return result, nil
}

type linkURL struct {
	user, password string
	hasPassword    bool
	host           string
	port           int
	params         params
	name           string
}

// parseLinkURL splits the fragment off before url.Parse so that a stray "%" in a
// hand-typed node name cannot make the whole link fail to parse.
func parseLinkURL(link string, defaultPort int) (*linkURL, error) {
	link, rawName, _ := strings.Cut(link, "#")
	name, err := url.PathUnescape(rawName)
	if err != nil {
		name = rawName
	}
	parsed, err := url.Parse(link)
	if err != nil {
		return nil, errors.New("链接格式不对")
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("缺少服务器地址")
	}
	port := defaultPort
	if text := parsed.Port(); text != "" {
		number, err := strconv.Atoi(text)
		if err != nil || number < 1 || number > 65535 {
			return nil, errors.New("端口不对")
		}
		port = number
	}
	if port == 0 {
		return nil, errors.New("缺少端口")
	}
	query, err := parseParams(parsed.RawQuery)
	if err != nil {
		return nil, err
	}
	result := &linkURL{host: host, port: port, params: query, name: name}
	if parsed.User != nil {
		result.user = parsed.User.Username()
		result.password, result.hasPassword = parsed.User.Password()
	}
	return result, nil
}

// secret is the whole userinfo as one string: "password" or "user:password".
func (l *linkURL) secret() string {
	if l.hasPassword {
		return l.user + ":" + l.password
	}
	return l.user
}

func splitList(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func newOutbound(outboundType string, l *linkURL) map[string]any {
	return map[string]any{"type": outboundType, "server": l.host, "server_port": l.port}
}

func tlsOptions(serverName, alpn, fingerprint string, insecure bool) map[string]any {
	options := map[string]any{"enabled": true}
	if serverName != "" {
		options["server_name"] = serverName
	}
	if list := splitList(alpn); len(list) > 0 {
		options["alpn"] = list
	}
	if fingerprint != "" {
		options["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
	}
	if insecure {
		options["insecure"] = true
	}
	return options
}

// transportOptions maps v2rayN transport names to sing-box V2Ray transports. Anything
// sing-box cannot do is an error: a node that silently used the wrong transport would
// just look broken.
func transportOptions(network, host, path, serviceName, headerType string) (map[string]any, error) {
	switch strings.ToLower(network) {
	case "", "tcp":
		if strings.EqualFold(headerType, "http") {
			return nil, errors.New("暂不支持 TCP 的 HTTP 伪装")
		}
		return nil, nil
	case "ws":
		options := map[string]any{"type": "ws"}
		if cleaned, earlyData := splitEarlyData(path); earlyData > 0 {
			path = cleaned
			options["max_early_data"] = earlyData
			options["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if path != "" {
			options["path"] = path
		}
		if host != "" {
			options["headers"] = map[string]any{"Host": host}
		}
		return options, nil
	case "grpc":
		options := map[string]any{"type": "grpc"}
		if strings.HasPrefix(serviceName, "/") {
			// Xray treats a leading "/" as a full custom RPC path; sing-box would escape
			// it into the service name and request a different URL.
			return nil, errors.New("暂不支持自定义 gRPC 路径")
		}
		if serviceName != "" {
			options["service_name"] = serviceName
		}
		return options, nil
	case "h2", "http":
		options := map[string]any{"type": "http"}
		if hosts := splitList(host); len(hosts) > 0 {
			options["host"] = hosts
		}
		if path != "" {
			options["path"] = path
		}
		return options, nil
	case "httpupgrade":
		options := map[string]any{"type": "httpupgrade"}
		if host != "" {
			options["host"] = host
		}
		if path != "" {
			options["path"] = path
		}
		return options, nil
	}
	return nil, errors.New("暂不支持这种传输方式，目前支持 tcp、ws、grpc、h2、httpupgrade")
}

// splitEarlyData moves Xray's "/path?ed=2048" early-data hint out of the path: sing-box
// takes it as separate options and would otherwise send "?ed=2048" literally.
func splitEarlyData(path string) (string, int) {
	base, query, found := strings.Cut(path, "?")
	if !found {
		return path, 0
	}
	earlyData := 0
	var rest []string
	for _, pair := range strings.Split(query, "&") {
		if value, ok := strings.CutPrefix(pair, "ed="); ok {
			if number, err := strconv.Atoi(value); err == nil && number > 0 {
				earlyData = number
				continue
			}
		}
		if pair != "" {
			rest = append(rest, pair)
		}
	}
	if earlyData == 0 {
		return path, 0
	}
	if len(rest) > 0 {
		base += "?" + strings.Join(rest, "&")
	}
	return base, earlyData
}

// applyStreamSettings fills TLS/REALITY and transport from vless/trojan style query
// parameters. tlsByDefault is true for trojan, which always runs over TLS.
func applyStreamSettings(outbound map[string]any, l *linkURL, tlsByDefault bool) error {
	p := l.params
	// Certificate pins, verification names and ECH have no sing-box equivalent here;
	// dropping them would accept certificates the link refuses or send a plain ClientHello.
	for _, name := range []string{"pcs", "vcn", "pqv", "ech"} {
		if p.get(name) != "" {
			return errors.New("暂不支持证书指纹/验证名称校验和 ECH（pcs、vcn、pqv、ech）")
		}
	}
	transport, err := transportOptions(p.get("type"), p.get("host"), p.get("path"),
		firstNonEmpty(p.get("serviceName"), p.get("path")), p.get("headerType"))
	if err != nil {
		return err
	}
	if transport != nil {
		outbound["transport"] = transport
	}

	serverName := p.get("sni", "peer")
	if serverName == "" && net.ParseIP(p.get("host")) == nil {
		// Clients fall back to the Host header for CDN-fronted websocket nodes.
		serverName = p.get("host")
	}

	security := strings.ToLower(p.get("security"))
	if security == "" && tlsByDefault {
		security = "tls"
	}
	tlsOn := security == "tls" || security == "reality"
	if strings.EqualFold(p.get("type"), "grpc") && !grpcAuthorityMatches(p.get("authority"), tlsOn, serverName, l.host, l.port) {
		return errors.New("暂不支持自定义 gRPC authority")
	}
	switch security {
	case "", "none":
		return nil
	case "tls", "reality":
	default:
		return errors.New("暂不支持这种 security，目前支持 tls、reality、none")
	}

	options := tlsOptions(serverName, p.get("alpn"), p.get("fp"), p.truthy("allowInsecure", "insecure"))
	if security == "reality" {
		publicKey := p.get("pbk")
		if publicKey == "" {
			return errors.New("REALITY 节点缺少 pbk（公钥）")
		}
		options["reality"] = map[string]any{"enabled": true, "public_key": publicKey, "short_id": p.get("sid")}
		if _, ok := options["utls"]; !ok {
			// sing-box refuses REALITY without uTLS.
			options["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
	}
	outbound["tls"] = options
	return nil
}

const defaultHTTPSPort = 443

// grpcAuthorityMatches reports whether an explicit gRPC :authority equals what sing-box
// sends anyway: "<SNI>:<port>" when TLS has a server name, else "<server>:<port>". Any
// other value would be silently replaced and route the request to the wrong backend.
func grpcAuthorityMatches(authority string, tlsOn bool, serverName, server string, port int) bool {
	if authority == "" {
		return true
	}
	effective := server
	if tlsOn && serverName != "" {
		effective = serverName
	}
	host := authority
	if h, portText, err := net.SplitHostPort(authority); err == nil {
		if number, err := strconv.Atoi(portText); err != nil || number != port {
			return false
		}
		host = h
	} else if port != defaultHTTPSPort {
		// sing-box always sends "<host>:<port>". An authority without a port is the same
		// value only for the https default port (RFC 9110 section 4.2.3).
		return false
	}
	return strings.EqualFold(strings.Trim(host, "[]"), strings.Trim(effective, "[]"))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// ---- protocols ----

// maxPortEntries only bounds the stored JSON; real links carry one to three ranges.
const maxPortEntries = 1024

// parsePortSpec turns "20000-30000,40000" into sing-box server_ports entries
// ("20000:30000", "40000:40000") and returns the first port.
func parsePortSpec(spec string) ([]string, int, error) {
	var entries []string
	first, total := 0, 0
	for _, part := range strings.Split(spec, ",") {
		low, high, isRange := strings.Cut(strings.ReplaceAll(strings.TrimSpace(part), ":", "-"), "-")
		from, errFrom := strconv.Atoi(low)
		to, errTo := from, error(nil)
		if isRange {
			to, errTo = strconv.Atoi(high)
		}
		if errFrom != nil || errTo != nil || from < 1 || to > 65535 || from > to {
			return nil, 0, errors.New("端口范围不对")
		}
		if first == 0 {
			first = from
		}
		// sing-box rejects a bare port in server_ports; a single port is "N:N".
		entries = append(entries, fmt.Sprintf("%d:%d", from, to))
		total += to - from + 1
		if len(entries) > maxPortEntries || total > 65535 {
			return nil, 0, errors.New("端口范围太多")
		}
	}
	if len(entries) == 0 {
		return nil, 0, errors.New("端口范围不对")
	}
	return entries, first, nil
}

// splitAuthorityPorts handles the official hy2 form "hy2://pw@host:20000-30000,40000":
// url.Parse rejects it, so the range is cut out and the first port kept in its place.
func splitAuthorityPorts(link string) (string, string) {
	start := strings.Index(link, "://") + 3
	end := len(link)
	if i := strings.IndexAny(link[start:], "/?#"); i >= 0 {
		end = start + i
	}
	authority := link[start:end]
	hostStart := strings.LastIndex(authority, "@") + 1
	colon := strings.LastIndex(authority[hostStart:], ":")
	if colon < 0 {
		return link, ""
	}
	spec := authority[hostStart+colon+1:]
	if !strings.ContainsAny(spec, "-,") {
		return link, ""
	}
	first, _, _ := strings.Cut(strings.Split(spec, ",")[0], "-")
	return link[:start+hostStart+colon+1] + first + link[end:], spec
}

func parseHysteria2Link(link string) (map[string]any, string, error) {
	link, portSpec := splitAuthorityPorts(link)
	l, err := parseLinkURL(link, 443)
	if err != nil {
		return nil, "", err
	}
	p := l.params
	if portSpec == "" {
		portSpec = p.get("mport")
	}
	if p.get("ech") != "" {
		return nil, "", errors.New("暂不支持 ECH")
	}
	if l.secret() == "" {
		return nil, "", errors.New("缺少密码")
	}
	if p.get("pinSHA256") != "" {
		// sing-box pins the public key, hy2 pins the certificate: mapping one to the
		// other would silently drop the check the link asked for.
		return nil, "", errors.New("暂不支持 pinSHA256 证书指纹校验")
	}
	outbound := newOutbound("hysteria2", l)
	if portSpec != "" {
		ports, first, err := parsePortSpec(portSpec)
		if err != nil {
			return nil, "", err
		}
		outbound["server_port"] = first
		outbound["server_ports"] = ports
	}
	outbound["password"] = l.secret()
	if obfs := strings.ToLower(p.get("obfs")); obfs != "" && obfs != "none" {
		if obfs != "salamander" {
			return nil, "", errors.New("暂不支持这种混淆方式，目前只支持 salamander")
		}
		if p.get("obfs-password") == "" {
			return nil, "", errors.New("缺少 obfs-password")
		}
		outbound["obfs"] = map[string]any{"type": "salamander", "password": p.get("obfs-password")}
	}
	outbound["tls"] = tlsOptions(p.get("sni", "peer"), firstNonEmpty(p.get("alpn"), "h3"), "", p.truthy("insecure", "allowInsecure"))
	return outbound, l.name, nil
}

func parseVLESSLink(link string) (map[string]any, string, error) {
	l, err := parseLinkURL(link, 0)
	if err != nil {
		return nil, "", err
	}
	if l.user == "" {
		return nil, "", errors.New("缺少 UUID")
	}
	if encryption := l.params.get("encryption"); encryption != "" && encryption != "none" {
		return nil, "", errors.New("暂不支持 VLESS encryption")
	}
	outbound := newOutbound("vless", l)
	outbound["uuid"] = l.user
	if flow := l.params.get("flow"); flow != "" {
		outbound["flow"] = flow
	}
	if encoding := l.params.get("packetEncoding"); encoding == "xudp" || encoding == "packetaddr" {
		outbound["packet_encoding"] = encoding
	}
	if err := applyStreamSettings(outbound, l, false); err != nil {
		return nil, "", err
	}
	return outbound, l.name, nil
}

func parseTrojanLink(link string) (map[string]any, string, error) {
	l, err := parseLinkURL(link, 0)
	if err != nil {
		return nil, "", err
	}
	if l.secret() == "" {
		return nil, "", errors.New("缺少密码")
	}
	outbound := newOutbound("trojan", l)
	outbound["password"] = l.secret()
	if err := applyStreamSettings(outbound, l, true); err != nil {
		return nil, "", err
	}
	return outbound, l.name, nil
}

func parseTUICLink(link string) (map[string]any, string, error) {
	l, err := parseLinkURL(link, 0)
	if err != nil {
		return nil, "", err
	}
	if l.user == "" || !l.hasPassword {
		return nil, "", errors.New("TUIC 链接需要 UUID:密码")
	}
	p := l.params
	outbound := newOutbound("tuic", l)
	outbound["uuid"] = l.user
	outbound["password"] = l.password
	if value := p.get("congestion_control", "congestion-controller"); value != "" {
		outbound["congestion_control"] = value
	}
	if value := p.get("udp_relay_mode", "udp-relay-mode"); value != "" {
		outbound["udp_relay_mode"] = value
	}
	outbound["tls"] = tlsOptions(p.get("sni"), p.get("alpn"), "", p.truthy("allow_insecure", "allowInsecure", "insecure"))
	return outbound, l.name, nil
}

// vmess:// carries a base64 JSON document written by v2rayN.
func parseVMessLink(link string) (map[string]any, string, error) {
	_, payload, _ := strings.Cut(link, "://")
	payload, _, _ = strings.Cut(payload, "#")
	if strings.Contains(payload, "@") {
		return nil, "", errors.New("暂不支持 URL 形式的 vmess 链接，请使用 v2rayN 导出的 vmess:// 链接")
	}
	decoded, ok := decodeBase64Loose([]byte(payload))
	if !ok {
		return nil, "", errors.New("vmess 链接内容不是有效的 Base64")
	}
	fields, err := decodeObject(decoded)
	if err != nil {
		return nil, "", errors.New("vmess 链接里的 JSON 不对")
	}
	text := func(key string) string { return jsonString(fields[key]) }

	host, uuid := text("add"), text("id")
	if host == "" || uuid == "" {
		return nil, "", errors.New("vmess 链接缺少地址或 UUID")
	}
	if text("pcs") != "" || text("vcn") != "" || text("ech") != "" {
		return nil, "", errors.New("暂不支持证书指纹/验证名称校验和 ECH（pcs、vcn、ech）")
	}
	port, err := strconv.Atoi(text("port"))
	if err != nil || port < 1 || port > 65535 {
		return nil, "", errors.New("端口不对")
	}
	outbound := map[string]any{
		"type": "vmess", "server": host, "server_port": port, "uuid": uuid,
		"security": firstNonEmpty(text("scy"), "auto"),
	}
	if alterID, err := strconv.Atoi(text("aid")); err == nil && alterID > 0 {
		outbound["alter_id"] = alterID
	}

	network := text("net")
	transport, err := transportOptions(network, text("host"), text("path"), text("path"), text("type"))
	if err != nil {
		return nil, "", err
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	serverName := firstNonEmpty(text("sni"), text("host"))
	if net.ParseIP(serverName) != nil {
		serverName = ""
	}
	tlsOn := strings.EqualFold(text("tls"), "tls")
	if strings.EqualFold(network, "grpc") && !grpcAuthorityMatches(text("host"), tlsOn, serverName, host, port) {
		return nil, "", errors.New("暂不支持自定义 gRPC authority")
	}
	switch strings.ToLower(text("tls")) {
	case "", "none":
	case "tls":
		insecure := truthyText(text("allowInsecure")) || truthyText(text("insecure"))
		outbound["tls"] = tlsOptions(serverName, text("alpn"), text("fp"), insecure)
	default:
		// "reality" and friends cannot be rebuilt from this format; no TLS would be a downgrade.
		return nil, "", errors.New("暂不支持这种 TLS 类型，vmess 链接只支持 tls 或 none")
	}
	return outbound, text("ps"), nil
}

func jsonString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return typed.String()
	case bool:
		return strconv.FormatBool(typed)
	}
	return ""
}

func truthyText(value string) bool {
	return params{"v": value}.truthy("v")
}

// sing-box's obfs-local reads only "obfs" and "obfs-host". Anything else is refused up
// front: its parser quotes malformed option strings in its error message.
var obfsOptionsPattern = regexp.MustCompile(`^(|(obfs=(http|tls)|obfs-host=[A-Za-z0-9._-]+)(;(obfs=(http|tls)|obfs-host=[A-Za-z0-9._-]+))*)$`)

// Shadowsocks has two wire forms: SIP002 "ss://base64(method:password)@host:port" (or
// the same with plain method:password) and the legacy "ss://base64(method:password@host:port)".
func parseShadowsocksLink(link string) (map[string]any, string, error) {
	_, rest, _ := strings.Cut(link, "://")
	rest, rawName, _ := strings.Cut(rest, "#")
	name, err := url.PathUnescape(rawName)
	if err != nil {
		name = rawName
	}
	rest, rawQuery, _ := strings.Cut(rest, "?")
	rest = strings.TrimSuffix(rest, "/")

	var userinfo, hostPort string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userinfo, hostPort = rest[:at], rest[at+1:]
		if unescaped, err := url.PathUnescape(userinfo); err == nil {
			userinfo = unescaped
		}
		if !strings.Contains(userinfo, ":") {
			decoded, ok := decodeBase64Loose([]byte(userinfo))
			if !ok {
				return nil, "", errors.New("无法解析 ss 链接的加密方式和密码")
			}
			userinfo = string(decoded)
		}
	} else {
		decoded, ok := decodeBase64Loose([]byte(rest))
		at := strings.LastIndex(string(decoded), "@")
		if !ok || at < 0 {
			return nil, "", errors.New("无法解析 ss 链接")
		}
		userinfo, hostPort = string(decoded[:at]), string(decoded[at+1:])
	}

	method, password, ok := strings.Cut(userinfo, ":")
	if !ok || method == "" {
		return nil, "", errors.New("ss 链接缺少加密方式")
	}
	host, portText, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return nil, "", errors.New("ss 链接缺少地址或端口")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, "", errors.New("端口不对")
	}
	outbound := map[string]any{
		"type": "shadowsocks", "server": host, "server_port": port,
		"method": method, "password": password,
	}

	query, err := parseParams(rawQuery)
	if err != nil {
		return nil, "", err
	}
	if plugin := query.get("plugin"); plugin != "" {
		pluginName, rawOptions, _ := strings.Cut(plugin, ";")
		options := rawOptions
		// v2ray-plugin is refused on purpose: its cert/key options are file paths that
		// sing-box would read from the panel host.
		if pluginName != "obfs-local" && pluginName != "simple-obfs" {
			return nil, "", errors.New("暂不支持这个 ss 插件，目前只支持 obfs-local")
		}
		// A single trailing ";" after real options is common in exported links; it is
		// dropped so that what sing-box parses is exactly what was validated.
		options = strings.TrimSuffix(options, ";")
		if !obfsOptionsPattern.MatchString(options) || (options == "" && strings.HasSuffix(rawOptions, ";")) {
			return nil, "", errors.New("ss 插件选项不对，obfs-local 只支持 obfs=http|tls 和 obfs-host=域名")
		}
		outbound["plugin"] = "obfs-local"
		if options != "" {
			outbound["plugin_opts"] = options
		}
	}
	return outbound, name, nil
}
