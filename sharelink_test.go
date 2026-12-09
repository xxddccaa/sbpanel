package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The secrets below are synthetic; they only have the shape of real links.
const (
	testHy2Link = "hy2://pw%3D%3D@203.0.113.7:30022/?insecure=1&sni=example.com&obfs=salamander&obfs-password=ab%2Fc%2Bd%3D%3D#by-hy2-30022"
	testUUID    = "00000000-0000-4000-8000-000000000001"
)

func mustParseLink(t *testing.T, link string) Node {
	t.Helper()
	node, err := parseShareLink(link)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	return node
}

func assertOutbound(t *testing.T, node Node, wantJSON string) {
	t.Helper()
	var got, want any
	if err := json.Unmarshal(node.Raw, &got); err != nil {
		t.Fatalf("raw is not JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
		t.Fatalf("bad expectation: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outbound mismatch\n got: %s\nwant: %s", node.Raw, wantJSON)
	}
}

func TestParseHysteria2Link(t *testing.T) {
	node := mustParseLink(t, testHy2Link)
	if node.Tag != "by-hy2-30022" || node.Type != "hysteria2" || node.Server != "203.0.113.7" || node.Port != 30022 {
		t.Fatalf("unexpected node: %+v", node)
	}
	assertOutbound(t, node, `{
		"type": "hysteria2", "tag": "by-hy2-30022", "server": "203.0.113.7", "server_port": 30022,
		"password": "pw==",
		"obfs": {"type": "salamander", "password": "ab/c+d=="},
		"tls": {"enabled": true, "server_name": "example.com", "insecure": true, "alpn": ["h3"]}
	}`)
}

func TestParseHysteria2KeepsLiteralPlusAndDefaultsPort(t *testing.T) {
	node := mustParseLink(t, "hysteria2://user:pa+ss@example.com?obfs=salamander&obfs-password=x+y")
	assertOutbound(t, node, `{
		"type": "hysteria2", "tag": "hysteria2 example.com:443", "server": "example.com", "server_port": 443,
		"password": "user:pa+ss",
		"obfs": {"type": "salamander", "password": "x+y"},
		"tls": {"enabled": true, "alpn": ["h3"]}
	}`)
}

func TestParseHysteria2RefusesToDropCertificatePin(t *testing.T) {
	_, err := parseShareLink("hy2://pw@example.com:443/?insecure=1&pinSHA256=AA:BB")
	if err == nil || !strings.Contains(err.Error(), "pinSHA256") {
		t.Fatalf("a pinned link must be rejected, got %v", err)
	}
}

func TestParseVLESSReality(t *testing.T) {
	node := mustParseLink(t, "vless://"+testUUID+"@203.0.113.9:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp&headerType=none#reality%20node")
	if node.Tag != "reality node" {
		t.Fatalf("tag = %q", node.Tag)
	}
	assertOutbound(t, node, `{
		"type": "vless", "tag": "reality node", "server": "203.0.113.9", "server_port": 443,
		"uuid": "`+testUUID+`", "flow": "xtls-rprx-vision",
		"tls": {"enabled": true, "server_name": "www.example.com",
			"utls": {"enabled": true, "fingerprint": "chrome"},
			"reality": {"enabled": true, "public_key": "PUBKEY", "short_id": "ab12"}}
	}`)
}

func TestParseVLESSWebsocketMovesEarlyData(t *testing.T) {
	node := mustParseLink(t, "vless://"+testUUID+"@cdn.example.net:443?security=tls&type=ws&host=ws.example.com&path=%2Fray%3Fed%3D2048&alpn=h2,http/1.1#ws")
	assertOutbound(t, node, `{
		"type": "vless", "tag": "ws", "server": "cdn.example.net", "server_port": 443, "uuid": "`+testUUID+`",
		"transport": {"type": "ws", "path": "/ray", "max_early_data": 2048,
			"early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": "ws.example.com"}},
		"tls": {"enabled": true, "server_name": "ws.example.com", "alpn": ["h2", "http/1.1"]}
	}`)
}

func TestParseVLESSRealityWithoutFingerprintGetsUTLS(t *testing.T) {
	node := mustParseLink(t, "vless://"+testUUID+"@203.0.113.9:443?security=reality&pbk=K&sni=a.example.com")
	var outbound struct {
		TLS struct {
			UTLS struct{ Fingerprint string } `json:"utls"`
		} `json:"tls"`
	}
	if err := json.Unmarshal(node.Raw, &outbound); err != nil || outbound.TLS.UTLS.Fingerprint != "chrome" {
		t.Fatalf("REALITY needs uTLS, got %s", node.Raw)
	}
}

func TestParseVLESSRejectsWhatSingBoxCannotDo(t *testing.T) {
	for _, link := range []string{
		"vless://" + testUUID + "@h.example.com:443?type=xhttp&security=tls",
		"vless://" + testUUID + "@h.example.com:443?type=tcp&headerType=http",
		"vless://" + testUUID + "@h.example.com:443?encryption=mlkem768",
		"vless://" + testUUID + "@h.example.com:443?security=reality",
		"vless://@h.example.com:443",
	} {
		if _, err := parseShareLink(link); err == nil {
			t.Errorf("expected an error for %s", link)
		}
	}
}

func vmessLink(t *testing.T, document string) string {
	t.Helper()
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(document))
}

func TestParseVMessLink(t *testing.T) {
	node := mustParseLink(t, vmessLink(t, `{"v":"2","ps":"vm ws","add":"cdn.example.net","port":"443","id":"`+testUUID+`",
		"aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/vm","tls":"tls","sni":"","alpn":"h2","fp":"chrome"}`))
	assertOutbound(t, node, `{
		"type": "vmess", "tag": "vm ws", "server": "cdn.example.net", "server_port": 443, "uuid": "`+testUUID+`",
		"security": "auto",
		"transport": {"type": "ws", "path": "/vm", "headers": {"Host": "ws.example.com"}},
		"tls": {"enabled": true, "server_name": "ws.example.com", "alpn": ["h2"], "utls": {"enabled": true, "fingerprint": "chrome"}}
	}`)
}

func TestParseVMessAcceptsNumbersAndRawBase64(t *testing.T) {
	document := `{"ps":"","add":"203.0.113.5","port":8080,"id":"` + testUUID + `","aid":2,"net":"tcp","tls":""}`
	link := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(document))
	node := mustParseLink(t, link)
	assertOutbound(t, node, `{
		"type": "vmess", "tag": "vmess 203.0.113.5:8080", "server": "203.0.113.5", "server_port": 8080,
		"uuid": "`+testUUID+`", "security": "auto", "alter_id": 2
	}`)
}

func TestParseVMessRejectsOtherForms(t *testing.T) {
	for name, link := range map[string]string{
		"url form":       "vmess://" + testUUID + "@h.example.com:443?type=ws",
		"not base64":     "vmess://!!!",
		"not json":       "vmess://" + base64.StdEncoding.EncodeToString([]byte("hello")),
		"kcp":            vmessLink(t, `{"add":"h.example.com","port":"1","id":"x","net":"kcp"}`),
		"missing server": vmessLink(t, `{"port":"1","id":"x"}`),
		"bad port":       vmessLink(t, `{"add":"h.example.com","port":"99999","id":"x"}`),
	} {
		if _, err := parseShareLink(link); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseTrojanLink(t *testing.T) {
	node := mustParseLink(t, "trojan://p%40ss@203.0.113.3:443?sni=t.example.com&type=grpc&serviceName=svc&allowInsecure=1#tj")
	assertOutbound(t, node, `{
		"type": "trojan", "tag": "tj", "server": "203.0.113.3", "server_port": 443, "password": "p@ss",
		"transport": {"type": "grpc", "service_name": "svc"},
		"tls": {"enabled": true, "server_name": "t.example.com", "insecure": true}
	}`)
}

func TestParseShadowsocksForms(t *testing.T) {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pa:ss"))
	legacy := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@[2001:db8::1]:8388"))
	cases := []struct{ name, link, want string }{
		{"sip002", "ss://" + userinfo + "@203.0.113.4:8388#ss1", `{
			"type": "shadowsocks", "tag": "ss1", "server": "203.0.113.4", "server_port": 8388,
			"method": "aes-256-gcm", "password": "pa:ss"}`},
		{"plain 2022", "ss://2022-blake3-aes-128-gcm:cGFzcw%3D%3D@example.com:443/#p", `{
			"type": "shadowsocks", "tag": "p", "server": "example.com", "server_port": 443,
			"method": "2022-blake3-aes-128-gcm", "password": "cGFzcw=="}`},
		{"legacy with ipv6", "ss://" + legacy + "#v6", `{
			"type": "shadowsocks", "tag": "v6", "server": "2001:db8::1", "server_port": 8388,
			"method": "chacha20-ietf-poly1305", "password": "secret"}`},
		{"unencoded plugin", "ss://" + userinfo + "@203.0.113.4:8388/?plugin=obfs-local;obfs=http;obfs-host=cdn.example.com#o", `{
			"type": "shadowsocks", "tag": "o", "server": "203.0.113.4", "server_port": 8388,
			"method": "aes-256-gcm", "password": "pa:ss",
			"plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=cdn.example.com"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { assertOutbound(t, mustParseLink(t, tc.link), tc.want) })
	}
	if _, err := parseShareLink("ss://" + userinfo + "@203.0.113.4:8388/?plugin=kcptun"); err == nil {
		t.Error("unknown plugin must be rejected")
	}
}

func TestParseTUICLink(t *testing.T) {
	node := mustParseLink(t, "tuic://"+testUUID+":pw@203.0.113.6:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=t.example.com&allow_insecure=1#tuic")
	assertOutbound(t, node, `{
		"type": "tuic", "tag": "tuic", "server": "203.0.113.6", "server_port": 443,
		"uuid": "`+testUUID+`", "password": "pw", "congestion_control": "bbr", "udp_relay_mode": "native",
		"tls": {"enabled": true, "server_name": "t.example.com", "alpn": ["h3"], "insecure": true}
	}`)
}

func TestParseShareLinksSplitsPastedText(t *testing.T) {
	text := "\ufeff  " + testHy2Link + "\r\n\r\n" +
		"trojan://pw@203.0.113.3:443#my node  with spaces trojan://pw@203.0.113.3:444#second\n" +
		"hello\n" +
		"ssr://abc\n"
	nodes, failures := parseShareLinks(text)
	if len(nodes) != 3 {
		t.Fatalf("nodes = %d (%v)", len(nodes), failures)
	}
	if nodes[1].Tag != "my node with spaces" || nodes[2].Tag != "second" {
		t.Fatalf("tags = %q, %q", nodes[1].Tag, nodes[2].Tag)
	}
	if len(failures) != 2 || !strings.HasPrefix(failures[0], "第 4 条") ||
		!strings.HasPrefix(failures[1], "第 5 条") || !strings.Contains(failures[1], "暂不支持") {
		t.Fatalf("failures = %v", failures)
	}
}

func TestParseShareLinksLimitsCount(t *testing.T) {
	text := strings.Repeat("trojan://pw@203.0.113.3:443\n", maxShareLinks+1)
	if nodes, failures := parseShareLinks(text); len(nodes) != 0 || len(failures) != 1 {
		t.Fatalf("nodes=%d failures=%v", len(nodes), failures)
	}
}

// No part of a link may appear in an error message, keyword slots included: a line the
// user mistyped can put a password where a scheme, transport or plugin name belongs.
func TestShareLinkErrorsDoNotLeakSecrets(t *testing.T) {
	secret := "TOPSECRET"
	encoded := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	for _, link := range []string{
		"hy2://" + secret + "@:443",
		"hy2://" + secret + "@example.com:99999",
		"hy2://" + secret + "@example.com:443/?sni=%zz",
		"hy2://" + secret + "@example.com:abc",
		"hy2://" + secret + "@example.com:443/?obfs=salamander",
		"hy2://" + secret + "@example.com:443/?pinSHA256=" + secret,
		"vless://" + secret + "@example.com:443?type=xhttp",
		"vless://" + secret + "@example.com:443?type=" + secret,
		"vless://" + secret + "@example.com:443?security=" + secret,
		"vless://" + secret + "@example.com:443?security=tls&pcs=" + secret,
		"hy2://" + secret + "@example.com:443/?obfs=" + secret,
		"hy2://" + secret + "@example.com:443/?mport=" + secret,
		"hy2://" + secret + "@example.com:" + secret,
		"ss://" + encoded("aes-256-gcm:pw") + "@example.com:1/?plugin=" + secret,
		"ss://" + encoded("aes-256-gcm:pw") + "@example.com:1/?plugin=obfs-local;" + secret,
		"ss://" + encoded("aes-256-gcm:pw") + "@example.com:1/?plugin=obfs-local;obfs=" + secret,
		"ss://" + encoded("aes-256-gcm:pw") + "@example.com:1/?plugin=obfs-local;obfs-host=" + secret + `\`,
		"vless://" + secret + "@example.com:443?security=tls&type=grpc&serviceName=/" + secret,
		"vless://" + secret + "@example.com:443?security=tls&ech=" + secret,
		secret + "://" + secret,
		"vless://" + secret + "@example.com:443?security=reality",
		"vless://" + secret + "@example.com:443?encryption=" + secret,
		"trojan://" + secret + "@example.com:443?type=kcp",
		"ss://" + encoded("aes-256-gcm:"+secret) + "@example.com:1/?plugin=kcptun",
		"ss://" + encoded("aes-256-gcm:"+secret+"@example.com"),
		"ss://" + secret,
		"tuic://" + secret + "@example.com:443",
		"vmess://" + secret,
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"`+secret+`","port":"x","id":"`+secret+`"}`)),
		vmessLink(t, `{"add":"example.com","port":"443","id":"`+secret+`","tls":"`+secret+`"}`),
		vmessLink(t, `{"add":"example.com","port":"443","id":"`+secret+`","net":"`+secret+`"}`),
		secret,
	} {
		_, err := parseShareLink(link)
		if err == nil {
			t.Errorf("expected an error for %q", link)
			continue
		}
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret)) {
			t.Errorf("error for %q leaks the link content: %v", link, err)
		}
	}
}

func TestShareLinkNodesBuildAValidConfig(t *testing.T) {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw"))
	links := []string{
		testHy2Link,
		"vless://" + testUUID + "@203.0.113.9:443?security=reality&sni=www.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=ab12&flow=xtls-rprx-vision#reality",
		"vless://" + testUUID + "@cdn.example.net:443?security=tls&type=ws&host=ws.example.com&path=%2Fray%3Fed%3D2048#ws",
		"trojan://pw@203.0.113.3:443?sni=t.example.com&type=grpc&serviceName=svc#trojan",
		"ss://" + userinfo + "@203.0.113.4:8388/?plugin=obfs-local;obfs=http;obfs-host=cdn.example.com#ss",
		"tuic://" + testUUID + ":pw@203.0.113.6:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=t.example.com#tuic",
		vmessLink(t, `{"ps":"vm","add":"cdn.example.net","port":"443","id":"`+testUUID+`","net":"ws","host":"ws.example.com","path":"/vm","tls":"tls"}`),
		"hy2://pw@203.0.113.7:20000-30000,40000/?sni=example.com#hop-authority",
		"hy2://pw@203.0.113.7:443/?sni=example.com&mport=20000-30000#hop-query",
		"vless://" + testUUID + "@cdn.example.net:443?security=tls&type=httpupgrade&host=up.example.com&path=%2Fup#httpupgrade",
		"vless://" + testUUID + "@cdn.example.net:443?security=tls&sni=h2.example.com&type=h2&host=h2.example.com&path=%2Fh2#h2",
		"vless://" + testUUID + "@cdn.example.net:443?security=tls&sni=g.example.com&type=grpc&serviceName=svc&mode=multi&authority=g.example.com#grpc",
		vmessLink(t, `{"ps":"vm-grpc","add":"cdn.example.net","port":"443","id":"`+testUUID+`","net":"grpc","path":"svc","host":"g.example.com","tls":"tls"}`),
		vmessLink(t, `{"ps":"vm-plain","add":"203.0.113.5","port":"8080","id":"`+testUUID+`","net":"tcp","tls":"none"}`),
	}
	nodes, failures := parseShareLinks(strings.Join(links, "\n"))
	if len(failures) != 0 || len(nodes) != len(links) {
		t.Fatalf("nodes=%d failures=%v", len(nodes), failures)
	}
	sub := &Subscription{ID: "m1", Name: "手动添加", Kind: subKindManual, Nodes: nodes}
	input := buildInput{Settings: defaultSettings(), Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:19090", ClashSecret: "x"}

	if binary, err := exec.LookPath("sing-box"); err == nil {
		_, excluded, err := buildChecked(context.Background(), &singBoxChecker{binary: fixedBinary(binary), tempDir: t.TempDir()}, input)
		if err != nil {
			t.Fatalf("sing-box check failed: %v", err)
		}
		if len(excluded) != 0 {
			t.Fatalf("sing-box rejected generated outbounds: %v", excluded)
		}
		return
	}
	t.Log("sing-box not installed: only the config generation is checked")
	if _, err := generateConfig(input); err != nil {
		t.Fatal(err)
	}
}

func TestParseHysteria2PortHopping(t *testing.T) {
	cases := map[string]string{
		"hy2://pw@203.0.113.7:20000-30000,40000/?sni=a.example.com#n": `{
			"type": "hysteria2", "tag": "n", "server": "203.0.113.7", "server_port": 20000,
			"server_ports": ["20000:30000", "40000:40000"], "password": "pw",
			"tls": {"enabled": true, "server_name": "a.example.com", "alpn": ["h3"]}}`,
		"hy2://pw@203.0.113.7:443/?sni=a.example.com&mport=30000:31000#n": `{
			"type": "hysteria2", "tag": "n", "server": "203.0.113.7", "server_port": 30000,
			"server_ports": ["30000:31000"], "password": "pw",
			"tls": {"enabled": true, "server_name": "a.example.com", "alpn": ["h3"]}}`,
		"hy2://pw@[2001:db8::1]:50000-51000#v6": `{
			"type": "hysteria2", "tag": "v6", "server": "2001:db8::1", "server_port": 50000,
			"server_ports": ["50000:51000"], "password": "pw", "tls": {"enabled": true, "alpn": ["h3"]}}`,
	}
	for link, want := range cases {
		assertOutbound(t, mustParseLink(t, link), want)
	}
	for _, link := range []string{
		"hy2://pw@203.0.113.7:30000-20000#n",
		"hy2://pw@203.0.113.7:0-10#n",
		"hy2://pw@203.0.113.7:443/?mport=70000",
		"hy2://pw@203.0.113.7:443/?mport=a-b",
		"hy2://pw@203.0.113.7:443/?ech=config",
	} {
		if _, err := parseShareLink(link); err == nil {
			t.Errorf("expected an error for %s", link)
		}
	}
}

// Everything below would weaken the connection if it were dropped, so it must fail loudly.
func TestShareLinksRefuseSecuritySettingsSingBoxCannotExpress(t *testing.T) {
	for name, link := range map[string]string{
		"vless pcs":         "vless://" + testUUID + "@h.example.com:443?security=tls&pcs=AA",
		"vless vcn":         "vless://" + testUUID + "@h.example.com:443?security=tls&vcn=other.example.com",
		"reality pqv":       "vless://" + testUUID + "@h.example.com:443?security=reality&pbk=K&pqv=AA",
		"trojan pcs":        "trojan://pw@h.example.com:443?pcs=AA",
		"vless ech":         "vless://" + testUUID + "@h.example.com:443?security=tls&ech=AAA",
		"trojan ech":        "trojan://pw@h.example.com:443?ech=AAA",
		"vmess ech":         vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","tls":"tls","ech":"AAA"}`),
		"vmess pcs":         vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","tls":"tls","pcs":"AA"}`),
		"grpc custom path":  "vless://" + testUUID + "@h.example.com:443?security=tls&type=grpc&serviceName=%2Fapp%2Fstream",
		"vmess grpc path":   vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","net":"grpc","path":"/app/stream","tls":"tls"}`),
		"ss lone semicolon": "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@h.example.com:1/?plugin=obfs-local%3B%3B",
		"ss bad opts":       "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@h.example.com:1/?plugin=obfs-local;obfs=quic",
		"ss escaped opts":   "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@h.example.com:1/?plugin=obfs-local;obfs-host=a%5C;b",
		"vmess reality":     vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","tls":"reality"}`),
		"vmess xtls":        vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","tls":"xtls"}`),
		"grpc authority":    "vless://" + testUUID + "@h.example.com:443?security=tls&sni=h.example.com&type=grpc&serviceName=s&authority=front.example.org",
		"vmess authority":   vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","net":"grpc","path":"s","host":"front.example.org","sni":"h.example.com","tls":"tls"}`),
		"ss v2ray-plugin":   "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@h.example.com:1/?plugin=v2ray-plugin;tls;cert=/etc/passwd",
	} {
		if _, err := parseShareLink(link); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSplitShareLinksOnlyContinuesInsideFragment(t *testing.T) {
	links := splitShareLinks("hy2://pw@h.example.com:443/?insecure=1 trailing note\n" +
		"trojan://pw@h.example.com:443#name part two part three\n")
	want := []string{
		"hy2://pw@h.example.com:443/?insecure=1", "trailing", "note",
		"trojan://pw@h.example.com:443#name part two part three",
	}
	if !reflect.DeepEqual(links, want) {
		t.Fatalf("links = %q", links)
	}
	node := mustParseLink(t, "hy2://pw@h.example.com:443/?insecure=1#a b")
	if !strings.Contains(string(node.Raw), `"insecure":true`) || node.Tag != "a b" {
		t.Fatalf("node = %s", node.Raw)
	}
}

// A quadratic splitter needs minutes for this input; the linear one takes milliseconds.
func TestParseShareLinksHandlesHugeInputQuickly(t *testing.T) {
	inputs := map[string]string{
		"one long fragment": "trojan://pw@h.example.com:443#" + strings.Repeat("w ", 400_000),
		"many words":        strings.Repeat("x ", 400_000),
		"many links":        strings.Repeat("trojan://pw@h.example.com:443 ", 20_000),
	}
	for name, input := range inputs {
		start := time.Now()
		if links := splitShareLinks(input); len(links) > maxShareLinks+1 {
			t.Errorf("%s: the splitter collected %d entries instead of stopping at %d", name, len(links), maxShareLinks+1)
		}
		nodes, failures := parseShareLinks(input)
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Errorf("%s took %v", name, elapsed)
		}
		if name == "one long fragment" && (len(nodes) != 1 || len(failures) != 0) {
			t.Errorf("%s: nodes=%d failures=%v", name, len(nodes), failures)
		}
		if name != "one long fragment" && (len(nodes) != 0 || len(failures) != 1) {
			t.Errorf("%s must be rejected as too many links: nodes=%d failures=%d", name, len(nodes), len(failures))
		}
	}
}

func TestGRPCAuthorityIsJudgedByWhatSingBoxSends(t *testing.T) {
	const prefix = "vless://" + testUUID + "@h.example.com:443?type=grpc&serviceName=svc"
	accepted := []string{
		prefix + "&security=tls&sni=g.example.com&authority=g.example.com",
		prefix + "&security=tls&sni=g.example.com&authority=G.Example.com:443",
		prefix + "&security=tls&authority=h.example.com",
		prefix + "&security=reality&pbk=K&sni=g.example.com&authority=g.example.com:443",
		prefix + "&security=none&authority=h.example.com:443",
		prefix + "&security=none&authority=h.example.com", // 443 is the https default
		prefix + "&security=none",
		"vless://" + testUUID + "@[2001:db8::1]:443?type=grpc&serviceName=svc&security=none&authority=%5B2001:db8::1%5D:443",
	}
	for _, link := range accepted {
		if _, err := parseShareLink(link); err != nil {
			t.Errorf("%s: %v", link, err)
		}
	}
	rejected := []string{
		// With its own SNI, sing-box sends "<SNI>:443" and ignores the dial address.
		prefix + "&security=tls&sni=g.example.com&authority=h.example.com",
		prefix + "&security=tls&sni=g.example.com&authority=g.example.com:8443",
		prefix + "&security=tls&authority=front.example.org",
		// sing-box sends "<host>:<port>"; without the port only the https default is equivalent.
		"vless://" + testUUID + "@h.example.com:8443?type=grpc&serviceName=svc&security=tls&sni=g.example.com&authority=g.example.com",
		"vless://" + testUUID + "@h.example.com:8443?type=grpc&serviceName=svc&security=none&authority=h.example.com",
		// Without TLS, an SNI is not what gets sent.
		prefix + "&security=none&sni=g.example.com&authority=g.example.com",
		prefix + "&security=none&authority=front.example.org",
	}
	for _, link := range rejected {
		if _, err := parseShareLink(link); err == nil {
			t.Errorf("expected an error for %s", link)
		}
	}
	if _, err := parseShareLink(vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","net":"grpc","path":"s","host":"front.example.org","tls":"none"}`)); err == nil {
		t.Error("vmess grpc without TLS must not accept a custom authority")
	}
	if _, err := parseShareLink(vmessLink(t, `{"add":"h.example.com","port":"443","id":"x","net":"grpc","path":"s","host":"g.example.com","sni":"g.example.com","tls":"tls"}`)); err != nil {
		t.Errorf("vmess grpc whose host equals the SNI is fine: %v", err)
	}
}

func TestParsePortSpecBoundsByExpandedSize(t *testing.T) {
	singles := make([]string, 17)
	for i := range singles {
		singles[i] = strconv.Itoa(40000 + i)
	}
	entries, first, err := parsePortSpec(strings.Join(singles, ","))
	if err != nil || len(entries) != 17 || first != 40000 || entries[16] != "40016:40016" {
		t.Fatalf("17 separate ports are legal: %v %d %v", entries, first, err)
	}
	for name, spec := range map[string]string{
		"overlapping ranges beyond 65535": "1-65535,1-2",
		"too many entries":                strings.Repeat("1,", maxPortEntries+1) + "1",
		"reversed":                        "30000-20000",
		"zero":                            "0-10",
		"above range":                     "65535-65536",
	} {
		if _, _, err := parsePortSpec(spec); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// v2rayN exports spx=/ for most REALITY nodes; sing-box has no spiderX, and ignoring it
// changes neither the server identity check nor the keys.
func TestParseVLESSRealityIgnoresSpiderX(t *testing.T) {
	node := mustParseLink(t, "vless://"+testUUID+"@203.0.113.9:443?security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=ab12&spx=%2F&type=tcp#compat")
	if !strings.Contains(string(node.Raw), `"public_key":"PUBKEY"`) || strings.Contains(string(node.Raw), "spx") {
		t.Fatalf("node = %s", node.Raw)
	}
}

func TestGRPCAuthorityWithExplicitNonDefaultPort(t *testing.T) {
	link := "vless://" + testUUID + "@h.example.com:8443?type=grpc&serviceName=svc&security=tls&sni=g.example.com&authority=g.example.com:8443"
	if _, err := parseShareLink(link); err != nil {
		t.Fatalf("an authority that names the real port is what sing-box sends: %v", err)
	}
}

func TestShadowsocksObfsOptionsTolerateTrailingSemicolon(t *testing.T) {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw"))
	for _, options := range []string{
		"obfs=http;obfs-host=cdn-2.example.org;",
		"obfs=tls;obfs-host=a.example.org",
		"obfs=http",
		"",
	} {
		node := mustParseLink(t, "ss://"+userinfo+"@203.0.113.4:8388/?plugin=obfs-local;"+options+"#o")
		if !strings.Contains(string(node.Raw), `"plugin":"obfs-local"`) {
			t.Errorf("options %q: %s", options, node.Raw)
		}
	}
	// What is stored is exactly what was validated: no trailing separator survives.
	node := mustParseLink(t, "ss://"+userinfo+"@203.0.113.4:8388/?plugin=obfs-local;obfs=http;obfs-host=a.example.org;#o")
	if !strings.Contains(string(node.Raw), `"plugin_opts":"obfs=http;obfs-host=a.example.org"`) {
		t.Errorf("plugin_opts = %s", node.Raw)
	}
	for _, options := range []string{";", ";;", "obfs=http;;obfs-host=a.example.org", ";obfs=http", "obfs=http;;"} {
		if _, err := parseShareLink("ss://" + userinfo + "@203.0.113.4:8388/?plugin=obfs-local;" + options); err == nil {
			t.Errorf("options %q must still be rejected", options)
		}
	}
}
