package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func decodeNodeOutbound(t *testing.T, node Node) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(node.Raw, &out); err != nil {
		t.Fatalf("node %q invalid JSON: %v", node.Tag, err)
	}
	return out
}

func TestClashYAMLBlockAndProtocols(t *testing.T) {
	yamlDoc := "\ufeff---\r\n" +
		"mixed-port: 7890\r\n" +
		"allow-lan: false\r\n" +
		"# leading comment\r\n" +
		"proxies:\r\n" +
		"  # Shadowsocks with simple-obfs\r\n" +
		"  - name: \"🇭🇰 香港 SS, #1: fast\"\r\n" +
		"    type: ss\r\n" +
		"    server: ss.example.com\r\n" +
		"    port: 8388\r\n" +
		"    cipher: aes-256-gcm\r\n" +
		"    password: 'p''w#123' # inline comment\r\n" +
		"    udp: false\r\n" +
		"    plugin: obfs\r\n" +
		"    plugin-opts:\r\n" +
		"      mode: tls\r\n" +
		"      host: bing.com\r\n" +
		"\r\n" +
		"  - name: VMess-WS\r\n" +
		"    type: vmess\r\n" +
		"    server: vmess.example.com\r\n" +
		"    port: 443\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    alterId: 0\r\n" +
		"    cipher: auto\r\n" +
		"    tls: true\r\n" +
		"    servername: sni.vmess.example.com\r\n" +
		"    skip-cert-verify: true\r\n" +
		"    client-fingerprint: firefox\r\n" +
		"    alpn:\r\n" +
		"      - h2\r\n" +
		"      - http/1.1\r\n" +
		"    network: ws\r\n" +
		"    ws-opts:\r\n" +
		"      path: /ws?ed=2048\r\n" +
		"      headers:\r\n" +
		"        Host: cdn.vmess.example.com\r\n" +
		"\r\n" +
		"  - name: VMess-H2\r\n" +
		"    type: vmess\r\n" +
		"    server: h2.example.com\r\n" +
		"    port: 443\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    tls: true\r\n" +
		"    network: h2\r\n" +
		"    h2-opts:\r\n" +
		"      host:\r\n" +
		"        - a.example.com\r\n" +
		"        - b.example.com\r\n" +
		"      path: /h2\r\n" +
		"\r\n" +
		"  - name: VMess-HTTP\r\n" +
		"    type: vmess\r\n" +
		"    server: http-t.example.com\r\n" +
		"    port: 80\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    network: http\r\n" +
		"    http-opts:\r\n" +
		"      method: GET\r\n" +
		"      path:\r\n" +
		"        - /stream\r\n" +
		"      headers:\r\n" +
		"        Host:\r\n" +
		"          - h1.example.com\r\n" +
		"\r\n" +
		"  - name: VLESS-Reality\r\n" +
		"    type: vless\r\n" +
		"    server: 203.0.113.9\r\n" +
		"    port: 443\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    flow: xtls-rprx-vision\r\n" +
		"    tls: true\r\n" +
		"    servername: www.microsoft.com\r\n" +
		"    reality-opts:\r\n" +
		"      public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0\r\n" +
		"      short-id: 0012ab\r\n" +
		"\r\n" +
		"  - name: VLESS-HTTPUpgrade\r\n" +
		"    type: vless\r\n" +
		"    server: up.example.com\r\n" +
		"    port: 443\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    tls: true\r\n" +
		"    network: httpupgrade\r\n" +
		"    httpupgrade-opts:\r\n" +
		"      host: up-host.example.com\r\n" +
		"      path: /upgrade\r\n" +
		"\r\n" +
		"  - name: Trojan-GRPC\r\n" +
		"    type: trojan\r\n" +
		"    server: tr.example.com\r\n" +
		"    port: 443\r\n" +
		"    password: tr-password#99\r\n" +
		"    sni: tr-sni.example.com\r\n" +
		"    alpn: [h2]\r\n" +
		"    client-fingerprint: safari\r\n" +
		"    network: grpc\r\n" +
		"    grpc-opts:\r\n" +
		"      grpc-service-name: gun\r\n" +
		"\r\n" +
		"  - name: HY2-Hop\r\n" +
		"    type: hysteria2\r\n" +
		"    server: hy2.example.com\r\n" +
		"    port: 443\r\n" +
		"    ports: 20000-20010,30000\r\n" +
		"    password: hy2-secret\r\n" +
		"    obfs: salamander\r\n" +
		"    obfs-password: obfs-pw\r\n" +
		"    up: \"100 Mbps\"\r\n" +
		"    down: 500\r\n" +
		"    sni: hy2-sni.example.com\r\n" +
		"    skip-cert-verify: true\r\n" +
		"\r\n" +
		"  - name: TUIC-v5\r\n" +
		"    type: tuic\r\n" +
		"    server: tuic.example.com\r\n" +
		"    port: 443\r\n" +
		"    uuid: " + testUUID + "\r\n" +
		"    password: tuic-pw\r\n" +
		"    congestion-controller: bbr\r\n" +
		"    udp-relay-mode: native\r\n" +
		"    sni: tuic-sni.example.com\r\n" +
		"    alpn: [h3]\r\n" +
		"\r\n" +
		"  - name: SOCKS-Node\r\n" +
		"    type: socks5\r\n" +
		"    server: 198.51.100.1\r\n" +
		"    port: 1080\r\n" +
		"    username: alice\r\n" +
		"    password: bob\r\n" +
		"    udp: false\r\n" +
		"\r\n" +
		"  - name: HTTPS-Proxy\r\n" +
		"    type: http\r\n" +
		"    server: proxy.example.com\r\n" +
		"    port: 8443\r\n" +
		"    username: u1\r\n" +
		"    password: p1\r\n" +
		"    tls: true\r\n" +
		"    skip-cert-verify: true\r\n" +
		"\r\n" +
		"proxy-groups:\r\n" +
		"  - name: PROXY\r\n" +
		"    type: select\r\n" +
		"    proxies:\r\n" +
		"      - VMess-WS\r\n" +
		"rules:\r\n" +
		"  - MATCH,PROXY\r\n"

	for name, body := range map[string][]byte{
		"plain-bom-crlf": []byte(yamlDoc),
		"base64-std":     []byte(base64.StdEncoding.EncodeToString([]byte(yamlDoc))),
		"base64-raw-url": []byte(base64.RawURLEncoding.EncodeToString([]byte(yamlDoc))),
	} {
		t.Run(name, func(t *testing.T) {
			res, err := parseSubscriptionDetailed(body)
			if err != nil {
				t.Fatalf("parseSubscriptionDetailed failed: %v", err)
			}
			if res.Skipped != 0 || len(res.Warnings) != 0 {
				t.Fatalf("unexpected skipped=%d warnings=%v", res.Skipped, res.Warnings)
			}
			if len(res.Nodes) != 11 {
				t.Fatalf("got %d nodes, want 11", len(res.Nodes))
			}

			byTag := map[string]map[string]any{}
			for _, node := range res.Nodes {
				byTag[node.Tag] = decodeNodeOutbound(t, node)
			}

			// Shadowsocks
			ss := byTag["🇭🇰 香港 SS, #1: fast"]
			if ss["type"] != "shadowsocks" || ss["method"] != "aes-256-gcm" || ss["password"] != "p'w#123" {
				t.Fatalf("ss mismatch: %#v", ss)
			}
			if ss["network"] != "tcp" || ss["plugin"] != "obfs-local" || ss["plugin_opts"] != "obfs=tls;obfs-host=bing.com" {
				t.Fatalf("ss plugin/network mismatch: %#v", ss)
			}

			// VMess WS
			vm := byTag["VMess-WS"]
			vmTrans := vm["transport"].(map[string]any)
			if vmTrans["type"] != "ws" || vmTrans["path"] != "/ws" || vmTrans["max_early_data"] != float64(2048) {
				t.Fatalf("vmess ws transport mismatch: %#v", vmTrans)
			}
			vmTLS := vm["tls"].(map[string]any)
			if vmTLS["server_name"] != "sni.vmess.example.com" || vmTLS["insecure"] != true {
				t.Fatalf("vmess tls mismatch: %#v", vmTLS)
			}
			if vmTLS["utls"].(map[string]any)["fingerprint"] != "firefox" {
				t.Fatalf("vmess utls mismatch: %#v", vmTLS)
			}
			if _, hasAlter := vm["alter_id"]; hasAlter {
				t.Fatalf("alterId=0 should not set alter_id: %#v", vm)
			}

			// VMess H2 & HTTP
			h2 := byTag["VMess-H2"]["transport"].(map[string]any)
			if h2["type"] != "http" || h2["path"] != "/h2" || len(h2["host"].([]any)) != 2 {
				t.Fatalf("vmess h2 transport mismatch: %#v", h2)
			}
			httpT := byTag["VMess-HTTP"]["transport"].(map[string]any)
			if httpT["type"] != "http" || httpT["method"] != "GET" || httpT["path"] != "/stream" {
				t.Fatalf("vmess http transport mismatch: %#v", httpT)
			}

			// VLESS REALITY (leading zero preserved in short-id, default chrome uTLS)
			vr := byTag["VLESS-Reality"]
			if vr["flow"] != "xtls-rprx-vision" {
				t.Fatalf("vless flow mismatch: %#v", vr)
			}
			vrTLS := vr["tls"].(map[string]any)
			if vrTLS["utls"].(map[string]any)["fingerprint"] != "chrome" {
				t.Fatalf("vless reality default uTLS mismatch: %#v", vrTLS)
			}
			reality := vrTLS["reality"].(map[string]any)
			if reality["short_id"] != "0012ab" || reality["public_key"] != "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0" {
				t.Fatalf("vless reality mismatch: %#v", reality)
			}

			// VLESS HTTPUpgrade
			vu := byTag["VLESS-HTTPUpgrade"]["transport"].(map[string]any)
			if vu["type"] != "httpupgrade" || vu["host"] != "up-host.example.com" || vu["path"] != "/upgrade" {
				t.Fatalf("vless httpupgrade mismatch: %#v", vu)
			}

			// Trojan gRPC (default TLS enabled)
			tr := byTag["Trojan-GRPC"]
			if tr["password"] != "tr-password#99" {
				t.Fatalf("trojan password mismatch: %#v", tr)
			}
			if tr["tls"].(map[string]any)["enabled"] != true || tr["transport"].(map[string]any)["service_name"] != "gun" {
				t.Fatalf("trojan mismatch: %#v", tr)
			}

			// Hysteria2
			hy2 := byTag["HY2-Hop"]
			if hy2["server_port"] != float64(20000) || hy2["up_mbps"] != float64(100) || hy2["down_mbps"] != float64(500) {
				t.Fatalf("hy2 ports/bandwidth mismatch: %#v", hy2)
			}
			if !reflect.DeepEqual(hy2["server_ports"], []any{"20000:20010", "30000:30000"}) {
				t.Fatalf("hy2 server_ports mismatch: %#v", hy2["server_ports"])
			}
			if hy2["obfs"].(map[string]any)["type"] != "salamander" {
				t.Fatalf("hy2 obfs mismatch: %#v", hy2["obfs"])
			}

			// TUIC
			tuic := byTag["TUIC-v5"]
			if tuic["congestion_control"] != "bbr" || tuic["udp_relay_mode"] != "native" {
				t.Fatalf("tuic mismatch: %#v", tuic)
			}

			// SOCKS5 & HTTP
			socks := byTag["SOCKS-Node"]
			if socks["type"] != "socks" || socks["username"] != "alice" || socks["network"] != "tcp" {
				t.Fatalf("socks mismatch: %#v", socks)
			}
			httpOut := byTag["HTTPS-Proxy"]
			if httpOut["type"] != "http" || httpOut["tls"].(map[string]any)["insecure"] != true {
				t.Fatalf("http mismatch: %#v", httpOut)
			}

			// Ensure generated sing-box config builds cleanly.
			sub := &Subscription{ID: "s1", Name: "clash", Nodes: res.Nodes}
			if _, err := generateConfig(buildInput{
				Settings: defaultSettings(), Subs: []*Subscription{sub},
				ClashAddr: "127.0.0.1:19090", ClashSecret: "x",
			}); err != nil {
				t.Fatalf("generateConfig failed: %v", err)
			}
		})
	}
}

func TestClashYAMLFlowFormatAndSameIndentSeq(t *testing.T) {
	// Zero-indent sequence under proxies:, flow maps (single- and multi-line), inline flow list,
	// Unicode escapes, IPv6 server, and Bob's apostrophe in unquoted name.
	yamlDoc := `proxies:
- {name: "🇯🇵 日本, 01: \"flow\" #tag", type: vless, server: 2001:db8::1, port: 443, uuid: ` + testUUID + `, tls: true, servername: jp.example.com, reality-opts: {public-key: pubKey123, short-id: 0a1b}, ws-opts: {path: /ws, headers: {Host: a.com}}}
- {
    name: Bob's Node # trailing comment
    , type: trojan
    , server: tr.example.com
    , port: 443
    , password: "p\"w\u0021"
    , sni: tr.example.com,
  }
- {name: "HY2-Slash", type: hysteria2, server: h.example.com, ports: "443-445/8443", password: pw, up: "1.5 Gbps", down: "200Mbps"}
proxy-groups:
- name: Auto
`
	res, err := parseSubscriptionDetailed([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("parseSubscriptionDetailed failed: %v", err)
	}
	if res.Skipped != 0 || len(res.Nodes) != 3 {
		t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
	}
	n0 := decodeNodeOutbound(t, res.Nodes[0])
	if res.Nodes[0].Tag != `🇯🇵 日本, 01: "flow" #tag` || n0["server"] != "2001:db8::1" {
		t.Fatalf("flow vless mismatch: tag=%q out=%#v", res.Nodes[0].Tag, n0)
	}
	if n0["tls"].(map[string]any)["reality"].(map[string]any)["short_id"] != "0a1b" {
		t.Fatalf("flow reality mismatch: %#v", n0["tls"])
	}
	n1 := decodeNodeOutbound(t, res.Nodes[1])
	if res.Nodes[1].Tag != "Bob's Node" || n1["password"] != `p"w!` {
		t.Fatalf("multiline flow trojan mismatch: tag=%q out=%#v", res.Nodes[1].Tag, n1)
	}
	n2 := decodeNodeOutbound(t, res.Nodes[2])
	if n2["up_mbps"] != float64(1500) || n2["down_mbps"] != float64(200) {
		t.Fatalf("hy2 gbps mismatch: %#v", n2)
	}

	// Inline flow sequence directly on the proxies: line.
	inlineDoc := `proxies: [{name: "Inline-SS", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}]`
	resInline, err := parseSubscriptionDetailed([]byte(inlineDoc))
	if err != nil || len(resInline.Nodes) != 1 || resInline.Nodes[0].Tag != "Inline-SS" {
		t.Fatalf("inline proxies list failed: res=%+v err=%v", resInline, err)
	}
}

func TestClashYAMLMixedToleranceSecurityAndNoSecretLeak(t *testing.T) {
	secret := "TOP_SECRET_CREDENTIAL_XYZ789"
	yamlDoc := `proxies:
  - name: Valid-1
    type: trojan
    server: ok1.example.com
    port: 443
    password: pw1
  - name: Bad-Plugin
    type: ss
    server: s.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      cert: /etc/passwd
  - name: Bad-AlterID
    type: vmess
    server: v.example.com
    port: 443
    uuid: ` + secret + `
    alterId: -1
  - name: Bad-PinSHA256
    type: hysteria2
    server: h.example.com
    port: 443
    password: ` + secret + `
    pinSHA256: ` + secret + `
  - name: Bad-Fingerprint
    type: hysteria2
    server: h.example.com
    port: 443
    password: ` + secret + `
    fingerprint: ` + secret + `
  - name: Bad-HostPath
    type: vless
    server: vl.example.com
    port: 443
    uuid: ` + secret + `
    certificate_path: /etc/shadow
  - name: Bad-SSH
    type: ssh
    server: ssh.example.com
    port: 22
    password: ` + secret + `
  - name: Bad-Unsupported
    type: snell
    server: snell.example.com
    port: 443
    psk: ` + secret + `
  - name: Bad-SOCKS-TLS
    type: socks5
    server: socks.example.com
    port: 1080
    password: ` + secret + `
    tls: true
  - {name: Broken-Flow, type: ss, password: ` + secret + `
  - name: Valid-2
    type: ss
    server: ok2.example.com
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: pw2
`
	res, err := parseSubscriptionDetailed([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("mixed Clash YAML should succeed: %v", err)
	}
	if len(res.Nodes) != 2 || res.Nodes[0].Tag != "Valid-1" || res.Nodes[1].Tag != "Valid-2" {
		t.Fatalf("unexpected valid nodes: %+v", res.Nodes)
	}
	if res.Skipped != 9 || len(res.Warnings) != 9 {
		t.Fatalf("skipped=%d warnings=%v, want 9", res.Skipped, res.Warnings)
	}
	for _, w := range res.Warnings {
		lower := strings.ToLower(w)
		if strings.Contains(lower, strings.ToLower(secret)) || strings.Contains(w, "/etc/passwd") || strings.Contains(w, "/etc/shadow") {
			t.Fatalf("warning leaked secret or host path: %q", w)
		}
	}
}

func TestClashYAMLDedupNumberingAndKeywordFilter(t *testing.T) {
	yamlDoc := `proxies:
  - name: 香港节点
    type: trojan
    server: hk1.example.com
    port: 443
    password: pw1
  - name: 香港节点
    type: trojan
    server: hk1.example.com
    port: 443
    password: pw1
  - name: 香港节点
    type: trojan
    server: hk2.example.com
    port: 443
    password: pw2
  - name: 剩余流量: 100GB
    type: trojan
    server: info.example.com
    port: 443
    password: pw3
  - name: 到期时间: 2099-01-01
    type: trojan
    server: info2.example.com
    port: 443
    password: pw4
`
	res, err := parseSubscriptionDetailed([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("parseSubscriptionDetailed failed: %v", err)
	}
	wantTags := []string{"香港节点", "香港节点 2", "剩余流量: 100GB", "到期时间: 2099-01-01"}
	var gotTags []string
	for _, n := range res.Nodes {
		gotTags = append(gotTags, n.Tag)
		obj := decodeNodeOutbound(t, n)
		if obj["tag"] != n.Tag {
			t.Fatalf("raw tag %v != node tag %q", obj["tag"], n.Tag)
		}
	}
	if !reflect.DeepEqual(gotTags, wantTags) {
		t.Fatalf("tags = %v, want %v", gotTags, wantTags)
	}

	filtered, err := filterNodesByKeywords(res.Nodes, []string{"剩余流量", "到期"})
	if err != nil {
		t.Fatalf("filterNodesByKeywords failed: %v", err)
	}
	if len(filtered) != 2 || filtered[0].Tag != "香港节点" || filtered[1].Tag != "香港节点 2" {
		t.Fatalf("filtered nodes = %+v", filtered)
	}
}

func TestClashYAMLEmptyOverLimitAndDeepNestingProtection(t *testing.T) {
	t.Run("empty flow list", func(t *testing.T) {
		_, err := parseSubscription([]byte("proxies: []\n"))
		if err == nil || !strings.Contains(err.Error(), "没有找到可用的节点") {
			t.Fatalf("err = %v, want empty proxies error", err)
		}
	})

	t.Run("empty block section before proxy-groups", func(t *testing.T) {
		_, err := parseSubscription([]byte("proxies:\nproxy-groups:\n  - name: G\n"))
		if err == nil || !strings.Contains(err.Error(), "没有找到可用的节点") {
			t.Fatalf("err = %v, want empty proxies error", err)
		}
	})

	t.Run("all skipped summarizes without leaking secret", func(t *testing.T) {
		secret := "ALL_SKIPPED_SECRET_42"
		doc := "proxies:\n" +
			"  - {name: a, type: ssr, server: a.com, port: 443, password: " + secret + "}\n" +
			"  - {name: b, type: wireguard, server: b.com, port: 51820, private-key: " + secret + "}\n" +
			"  - {name: c, type: snell, server: c.com, port: 443, psk: " + secret + "}\n" +
			"  - {name: d, type: vmess, server: d.com, port: 443, uuid: " + secret + ", alterId: -1}\n"
		_, err := parseSubscription([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "共跳过 4 条") {
			t.Fatalf("err = %v, want skipped summary", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret: %v", err)
		}
	})

	t.Run("over proxy limit", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("proxies:\n")
		for i := 0; i < maxClashProxies+1; i++ {
			fmt.Fprintf(&b, "  - {name: n%d, type: trojan, server: 203.0.113.1, port: 443, password: pw}\n", i)
		}
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), strconv.Itoa(maxClashProxies)) {
			t.Fatalf("err = %v, want mention of limit %d", err, maxClashProxies)
		}
	})

	t.Run("deeply nested flow input rejected", func(t *testing.T) {
		deep := "proxies: " + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "\n"
		_, err := parseSubscription([]byte(deep))
		if err == nil || !strings.Contains(err.Error(), "嵌套") {
			t.Fatalf("err = %v, want depth error", err)
		}
	})

	t.Run("deeply nested block input rejected", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("proxies:\n  - name: deep\n")
		for i := 0; i < 30; i++ {
			b.WriteString(strings.Repeat("  ", i+2))
			fmt.Fprintf(&b, "k%d:\n", i)
		}
		b.WriteString(strings.Repeat("  ", 32) + "leaf: 1\n")
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "嵌套") {
			t.Fatalf("err = %v, want depth error", err)
		}
	})

	t.Run("proxies section after large header and nested proxy-groups", func(t *testing.T) {
		header := "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - HK\n" +
			strings.Repeat("# padding comment line for header > 4KB\n", 150)
		doc := header + "proxies:\n  - name: LateNode\n    type: trojan\n    server: late.example.com\n    port: 443\n    password: pw\n"
		nodes, err := parseSubscription([]byte(doc))
		if err != nil || len(nodes) != 1 || nodes[0].Tag != "LateNode" {
			t.Fatalf("late proxies failed: nodes=%+v err=%v", nodes, err)
		}
	})

	t.Run("edge cases reality empty opts mport only ws httpupgrade and block scalar", func(t *testing.T) {
		doc := `proxies:
  - name: Empty-Reality
    type: vless
    server: r.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    reality-opts: {}
  - name: Reality-Missing-PubKey
    type: vless
    server: r2.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    reality-opts:
      short-id: abcd
  - name: Bad-Obfs-Inject
    type: ss
    server: s.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    plugin: obfs-local
    plugin-opts:
      mode: tls
      host: "a.com;cert=/etc/passwd"
  - name: HY2-MPortOnly
    type: hysteria2
    server: hy.example.com
    mport: 30000-30010
    password: pw
    up: "50 Mbps"
    note: |
      ignored multiline note
      line 2
  - name: VLESS-WS-Upgrade
    type: vless
    server: up.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      path: /ws-up
      v2ray-http-upgrade: true
      headers:
        Host: ws-up.example.com
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if res.Skipped != 2 || len(res.Nodes) != 3 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		emptyReality := decodeNodeOutbound(t, res.Nodes[0])
		erTLS, ok := emptyReality["tls"].(map[string]any)
		if !ok || erTLS["enabled"] != true {
			t.Fatalf("Empty-Reality should keep normal TLS enabled, got %#v", emptyReality)
		}
		if _, hasReality := erTLS["reality"]; hasReality {
			t.Fatalf("Empty-Reality should not emit tls.reality, got %#v", erTLS)
		}
		hy2 := decodeNodeOutbound(t, res.Nodes[1])
		if hy2["server_port"] != float64(30000) || hy2["up_mbps"] != float64(50) {
			t.Fatalf("hy2 mport-only mismatch: %#v", hy2)
		}
		vu := decodeNodeOutbound(t, res.Nodes[2])
		if vu["transport"].(map[string]any)["type"] != "httpupgrade" {
			t.Fatalf("ws v2ray-http-upgrade mismatch: %#v", vu["transport"])
		}
	})

	t.Run("flow nested collections without space after colon", func(t *testing.T) {
		doc := `proxies:
  - {name: Compact-WS, type: vmess, server: ws.example.com, port: 443, uuid: ` + testUUID + `, tls: true, network: ws, alpn:[h2, http/1.1], ws-opts:{path: /ws, headers:{Host: a.com}}}
  - {name: Compact-Reality, type: vless, server: r.example.com, port: 443, uuid: ` + testUUID + `, tls: true, servername: r.example.com, reality-opts:{public-key: pubKeyCompact, short-id: 00ff}}
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("compact flow YAML failed: %v", err)
		}
		if res.Skipped != 0 || len(res.Nodes) != 2 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		ws := decodeNodeOutbound(t, res.Nodes[0])
		wsTrans := ws["transport"].(map[string]any)
		if wsTrans["type"] != "ws" || wsTrans["path"] != "/ws" {
			t.Fatalf("compact ws transport mismatch: %#v", wsTrans)
		}
		if wsTrans["headers"].(map[string]any)["Host"] != "a.com" {
			t.Fatalf("compact ws headers mismatch: %#v", wsTrans["headers"])
		}
		if !reflect.DeepEqual(ws["tls"].(map[string]any)["alpn"], []any{"h2", "http/1.1"}) {
			t.Fatalf("compact alpn mismatch: %#v", ws["tls"])
		}
		vr := decodeNodeOutbound(t, res.Nodes[1])
		vrReality := vr["tls"].(map[string]any)["reality"].(map[string]any)
		if vrReality["public_key"] != "pubKeyCompact" || vrReality["short_id"] != "00ff" {
			t.Fatalf("compact reality mismatch: %#v", vrReality)
		}
	})

	t.Run("client-fingerprint none normalized for TLS and VLESS REALITY", func(t *testing.T) {
		doc := `proxies:
  - name: VMess-FP-None
    type: vmess
    server: vm.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    client-fingerprint: none
  - name: Trojan-FP-NONE
    type: trojan
    server: tr.example.com
    port: 443
    password: pw
    client-fingerprint: NONE
  - name: HTTP-FP-None
    type: http
    server: hp.example.com
    port: 443
    tls: true
    client-fingerprint: None
  - name: VLESS-TLS-FP-None
    type: vless
    server: vt.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    client-fingerprint: none
  - name: VLESS-Reality-FP-None
    type: vless
    server: vr.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    servername: www.example.com
    client-fingerprint: none
    reality-opts:
      public-key: pubKeyRealityNone
      short-id: abcd
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("client-fingerprint none parse failed: %v", err)
		}
		if res.Skipped != 0 || len(res.Nodes) != 5 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		for _, node := range res.Nodes[:4] {
			out := decodeNodeOutbound(t, node)
			tlsCfg := out["tls"].(map[string]any)
			if _, hasUTLS := tlsCfg["utls"]; hasUTLS {
				t.Fatalf("node %q with client-fingerprint: none should omit utls, got %#v", node.Tag, tlsCfg)
			}
		}
		vr := decodeNodeOutbound(t, res.Nodes[4])
		vrTLS := vr["tls"].(map[string]any)
		utlsCfg, ok := vrTLS["utls"].(map[string]any)
		if !ok || utlsCfg["enabled"] != true || utlsCfg["fingerprint"] != "chrome" {
			t.Fatalf("VLESS REALITY with client-fingerprint: none should fall back to chrome uTLS, got %#v", vrTLS)
		}
	})

	t.Run("looksLikeClashYAML handles direct UTF-8 BOM", func(t *testing.T) {
		if !looksLikeClashYAML([]byte("\xef\xbb\xbfproxies:\n  - name: a\n")) {
			t.Fatalf("looksLikeClashYAML should accept UTF-8 BOM directly")
		}
	})
}

func TestClashYAMLLegacyWSAndVMessAlterID(t *testing.T) {
	doc := `proxies:
  - name: Legacy-WS-Only
    type: vmess
    server: ws1.example.com
    port: 443
    uuid: ` + testUUID + `
    alterId: 64
    tls: true
    network: ws
    ws-path: /legacy?ed=2048
    ws-headers:
      Host: legacy.example.com
      X-Legacy: one
  - name: Legacy-WS-Merged
    type: vless
    server: ws2.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-path: /ignored
    ws-headers:
      Host: old.example.com
      X-Keep: yes
    ws-opts:
      path: /new
      headers:
        host: new.example.com
  - name: Legacy-WS-EmptyOptsHost
    type: trojan
    server: ws3.example.com
    port: 443
    password: pw
    network: ws
    ws-path: /fallback
    ws-headers:
      Host: fallback.example.com
    ws-opts:
      headers:
        Host: ""
        X-Opts: ok
  - name: VMess-AlterID-Kebab
    type: vmess
    server: vm2.example.com
    port: 80
    uuid: ` + testUUID + `
    alter-id: 16
  - name: VMess-AlterID-Snake
    type: vmess
    server: vm3.example.com
    port: 80
    uuid: ` + testUUID + `
    alter_id: 4
  - name: VMess-AlterID-Null
    type: vmess
    server: vm4.example.com
    port: 80
    uuid: ` + testUUID + `
    alterId: null
  - name: VMess-AlterID-Neg
    type: vmess
    server: vm5.example.com
    port: 80
    uuid: ` + testUUID + `
    alterId: -1
  - name: VMess-AlterID-Float
    type: vmess
    server: vm6.example.com
    port: 80
    uuid: ` + testUUID + `
    alterId: 1.5
  - name: VMess-AlterID-Text
    type: vmess
    server: vm7.example.com
    port: 80
    uuid: ` + testUUID + `
    alterId: abc
  - name: Nested-WSPath-Blocked
    type: ss
    server: s8.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    plugin: obfs-local
    plugin-opts:
      ws-path: /etc/passwd
`
	res, err := parseSubscriptionDetailed([]byte(doc))
	if err != nil {
		t.Fatalf("parseSubscriptionDetailed failed: %v", err)
	}
	if len(res.Nodes) != 6 || res.Skipped != 4 {
		t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
	}

	n0 := decodeNodeOutbound(t, res.Nodes[0])
	if n0["alter_id"] != float64(64) {
		t.Fatalf("alterId 64 not mapped: %#v", n0)
	}
	tr0 := n0["transport"].(map[string]any)
	if tr0["path"] != "/legacy" || tr0["max_early_data"] != float64(2048) {
		t.Fatalf("legacy ws-path mismatch: %#v", tr0)
	}
	hdr0 := tr0["headers"].(map[string]any)
	if hdr0["Host"] != "legacy.example.com" || hdr0["X-Legacy"] != "one" {
		t.Fatalf("legacy ws-headers mismatch: %#v", hdr0)
	}
	if n0["tls"].(map[string]any)["server_name"] != "legacy.example.com" {
		t.Fatalf("legacy ws Host should fill SNI: %#v", n0["tls"])
	}

	tr1 := decodeNodeOutbound(t, res.Nodes[1])["transport"].(map[string]any)
	if tr1["path"] != "/new" {
		t.Fatalf("ws-opts.path should win: %#v", tr1)
	}
	hdr1 := tr1["headers"].(map[string]any)
	if hdr1["Host"] != "new.example.com" || hdr1["X-Keep"] != "yes" {
		t.Fatalf("ws-opts.headers precedence mismatch: %#v", hdr1)
	}

	tr2 := decodeNodeOutbound(t, res.Nodes[2])["transport"].(map[string]any)
	if tr2["path"] != "/fallback" {
		t.Fatalf("empty ws-opts.path should fall back: %#v", tr2)
	}
	hdr2 := tr2["headers"].(map[string]any)
	if hdr2["Host"] != "fallback.example.com" || hdr2["X-Opts"] != "ok" {
		t.Fatalf("empty ws-opts Host should fall back to ws-headers: %#v", hdr2)
	}

	if decodeNodeOutbound(t, res.Nodes[3])["alter_id"] != float64(16) {
		t.Fatalf("alter-id 16 mismatch")
	}
	if decodeNodeOutbound(t, res.Nodes[4])["alter_id"] != float64(4) {
		t.Fatalf("alter_id 4 mismatch")
	}
	if _, hasAlter := decodeNodeOutbound(t, res.Nodes[5])["alter_id"]; hasAlter {
		t.Fatalf("null alterId should omit alter_id")
	}
	for _, w := range res.Warnings[:3] {
		if !strings.Contains(w, "vmess alterId 格式不对") {
			t.Fatalf("unexpected alterId warning: %q", w)
		}
	}
	if !strings.Contains(res.Warnings[3], "宿主机路径字段") {
		t.Fatalf("nested ws-path should be rejected, got %q", res.Warnings[3])
	}
}

func TestClashYAMLAnyTLSAndEmptyReality(t *testing.T) {
	secret := "ANYTLS_SECRET_999"
	doc := `proxies:
  - name: AnyTLS-Full
    type: anytls
    server: any.example.com
    port: 443
    password: pw-any
    sni: any-sni.example.com
    alpn: [h2, http/1.1]
    client-fingerprint: chrome
    skip-cert-verify: true
    udp: false
    idle-session-check-interval: 30
    idle-session-timeout: 1m30s
    min-idle-session: 2
    padding-scheme:
      - "stop=8"
      - "0=30-30"
  - name: AnyTLS-FP-None
    type: anytls
    server: any2.example.com
    port: 8443
    password: pw2
    idle_session_check_interval: "45"
    idle_session_timeout: 60
    min_idle_session: 0
    client-fingerprint: none
  - name: AnyTLS-NoPass
    type: anytls
    server: any3.example.com
    port: 443
  - name: AnyTLS-BadCheckInterval
    type: anytls
    server: any4.example.com
    port: 443
    password: ` + secret + `
    idle-session-check-interval: -5
  - name: AnyTLS-BadTimeout
    type: anytls
    server: any5.example.com
    port: 443
    password: ` + secret + `
    idle-session-timeout: 3d
  - name: AnyTLS-BadMinIdle
    type: anytls
    server: any6.example.com
    port: 443
    password: ` + secret + `
    min-idle-session: -2
  - name: AnyTLS-BadPin
    type: anytls
    server: any7.example.com
    port: 443
    password: ` + secret + `
    pinSHA256: abcdef
  - name: AnyTLS-HostPath
    type: anytls
    server: any8.example.com
    port: 443
    password: ` + secret + `
    certificate_path: /etc/passwd
  - name: VLESS-NullReality-TLS
    type: vless
    server: v1.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    reality-opts: null
  - name: VLESS-EmptyReality-NoTLS
    type: vless
    server: v2.example.com
    port: 80
    uuid: ` + testUUID + `
    reality-opts: {}
  - name: VLESS-NonMapReality
    type: vless
    server: v3.example.com
    port: 443
    uuid: ` + testUUID + `
    reality-opts: "invalid"
`
	res, err := parseSubscriptionDetailed([]byte(doc))
	if err != nil {
		t.Fatalf("parseSubscriptionDetailed failed: %v", err)
	}
	if len(res.Nodes) != 4 || res.Skipped != 7 {
		t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
	}

	full := decodeNodeOutbound(t, res.Nodes[0])
	if full["type"] != "anytls" || full["password"] != "pw-any" || full["server_port"] != float64(443) {
		t.Fatalf("anytls full mismatch: %#v", full)
	}
	if full["idle_session_check_interval"] != "30s" || full["idle_session_timeout"] != "1m30s" || full["min_idle_session"] != float64(2) {
		t.Fatalf("anytls idle options mismatch: %#v", full)
	}
	if _, hasNet := full["network"]; hasNet {
		t.Fatalf("anytls should not emit network: %#v", full)
	}
	if _, hasPad := full["padding_scheme"]; hasPad {
		t.Fatalf("anytls should not emit padding_scheme: %#v", full)
	}
	if _, hasPadDash := full["padding-scheme"]; hasPadDash {
		t.Fatalf("anytls should not emit padding-scheme: %#v", full)
	}
	fullTLS := full["tls"].(map[string]any)
	if fullTLS["enabled"] != true || fullTLS["server_name"] != "any-sni.example.com" || fullTLS["insecure"] != true {
		t.Fatalf("anytls tls mismatch: %#v", fullTLS)
	}
	if fullTLS["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatalf("anytls utls mismatch: %#v", fullTLS)
	}
	if err := validateOutboundSafety("anytls", full); err != nil {
		t.Fatalf("anytls failed validateOutboundSafety: %v", err)
	}

	second := decodeNodeOutbound(t, res.Nodes[1])
	if second["idle_session_check_interval"] != "45s" || second["idle_session_timeout"] != "60s" || second["min_idle_session"] != float64(0) {
		t.Fatalf("anytls snake/string options mismatch: %#v", second)
	}
	if _, hasUTLS := second["tls"].(map[string]any)["utls"]; hasUTLS {
		t.Fatalf("anytls client-fingerprint none should omit utls: %#v", second["tls"])
	}

	v1 := decodeNodeOutbound(t, res.Nodes[2])
	if _, hasReality := v1["tls"].(map[string]any)["reality"]; hasReality {
		t.Fatalf("reality-opts null should not emit reality: %#v", v1["tls"])
	}
	v2 := decodeNodeOutbound(t, res.Nodes[3])
	if _, hasTLS := v2["tls"]; hasTLS {
		t.Fatalf("reality-opts {} without tls should not emit tls: %#v", v2)
	}

	for _, w := range res.Warnings {
		if strings.Contains(w, secret) || strings.Contains(w, "/etc/passwd") {
			t.Fatalf("warning leaked secret or path: %q", w)
		}
	}
}

func TestClashYAMLDialerProxyResolutionAndSafety(t *testing.T) {
	t.Run("forward ref chain keeps target selectable and maps detour", func(t *testing.T) {
		doc := `proxies:
  - name: Exit
    type: vless
    server: exit.example.com
    port: 443
    uuid: ` + testUUID + `
    dialer-proxy: Mid
  - name: Mid
    type: trojan
    server: mid.example.com
    port: 443
    password: pw
    dialer_proxy: Relay
  - name: Relay
    type: ss
    server: relay.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: Relay
    type: ss
    server: relay.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 3 || res.Skipped != 0 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		byTag := map[string]Node{}
		for _, n := range res.Nodes {
			if n.Helper {
				t.Fatalf("referenced node %q should remain selectable (Helper=false)", n.Tag)
			}
			byTag[n.Tag] = n
		}
		if decodeNodeOutbound(t, byTag["Exit"])["detour"] != "Mid" {
			t.Fatalf("Exit detour mismatch: %s", byTag["Exit"].Raw)
		}
		if decodeNodeOutbound(t, byTag["Mid"])["detour"] != "Relay" {
			t.Fatalf("Mid detour mismatch: %s", byTag["Mid"].Raw)
		}
		if _, hasDetour := decodeNodeOutbound(t, byTag["Relay"])["detour"]; hasDetour {
			t.Fatalf("Relay should not have detour")
		}
	})

	t.Run("rejects distinct outbound dedup collision when dialer-proxy differs", func(t *testing.T) {
		doc := `proxies:
  - name: Base
    type: ss
    server: base.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw1
  - name: Exit
    type: ss
    server: exit.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw2
  - name: Exit
    type: ss
    server: exit.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw2
    dialer-proxy: Base
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 3 {
			t.Fatalf("got %d nodes, want 3 (Exit and Exit 2 must not collapse)", len(res.Nodes))
		}
		if res.Nodes[2].Tag != "Exit 2" || decodeNodeOutbound(t, res.Nodes[2])["detour"] != "Base" {
			t.Fatalf("Exit 2 mismatch: tag=%q raw=%s", res.Nodes[2].Tag, res.Nodes[2].Raw)
		}
	})

	t.Run("rejects missing external skipped cycle lollipop cascade ambiguous and non-scalar", func(t *testing.T) {
		secret := "DIALER_SECRET_42"
		doc := `proxies:
  - name: Keep
    type: ss
    server: keep.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ok
  - name: BadTarget
    type: snell
    server: bad.example.com
    port: 443
    psk: ` + secret + `
  - name: ViaExternal
    type: ss
    server: e1.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: PROXY
  - name: ViaSkipped
    type: ss
    server: e2.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: BadTarget
  - name: CascadeFromSkipped
    type: ss
    server: e3.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: ViaSkipped
  - name: SelfLoop
    type: ss
    server: e4.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: SelfLoop
  - name: CycA
    type: ss
    server: e5.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: CycB
  - name: CycB
    type: ss
    server: e6.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: CycA
  - name: LollipopHead
    type: ss
    server: e7.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: CycA
  - name: Dup
    type: ss
    server: d1.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw1
  - name: Dup
    type: ss
    server: d2.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw2
  - name: ViaDup
    type: ss
    server: e8.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: Dup
  - name: NonScalarDialer
    type: ss
    server: e9.example.com
    port: 8388
    cipher: aes-256-gcm
    password: ` + secret + `
    dialer-proxy: [Keep]
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 3 || res.Skipped != 10 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		joined := strings.Join(res.Warnings, "\n")
		for _, want := range []string{"目标节点不存在", "循环依赖", "级联跳过", "名称不唯一", "dialer-proxy 格式不对"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("warnings missing %q:\n%s", want, joined)
			}
		}
		if strings.Contains(joined, secret) {
			t.Fatalf("warnings leaked secret:\n%s", joined)
		}
	})
}

func TestClashYAMLFlowBracketsAndFoldedScalars(t *testing.T) {
	t.Run("flow map values allow right brackets without breaking flow arrays", func(t *testing.T) {
		doc := `proxies:
  - {name: 🇭🇰 香港 [01], type: ss, server: hk.example.com, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: [VIP] 节点 [A], type: vless, server: vip.example.com, port: 443, uuid: ` + testUUID + `, tls: true, alpn: [h2, http/1.1]}
  - {name: [SG] [02], type: trojan, server: sg.example.com, port: 443, password: pw}
  - {server: end.example.com, port: 443, type: trojan, password: pw, name: 🇯🇵 日本 [09]}
  - {name: BadArray, type: ss, server: b.example.com, port: 8388, cipher: aes-256-gcm, password: pw, alpn: [h2, http/1.1] junk}
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 4 || res.Skipped != 1 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		wantTags := []string{"🇭🇰 香港 [01]", "[VIP] 节点 [A]", "[SG] [02]", "🇯🇵 日本 [09]"}
		for i, want := range wantTags {
			if res.Nodes[i].Tag != want {
				t.Fatalf("node %d tag = %q, want %q", i, res.Nodes[i].Tag, want)
			}
		}
		vipTLS := decodeNodeOutbound(t, res.Nodes[1])["tls"].(map[string]any)
		if !reflect.DeepEqual(vipTLS["alpn"], []any{"h2", "http/1.1"}) {
			t.Fatalf("alpn array broken: %#v", vipTLS["alpn"])
		}
	})

	t.Run("folded multiline plain scalars and boundary stops", func(t *testing.T) {
		doc := `proxies:
  - name: 这是一个用于模拟 yaml.v3 八十列折行的超长节点名称第一行
      第二行续接内容
    type: vless
    server: long.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      path: /very/long/ws/path/segment/one/two/three
        /four/five # end comment
      headers:
        Host: long.example.com
    reality-opts:
      public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI
        -T4E7RoLJS0
      short-id: 00ab
    note: ref https://example.com/a
      foo:bar
  - name: BadMisalignedTLS
    type: vless
    server: b0.example.com
    port: 443
    uuid: ` + testUUID + `
    note: foo
      tls: true
  - name: BadMisalignedHostPath
    type: vless
    server: b0b.example.com
    port: 443
    uuid: ` + testUUID + `
    note: foo
      certificate_path: /etc/passwd
  - name: BadMisalignedTrailingColon
    type: ss
    server: b0c.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    note: foo
      bar:
  - name: BadAfterComment # inline comment
      unexpected
    type: ss
    server: b1.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: BadAfterBlank

      unexpected
    type: ss
    server: b2.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: "Quoted"
      unexpected
    type: ss
    server: b3.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 1 || res.Skipped != 6 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		for _, w := range res.Warnings {
			if !strings.Contains(w, "YAML 映射缩进不一致") {
				t.Fatalf("expected indent mismatch warning, got %q", w)
			}
			if strings.Contains(w, "/etc/passwd") {
				t.Fatalf("warning leaked path: %q", w)
			}
		}
		items, itemErrs, fatalErr := parseClashYAMLProxies(doc)
		if fatalErr != nil || itemErrs[0] != nil {
			t.Fatalf("first item should parse cleanly: err=%v fatal=%v", itemErrs[0], fatalErr)
		}
		if got := anyToString(items[0]["note"]); got != "ref https://example.com/a foo:bar" {
			t.Fatalf("url and foo:bar continuation mismatch: %q", got)
		}
		if res.Nodes[0].Tag != "这是一个用于模拟 yaml.v3 八十列折行的超长节点名称第一行 第二行续接内容" {
			t.Fatalf("folded name mismatch: %q", res.Nodes[0].Tag)
		}
		out := decodeNodeOutbound(t, res.Nodes[0])
		if out["transport"].(map[string]any)["path"] != "/very/long/ws/path/segment/one/two/three /four/five" {
			t.Fatalf("folded path mismatch: %#v", out["transport"])
		}
		if out["tls"].(map[string]any)["reality"].(map[string]any)["public_key"] != "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI -T4E7RoLJS0" {
			t.Fatalf("folded public-key mismatch: %#v", out["tls"])
		}
	})
}

func TestClashYAMLAnchorsAliasesAndMergeKeys(t *testing.T) {
	t.Run("top-level anchors merges precedence deep copy and flow anchors", func(t *testing.T) {
		doc := `x-ws: &ws_common
  path: /shared-ws
  headers:
    Host: shared.example.com
x-a: &proto_a
  port: 8443
  cipher: chacha20-ietf-poly1305
x-b: &proto_b
  port: 9443
  cipher: aes-128-gcm
  password: from-b
x-base: &base
  type: vmess
  port: 443
  tls: true
  network: ws
  ws-opts: *ws_common
x-flow: &flow_defs {ws: &ws_flow {path: /flow-ws, headers: {Host: flow.example.com}}}
proxies:
  - <<: *base
    name: Merged-1
    server: m1.example.com
    uuid: ` + testUUID + `
  - port: 2053
    <<: *base
    name: Override-Before-Merge
    server: m2.example.com
    uuid: ` + testUUID + `
    ws-opts: *ws_flow
  - &node_anchor
    type: ss
    server: ss1.example.com
    <<: [*proto_a, *proto_b]
    name: Multi-Merge
  - <<: *node_anchor
    name: Cloned-Node
    server: ss2.example.com
  - {<<: *proto_b, type: ss, name: Flow-Merged, server: fm.example.com, "<<": literal-val}
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("parseSubscriptionDetailed failed: %v", err)
		}
		if len(res.Nodes) != 5 || res.Skipped != 0 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}

		m1 := decodeNodeOutbound(t, res.Nodes[0])
		if m1["server_port"] != float64(443) || m1["transport"].(map[string]any)["path"] != "/shared-ws" {
			t.Fatalf("Merged-1 mismatch: %#v", m1)
		}
		m2 := decodeNodeOutbound(t, res.Nodes[1])
		if m2["server_port"] != float64(2053) || m2["transport"].(map[string]any)["path"] != "/flow-ws" {
			t.Fatalf("Override-Before-Merge mismatch: %#v", m2)
		}
		mm := decodeNodeOutbound(t, res.Nodes[2])
		if mm["server_port"] != float64(8443) || mm["method"] != "chacha20-ietf-poly1305" || mm["password"] != "from-b" {
			t.Fatalf("Multi-Merge precedence mismatch: %#v", mm)
		}
		cloned := decodeNodeOutbound(t, res.Nodes[3])
		if cloned["server"] != "ss2.example.com" || cloned["method"] != "chacha20-ietf-poly1305" {
			t.Fatalf("Cloned-Node mismatch: %#v", cloned)
		}
		fm := decodeNodeOutbound(t, res.Nodes[4])
		if fm["server_port"] != float64(9443) || fm["method"] != "aes-128-gcm" {
			t.Fatalf("Flow-Merged mismatch: %#v", fm)
		}
	})

	t.Run("undefined circular non-map merge and bad alias syntax skip explicitly", func(t *testing.T) {
		doc := `x-str: &scalar_val hello
proxies:
  - name: Good
    type: ss
    server: good.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: Missing-Alias
    type: vmess
    server: a.example.com
    port: 443
    uuid: ` + testUUID + `
    network: ws
    ws-opts: *ws_missing
  - name: Self-Cycle
    type: vmess
    server: b.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts: &loop
      path: /ws
      self: *loop
  - <<: *scalar_val
    name: NonMap-Merge
    type: ss
    server: c.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - <<: [*scalar_val]
    name: NonMap-Merge-List
    type: ss
    server: d.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: Bad-Alias-Trailing
    type: vmess
    server: e.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts: *scalar_val extra
  - name: Empty-Anchor
    type: ss
    server: f.example.com
    port: 8388
    cipher: aes-256-gcm
    password: &
  - name: Empty-Alias
    type: ss
    server: g.example.com
    port: 8388
    cipher: aes-256-gcm
    password: *
  - &self_node
    name: Self-Node-Alias
    type: ss
    server: h.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    dialer-proxy: *self_node
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 1 || res.Nodes[0].Tag != "Good" || res.Skipped != 8 {
			t.Fatalf("got nodes=%+v skipped=%d warnings=%v", res.Nodes, res.Skipped, res.Warnings)
		}
		joined := strings.Join(res.Warnings, "\n")
		for _, want := range []string{"未定义的 YAML 锚点", "循环引用", "合并键 <<", "多余内容", "锚点名称为空", "别名名称为空"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("warnings missing %q:\n%s", want, joined)
			}
		}
	})

	t.Run("anchor bomb rejected", func(t *testing.T) {
		bomb := `x-a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
x-b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
x-c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
x-d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
x-e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
x-f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
proxies:
  - {name: boom, type: ss, server: s.example.com, port: 8388, cipher: aes-256-gcm, password: pw, extra: *f}
`
		_, err := parseSubscription([]byte(bomb))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("nested standalone anchors and aliases plus depth protection", func(t *testing.T) {
		doc := `proxies:
  - name: Nested-Anchor-Owner
    type: vmess
    server: n1.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      &ws_nested
      path: /nested-ws
      headers:
        Host: nested.example.com
    note:
      |-
      nested block note
  - name: Nested-Alias-User
    type: vmess
    server: n2.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      *ws_nested
  - name: Nested-Flow-Anchor
    type: vmess
    server: n3.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      &ws_nested_flow {path: /nested-flow}
  - name: Nested-Alias-Copy
    type: vmess
    server: n4.example.com
    port: 443
    uuid: ` + testUUID + `
    tls: true
    network: ws
    ws-opts:
      &ws_nested_copy *ws_nested_flow
  - name:
      &nested_plain Nested-Plain-Anchor
    type: ss
    server: n5.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    note:
      &nested_note_scalar |
      line A
  - name: Bad-Nested-Alias-Trailing
    type: vmess
    server: e1.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts:
      *ws_nested extra
  - name: Bad-Nested-Anchor-Alias-Trailing
    type: vmess
    server: e2.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts:
      &bad_copy *ws_nested extra
  - name: Bad-Nested-Anchor-Mapping
    type: vmess
    server: e3.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts:
      &bad_map path: /ws
  - name: Bad-Nested-Empty-Anchor
    type: ss
    server: e4.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    extra:
      &
  - name: Bad-Nested-Empty-Alias
    type: ss
    server: e5.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    extra:
      &bad_empty_alias *
  - name: Bad-Nested-Cycle
    type: vmess
    server: e6.example.com
    port: 443
    uuid: ` + testUUID + `
    ws-opts:
      &cyc_nested
      self: *cyc_nested
`
		res, err := parseSubscriptionDetailed([]byte(doc))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 5 || res.Skipped != 6 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
		if decodeNodeOutbound(t, res.Nodes[0])["transport"].(map[string]any)["path"] != "/nested-ws" {
			t.Fatalf("Nested-Anchor-Owner mismatch: %s", res.Nodes[0].Raw)
		}
		if decodeNodeOutbound(t, res.Nodes[1])["transport"].(map[string]any)["path"] != "/nested-ws" {
			t.Fatalf("Nested-Alias-User mismatch: %s", res.Nodes[1].Raw)
		}
		if decodeNodeOutbound(t, res.Nodes[2])["transport"].(map[string]any)["path"] != "/nested-flow" {
			t.Fatalf("Nested-Flow-Anchor mismatch: %s", res.Nodes[2].Raw)
		}
		if decodeNodeOutbound(t, res.Nodes[3])["transport"].(map[string]any)["path"] != "/nested-flow" {
			t.Fatalf("Nested-Alias-Copy mismatch: %s", res.Nodes[3].Raw)
		}
		if res.Nodes[4].Tag != "Nested-Plain-Anchor" {
			t.Fatalf("Nested-Plain-Anchor tag = %q", res.Nodes[4].Tag)
		}
		joined := strings.Join(res.Warnings, "\n")
		for _, want := range []string{"多余内容", "锚点后不支持直接跟映射", "锚点名称为空", "别名名称为空", "循环引用"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("warnings missing %q:\n%s", want, joined)
			}
		}

		var stacked strings.Builder
		stacked.WriteString("x:\n")
		for i := 0; i < maxClashYAMLDepth+10; i++ {
			fmt.Fprintf(&stacked, "  &a%d\n", i)
		}
		stacked.WriteString("  k: v\nproxies:\n  - {name: ok, type: ss, server: s.example.com, port: 8388, cipher: aes-256-gcm, password: pw}\n")
		if _, err := parseSubscription([]byte(stacked.String())); err == nil || !strings.Contains(err.Error(), "嵌套") {
			t.Fatalf("stacked standalone anchors in header: err = %v, want depth rejection", err)
		}

		var stackedInProxy strings.Builder
		stackedInProxy.WriteString("proxies:\n  - name: p\n    type: ss\n    server: s.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n    extra:\n")
		for i := 0; i < maxClashYAMLDepth+10; i++ {
			fmt.Fprintf(&stackedInProxy, "      &p%d\n", i)
		}
		stackedInProxy.WriteString("      k: v\n")
		if _, err := parseSubscription([]byte(stackedInProxy.String())); err == nil || !strings.Contains(err.Error(), "嵌套") {
			t.Fatalf("stacked standalone anchors in proxy: err = %v, want depth rejection", err)
		}
	})
}

func TestClashYAMLBlockScalarAndSeqItem(t *testing.T) {
	headerCases := []struct {
		in     string
		style  byte
		chomp  byte
		indent int
		ok     bool
	}{
		{"|", '|', 0, 0, true},
		{"|-", '|', '-', 0, true},
		{"|+", '|', '+', 0, true},
		{">", '>', 0, 0, true},
		{">-", '>', '-', 0, true},
		{">+", '>', '+', 0, true},
		{"|2", '|', 0, 2, true},
		{"|-2", '|', '-', 2, true},
		{"|2-", '|', '-', 2, true},
		{">2+", '>', '+', 2, true},
		{">+4", '>', '+', 4, true},
		{"|2 # comment", '|', 0, 2, true},
		{"|0", 0, 0, 0, false},
		{"|12", 0, 0, 0, false},
		{"|22", 0, 0, 0, false},
		{"|+-", 0, 0, 0, false},
		{"|2x", 0, 0, 0, false},
		{"| bad", 0, 0, 0, false},
		{"|2 bad", 0, 0, 0, false},
		{"", 0, 0, 0, false},
		{"plain", 0, 0, 0, false},
	}
	for _, tc := range headerCases {
		style, chomp, indent, ok := parseBlockScalarHeader(tc.in)
		if ok != tc.ok || style != tc.style || chomp != tc.chomp || indent != tc.indent {
			t.Fatalf("parseBlockScalarHeader(%q) = (%q,%q,%d,%v), want (%q,%q,%d,%v)",
				tc.in, style, chomp, indent, ok, tc.style, tc.chomp, tc.indent, tc.ok)
		}
	}

	doc := `proxies:
  - name: Block-Scalar-Test
    type: ss
    server: bs.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    note: |2
        indented first
      second
    seqnotes:
      - |
        seq line 1
        seq line 2
      - >-
        folded 1
        folded 2
      - |2
          keep two
        normal
      - |+
        keep trailing

      - end
`
	items, errs, fatal := parseClashYAMLProxies(doc)
	if fatal != nil || len(errs) != 0 || len(items) != 1 {
		t.Fatalf("parseClashYAMLProxies failed: items=%d errs=%v fatal=%v", len(items), errs, fatal)
	}
	if got := anyToString(items[0]["note"]); got != "  indented first\nsecond\n" {
		t.Fatalf("explicit indent block scalar = %q", got)
	}
	seqNotes := items[0]["seqnotes"].([]any)
	wantSeq := []string{
		"seq line 1\nseq line 2\n",
		"folded 1 folded 2",
		"  keep two\nnormal\n",
		"keep trailing\n\n",
		"end",
	}
	for i, want := range wantSeq {
		if got := anyToString(seqNotes[i]); got != want {
			t.Fatalf("seqnotes[%d] = %q, want %q", i, got, want)
		}
	}
}

func TestClashYAMLHelpersLowCoverageBranches(t *testing.T) {
	t.Run("scalarAsBool", func(t *testing.T) {
		cases := []struct {
			in   any
			want bool
			ok   bool
		}{
			{true, true, true},
			{false, false, true},
			{yamlScalar{raw: "true"}, true, true},
			{yamlScalar{raw: " FALSE "}, false, true},
			{yamlScalar{raw: "yes"}, false, false},
			{yamlScalar{raw: ""}, false, false},
			{123, false, false},
		}
		for _, tc := range cases {
			got, ok := scalarAsBool(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("scalarAsBool(%#v) = (%v,%v), want (%v,%v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}
	})

	t.Run("scanDoubleQuoted escapes and errors", func(t *testing.T) {
		valid := `"\"\\\/\n\r\t\b\f\a\v\e\0\ \x41\u0042\uD83D\uDE00\U0001F601\q"`
		got, next, err := scanDoubleQuoted(valid, 0)
		if err != nil || next != len(valid) {
			t.Fatalf("scanDoubleQuoted valid failed: got=%q next=%d err=%v", got, next, err)
		}
		want := "\"\\/\n\r\t\b\f\a\v\x1b\x00 AB😀😁q"
		if got != want {
			t.Fatalf("scanDoubleQuoted got=%q, want=%q", got, want)
		}

		for _, bad := range []string{
			`"unclosed`,
			`"trailing\`,
			`"\x1"`,
			`"\xzz"`,
			`"\u12"`,
			`"\uZZZZ"`,
			`"\U1234"`,
			`"\UFFFFFFFF"`,
		} {
			if _, _, err := scanDoubleQuoted(bad, 0); err == nil {
				t.Fatalf("scanDoubleQuoted(%q) expected error", bad)
			}
		}
	})

	t.Run("clashInt variants", func(t *testing.T) {
		m := map[string]any{
			"int":      42,
			"int64":    int64(99),
			"str":      " 7 ",
			"empty":    "   ",
			"badstr":   "nope",
			"sc_ok":    yamlScalar{raw: "12"},
			"sc_null":  yamlScalar{raw: "null"},
			"sc_bad":   yamlScalar{raw: "1.2"},
			"bool_bad": true,
		}
		check := func(key string, wantVal int, wantHas, wantErr bool) {
			v, has, err := clashInt(m, key)
			if v != wantVal || has != wantHas || (err != nil) != wantErr {
				t.Fatalf("clashInt(%q) = (%d,%v,%v), want (%d,%v,err=%v)", key, v, has, err, wantVal, wantHas, wantErr)
			}
		}
		check("missing", 0, false, false)
		check("int", 42, true, false)
		check("int64", 99, true, false)
		check("str", 7, true, false)
		check("empty", 0, false, false)
		check("badstr", 0, true, true)
		check("sc_ok", 12, true, false)
		check("sc_null", 0, false, false)
		check("sc_bad", 0, true, true)
		check("bool_bad", 0, true, true)
	})
}

func TestClashYAMLExpandedBytesBudget(t *testing.T) {
	t.Run("large scalar alias bomb rejected", func(t *testing.T) {
		pad := strings.Repeat("A", 128*1024)
		var b strings.Builder
		b.WriteString("x-pad: &pad ")
		b.WriteString(pad)
		b.WriteString("\nproxies:\n")
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&b, "  - {name: p%d, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: pw, note: *pad}\n", i)
		}
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("large merge key expansion rejected", func(t *testing.T) {
		pad := strings.Repeat("B", 128*1024)
		var b strings.Builder
		b.WriteString("x-base: &base\n  type: ss\n  server: 203.0.113.1\n  port: 8388\n  cipher: aes-256-gcm\n  password: pw\n  pad: ")
		b.WriteString(pad)
		b.WriteString("\nproxies:\n")
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&b, "  - <<: *base\n    name: m%d\n", i)
		}
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("nested scalar anchor multiplier with small node count rejected", func(t *testing.T) {
		pad := strings.Repeat("C", 64*1024)
		rowRefs := strings.TrimSuffix(strings.Repeat("*pad, ", 10), ", ")
		gridRefs := strings.TrimSuffix(strings.Repeat("*row, ", 60), ", ")
		doc := "x-pad: &pad " + pad + "\n" +
			"x-row: &row [" + rowRefs + "]\n" +
			"proxies:\n" +
			"  - {name: nested, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: pw, extra: [" + gridRefs + "]}\n"
		_, err := parseSubscription([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("serialized node raw bytes budget rejected in phase 1", func(t *testing.T) {
		// '<' escapes to "\u003c" (6x) in JSON, hitting the raw byte budget before cloneYAMLValue does.
		pad := strings.Repeat("<", 20*1024)
		var b strings.Builder
		b.WriteString("x-pad: &pad \"")
		b.WriteString(pad)
		b.WriteString("\"\nproxies:\n")
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&b, "  - {name: r%d, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: *pad}\n", i)
		}
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("serialized detour growth budget rejected in phase 2", func(t *testing.T) {
		targetName := strings.Repeat("<", 10*1024)
		var b strings.Builder
		b.WriteString("x-target: &target \"")
		b.WriteString(targetName)
		b.WriteString("\"\nproxies:\n")
		b.WriteString("  - {name: *target, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: pw}\n")
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&b, "  - {name: d%d, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: pw, dialer-proxy: *target}\n", i)
		}
		_, err := parseSubscription([]byte(b.String()))
		if err == nil || !strings.Contains(err.Error(), "过于复杂") {
			t.Fatalf("err = %v, want complexity rejection", err)
		}
	})

	t.Run("legitimate anchor reuse under budget accepted", func(t *testing.T) {
		pad := strings.Repeat("ok", 8*1024)
		var b strings.Builder
		b.WriteString("x-pad: &pad ")
		b.WriteString(pad)
		b.WriteString("\nproxies:\n")
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&b, "  - {name: ok%d, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: pw, note: *pad}\n", i)
		}
		res, err := parseSubscriptionDetailed([]byte(b.String()))
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Nodes) != 10 || res.Skipped != 0 {
			t.Fatalf("got nodes=%d skipped=%d warnings=%v", len(res.Nodes), res.Skipped, res.Warnings)
		}
	})
}
