package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A trimmed-down version of what fscarmen's /<UUID>/sing-box returns: a full client
// config whose outbounds mix real nodes, a ShadowTLS detour helper and plumbing.
const fscarmenStyleSubscription = `{
  "dns": {"servers": [{"tag": "remote", "type": "https", "server": "1.1.1.1", "detour": "proxy"}]},
  "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true}],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["auto", "node-a 节点"], "default": "auto"},
    {"type": "urltest", "tag": "auto", "outbounds": ["node-a 节点", "hy2"]},
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "node-a 节点", "server": "203.0.113.10", "server_port": 443,
     "uuid": "00000000-0000-4000-8000-000000000001", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "example.com",
             "utls": {"enabled": true, "fingerprint": "chrome"},
             "reality": {"enabled": true, "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "short_id": ""}}},
    {"type": "hysteria2", "tag": "hy2", "server": "203.0.113.10", "server_port": 8882,
     "up_mbps": 200, "down_mbps": 1000, "password": "pw",
     "tls": {"enabled": true, "server_name": "example.com",
             "certificate_public_key_sha256": ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="], "alpn": ["h3"]}},
    {"type": "shadowsocks", "tag": "ss-over-shadowtls", "method": "2022-blake3-aes-128-gcm",
     "password": "8JCsPssfgS8tiRwiMlhARg==", "detour": "shadowtls-out"},
    {"type": "shadowtls", "tag": "shadowtls-out", "server": "203.0.113.10", "server_port": 8443,
     "version": 3, "password": "pw",
     "tls": {"enabled": true, "server_name": "example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}},
    {"type": "snell", "tag": "snell-node", "server": "203.0.113.10", "server_port": 9000, "version": 6, "psk": "x"}
  ],
  "route": {"final": "proxy"}
}`

func testSubscription(t *testing.T, id, name, body string) *Subscription {
	t.Helper()
	nodes, err := parseSubscription([]byte(body))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return &Subscription{ID: id, Name: name, Nodes: nodes}
}

func TestParseSubscriptionKeepsOnlyProxyNodes(t *testing.T) {
	nodes, err := parseSubscription([]byte(fscarmenStyleSubscription))
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	helpers := map[string]bool{}
	for _, node := range nodes {
		tags = append(tags, node.Tag)
		helpers[node.Tag] = node.Helper
	}
	want := "node-a 节点,hy2,ss-over-shadowtls,shadowtls-out,snell-node"
	if got := strings.Join(tags, ","); got != want {
		t.Fatalf("tags = %s, want %s", got, want)
	}
	if !helpers["shadowtls-out"] || helpers["ss-over-shadowtls"] {
		t.Fatalf("helper flags wrong: %v", helpers)
	}
	if nodes[0].Server != "203.0.113.10" || nodes[0].Port != 443 {
		t.Fatalf("server/port not extracted: %+v", nodes[0])
	}
}

func TestParseSubscriptionPreservesLargeNumbers(t *testing.T) {
	body := `{"outbounds":[{"type":"socks","tag":"s","server":"x","server_port":1080,"udp_fragment_default":true,"x":12345678901234567890}]}`
	nodes, err := parseSubscription([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nodes[0].Raw), "12345678901234567890") {
		t.Fatalf("number changed: %s", nodes[0].Raw)
	}
}

func TestParseSubscriptionBase64(t *testing.T) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		encoded := encoding.EncodeToString([]byte(fscarmenStyleSubscription))
		nodes, err := parseSubscription([]byte(encoded))
		if err != nil || len(nodes) != 5 {
			t.Fatalf("base64 subscription: nodes=%d err=%v", len(nodes), err)
		}
	}
}

func TestParseSubscriptionExplainsUnsupportedFormats(t *testing.T) {
	cases := map[string]string{
		"proxies:\n  - name: a\n":                          "Clash 订阅里没有找到可用的节点",
		"<!doctype html><html></html>":                     "网页",
		`{"outbounds":[{"type":"direct","tag":"direct"}]}`: "没有找到可用的节点",
		"just some random unsupported text":                "Clash YAML",
	}
	for body, want := range cases {
		_, err := parseSubscription([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("body %.30q: err = %v, want mention of %q", body, err, want)
		}
	}
}

func TestAssignTagsResolvesCollisionsAndReservedNames(t *testing.T) {
	first := &Subscription{ID: "a", Name: "机场A", Nodes: []Node{{Tag: "香港"}, {Tag: "auto"}, {Tag: "only-a"}}}
	second := &Subscription{ID: "b", Name: "机场B", Nodes: []Node{{Tag: "香港"}}}
	tags := assignTags([]*Subscription{first, second})
	expect := map[nodeKey]string{
		{"a", "香港"}:     "机场A · 香港",
		{"a", "auto"}:   "机场A · auto",
		{"a", "only-a"}: "only-a",
		{"b", "香港"}:     "机场B · 香港",
	}
	for key, want := range expect {
		if tags[key] != want {
			t.Errorf("tag for %v = %q, want %q", key, tags[key], want)
		}
	}
}

func TestGenerateConfigRewiresDetourAndSelection(t *testing.T) {
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	other := testSubscription(t, "s2", "other", fscarmenStyleSubscription)
	built, err := generateConfig(buildInput{
		Settings:    defaultSettings(),
		Subs:        []*Subscription{sub, other},
		Selected:    &NodeRef{SubID: "s2", Tag: "hy2"},
		ClashAddr:   "127.0.0.1:19090",
		ClashSecret: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(built.JSON, &config); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, outbound := range config.Outbounds {
		byTag[outbound["tag"].(string)] = outbound
	}
	if detour := byTag["other · ss-over-shadowtls"]["detour"]; detour != "other · shadowtls-out" {
		t.Fatalf("detour not rewritten: %v", detour)
	}
	if built.SelectedTag != "other · hy2" || byTag["proxy"]["default"] != "other · hy2" {
		t.Fatalf("selection = %s / %v", built.SelectedTag, byTag["proxy"]["default"])
	}
	for _, member := range byTag["auto"]["outbounds"].([]any) {
		if strings.Contains(member.(string), "shadowtls-out") {
			t.Fatal("helper node must not be selectable")
		}
	}
	if len(built.Entries) != len(config.Outbounds) {
		t.Fatalf("entries %d != outbounds %d", len(built.Entries), len(config.Outbounds))
	}
}

func TestGenerateConfigFallsBackToAutoForUnknownSelection(t *testing.T) {
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	built, err := generateConfig(buildInput{
		Settings: defaultSettings(), Subs: []*Subscription{sub},
		Selected:  &NodeRef{SubID: "s1", Tag: "gone"},
		ClashAddr: "127.0.0.1:1", ClashSecret: "x",
	})
	if err != nil || built.SelectedTag != tagAuto {
		t.Fatalf("selected = %v, err = %v", built, err)
	}
}

func TestExcludingDetourTargetExcludesDependents(t *testing.T) {
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	excluded := excludeDependents([]*Subscription{sub}, map[nodeKey]string{{"s1", "shadowtls-out"}: "bad"})
	if _, ok := excluded[nodeKey{"s1", "ss-over-shadowtls"}]; !ok {
		t.Fatal("dependent node should be excluded too")
	}
}

func TestDNSServerOptions(t *testing.T) {
	cases := map[string]string{
		"local":                                  `[{"tag":"dns-direct","type":"local"}]`,
		"223.5.5.5":                              `[{"server":"223.5.5.5","tag":"dns-direct","type":"udp"}]`,
		"223.5.5.5:1":                            `[{"server":"223.5.5.5","server_port":1,"tag":"dns-direct","type":"udp"}]`,
		"223.5.5.5:53":                           `[{"server":"223.5.5.5","server_port":53,"tag":"dns-direct","type":"udp"}]`,
		"tls://1.1.1.1:853":                      `[{"server":"1.1.1.1","server_port":853,"tag":"dns-direct","type":"tls"}]`,
		"https://dns.alidns.com/dns-query":       `[{"domain_resolver":"dns-bootstrap","server":"dns.alidns.com","tag":"dns-direct","type":"https"},{"tag":"dns-bootstrap","type":"local"}]`,
		"https://dns.alidns.com:65535/dns-query": `[{"domain_resolver":"dns-bootstrap","server":"dns.alidns.com","server_port":65535,"tag":"dns-direct","type":"https"},{"tag":"dns-bootstrap","type":"local"}]`,
	}
	for input, want := range cases {
		servers, err := dnsServerOptions(input)
		if err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		got, _ := json.Marshal(servers)
		if string(got) != want {
			t.Errorf("%s:\n got  %s\n want %s", input, got, want)
		}
	}
	invalid := []string{
		"ftp://x",
		"223.5.5.5:0",
		"tls://1.1.1.1:0",
		"223.5.5.5:65536",
		"223.5.5.5:99999",
		"https://dns.alidns.com:65536/dns-query",
		"[::1]:0",
		"[::1]:65536",
	}
	for _, input := range invalid {
		if _, err := dnsServerOptions(input); err == nil {
			t.Errorf("dnsServerOptions(%q) should be rejected", input)
		}
	}
}

func TestValidateSettingsDNSPortRange(t *testing.T) {
	for _, valid := range []string{"223.5.5.5:1", "223.5.5.5:53", "tls://1.1.1.1:853", "https://dns.alidns.com:65535/dns-query"} {
		settings := defaultSettings()
		settings.DNSServer = valid
		if _, err := validateSettings(settings); err != nil {
			t.Errorf("validateSettings(%q) failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{"223.5.5.5:0", "tls://1.1.1.1:0", "223.5.5.5:65536", "223.5.5.5:99999", "https://dns.alidns.com:65536/dns-query"} {
		settings := defaultSettings()
		settings.DNSServer = invalid
		if _, err := validateSettings(settings); err == nil {
			t.Errorf("validateSettings(%q) should be rejected", invalid)
		}
	}
}

func TestFriendlyCheckError(t *testing.T) {
	got := friendlyCheckError("FATAL[0000] decode config at /tmp/check-1.json: outbounds[7]: unknown outbound type: snell")
	if got != "当前 sing-box 版本不支持 snell 协议" {
		t.Fatalf("got %q", got)
	}
	if index, ok := outboundIndexFromError("initialize outbound[3]: TLS required"); !ok || index != 3 {
		t.Fatalf("index = %d, %v", index, ok)
	}
}

// fakeChecker rejects outbounds of the given types, the way sing-box check would.
type fakeChecker struct{ reject map[string]bool }

func (f *fakeChecker) Check(_ context.Context, config []byte) error {
	var document struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(config, &document); err != nil {
		return err
	}
	for i, outbound := range document.Outbounds {
		if f.reject[outbound["type"].(string)] {
			return &checkError{message: "FATAL[0000] decode config at x.json: outbounds[" + strconv.Itoa(i) + "]: unknown outbound type: " + outbound["type"].(string)}
		}
	}
	return nil
}

func TestBuildCheckedDropsRejectedNodesOnly(t *testing.T) {
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	built, excluded, err := buildChecked(context.Background(), &fakeChecker{reject: map[string]bool{"snell": true, "shadowtls": true}},
		buildInput{Settings: defaultSettings(), Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:1", ClashSecret: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"snell-node", "shadowtls-out", "ss-over-shadowtls"} {
		if _, ok := excluded[nodeKey{"s1", tag}]; !ok {
			t.Errorf("%s should be excluded, got %v", tag, excluded)
		}
	}
	if !strings.Contains(excluded[nodeKey{"s1", "snell-node"}], "不支持 snell") {
		t.Errorf("reason = %q", excluded[nodeKey{"s1", "snell-node"}])
	}
	if !strings.Contains(string(built.JSON), `"node-a 节点"`) || !strings.Contains(string(built.JSON), `"hy2"`) {
		t.Fatal("good nodes missing from config")
	}
}

// TestGeneratedConfigPassesRealSingBoxCheck runs the installed sing-box binary.
func TestGeneratedConfigPassesRealSingBoxCheck(t *testing.T) {
	binary, err := exec.LookPath("sing-box")
	if err != nil {
		t.Skip("sing-box not installed")
	}
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	settings := defaultSettings()
	settings.DNSServer = "https://dns.alidns.com/dns-query"
	settings.ProxyUser, settings.ProxyPass = "u", "p"
	built, excluded, err := buildChecked(context.Background(), &singBoxChecker{binary: fixedBinary(binary), tempDir: t.TempDir()},
		buildInput{Settings: settings, Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:19090", ClashSecret: "x"})
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	t.Logf("excluded by this sing-box build: %v", excluded)
	if _, ok := excluded[nodeKey{"s1", "node-a 节点"}]; ok {
		t.Fatal("vless reality node should be accepted")
	}
	if !strings.Contains(string(built.JSON), "clash_api") {
		t.Fatal("clash_api missing")
	}
}

func TestUpdateDue(t *testing.T) {
	now := time.Now()
	sub := &Subscription{IntervalHours: 24, AttemptedAt: now.Add(-2 * time.Hour)}
	if updateDue(sub, now) {
		t.Fatal("not due yet")
	}
	sub.LastError = "boom"
	if !updateDue(sub, now) {
		t.Fatal("failed update should retry after an hour")
	}
	sub.IntervalHours = 0
	if updateDue(sub, now) {
		t.Fatal("interval 0 disables updates")
	}
}

func TestViewOfEmptyStateHasSubscriptionArray(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir + "/state.json")
	if err != nil {
		t.Fatal(err)
	}
	core := NewCore(fixedBinary("sing-box"), dir+"/config.json", dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", dir+"/kernel"), AppPaths{Config: dir + "/config.json", RuleSet: dir + "/rules", Temp: dir})
	data, err := json.Marshal(app.View(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"subscriptions":[]`) {
		t.Fatalf("empty state must serialise subscriptions as []: %s", data)
	}
}

func TestParseSubscriptionRejectsHostFilePaths(t *testing.T) {
	malicious := map[string]string{
		"tls certificate_path": `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"enabled":true,"certificate_path":"/etc/passwd"}}]}`,
		"tls key_path":         `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"enabled":true,"key_path":"/etc/shadow"}}]}`,
		"ech config_path":      `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"enabled":true,"ech":{"enabled":true,"config_path":"/etc/passwd"}}}]}`,
		"ca_path in slice":     `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"extra":[{"nested":{"ca_path":"/etc/ssl/private"}}]}]}`,
		"mixed case path key":  `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"Certificate_Path":"/etc/passwd"}}]}`,
		"ssh private_key_path": `{"outbounds":[{"type":"ssh","tag":"bad","server":"203.0.113.10","server_port":22,"private_key_path":"/root/.ssh/id_rsa"}]}`,
		"ssh without key path": `{"outbounds":[{"type":"ssh","tag":"bad","server":"203.0.113.10","server_port":22,"user":"root"}]}`,
		"tor outbound":         `{"outbounds":[{"type":"tor","tag":"bad"}]}`,
		"data_directory":       `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"acme":{"data_directory":"/tmp"}}}]}`,
		"netns path":           `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"netns":"/var/run/netns/host"}]}`,
		"non-bool mptcp":       `{"outbounds":[{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tcp_multi_path":"/etc/passwd"}]}`,
	}
	for name, body := range malicious {
		t.Run(name, func(t *testing.T) {
			nodes, err := parseSubscription([]byte(body))
			if err == nil || len(nodes) != 0 {
				t.Fatalf("expected rejection for %s, got nodes=%d err=%v", name, len(nodes), err)
			}
		})
	}

	// Mixed subscription drops unsafe outbounds while keeping legitimate nodes,
	// including benign transport.path and boolean tcp_multi_path.
	mixed := `{"outbounds":[
		{"type":"vless","tag":"safe-ws","server":"203.0.113.10","server_port":443,"tcp_multi_path":true,
		 "transport":{"type":"ws","path":"/ray"},"tls":{"enabled":true,"server_name":"example.com"}},
		{"type":"vless","tag":"evil-cert","server":"203.0.113.10","server_port":443,
		 "tls":{"enabled":true,"certificate_path":"/etc/passwd"}},
		{"type":"ssh","tag":"evil-ssh","server":"203.0.113.10","server_port":22,"private_key_path":"/root/.ssh/id_rsa"}
	]}`
	nodes, err := parseSubscription([]byte(mixed))
	if err != nil {
		t.Fatalf("safe node in mixed subscription should succeed: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Tag != "safe-ws" {
		t.Fatalf("got nodes = %+v, want only safe-ws", nodes)
	}
}

func TestParseSubscriptionRejectsUnsafePlugins(t *testing.T) {
	rejected := map[string]string{
		"v2ray-plugin":       `{"outbounds":[{"type":"shadowsocks","tag":"ss","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"v2ray-plugin","plugin_opts":"tls;cert=/etc/passwd"}]}`,
		"v2ray-plugin upper": `{"outbounds":[{"type":"shadowsocks","tag":"ss","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"V2RAY-PLUGIN"}]}`,
		"unknown plugin":     `{"outbounds":[{"type":"shadowsocks","tag":"ss","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"custom-bin"}]}`,
		"non-string plugin":  `{"outbounds":[{"type":"shadowsocks","tag":"ss","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":["v2ray-plugin"]}]}`,
	}
	for name, body := range rejected {
		t.Run(name, func(t *testing.T) {
			if nodes, err := parseSubscription([]byte(body)); err == nil || len(nodes) != 0 {
				t.Fatalf("expected plugin rejection for %s, got nodes=%d err=%v", name, len(nodes), err)
			}
		})
	}

	allowed := `{"outbounds":[{"type":"shadowsocks","tag":"ss-obfs","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=example.com"}]}`
	nodes, err := parseSubscription([]byte(allowed))
	if err != nil || len(nodes) != 1 || nodes[0].Tag != "ss-obfs" {
		t.Fatalf("obfs-local should be accepted: nodes=%+v err=%v", nodes, err)
	}
}

func TestSubscriptionBlocksDowngradeRedirect(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		w.Write([]byte(fscarmenStyleSubscription))
	}))
	defer plain.Close()

	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/downgraded", http.StatusFound)
	}))
	defer tlsServer.Close()

	client := newHTTPClient(nil, fetchTimeout)
	defer client.CloseIdleConnections()
	client.Transport.(*http.Transport).TLSClientConfig = tlsServer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	err := fetchRetry(context.Background(), client, tlsServer.URL+"/secret-token/sub", nil, func(*http.Response) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "降级") {
		t.Fatalf("expected HTTPS->HTTP downgrade error, got %v", err)
	}
	if plainHits.Load() != 0 {
		t.Fatalf("plain HTTP target should not have been contacted, hits=%d", plainHits.Load())
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), plain.URL) {
		t.Fatalf("downgrade error leaked URL: %v", err)
	}

	// Non-HTTP/HTTPS schemes and excessive redirect hops must also be blocked.
	mustReq := func(raw string) *http.Request {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: parsed}
	}
	if err := checkRedirect(mustReq("file:///etc/passwd"), []*http.Request{mustReq("https://sub.example.com/a")}); err == nil {
		t.Fatal("file:// redirect should be rejected")
	}
	if err := checkRedirect(mustReq("ftp://sub.example.com/a"), []*http.Request{mustReq("https://sub.example.com/a")}); err == nil {
		t.Fatal("ftp:// redirect should be rejected")
	}
	hops := make([]*http.Request, maxRedirects)
	for i := range hops {
		hops[i] = mustReq("https://sub.example.com/hop")
	}
	if err := checkRedirect(mustReq("https://sub.example.com/final"), hops); err == nil {
		t.Fatal("exceeding maxRedirects should be rejected")
	}
}

func TestSubscriptionBlocksSSRFRedirects(t *testing.T) {
	var internalHits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		w.Write([]byte("internal-secret"))
	}))
	defer internal.Close()

	// Cross-port loopback redirect from one server to another must be blocked and not retried.
	var redirectCalls atomic.Int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectCalls.Add(1)
		switch r.URL.Path {
		case "/to-loopback":
			http.Redirect(w, r, internal.URL+"/secret", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/same-origin":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/ok":
			w.Write([]byte(fscarmenStyleSubscription))
		}
	}))
	defer redirector.Close()

	for _, path := range []string{"/to-loopback", "/to-metadata"} {
		redirectCalls.Store(0)
		_, err := fetchSubscription(context.Background(), &Subscription{URL: redirector.URL + path}, nil)
		if err == nil {
			t.Fatalf("%s: expected SSRF redirect to be blocked", path)
		}
		if redirectCalls.Load() != 1 {
			t.Fatalf("%s: blocked redirect should not be retried, calls=%d", path, redirectCalls.Load())
		}
		if strings.Contains(err.Error(), "169.254.169.254") || strings.Contains(err.Error(), internal.URL) {
			t.Fatalf("%s: error leaked target URL: %v", path, err)
		}
	}
	if internalHits.Load() != 0 {
		t.Fatalf("internal loopback server was hit %d times", internalHits.Load())
	}

	// Same-origin loopback redirect remains compatible with local httptest fixtures (e.g. fakeGitHub).
	body, err := fetchSubscription(context.Background(), &Subscription{URL: redirector.URL + "/same-origin"}, nil)
	if err != nil || len(body) == 0 {
		t.Fatalf("same-origin loopback redirect should succeed: err=%v len=%d", err, len(body))
	}

	// Direct checkRedirect coverage for IPv6, IPv4-mapped IPv6, link-local, metadata, and obfuscated IPs.
	origin := &http.Request{URL: &url.URL{Scheme: "https", Host: "sub.example.com", Path: "/sub"}}
	blockedTargets := []string{
		"https://127.0.0.1/api/state",
		"https://127.0.0.2:8091/api/state",
		"https://[::1]:8091/api/state",
		"https://[::ffff:127.0.0.1]/api/state",
		"https://localhost:8091/api/state",
		"https://a.localhost/api/state",
		"https://0.0.0.0:8091/api/state",
		"https://[::]/api/state",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://[fe80::1]/meta",
		"https://[fe80::1%25eth0]/meta",
		"https://[fd00:ec2::254]/latest/meta-data/",
		"https://100.100.100.200/latest/meta-data/",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://127.1/api/state",
		"https://2130706433/api/state",
		"https://0177.0.0.1/api/state",
		"https://0x7f000001/api/state",
	}
	for _, target := range blockedTargets {
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatalf("parse %s: %v", target, err)
		}
		if err := checkRedirect(&http.Request{URL: parsed}, []*http.Request{origin}); err == nil {
			t.Errorf("redirect to %s should be blocked", target)
		}
	}

	allowedTarget, _ := url.Parse("https://cdn.example.com/releases/sub.json")
	if err := checkRedirect(&http.Request{URL: allowedTarget}, []*http.Request{origin}); err != nil {
		t.Fatalf("public HTTPS redirect should be allowed: %v", err)
	}
}

func TestSubscriptionStripsURLOnInvalidRequest(t *testing.T) {
	secret := "top-secret-sub-token-999"
	cases := []string{
		"https://sub.example.com/" + secret + "/%zz",
		"https://sub.example.com/" + secret + "\n/sing-box",
	}
	for _, rawURL := range cases {
		_, err := fetchSubscription(context.Background(), &Subscription{URL: rawURL}, nil)
		if err == nil {
			t.Fatalf("expected error for malformed URL %q", rawURL)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("malformed URL error leaked secret: %v", err)
		}
	}
}

func TestSubscriptionRetriesTransientErrors(t *testing.T) {
	defer func(saved func(int) time.Duration) { retryDelay = saved }(retryDelay)
	retryDelay = func(int) time.Duration { return time.Millisecond }

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Write([]byte(fscarmenStyleSubscription))
	}))
	defer server.Close()

	body, err := fetchSubscription(context.Background(), &Subscription{URL: server.URL + "/sub"}, nil)
	if err != nil {
		t.Fatalf("fetchSubscription should recover on retry: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
	nodes, err := parseSubscription(body)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("parsed nodes = %d, err = %v", len(nodes), err)
	}
}

func TestSchedulerRunTriggersDueAndSkipsOthers(t *testing.T) {
	savedTick := schedulerTick
	savedDelay := retryDelay
	t.Cleanup(func() {
		schedulerTick = savedTick
		retryDelay = savedDelay
	})
	schedulerTick = 10 * time.Millisecond
	retryDelay = func(int) time.Duration { return time.Millisecond }

	var dueHits, freshHits, disabledHits, failHits atomic.Int32
	dueDone := make(chan struct{}, 1)
	failDone := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/due":
			dueHits.Add(1)
			_, _ = w.Write([]byte(fscarmenStyleSubscription))
			select {
			case dueDone <- struct{}{}:
			default:
			}
		case "/fresh":
			freshHits.Add(1)
			_, _ = w.Write([]byte(fscarmenStyleSubscription))
		case "/disabled":
			disabledHits.Add(1)
			_, _ = w.Write([]byte(fscarmenStyleSubscription))
		case "/fail":
			failHits.Add(1)
			http.Error(w, "upstream down", http.StatusInternalServerError)
			select {
			case failDone <- struct{}{}:
			default:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{
			{ID: "fail", Name: "fail-sub", URL: server.URL + "/fail", UpdateVia: updateViaDirect, IntervalHours: 1, AttemptedAt: now.Add(-2 * time.Hour)},
			{ID: "due", Name: "due-sub", URL: server.URL + "/due", UpdateVia: updateViaDirect, IntervalHours: 1, AttemptedAt: now.Add(-2 * time.Hour)},
			{ID: "fresh", Name: "fresh-sub", URL: server.URL + "/fresh", UpdateVia: updateViaDirect, IntervalHours: 24, AttemptedAt: now.Add(-1 * time.Hour)},
			{ID: "disabled", Name: "disabled-sub", URL: server.URL + "/disabled", UpdateVia: updateViaDirect, IntervalHours: 0},
			{ID: "manual", Name: manualGroupName, Kind: subKindManual, UpdateVia: updateViaDirect, IntervalHours: 1, AttemptedAt: now.Add(-24 * time.Hour)},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: filepath.Join(dir, "rules"), Temp: dir})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.RunScheduler(ctx)
	}()
	// Registered after schedulerTick restore so the goroutine exits before globals reset.
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("RunScheduler did not exit after context cancellation")
		}
	})

	for name, ch := range map[string]chan struct{}{"due": dueDone, "fail": failDone} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s subscription to run", name)
		}
	}
	// Poll briefly until state reflects both completed updates.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := store.Snapshot()
		due := snap.findSubscription("due")
		failed := snap.findSubscription("fail")
		if due != nil && !due.UpdatedAt.IsZero() && failed != nil && failed.LastError != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunScheduler did not stop cleanly on cancel")
	}

	snap := store.Snapshot()
	due := snap.findSubscription("due")
	if due == nil || due.UpdatedAt.IsZero() || len(due.Nodes) == 0 {
		t.Fatalf("due subscription was not updated: %+v", due)
	}
	failed := snap.findSubscription("fail")
	if failed == nil || failed.LastError == "" {
		t.Fatalf("failed subscription did not record error: %+v", failed)
	}
	if dueHits.Load() == 0 || failHits.Load() == 0 {
		t.Fatalf("expected hits on due (%d) and fail (%d)", dueHits.Load(), failHits.Load())
	}
	if freshHits.Load() != 0 || disabledHits.Load() != 0 {
		t.Fatalf("unexpected hits: fresh=%d disabled=%d", freshHits.Load(), disabledHits.Load())
	}
}

func TestKernelHelperProcess(t *testing.T) {
	if os.Getenv("SBPANEL_FAKE_SINGBOX") != "1" {
		return
	}
	var args []string
	for i, arg := range os.Args {
		if arg == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	for len(args) > 0 && args[0] == "--disable-color" {
		args = args[1:]
	}
	if len(args) == 0 {
		os.Exit(2)
	}
	ver := os.Getenv("SBPANEL_FAKE_VERSION")
	mode := os.Getenv("SBPANEL_FAKE_MODE")
	switch args[0] {
	case "version":
		if mode == "fail-version" {
			os.Exit(1)
		}
		_, _ = os.Stdout.WriteString("sing-box version " + ver + "\n")
		os.Exit(0)
	case "check":
		if mode == "fail-check" {
			_, _ = os.Stderr.WriteString("FATAL unknown field\n")
			os.Exit(1)
		}
		os.Exit(0)
	case "run":
		if mode == "fail-run" {
			_, _ = os.Stderr.WriteString("FATAL cannot start\n")
			os.Exit(1)
		}
		var cfgPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-c" {
				cfgPath = args[i+1]
				break
			}
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			os.Exit(3)
		}
		var cfg struct {
			Experimental struct {
				ClashAPI struct {
					ExternalController string `json:"external_controller"`
					Secret             string `json:"secret"`
				} `json:"clash_api"`
			} `json:"experimental"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			os.Exit(4)
		}
		ln, err := net.Listen("tcp", cfg.Experimental.ClashAPI.ExternalController)
		if err != nil {
			os.Exit(5)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"` + ver + `"}`))
		})
		mux.HandleFunc("/proxies/"+tagProxy, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"now":"` + tagAuto + `"}`))
		})
		mux.HandleFunc("/proxies/"+tagAuto, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"now":"node-a 节点"}`))
		})
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(ln) }()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		os.Exit(0)
	default:
		os.Exit(2)
	}
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeFakeSingBoxScript(t *testing.T, path, ver, mode string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	script := "#!/bin/sh\n" +
		"SBPANEL_FAKE_SINGBOX=1 SBPANEL_FAKE_VERSION=" + quote(ver) + " SBPANEL_FAKE_MODE=" + quote(mode) +
		" exec " + quote(exe) + " -test.run=^TestKernelHelperProcess$ -- \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func newFakeCoreApp(t *testing.T, systemBin string) (*App, *Kernel, string) {
	t.Helper()
	dir := t.TempDir()
	port := freeLocalPort(t)
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	if err := store.Update(func(state *State) error {
		state.ClashPort = port
		state.ClashSecret = "fake-secret"
		state.Subscriptions = []*Subscription{sub}
		state.CoreEnabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	kernel := NewKernel(systemBin, filepath.Join(dir, "kernel"))
	cfgPath := filepath.Join(dir, "config.json")
	core := NewCore(kernel.Active, cfgPath, dir, clashAddress(port), "fake-secret")
	t.Cleanup(func() { _ = core.Stop() })
	app := NewApp(store, core, &fakeChecker{}, kernel, AppPaths{
		Config:  cfgPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})
	return app, kernel, dir
}

func TestKernelRollbackScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("no previous returns error", func(t *testing.T) {
		app, _, _ := newFakeCoreApp(t, "")
		if err := app.RollbackKernel(ctx); err == nil || !strings.Contains(err.Error(), "没有可以回退") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("swaps managed and previous atomically and keeps both", func(t *testing.T) {
		app, kernel, _ := newFakeCoreApp(t, "")
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")
		writeFakeSingBoxScript(t, kernel.previousPath(), "1.1.0", "ok")

		if err := app.RollbackKernel(ctx); err != nil {
			t.Fatalf("RollbackKernel: %v", err)
		}
		if got := kernel.Version(kernel.managedPath()); got != "1.1.0" {
			t.Fatalf("managed version = %q, want 1.1.0", got)
		}
		if got := kernel.Version(kernel.previousPath()); got != "1.2.0" {
			t.Fatalf("previous version = %q, want 1.2.0", got)
		}
		if !app.core.Running() {
			t.Fatal("core should be running after rollback")
		}
		// Swapping again flips them back.
		if err := app.RollbackKernel(ctx); err != nil {
			t.Fatalf("second RollbackKernel: %v", err)
		}
		if got := kernel.Version(kernel.managedPath()); got != "1.2.0" {
			t.Fatalf("second rollback managed = %q, want 1.2.0", got)
		}
	})

	t.Run("restores previous when managed is absent", func(t *testing.T) {
		app, kernel, _ := newFakeCoreApp(t, "")
		writeFakeSingBoxScript(t, kernel.previousPath(), "1.1.0", "ok")

		if err := app.RollbackKernel(ctx); err != nil {
			t.Fatalf("RollbackKernel restore: %v", err)
		}
		if got := kernel.Version(kernel.managedPath()); got != "1.1.0" || fileExists(kernel.previousPath()) {
			t.Fatalf("managed=%q previousExists=%v", got, fileExists(kernel.previousPath()))
		}
		if !app.core.Running() {
			t.Fatal("core should be running after restoring previous")
		}
	})

	t.Run("rejects previous that fails check without modifying files", func(t *testing.T) {
		app, kernel, _ := newFakeCoreApp(t, "")
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")
		writeFakeSingBoxScript(t, kernel.previousPath(), "1.0.0", "fail-check")

		if err := app.RollbackKernel(ctx); err == nil || !strings.Contains(err.Error(), "不接受当前配置") {
			t.Fatalf("err = %v", err)
		}
		if got := kernel.Version(kernel.managedPath()); got != "1.2.0" {
			t.Fatalf("managed changed to %q", got)
		}
		if got := kernel.Version(kernel.previousPath()); got != "1.0.0" {
			t.Fatalf("previous changed to %q", got)
		}
	})

	t.Run("restores managed when previous fails to start", func(t *testing.T) {
		app, kernel, _ := newFakeCoreApp(t, "")
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")
		writeFakeSingBoxScript(t, kernel.previousPath(), "1.0.0", "fail-run")

		if err := app.RollbackKernel(ctx); err == nil || !strings.Contains(err.Error(), "已换回原来的内核") {
			t.Fatalf("err = %v", err)
		}
		if got := kernel.Version(kernel.managedPath()); got != "1.2.0" {
			t.Fatalf("managed not restored: %q", got)
		}
		if got := kernel.Version(kernel.previousPath()); got != "1.0.0" {
			t.Fatalf("previous not restored: %q", got)
		}
		if !app.core.Running() {
			t.Fatal("old managed kernel should have been restarted")
		}
	})
}

func TestKernelUseSystemScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("rejects when managed missing or system missing", func(t *testing.T) {
		app, kernel, _ := newFakeCoreApp(t, "")
		if err := app.UseSystemKernel(ctx); err == nil || !strings.Contains(err.Error(), "已经是系统") {
			t.Fatalf("no managed err = %v", err)
		}
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")
		if err := app.UseSystemKernel(ctx); err == nil || !strings.Contains(err.Error(), "没有安装 sing-box") {
			t.Fatalf("no system err = %v", err)
		}
	})

	t.Run("switches to system and keeps managed as previous", func(t *testing.T) {
		sysBin := filepath.Join(t.TempDir(), "system-sing-box")
		writeFakeSingBoxScript(t, sysBin, "1.0.0", "ok")
		app, kernel, _ := newFakeCoreApp(t, sysBin)
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")

		if err := app.UseSystemKernel(ctx); err != nil {
			t.Fatalf("UseSystemKernel: %v", err)
		}
		if kernel.Source() != kernelSourceSystem || kernel.Active() != sysBin {
			t.Fatalf("source=%q active=%q", kernel.Source(), kernel.Active())
		}
		if got := kernel.Version(kernel.previousPath()); got != "1.2.0" {
			t.Fatalf("managed should be preserved as previous, got %q", got)
		}
		if !app.core.Running() {
			t.Fatal("system kernel should be running")
		}
	})

	t.Run("rejects system failing check and restores managed when start fails", func(t *testing.T) {
		badCheck := filepath.Join(t.TempDir(), "sys-bad-check")
		writeFakeSingBoxScript(t, badCheck, "0.9.0", "fail-check")
		app, kernel, _ := newFakeCoreApp(t, badCheck)
		writeFakeSingBoxScript(t, kernel.managedPath(), "1.2.0", "ok")
		if err := app.UseSystemKernel(ctx); err == nil || !strings.Contains(err.Error(), "不接受当前配置") {
			t.Fatalf("bad check err = %v", err)
		}
		if !fileExists(kernel.managedPath()) {
			t.Fatal("managed binary removed on check failure")
		}

		badRun := filepath.Join(t.TempDir(), "sys-bad-run")
		writeFakeSingBoxScript(t, badRun, "0.9.0", "fail-run")
		app2, kernel2, _ := newFakeCoreApp(t, badRun)
		writeFakeSingBoxScript(t, kernel2.managedPath(), "1.2.0", "ok")
		if err := app2.UseSystemKernel(ctx); err == nil || !strings.Contains(err.Error(), "已换回原来的内核") {
			t.Fatalf("bad run err = %v", err)
		}
		if got := kernel2.Version(kernel2.managedPath()); got != "1.2.0" {
			t.Fatalf("managed not restored after system start failure: %q", got)
		}
		if !app2.core.Running() {
			t.Fatal("managed kernel should have restarted after system start failure")
		}
	})
}

func TestKernelHelpersAndInstallErrors(t *testing.T) {
	savedAPI, savedOS, savedArch := singBoxReleasesAPI, kernelGOOS, kernelGOARCH
	savedDelay := retryDelay
	kernelGOOS, kernelGOARCH = "linux", "amd64"
	retryDelay = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() {
		singBoxReleasesAPI, kernelGOOS, kernelGOARCH = savedAPI, savedOS, savedArch
		retryDelay = savedDelay
	})

	// Kernel.Source covers none, system, managed; Wait covers nil and canceled context.
	k := NewKernel("", filepath.Join(t.TempDir(), "kernel"))
	if k.Source() != kernelSourceNone {
		t.Fatalf("source = %q, want none", k.Source())
	}
	if err := k.Wait(nil); err != nil {
		t.Fatalf("Wait(nil) = %v", err)
	}
	k.wg.Add(1)
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := k.Wait(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait(canceled) = %v", err)
	}
	k.wg.Done()
	if err := k.Wait(context.Background()); err != nil {
		t.Fatalf("Wait after done = %v", err)
	}

	// fetchGitHubRetry recovers from transient 502 and stops on cancel.
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	if err := fetchGitHubRetry(context.Background(), srv.Client(), srv.URL, nil, func(*http.Response) error { return nil }); err != nil {
		t.Fatalf("fetchGitHubRetry recovery failed: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("fetchGitHubRetry calls = %d, want 2", calls.Load())
	}

	// installKernel rejects missing asset, missing digest, and mismatched binary version.
	app, kernel := newTestKernelApp(t)
	badVerArchive := makeTarball(t, map[string]string{
		"sing-box-9.9.9-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.0.0'\n",
	})
	var relSrv *httptest.Server
	relSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/tags/v2.0.0":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v2.0.0"})
		case "/releases/tags/v2.0.1":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v2.0.1",
				Assets:  []githubAsset{{Name: "sing-box-2.0.1-linux-amd64-musl.tar.gz", BrowserDownloadURL: relSrv.URL + "/bad.tar.gz"}},
			})
		case "/releases/tags/v2.0.2":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v2.0.2",
				Assets: []githubAsset{{
					Name:               "sing-box-2.0.2-linux-amd64-musl.tar.gz",
					BrowserDownloadURL: relSrv.URL + "/bad.tar.gz",
					Digest:             "sha256:" + sha256Hex(badVerArchive),
				}},
			})
		case "/bad.tar.gz":
			_, _ = w.Write(badVerArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(relSrv.Close)
	singBoxReleasesAPI = relSrv.URL + "/releases"

	if _, err := app.installKernel(context.Background(), "v2.0.0"); err == nil || !strings.Contains(err.Error(), "没有") {
		t.Fatalf("missing asset err = %v", err)
	}
	if _, err := app.installKernel(context.Background(), "v2.0.1"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("missing digest err = %v", err)
	}
	if _, err := app.installKernel(context.Background(), "v2.0.2"); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("version mismatch err = %v", err)
	}
	if fileExists(kernel.managedPath()) {
		t.Fatal("failed installKernel must not create managed binary")
	}

	// kernelStamp handles nil kernel and missing active binary.
	app.kernel = nil
	if got := app.kernelStamp(); got != "" {
		t.Fatalf("nil kernelStamp = %q", got)
	}
	app.kernel = NewKernel(filepath.Join(t.TempDir(), "does-not-exist"), filepath.Join(t.TempDir(), "k"))
	if got := app.kernelStamp(); !strings.HasSuffix(got, "|missing") {
		t.Fatalf("missing kernelStamp = %q", got)
	}
}

func TestKernelAppOrchestrationEdges(t *testing.T) {
	savedRules := chinaRuleSets
	savedRetry := retryDelay
	t.Cleanup(func() {
		chinaRuleSets = savedRules
		retryDelay = savedRetry
	})
	retryDelay = func(int) time.Duration { return time.Millisecond }

	var ruleFail atomic.Bool
	ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ruleFail.Load() {
			http.Error(w, "rules unavailable", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("SRS\x00rule-data"))
	}))
	t.Cleanup(ruleSrv.Close)
	chinaRuleSets = []ruleSetSpec{
		{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
		{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
	}

	// 1. StartCore bootstraps missing bypassChina rule sets after bringing up the proxy,
	// and View queries Clash API for Current and AutoPick.
	sysBin := filepath.Join(t.TempDir(), "sing-box")
	writeFakeSingBoxScript(t, sysBin, "1.14.4", "ok")
	app, _, _ := newFakeCoreApp(t, sysBin)
	ctx := context.Background()
	if err := app.store.Update(func(state *State) error {
		state.CoreEnabled = false
		state.Settings.BypassChina = true
		state.RuleSetsUpdatedAt = time.Now()
		state.Favorites = []NodeRef{{SubID: "s1", Tag: "hy2"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.StartCore(ctx); err != nil {
		t.Fatalf("StartCore bootstrap: %v", err)
	}
	if !ruleSetsPresent(app.ruleSetDir) || !app.store.Snapshot().Settings.BypassChina || !app.core.Running() {
		t.Fatalf("bootstrap incomplete: present=%v bypass=%v running=%v", ruleSetsPresent(app.ruleSetDir), app.store.Snapshot().Settings.BypassChina, app.core.Running())
	}
	app.mu.Lock()
	app.delays[nodeKey{SubID: "s1", Tag: "hy2"}] = delayResult{Delay: 42, At: time.Now()}
	app.updating["s1"] = true
	app.mu.Unlock()
	view := app.View(ctx)
	if view.AutoPick == nil || view.AutoPick.Tag != "node-a 节点" || view.RuleSets.UpdatedAt == nil {
		t.Fatalf("unexpected running View: %+v", view)
	}
	app.mu.Lock()
	delete(app.updating, "s1")
	app.mu.Unlock()

	// 2. subscriptionRoutes while core is running.
	routes, err := app.subscriptionRoutes(updateViaProxy)
	if err != nil || len(routes) != 1 || routes[0].name != routeNameProxy {
		t.Fatalf("proxy route running = %+v, err = %v", routes, err)
	}
	routes, err = app.subscriptionRoutes(updateViaAuto)
	if err != nil || len(routes) != 2 {
		t.Fatalf("auto routes running = %+v, err = %v", routes, err)
	}

	// 3. RestartCore when enabled & running, enabled & stopped, and disabled.
	if err := app.RestartCore(ctx); err != nil {
		t.Fatalf("RestartCore running: %v", err)
	}
	if err := app.core.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := app.RestartCore(ctx); err != nil || !app.core.Running() {
		t.Fatalf("RestartCore stopped-but-enabled: err=%v running=%v", err, app.core.Running())
	}
	if err := app.StopCore(ctx); err != nil {
		t.Fatal(err)
	}
	if err := app.RestartCore(ctx); err == nil {
		t.Fatal("RestartCore while disabled must fail")
	}

	// 4. subscriptionRoutes proxy while stopped fails.
	if _, err := app.subscriptionRoutes(updateViaProxy); err == nil {
		t.Fatal("proxy-only route while stopped must fail")
	}

	// 5. AddSubscription rejects duplicate URL and invalid input.
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fscarmenStyleSubscription))
	}))
	t.Cleanup(subSrv.Close)
	if _, err := app.AddSubscription(ctx, SubscriptionInput{URL: "ftp://bad"}); err == nil {
		t.Fatal("invalid URL accepted")
	}
	if _, err := app.AddSubscription(ctx, SubscriptionInput{URL: subSrv.URL + "/dup", UpdateVia: updateViaDirect}); err != nil {
		t.Fatalf("first AddSubscription: %v", err)
	}
	if _, err := app.AddSubscription(ctx, SubscriptionInput{URL: subSrv.URL + "/dup", UpdateVia: updateViaDirect}); err == nil || !strings.Contains(err.Error(), "已经添加") {
		t.Fatalf("duplicate AddSubscription err = %v", err)
	}

	// 6. bootstrapBypassChinaRules failure and stale generation branches.
	ruleFail.Store(true)
	app.mu.Lock()
	importGen := app.importGen
	settingsGen := app.settingsGen
	app.lastApply = ""
	app.mu.Unlock()
	// CoreEnabled is currently false after StopCore above: bootstrap must bail out.
	app.bootstrapBypassChinaRules(ctx, importGen, settingsGen, "已启动代理")
	if got := app.View(ctx).ConfigError; got != "" {
		t.Fatalf("bootstrap while stopped should not overwrite lastApply, got %q", got)
	}
	if err := app.store.Update(func(state *State) error {
		state.CoreEnabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.bootstrapBypassChinaRules(ctx, importGen+99, settingsGen, "已启动代理")
	app.bootstrapBypassChinaRules(ctx, importGen, settingsGen+99, "已启动代理")
	if got := app.View(ctx).ConfigError; got != "" {
		t.Fatalf("stale bootstrap should not overwrite lastApply, got %q", got)
	}
	app.bootstrapBypassChinaRules(ctx, importGen, settingsGen, "已启动代理")
	if !strings.Contains(app.View(ctx).ConfigError, "下载“绕过大陆”规则文件失败") {
		t.Fatalf("expected bootstrap failure hint, got %q", app.View(ctx).ConfigError)
	}

	// 7. UpdateSettings downloads rules when turning on BypassChina, and rejects ClashPort conflict.
	app2, _, _ := newFakeCoreApp(t, sysBin)
	settings := defaultSettings()
	settings.BypassChina = true
	if err := app2.UpdateSettings(ctx, settings); err == nil || !strings.Contains(err.Error(), "下载失败") {
		t.Fatalf("UpdateSettings rule download fail err = %v", err)
	}
	ruleFail.Store(false)
	if err := app2.UpdateSettings(ctx, settings); err != nil {
		t.Fatalf("UpdateSettings bypassChina success: %v", err)
	}
	settings.ListenPort = app2.store.Snapshot().ClashPort
	if err := app2.UpdateSettings(ctx, settings); err == nil || !strings.Contains(err.Error(), "冲突") {
		t.Fatalf("UpdateSettings port conflict err = %v", err)
	}

	// 8. startCoreLocked rollback when core fails to start during bootstrap.
	badBin := filepath.Join(t.TempDir(), "bad-sing-box")
	writeFakeSingBoxScript(t, badBin, "1.14.4", "fail-run")
	app3, _, _ := newFakeCoreApp(t, badBin)
	if err := app3.store.Update(func(state *State) error {
		state.CoreEnabled = false
		state.Settings.BypassChina = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app3.StartCore(ctx); err == nil || !strings.Contains(err.Error(), "已恢复") {
		t.Fatalf("StartCore bootstrap rollback err = %v", err)
	}
	if app3.store.Snapshot().CoreEnabled || !app3.store.Snapshot().Settings.BypassChina {
		t.Fatalf("state not rolled back: %+v", app3.store.Snapshot())
	}

	// 9. Startup logs error gracefully when apply fails, and startFailure.Unwrap works.
	app3.checker = rejectingChecker{}
	app3.Startup(ctx)
	inner := errors.New("boom")
	if !errors.Is(&startFailure{err: inner}, inner) {
		t.Fatal("startFailure.Unwrap failed")
	}
}

func TestEditSubscriptionRejectsDuplicateURLAndAllowsSelf(t *testing.T) {
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"outbounds":[{"type":"vless","tag":"n1","server":"203.0.113.10","server_port":443,"uuid":"00000000-0000-4000-8000-000000000010"}]}`))
	}))
	defer subSrv.Close()

	_, app, _ := newTestServer(t, nil, nil)
	ctx := context.Background()
	urlA := subSrv.URL + "/secret-alpha-token/sub"
	urlB := subSrv.URL + "/secret-beta-token/sub"
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{
			{ID: "sub-a", Name: "Alpha Sub", URL: urlA, UpdateVia: updateViaDirect, Nodes: []Node{}},
			{ID: "sub-b", Name: "Beta Sub", URL: urlB, UserAgent: "ua-b", IntervalHours: 6, UpdateVia: updateViaDirect, ExcludeKeywords: []string{"exp"}, Nodes: []Node{}},
			{ID: "manual-1", Name: "手动添加", Kind: subKindManual, URL: "", Nodes: []Node{}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Editing sub-b to use sub-a's URL must fail without leaking URL or secret, and leave sub-b untouched.
	interval := 12
	err := app.EditSubscription(ctx, "sub-b", SubscriptionInput{
		Name:            "Beta Renamed",
		URL:             "  " + urlA + "  ",
		UserAgent:       "ua-new",
		IntervalHours:   &interval,
		UpdateVia:       updateViaDirect,
		ExcludeKeywords: []string{"new"},
	})
	if err == nil {
		t.Fatal("expected duplicate URL error")
	}
	if !strings.Contains(err.Error(), "Alpha Sub") || !strings.Contains(err.Error(), "已经添加过") {
		t.Fatalf("unexpected duplicate error: %v", err)
	}
	if strings.Contains(err.Error(), urlA) || strings.Contains(err.Error(), "secret-alpha-token") {
		t.Fatalf("duplicate error leaked subscription URL secret: %v", err)
	}
	gotB := app.store.Snapshot().findSubscription("sub-b")
	if gotB.Name != "Beta Sub" || gotB.URL != urlB || gotB.UserAgent != "ua-b" || gotB.IntervalHours != 6 || !slices.Equal(gotB.ExcludeKeywords, []string{"exp"}) {
		t.Fatalf("sub-b was mutated on rejected edit: %+v", gotB)
	}
	app.mu.Lock()
	genAfterReject := app.subGen["sub-b"]
	app.mu.Unlock()
	if genAfterReject != 0 {
		t.Fatalf("subGen[sub-b] incremented on rejected edit: %d", genAfterReject)
	}

	// Keeping sub-b's own URL while editing metadata must succeed without bumping subGen.
	if err := app.EditSubscription(ctx, "sub-b", SubscriptionInput{
		Name:          "Beta Renamed",
		URL:           urlB,
		UserAgent:     "ua-b",
		IntervalHours: &interval,
		UpdateVia:     updateViaDirect,
	}); err != nil {
		t.Fatalf("self-URL metadata edit failed: %v", err)
	}
	gotB = app.store.Snapshot().findSubscription("sub-b")
	if gotB.Name != "Beta Renamed" || gotB.IntervalHours != 12 || !slices.Equal(gotB.ExcludeKeywords, []string{"exp"}) {
		t.Fatalf("metadata edit did not apply as expected: %+v", gotB)
	}
	app.mu.Lock()
	genAfterMeta := app.subGen["sub-b"]
	app.mu.Unlock()
	if genAfterMeta != 0 {
		t.Fatalf("subGen[sub-b] should stay 0 on metadata-only edit, got %d", genAfterMeta)
	}

	// Keeping sub-b's own URL while changing ExcludeKeywords must succeed and bump subGen.
	if err := app.EditSubscription(ctx, "sub-b", SubscriptionInput{
		Name:            "Beta Renamed",
		URL:             urlB,
		UserAgent:       "ua-b",
		IntervalHours:   &interval,
		UpdateVia:       updateViaDirect,
		ExcludeKeywords: []string{"traffic"},
	}); err != nil {
		t.Fatalf("self-URL excludeKeywords edit failed: %v", err)
	}
	app.mu.Lock()
	genAfterKeywords := app.subGen["sub-b"]
	app.mu.Unlock()
	if genAfterKeywords != 1 {
		t.Fatalf("subGen[sub-b] = %d, want 1 after excludeKeywords change", genAfterKeywords)
	}
}

func TestUpdateSubscriptionConcurrentEditRace(t *testing.T) {
	savedRetry := retryDelay
	t.Cleanup(func() { retryDelay = savedRetry })
	retryDelay = func(int) time.Duration { return time.Millisecond }

	seedSub := func(t *testing.T, app *App, subURL string) (time.Time, time.Time) {
		t.Helper()
		updatedAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		attemptedAt := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
		if err := app.store.Update(func(state *State) error {
			state.Subscriptions = []*Subscription{
				{
					ID:              "sub-race",
					Name:            "Race Sub",
					URL:             subURL,
					UserAgent:       "ua-old",
					UpdateVia:       updateViaDirect,
					UpdatedVia:      routeNameProxy,
					UpdatedAt:       updatedAt,
					AttemptedAt:     attemptedAt,
					LastError:       "keep-prev-error",
					UserInfo:        &SubscriptionUserInfo{Upload: 1, Download: 2, Total: 100, Expire: 2000000000},
					ExcludeKeywords: []string{"old-kw"},
					Nodes: []Node{
						sampleBackupNode("orig-node", "vless", `{"type":"vless","tag":"orig-node","server":"203.0.113.1","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001"}`),
					},
				},
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return updatedAt, attemptedAt
	}

	assertUnpolluted := func(t *testing.T, got *Subscription, wantUpdatedAt, wantAttemptedAt time.Time) {
		t.Helper()
		if len(got.Nodes) != 1 || got.Nodes[0].Tag != "orig-node" {
			t.Fatalf("stale writeback overwrote Nodes: %+v", got.Nodes)
		}
		if got.UserInfo == nil || got.UserInfo.Total != 100 || got.UserInfo.Upload != 1 {
			t.Fatalf("stale writeback overwrote UserInfo: %+v", got.UserInfo)
		}
		if got.UpdatedVia != routeNameProxy {
			t.Fatalf("stale writeback overwrote UpdatedVia: %q", got.UpdatedVia)
		}
		if !got.UpdatedAt.Equal(wantUpdatedAt) {
			t.Fatalf("stale writeback overwrote UpdatedAt: got %v, want %v", got.UpdatedAt, wantUpdatedAt)
		}
		if !got.AttemptedAt.Equal(wantAttemptedAt) {
			t.Fatalf("stale writeback overwrote AttemptedAt: got %v, want %v", got.AttemptedAt, wantAttemptedAt)
		}
		if got.LastError != "keep-prev-error" {
			t.Fatalf("stale writeback overwrote LastError: %q", got.LastError)
		}
	}

	cases := []struct {
		name      string
		failFetch bool
		edit      func(oldURL, newURL string) []SubscriptionInput
		wantURL   string
		wantUA    string
		wantKW    []string
	}{
		{
			name:      "URL changed, stale fetch succeeds",
			failFetch: false,
			edit: func(_, newURL string) []SubscriptionInput {
				return []SubscriptionInput{{Name: "Race Sub", URL: newURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"old-kw"}}}
			},
			wantURL: "NEW",
			wantUA:  "ua-old",
			wantKW:  []string{"old-kw"},
		},
		{
			name:      "URL changed, stale fetch fails",
			failFetch: true,
			edit: func(_, newURL string) []SubscriptionInput {
				return []SubscriptionInput{{Name: "Race Sub", URL: newURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"old-kw"}}}
			},
			wantURL: "NEW",
			wantUA:  "ua-old",
			wantKW:  []string{"old-kw"},
		},
		{
			name:      "ExcludeKeywords changed, stale fetch succeeds",
			failFetch: false,
			edit: func(oldURL, _ string) []SubscriptionInput {
				return []SubscriptionInput{{Name: "Race Sub", URL: oldURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"new-kw"}}}
			},
			wantURL: "OLD",
			wantUA:  "ua-old",
			wantKW:  []string{"new-kw"},
		},
		{
			name:      "ExcludeKeywords changed, stale fetch fails",
			failFetch: true,
			edit: func(oldURL, _ string) []SubscriptionInput {
				return []SubscriptionInput{{Name: "Race Sub", URL: oldURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"new-kw"}}}
			},
			wantURL: "OLD",
			wantUA:  "ua-old",
			wantKW:  []string{"new-kw"},
		},
		{
			name:      "UserAgent changed, stale fetch succeeds",
			failFetch: false,
			edit: func(oldURL, _ string) []SubscriptionInput {
				return []SubscriptionInput{{Name: "Race Sub", URL: oldURL, UserAgent: "ua-new", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"old-kw"}}}
			},
			wantURL: "OLD",
			wantUA:  "ua-new",
			wantKW:  []string{"old-kw"},
		},
		{
			name:      "ABA URL edit A->B->A discards stale fetch via subGen",
			failFetch: false,
			edit: func(oldURL, newURL string) []SubscriptionInput {
				return []SubscriptionInput{
					{Name: "Race Sub", URL: newURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"old-kw"}},
					{Name: "Race Sub", URL: oldURL, UserAgent: "ua-old", UpdateVia: updateViaDirect, ExcludeKeywords: []string{"old-kw"}},
				}
			},
			wantURL: "OLD",
			wantUA:  "ua-old",
			wantKW:  []string{"old-kw"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				once.Do(func() { close(started) })
				<-release
				if tc.failFetch {
					http.Error(w, "stale failure", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Subscription-Userinfo", "upload=999; download=888; total=7777; expire=1900000000")
				_, _ = w.Write([]byte(`{"outbounds":[{"type":"vless","tag":"stale-node","server":"203.0.113.99","server_port":443,"uuid":"00000000-0000-4000-8000-000000000099"}]}`))
			}))
			defer subSrv.Close()

			_, app, _ := newTestServer(t, nil, nil)
			oldURL := subSrv.URL + "/old"
			newURL := subSrv.URL + "/new"
			updatedAt, attemptedAt := seedSub(t, app, oldURL)

			errCh := make(chan error, 1)
			go func() {
				errCh <- app.UpdateSubscription(context.Background(), "sub-race")
			}()
			<-started

			for _, input := range tc.edit(oldURL, newURL) {
				// Edit commits state and bumps subGen before trailing UpdateSubscription reports busy.
				_ = app.EditSubscription(context.Background(), "sub-race", input)
			}

			close(release)
			if err := <-errCh; err != nil {
				t.Fatalf("stale UpdateSubscription should return nil, got %v", err)
			}
			got := app.store.Snapshot().findSubscription("sub-race")
			if got == nil {
				t.Fatal("subscription disappeared")
			}
			wantURL := oldURL
			if tc.wantURL == "NEW" {
				wantURL = newURL
			}
			if got.URL != wantURL || got.UserAgent != tc.wantUA || !slices.Equal(got.ExcludeKeywords, tc.wantKW) {
				t.Fatalf("edited params lost: got url=%q ua=%q kw=%v", got.URL, got.UserAgent, got.ExcludeKeywords)
			}
			assertUnpolluted(t, got, updatedAt, attemptedAt)
		})
	}
}
