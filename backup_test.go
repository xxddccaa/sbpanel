package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type switchableChecker struct {
	mu      sync.Mutex
	checker Checker
}

func (s *switchableChecker) Set(c Checker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checker = c
}

func (s *switchableChecker) Check(ctx context.Context, config []byte) error {
	s.mu.Lock()
	c := s.checker
	s.mu.Unlock()
	return c.Check(ctx, config)
}

func sampleBackupNode(tag, outboundType string, raw string) Node {
	return Node{
		Tag:    tag,
		Type:   outboundType,
		Server: "203.0.113.10",
		Port:   443,
		Raw:    json.RawMessage(raw),
	}
}

func sampleValidBackup(t *testing.T) BackupPayload {
	t.Helper()
	nodes, err := parseSubscription([]byte(fscarmenStyleSubscription))
	if err != nil {
		t.Fatal(err)
	}
	settings := defaultSettings()
	settings.ListenAddr = "0.0.0.0"
	settings.ListenPort = 10888
	settings.ProxyUser = "alice"
	settings.ProxyPass = "proxy-secret-pass"
	settings.DNSServer = "https://dns.alidns.com/dns-query"
	settings.DNSStrategy = "prefer_ipv4"
	settings.TestURL = "https://example.com/generate_204"
	settings.LogLevel = "warn"

	manualRaw := `{"type":"vless","tag":"manual-vless","server":"203.0.113.20","server_port":443,"uuid":"00000000-0000-4000-8000-000000000099"}`
	return BackupPayload{
		Version:      backupVersion,
		ExportedAt:   time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
		PanelVersion: version,
		Settings:     settings,
		Subscriptions: []*Subscription{
			{
				ID:              "sub001",
				Name:            "Airport A",
				URL:             "https://sub.example.com/secret-token/sing-box",
				UserAgent:       "custom-ua",
				IntervalHours:   12,
				UpdateVia:       updateViaProxy,
				UpdatedVia:      routeNameDirect,
				UpdatedAt:       time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC),
				UserInfo:        &SubscriptionUserInfo{Upload: 100, Download: 200, Total: 1000, Expire: 1800000000},
				ExcludeKeywords: []string{"流量", "到期"},
				Nodes:           nodes,
			},
			{
				ID:            "manual001",
				Name:          "手动添加",
				Kind:          subKindManual,
				URL:           "",
				IntervalHours: 0,
				UpdateVia:     updateViaAuto,
				Nodes: []Node{
					sampleBackupNode("manual-vless", "vless", manualRaw),
				},
			},
		},
		Selected: &NodeRef{SubID: "sub001", Tag: "hy2"},
		Favorites: []NodeRef{
			{SubID: "manual001", Tag: "manual-vless"},
			{SubID: "sub001", Tag: "hy2"},
		},
		CoreEnabled: false,
	}
}

func TestBackupExportImportRoundTrip(t *testing.T) {
	_, srcApp, _ := newTestServer(t, nil, nil)
	srcRuleTime := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	sample := sampleValidBackup(t)
	if err := srcApp.store.Update(func(state *State) error {
		state.Settings = sample.Settings
		state.Subscriptions = sample.Subscriptions
		state.Selected = sample.Selected
		state.Favorites = append([]NodeRef(nil), sample.Favorites...)
		state.CoreEnabled = sample.CoreEnabled
		state.ClashPort = 19090
		state.ClashSecret = "source-clash-secret-never-export"
		state.RuleSetsUpdatedAt = srcRuleTime
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	exported := srcApp.ExportBackup()
	if exported.Version != backupVersion {
		t.Fatalf("version = %d, want %d", exported.Version, backupVersion)
	}
	if exported.ExportedAt.IsZero() {
		t.Fatal("exportedAt must not be zero")
	}
	if exported.PanelVersion != version {
		t.Fatalf("panelVersion = %q, want %q", exported.PanelVersion, version)
	}

	exportedJSON, err := json.MarshalIndent(exported, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	text := string(exportedJSON)
	for _, forbidden := range []string{"clashPort", "clashSecret", "ruleSetsUpdatedAt", "source-clash-secret-never-export"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("exported backup leaked host-local field %q:\n%s", forbidden, text)
		}
	}

	// Mutating exported structs must not affect live store state (deep-copy guarantee).
	exported.Subscriptions[0].Name = "MUTATED"
	exported.Subscriptions[0].Nodes[0].Raw[0] = 'X'
	exported.Favorites[0] = NodeRef{SubID: "mutated", Tag: "mutated"}
	liveSrc := srcApp.store.Snapshot()
	if liveSrc.Subscriptions[0].Name != "Airport A" || liveSrc.Subscriptions[0].Nodes[0].Raw[0] != '{' {
		t.Fatal("ExportBackup did not deep-copy store state")
	}
	if !slices.Equal(liveSrc.Favorites, sample.Favorites) {
		t.Fatalf("ExportBackup did not deep-copy Favorites: got %+v, want %+v", liveSrc.Favorites, sample.Favorites)
	}

	// Decode back from exported JSON, also injecting host-local fields to confirm they are ignored.
	var rawMap map[string]any
	if err := json.Unmarshal(exportedJSON, &rawMap); err != nil {
		t.Fatal(err)
	}
	rawMap["clashPort"] = 11111
	rawMap["clashSecret"] = "attacker-clash-secret"
	rawMap["ruleSetsUpdatedAt"] = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	tamperedJSON, err := json.Marshal(rawMap)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeBackupJSON(tamperedJSON)
	if err != nil {
		t.Fatalf("decodeBackupJSON: %v", err)
	}

	// Prepare target app with distinct host-local ClashPort, ClashSecret, RuleSetsUpdatedAt and stale delays.
	_, dstApp, _ := newTestServer(t, nil, nil)
	dstRuleTime := time.Date(2026, 12, 22, 6, 7, 8, 0, time.UTC)
	if err := dstApp.store.Update(func(state *State) error {
		state.ClashPort = 29090
		state.ClashSecret = "target-host-clash-secret-keep"
		state.RuleSetsUpdatedAt = dstRuleTime
		state.Favorites = []NodeRef{{SubID: "stale-sub", Tag: "stale-node"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dstApp.mu.Lock()
	dstApp.delays[nodeKey{SubID: "old", Tag: "stale"}] = delayResult{Delay: 88, At: time.Now()}
	beforeGen := dstApp.nodeGen
	dstApp.mu.Unlock()

	summary, err := dstApp.ImportBackup(context.Background(), decoded)
	if err != nil {
		t.Fatalf("ImportBackup: %v", err)
	}
	if summary.Subscriptions != 2 || summary.Nodes != 6 {
		t.Fatalf("summary = %+v, want subscriptions=2 nodes=6", summary)
	}

	got := dstApp.store.Snapshot()
	if got.ClashPort != 29090 {
		t.Fatalf("ClashPort = %d, want preserved 29090", got.ClashPort)
	}
	if got.ClashSecret != "target-host-clash-secret-keep" {
		t.Fatalf("ClashSecret = %q, want preserved target secret", got.ClashSecret)
	}
	if !got.RuleSetsUpdatedAt.Equal(dstRuleTime) {
		t.Fatalf("RuleSetsUpdatedAt = %v, want preserved %v", got.RuleSetsUpdatedAt, dstRuleTime)
	}
	if got.Settings != sample.Settings {
		t.Fatalf("Settings = %+v, want %+v", got.Settings, sample.Settings)
	}
	if got.Selected == nil || *got.Selected != *sample.Selected {
		t.Fatalf("Selected = %+v, want %+v", got.Selected, sample.Selected)
	}
	if !slices.Equal(got.Favorites, sample.Favorites) {
		t.Fatalf("Favorites = %+v, want %+v", got.Favorites, sample.Favorites)
	}
	dstView := dstApp.View(context.Background())
	if !slices.Equal(dstView.Favorites, sample.Favorites) {
		t.Fatalf("View.Favorites = %+v, want %+v", dstView.Favorites, sample.Favorites)
	}
	if len(got.Subscriptions) != 2 || got.Subscriptions[0].UserInfo == nil || got.Subscriptions[0].UserInfo.Total != 1000 {
		t.Fatalf("Subscriptions mismatch: %+v", got.Subscriptions)
	}

	dstApp.mu.Lock()
	delayCount := len(dstApp.delays)
	afterGen := dstApp.nodeGen
	dstApp.mu.Unlock()
	if delayCount != 0 {
		t.Fatalf("stale delays not cleared: %d remaining", delayCount)
	}
	if afterGen <= beforeGen {
		t.Fatalf("nodeGen did not advance: before=%d after=%d", beforeGen, afterGen)
	}

	// Verify generated config.json on target uses target Clash API settings and imported proxy settings.
	cfgBytes, err := os.ReadFile(dstApp.configPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	cfgText := string(cfgBytes)
	if !strings.Contains(cfgText, "127.0.0.1:29090") || !strings.Contains(cfgText, "target-host-clash-secret-keep") {
		t.Fatalf("generated config did not preserve target clash api:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, `"listen_port": 10888`) || !strings.Contains(cfgText, `"manual-vless"`) {
		t.Fatalf("generated config missing imported settings/nodes:\n%s", cfgText)
	}
}

func TestBackupValidationRejectsInvalidPayloads(t *testing.T) {
	t.Run("decode errors", func(t *testing.T) {
		badInputs := []string{
			"",
			"   ",
			"null",
			"[]",
			"{not-json",
			`{"version":1} {"extra":true}`,
			`{"version":1} trailing`,
		}
		for _, input := range badInputs {
			if _, err := decodeBackupJSON([]byte(input)); err == nil {
				t.Errorf("decodeBackupJSON(%q) unexpectedly succeeded", input)
			}
		}
	})

	t.Run("payload validation rules", func(t *testing.T) {
		base := func() BackupPayload {
			p := sampleValidBackup(t)
			data, _ := json.Marshal(p)
			var out BackupPayload
			_ = json.Unmarshal(data, &out)
			return out
		}

		cases := []struct {
			name   string
			mutate func(*BackupPayload)
		}{
			{name: "version 0", mutate: func(p *BackupPayload) { p.Version = 0 }},
			{name: "version 2", mutate: func(p *BackupPayload) { p.Version = 2 }},
			{name: "bad listen addr", mutate: func(p *BackupPayload) { p.Settings.ListenAddr = "not-an-ip" }},
			{name: "port 0", mutate: func(p *BackupPayload) { p.Settings.ListenPort = 0 }},
			{name: "port 65536", mutate: func(p *BackupPayload) { p.Settings.ListenPort = 65536 }},
			{name: "unpaired proxy user", mutate: func(p *BackupPayload) { p.Settings.ProxyUser = "only-user"; p.Settings.ProxyPass = "" }},
			{name: "bad dns server", mutate: func(p *BackupPayload) { p.Settings.DNSServer = "ftp://1.1.1.1" }},
			{name: "dns port 0", mutate: func(p *BackupPayload) { p.Settings.DNSServer = "223.5.5.5:0" }},
			{name: "dns tls port 0", mutate: func(p *BackupPayload) { p.Settings.DNSServer = "tls://1.1.1.1:0" }},
			{name: "dns port 65536", mutate: func(p *BackupPayload) { p.Settings.DNSServer = "https://dns.alidns.com:65536/dns-query" }},
			{name: "dns port 99999", mutate: func(p *BackupPayload) { p.Settings.DNSServer = "223.5.5.5:99999" }},
			{name: "bad dns strategy", mutate: func(p *BackupPayload) { p.Settings.DNSStrategy = "ipv9" }},
			{name: "bad log level", mutate: func(p *BackupPayload) { p.Settings.LogLevel = "verbose" }},
			{name: "bad test url", mutate: func(p *BackupPayload) { p.Settings.TestURL = "ftp://example.com" }},
			{name: "nil subscription", mutate: func(p *BackupPayload) { p.Subscriptions = append(p.Subscriptions, nil) }},
			{name: "empty sub id", mutate: func(p *BackupPayload) { p.Subscriptions[0].ID = "   " }},
			{name: "duplicate sub id", mutate: func(p *BackupPayload) { p.Subscriptions[1].ID = p.Subscriptions[0].ID }},
			{name: "empty sub name", mutate: func(p *BackupPayload) { p.Subscriptions[0].Name = " " }},
			{name: "invalid sub kind", mutate: func(p *BackupPayload) { p.Subscriptions[0].Kind = "weird" }},
			{name: "two manual groups", mutate: func(p *BackupPayload) {
				p.Subscriptions = append(p.Subscriptions, &Subscription{ID: "manual002", Name: "手动2", Kind: subKindManual})
			}},
			{name: "invalid sub url", mutate: func(p *BackupPayload) { p.Subscriptions[0].URL = "ftp://secret-token.example.com/sub" }},
			{name: "duplicate remote sub url", mutate: func(p *BackupPayload) {
				p.Subscriptions = append(p.Subscriptions, &Subscription{ID: "sub002", Name: "Airport B", URL: p.Subscriptions[0].URL})
			}},
			{name: "duplicate remote sub url trimmed", mutate: func(p *BackupPayload) {
				p.Subscriptions = append(p.Subscriptions, &Subscription{ID: "sub002", Name: "Airport B", URL: "  " + p.Subscriptions[0].URL + " \t"})
			}},
			{name: "negative userinfo upload", mutate: func(p *BackupPayload) { p.Subscriptions[0].UserInfo.Upload = -1 }},
			{name: "negative userinfo download", mutate: func(p *BackupPayload) { p.Subscriptions[0].UserInfo.Download = -1 }},
			{name: "negative userinfo total", mutate: func(p *BackupPayload) { p.Subscriptions[0].UserInfo.Total = -1 }},
			{name: "negative userinfo expire", mutate: func(p *BackupPayload) { p.Subscriptions[0].UserInfo.Expire = -1 }},
			{name: "interval negative", mutate: func(p *BackupPayload) { p.Subscriptions[0].IntervalHours = -1 }},
			{name: "interval over 720", mutate: func(p *BackupPayload) { p.Subscriptions[0].IntervalHours = 721 }},
			{name: "invalid updateVia", mutate: func(p *BackupPayload) { p.Subscriptions[0].UpdateVia = "socks" }},
			{name: "empty node tag", mutate: func(p *BackupPayload) { p.Subscriptions[1].Nodes[0].Tag = "  " }},
			{name: "duplicate node tag", mutate: func(p *BackupPayload) {
				p.Subscriptions[1].Nodes = append(p.Subscriptions[1].Nodes, p.Subscriptions[1].Nodes[0])
			}},
			{name: "empty node type", mutate: func(p *BackupPayload) { p.Subscriptions[1].Nodes[0].Type = "" }},
			{name: "non-proxy node type", mutate: func(p *BackupPayload) {
				p.Subscriptions[1].Nodes[0].Type = "direct"
				p.Subscriptions[1].Nodes[0].Raw = json.RawMessage(`{"type":"direct","tag":"manual-vless"}`)
			}},
			{name: "non-proxy raw type mismatch", mutate: func(p *BackupPayload) {
				p.Subscriptions[1].Nodes[0].Raw = json.RawMessage(`{"type":"selector","tag":"manual-vless"}`)
			}},
			{name: "raw type differs from node type", mutate: func(p *BackupPayload) {
				p.Subscriptions[1].Nodes[0].Raw = json.RawMessage(`{"type":"trojan","tag":"manual-vless","server":"203.0.113.10","server_port":443,"password":"p"}`)
			}},
			{name: "empty raw", mutate: func(p *BackupPayload) { p.Subscriptions[1].Nodes[0].Raw = nil }},
			{name: "non-object raw", mutate: func(p *BackupPayload) { p.Subscriptions[1].Nodes[0].Raw = json.RawMessage(`["not-an-object"]`) }},
			{name: "invalid node port", mutate: func(p *BackupPayload) { p.Subscriptions[1].Nodes[0].Port = 70000 }},
			{name: "selected missing node", mutate: func(p *BackupPayload) { p.Selected = &NodeRef{SubID: "sub001", Tag: "non-existent"} }},
			{name: "selected helper node", mutate: func(p *BackupPayload) { p.Selected = &NodeRef{SubID: "sub001", Tag: "shadowtls-out"} }},
			{name: "selected incomplete ref", mutate: func(p *BackupPayload) { p.Selected = &NodeRef{SubID: "", Tag: "hy2"} }},
			{name: "too many subscriptions", mutate: func(p *BackupPayload) {
				subs := make([]*Subscription, maxBackupSubscriptions+1)
				for i := range subs {
					subs[i] = &Subscription{ID: "id", Name: "n", URL: "https://example.com/sub"}
				}
				p.Subscriptions = subs
			}},
			{name: "too many nodes", mutate: func(p *BackupPayload) {
				raw := json.RawMessage(`{"type":"vless","tag":"n","server":"203.0.113.10","server_port":443}`)
				nodes := make([]Node, maxBackupNodes+1)
				for i := range nodes {
					nodes[i] = Node{Tag: "n", Type: "vless", Raw: raw}
				}
				p.Subscriptions = []*Subscription{{ID: "s1", Name: "big", URL: "https://example.com/sub", Nodes: nodes}}
				p.Selected = nil
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				payload := base()
				tc.mutate(&payload)
				_, err := validateBackupPayload(payload)
				if err == nil {
					t.Fatalf("case %q unexpectedly passed validation", tc.name)
				}
				if strings.Contains(err.Error(), "secret-token") {
					t.Fatalf("case %q leaked subscription URL secret in error: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("normalization and legacy migration", func(t *testing.T) {
		p := sampleValidBackup(t)
		p.Subscriptions[0].UpdateVia = ""
		p.Subscriptions[0].ViaProxy = true
		p.Subscriptions[0].ExcludeKeywords = []string{" 流量 ", "TRAFFIC", "traffic", ""}
		p.Subscriptions[1].URL = "https://should-be-cleared.example.com/x"
		p.Subscriptions[1].UpdateVia = ""
		p.Subscriptions[1].ViaProxy = false

		validated, err := validateBackupPayload(p)
		if err != nil {
			t.Fatalf("validateBackupPayload: %v", err)
		}
		if validated.Subscriptions[0].UpdateVia != updateViaProxy || validated.Subscriptions[0].ViaProxy {
			t.Fatalf("legacy viaProxy migration failed: %+v", validated.Subscriptions[0])
		}
		if len(validated.Subscriptions[0].ExcludeKeywords) != 2 || validated.Subscriptions[0].ExcludeKeywords[0] != "流量" || validated.Subscriptions[0].ExcludeKeywords[1] != "TRAFFIC" {
			t.Fatalf("ExcludeKeywords not normalized: %+v", validated.Subscriptions[0].ExcludeKeywords)
		}
		if validated.Subscriptions[1].URL != "" || validated.Subscriptions[1].UpdateVia != updateViaAuto {
			t.Fatalf("manual sub normalization failed: url=%q via=%q", validated.Subscriptions[1].URL, validated.Subscriptions[1].UpdateVia)
		}
	})

	t.Run("clash port conflict rejected", func(t *testing.T) {
		_, app, _ := newTestServer(t, nil, nil)
		p := sampleValidBackup(t)
		p.Settings.ListenPort = app.store.Snapshot().ClashPort
		if _, err := app.ImportBackup(context.Background(), p); err == nil || !strings.Contains(err.Error(), "冲突") {
			t.Fatalf("expected ClashPort conflict error, got %v", err)
		}
	})
}

func TestBackupValidationBlocksUnsafeOutbounds(t *testing.T) {
	unsafeCases := map[string]struct {
		typ string
		raw string
	}{
		"ssh outbound":         {typ: "ssh", raw: `{"type":"ssh","tag":"bad","server":"203.0.113.10","server_port":22,"user":"root"}`},
		"ssh private_key_path": {typ: "ssh", raw: `{"type":"ssh","tag":"bad","server":"203.0.113.10","server_port":22,"private_key_path":"/root/.ssh/id_rsa"}`},
		"tor outbound":         {typ: "tor", raw: `{"type":"tor","tag":"bad"}`},
		"certificate_path":     {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"enabled":true,"certificate_path":"/etc/passwd"}}`},
		"custom _file suffix":  {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"key_file":"/etc/shadow"}}`},
		"custom _dir suffix":   {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"cache_dir":"/tmp"}`},
		"data_directory":       {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tls":{"acme":{"data_directory":"/tmp"}}}`},
		"netns":                {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"netns":"/var/run/netns/host"}`},
		"unix_socket":          {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"unix_socket":"/var/run/docker.sock"}`},
		"disallowed plugin":    {typ: "shadowsocks", raw: `{"type":"shadowsocks","tag":"bad","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"v2ray-plugin"}`},
		"non-string plugin":    {typ: "shadowsocks", raw: `{"type":"shadowsocks","tag":"bad","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":["obfs-local"]}`},
		"non-bool mptcp":       {typ: "vless", raw: `{"type":"vless","tag":"bad","server":"203.0.113.10","server_port":443,"tcp_multi_path":"/etc/passwd"}`},
	}

	for name, tc := range unsafeCases {
		t.Run(name, func(t *testing.T) {
			payload := BackupPayload{
				Version:  backupVersion,
				Settings: defaultSettings(),
				Subscriptions: []*Subscription{
					{
						ID:   "sub1",
						Name: "Evil",
						URL:  "https://example.com/sub",
						Nodes: []Node{
							sampleBackupNode("bad", tc.typ, tc.raw),
						},
					},
				},
			}
			if _, err := validateBackupPayload(payload); err == nil {
				t.Fatalf("unsafe outbound %q was not rejected", name)
			}
		})
	}

	// Safe obfs-local plugin and benign transport.path + bool tcp_multi_path must be accepted.
	safePayload := BackupPayload{
		Version:  backupVersion,
		Settings: defaultSettings(),
		Subscriptions: []*Subscription{
			{
				ID:   "sub-safe",
				Name: "Safe",
				URL:  "https://example.com/sub",
				Nodes: []Node{
					sampleBackupNode("ws", "vless", `{"type":"vless","tag":"ws","server":"203.0.113.10","server_port":443,"tcp_multi_path":true,"transport":{"type":"ws","path":"/ray"}}`),
					sampleBackupNode("ss", "shadowsocks", `{"type":"shadowsocks","tag":"ss","server":"203.0.113.10","server_port":443,"method":"aes-256-gcm","password":"pw","plugin":"obfs-local"}`),
				},
			},
		},
	}
	if _, err := validateBackupPayload(safePayload); err != nil {
		t.Fatalf("safe outbounds unexpectedly rejected: %v", err)
	}
}

func TestBackupImportRollbackOnCheckFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	checker := &switchableChecker{checker: &fakeChecker{}}
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(fixedBinary("true"), configPath, dir, "127.0.0.1:19090", "secret")
	app := NewApp(store, core, checker, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})

	origSub := testSubscription(t, "orig-sub", "Original", fscarmenStyleSubscription)
	origSub.URL = "https://orig.example.com/sub"
	origFavs := []NodeRef{{SubID: "orig-sub", Tag: "hy2"}}
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "orig-secret"
		state.Subscriptions = []*Subscription{origSub}
		state.Selected = &NodeRef{SubID: "orig-sub", Tag: "hy2"}
		state.Favorites = append([]NodeRef(nil), origFavs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.Startup(context.Background())

	origConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("expected initial config.json: %v", err)
	}
	app.mu.Lock()
	app.delays[nodeKey{SubID: "orig-sub", Tag: "hy2"}] = delayResult{Delay: 42, At: time.Now()}
	origValid := app.checkedValid
	origTag := app.tags[nodeKey{SubID: "orig-sub", Tag: "hy2"}]
	app.mu.Unlock()

	// Make sing-box check reject the imported config.
	checker.Set(rejectingChecker{})
	nextBackup := sampleValidBackup(t)
	nextBackup.Settings.ListenPort = 10901

	if _, err := app.ImportBackup(context.Background(), nextBackup); err == nil {
		t.Fatal("expected ImportBackup to fail when checker rejects config")
	}

	// Verify complete rollback of store (memory + disk), configPath, and in-memory caches.
	snap := app.store.Snapshot()
	if len(snap.Subscriptions) != 1 || snap.Subscriptions[0].ID != "orig-sub" || snap.Settings.ListenPort != defaultProxyPort {
		t.Fatalf("store not rolled back: subs=%d port=%d", len(snap.Subscriptions), snap.Settings.ListenPort)
	}
	if !slices.Equal(snap.Favorites, origFavs) {
		t.Fatalf("in-memory Favorites not rolled back: got %+v, want %+v", snap.Favorites, origFavs)
	}
	reopened, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.Snapshot().Subscriptions) != 1 || reopened.Snapshot().Subscriptions[0].ID != "orig-sub" {
		t.Fatal("on-disk state.json not rolled back")
	}
	if !slices.Equal(reopened.Snapshot().Favorites, origFavs) {
		t.Fatalf("on-disk Favorites not rolled back: got %+v, want %+v", reopened.Snapshot().Favorites, origFavs)
	}
	gotConfig, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(gotConfig, origConfig) {
		t.Fatalf("config.json not restored: err=%v", err)
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if app.checkedValid != origValid || app.tags[nodeKey{SubID: "orig-sub", Tag: "hy2"}] != origTag || app.lastApply != "" {
		t.Fatalf("in-memory caches not restored: valid=%v tag=%q lastApply=%q", app.checkedValid, app.tags[nodeKey{SubID: "orig-sub", Tag: "hy2"}], app.lastApply)
	}
	if _, ok := app.delays[nodeKey{SubID: "orig-sub", Tag: "hy2"}]; !ok {
		t.Fatal("delays should remain intact when import rolls back")
	}
}

func TestBackupImportRollbackOnCoreStartFailureAndStopOnDisable(t *testing.T) {
	// Fake Clash API server so Core.waitReady succeeds when fake sing-box stays alive.
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer clashSrv.Close()
	clashAddr := strings.TrimPrefix(clashSrv.URL, "http://")

	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "fake-sing-box")
	// Exit immediately when the generated config uses poison port 10999; otherwise sleep until stopped.
	script := "#!/bin/sh\n" +
		"cfg=\"\"\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"-c\" ]; then shift; cfg=\"$1\"; fi\n" +
		"  shift\n" +
		"done\n" +
		"if grep -q '\"listen_port\": 10999' \"$cfg\" 2>/dev/null; then\n" +
		"  echo 'simulated sing-box startup failure' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"exec sleep 30\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(fixedBinary(fakeBin), configPath, dir, clashAddr, "test-secret")
	t.Cleanup(func() { _ = core.Stop() })

	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})

	origSub := testSubscription(t, "orig-sub", "Original", fscarmenStyleSubscription)
	origSub.URL = "https://orig.example.com/sub"
	origFavs := []NodeRef{{SubID: "orig-sub", Tag: "hy2"}}
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "keep-secret"
		state.Subscriptions = []*Subscription{origSub}
		state.Favorites = append([]NodeRef(nil), origFavs...)
		state.CoreEnabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.Startup(context.Background())
	if !core.Running() {
		t.Fatal("expected fake sing-box to be running after Startup")
	}
	origConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Importing a backup whose sing-box fails to start must roll back store, config.json, and restart old core.
	failingBackup := sampleValidBackup(t)
	failingBackup.Settings.ListenPort = 10999
	failingBackup.CoreEnabled = true
	if _, err := app.ImportBackup(context.Background(), failingBackup); err == nil {
		t.Fatal("expected ImportBackup to fail when sing-box fails to start")
	}
	if !core.Running() {
		t.Fatal("expected previous sing-box to be restarted and running after rollback")
	}
	snap := store.Snapshot()
	if len(snap.Subscriptions) != 1 || snap.Subscriptions[0].ID != "orig-sub" || snap.Settings.ListenPort != defaultProxyPort {
		t.Fatalf("store not rolled back after start failure: %+v", snap)
	}
	if !slices.Equal(snap.Favorites, origFavs) {
		t.Fatalf("in-memory Favorites not rolled back after start failure: got %+v, want %+v", snap.Favorites, origFavs)
	}
	reopened, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reopened.Snapshot().Favorites, origFavs) {
		t.Fatalf("on-disk Favorites not rolled back after start failure: got %+v, want %+v", reopened.Snapshot().Favorites, origFavs)
	}
	gotConfig, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(gotConfig, origConfig) {
		t.Fatalf("config.json not restored after start failure: err=%v", err)
	}

	// 2. Importing a valid backup with CoreEnabled=false while core is running must stop core and apply new state.
	stopBackup := sampleValidBackup(t)
	stopBackup.CoreEnabled = false
	if _, err := app.ImportBackup(context.Background(), stopBackup); err != nil {
		t.Fatalf("ImportBackup with CoreEnabled=false failed: %v", err)
	}
	if core.Running() {
		t.Fatal("expected sing-box to be stopped when imported backup has coreEnabled=false")
	}
	if store.Snapshot().CoreEnabled {
		t.Fatal("expected CoreEnabled=false in store")
	}
	if !slices.Equal(store.Snapshot().Favorites, stopBackup.Favorites) {
		t.Fatalf("Favorites not replaced on successful import: got %+v, want %+v", store.Snapshot().Favorites, stopBackup.Favorites)
	}
}

func TestBackupImportRollbackRemovesNewConfigWhenNoneExisted(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	// Binary that always exits with error so core.Start fails.
	failBin := filepath.Join(dir, "fail-bin")
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	core := NewCore(fixedBinary(failBin), configPath, dir, "127.0.0.1:1", "secret")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})

	payload := sampleValidBackup(t)
	payload.CoreEnabled = true
	if _, err := app.ImportBackup(context.Background(), payload); err == nil {
		t.Fatal("expected start failure")
	}
	if _, err := os.Stat(configPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("config.json should be removed on rollback when none existed before, stat err=%v", err)
	}
	if len(store.Snapshot().Subscriptions) != 0 {
		t.Fatal("store should remain empty after rollback")
	}
}

func TestBackupImportDisableCoreCancelsCrashRestartBackoff(t *testing.T) {
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer clashSrv.Close()
	clashAddr := strings.TrimPrefix(clashSrv.URL, "http://")

	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "fake-sing-box")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(fixedBinary(fakeBin), configPath, dir, clashAddr, "test-secret")
	core.backoffMin = 300 * time.Millisecond
	core.backoffMax = 300 * time.Millisecond
	t.Cleanup(func() { _ = core.Stop() })

	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})

	origSub := testSubscription(t, "orig-sub", "Original", fscarmenStyleSubscription)
	origSub.URL = "https://orig.example.com/sub"
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "keep-secret"
		state.Subscriptions = []*Subscription{origSub}
		state.CoreEnabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.Startup(context.Background())
	pid := core.Status().Pid
	if pid == 0 {
		t.Fatal("expected fake sing-box to be running")
	}

	// Simulate an unexpected crash so Core enters restartAfterCrash backoff (wanted=true, Running()=false).
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill fake sing-box: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for core.Running() {
		if time.Now().After(deadline) {
			t.Fatal("fake sing-box did not exit after SIGKILL")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status := core.Status(); !status.Wanted || status.Running {
		t.Fatalf("expected crash backoff state (wanted=true, running=false), got %+v", status)
	}

	// Importing a backup with CoreEnabled=false must clear wanted and cancel the pending restart timer.
	disableBackup := sampleValidBackup(t)
	disableBackup.CoreEnabled = false
	if _, err := app.ImportBackup(context.Background(), disableBackup); err != nil {
		t.Fatalf("ImportBackup with CoreEnabled=false failed: %v", err)
	}
	if status := core.Status(); status.Wanted || status.Running {
		t.Fatalf("expected core stopped with wanted=false right after import, got %+v", status)
	}

	time.Sleep(450 * time.Millisecond)
	if status := core.Status(); status.Wanted || status.Running {
		t.Fatalf("crash-restart timer was not cancelled: %+v", status)
	}
}

func TestBackupImportRollbackClearsWantedOnSpawnFailure(t *testing.T) {
	cases := []struct {
		name   string
		binary func(dir string) string
	}{
		{name: "empty binary path", binary: func(string) string { return "" }},
		{name: "missing executable", binary: func(dir string) string { return filepath.Join(dir, "no-such-sing-box") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := OpenStore(filepath.Join(dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(dir, "config.json")
			core := NewCore(fixedBinary(tc.binary(dir)), configPath, dir, "127.0.0.1:1", "secret")
			t.Cleanup(func() { _ = core.Stop() })

			app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
				Config:  configPath,
				RuleSet: filepath.Join(dir, "rules"),
				Temp:    dir,
			})

			// Start with CoreEnabled=false and wanted=false.
			if status := core.Status(); status.Wanted || status.Running {
				t.Fatalf("unexpected initial core status: %+v", status)
			}

			payload := sampleValidBackup(t)
			payload.CoreEnabled = true
			if _, err := app.ImportBackup(context.Background(), payload); err == nil {
				t.Fatal("expected ImportBackup to fail when spawnLocked fails")
			}

			if store.Snapshot().CoreEnabled {
				t.Fatal("store.CoreEnabled should remain false after rollback")
			}
			if status := core.Status(); status.Wanted || status.Running {
				t.Fatalf("core status drifted after spawn failure rollback: %+v (want wanted=false, running=false)", status)
			}
			if _, err := os.Stat(configPath); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("config.json should be removed on rollback, stat err=%v", err)
			}
		})
	}
}

func newFakeCoreEnv(t *testing.T, extraChecker Checker, failOnRuleSetStart bool) (*App, *Core, string) {
	t.Helper()
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(clashSrv.Close)
	clashAddr := strings.TrimPrefix(clashSrv.URL, "http://")

	dir := t.TempDir()
	startLog := filepath.Join(dir, "starts.log")
	fakeBin := filepath.Join(dir, "fake-sing-box")
	script := "#!/bin/sh\n" +
		"echo start >> \"" + startLog + "\"\n"
	if failOnRuleSetStart {
		script += "cfg=\"\"\n" +
			"while [ \"$#\" -gt 0 ]; do\n" +
			"  if [ \"$1\" = \"-c\" ]; then shift; cfg=\"$1\"; fi\n" +
			"  shift\n" +
			"done\n" +
			"if grep -q '\"rule_set\"' \"$cfg\" 2>/dev/null; then\n" +
			"  echo 'simulated rule_set start failure' >&2\n" +
			"  exit 1\n" +
			"fi\n"
	}
	script += "exec sleep 30\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "test-clash-secret"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(fixedBinary(fakeBin), configPath, dir, clashAddr, "test-clash-secret")
	t.Cleanup(func() { _ = core.Stop() })

	checker := extraChecker
	if checker == nil {
		checker = &fakeChecker{}
	}
	app := NewApp(store, core, checker, NewKernel("", filepath.Join(dir, "kernel")), AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})
	return app, core, startLog
}

func startCount(t *testing.T, logPath string) int {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return 0
	}
	return len(strings.Split(trimmed, "\n"))
}

func newForwardProxy(t *testing.T) (*httptest.Server, int, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(resp.Body); err == nil {
			_, _ = w.Write(buf.Bytes())
		}
	}))
	t.Cleanup(proxySrv.Close)
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return proxySrv, port, &hits
}

type checkerFunc func(context.Context, []byte) error

func (f checkerFunc) Check(ctx context.Context, cfg []byte) error { return f(ctx, cfg) }

func TestBackupImportBypassChinaMissingRules(t *testing.T) {
	defer func(saved []ruleSetSpec) { chinaRuleSets = saved }(chinaRuleSets)
	defer func(saved func(int) time.Duration) { retryDelay = saved }(retryDelay)
	retryDelay = func(int) time.Duration { return time.Millisecond }

	t.Run("coreEnabled true bootstraps rules via proxy and hot reloads", func(t *testing.T) {
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, proxyHits := newForwardProxy(t)
		app, core, startLog := newFakeCoreEnv(t, nil, false)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		summary, err := app.ImportBackup(context.Background(), payload)
		if err != nil {
			t.Fatalf("ImportBackup failed: %v", err)
		}
		if summary.Subscriptions != 2 || summary.Nodes != 6 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if proxyHits.Load() < 2 {
			t.Fatalf("expected rule sets to be fetched through proxy, proxyHits=%d", proxyHits.Load())
		}
		if !core.Running() {
			t.Fatal("expected sing-box to be running")
		}
		if starts := startCount(t, startLog); starts < 2 {
			t.Fatalf("expected sing-box to restart after enabling BypassChina, starts=%d", starts)
		}
		if !ruleSetsPresent(app.ruleSetDir) {
			t.Fatal("expected rule-set files to be saved")
		}
		snap := app.store.Snapshot()
		if !snap.Settings.BypassChina || !snap.CoreEnabled {
			t.Fatalf("expected BypassChina=true and CoreEnabled=true, got %+v", snap.Settings)
		}
		cfgBytes, err := os.ReadFile(app.configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cfgBytes), ruleSetGeositeCN) || !strings.Contains(string(cfgBytes), ruleSetGeoIPCN) {
			t.Fatalf("reloaded config missing China rule sets:\n%s", cfgBytes)
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != "" {
			t.Fatalf("expected empty lastApply after successful bootstrap, got %q", lastApply)
		}
	})

	t.Run("coreEnabled true download failure degrades bypassChina and keeps backup", func(t *testing.T) {
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream down", http.StatusBadGateway)
		}))
		defer failSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: failSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: failSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, proxyHits := newForwardProxy(t)
		app, core, _ := newFakeCoreEnv(t, nil, false)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		summary, err := app.ImportBackup(context.Background(), payload)
		if err != nil {
			t.Fatalf("ImportBackup should succeed in degraded mode, got %v", err)
		}
		if summary.Subscriptions != 2 || summary.Nodes != 6 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if proxyHits.Load() == 0 {
			t.Fatal("expected rule-set download attempt through proxy")
		}
		if !core.Running() {
			t.Fatal("expected running proxy to stay alive after rule download failure")
		}
		snap := app.store.Snapshot()
		if len(snap.Subscriptions) != 2 || snap.Settings.BypassChina || !snap.CoreEnabled {
			t.Fatalf("unexpected degraded state: subs=%d bypassChina=%v coreEnabled=%v",
				len(snap.Subscriptions), snap.Settings.BypassChina, snap.CoreEnabled)
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if !strings.Contains(lastApply, "规则文件") || !strings.Contains(lastApply, "绕过大陆") {
			t.Fatalf("expected clear degraded hint in lastApply, got %q", lastApply)
		}
	})

	t.Run("coreEnabled true hot reload check failure degrades bypassChina and keeps running proxy", func(t *testing.T) {
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		// UpdateRuleSets checks a minimal config without "inbounds", so reject only full reload configs.
		var reloadChecks atomic.Int32
		selective := checkerFunc(func(_ context.Context, cfg []byte) error {
			if strings.Contains(string(cfg), `"inbounds"`) && strings.Contains(string(cfg), `"rule_set"`) {
				reloadChecks.Add(1)
				return errors.New("simulated full config reload check failure")
			}
			return nil
		})
		_, proxyPort, _ := newForwardProxy(t)
		app, core, _ := newFakeCoreEnv(t, selective, false)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		summary, err := app.ImportBackup(context.Background(), payload)
		if err != nil {
			t.Fatalf("ImportBackup should keep backup when reload fails, got %v", err)
		}
		if summary.Subscriptions != 2 || reloadChecks.Load() == 0 {
			t.Fatalf("expected reload check to run, summary=%+v reloadChecks=%d", summary, reloadChecks.Load())
		}
		if !core.Running() {
			t.Fatal("expected running proxy to stay alive when hot reload fails")
		}
		snap := app.store.Snapshot()
		if len(snap.Subscriptions) != 2 || snap.Settings.BypassChina {
			t.Fatalf("expected BypassChina=false and subscriptions kept, got subs=%d bypass=%v",
				len(snap.Subscriptions), snap.Settings.BypassChina)
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if !strings.Contains(lastApply, "保持关闭状态") {
			t.Fatalf("expected degraded lastApply message, got %q", lastApply)
		}
	})

	t.Run("coreEnabled true hot reload start failure restores config and keeps running proxy", func(t *testing.T) {
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, _ := newForwardProxy(t)
		app, core, _ := newFakeCoreEnv(t, nil, true)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		if _, err := app.ImportBackup(context.Background(), payload); err != nil {
			t.Fatalf("ImportBackup should keep backup when reload start fails, got %v", err)
		}
		if !core.Running() {
			t.Fatal("expected core to be restarted on previous non-rule-set config")
		}
		if app.store.Snapshot().Settings.BypassChina {
			t.Fatal("expected BypassChina=false after hot-reload start failure")
		}
		cfgBytes, err := os.ReadFile(app.configPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(cfgBytes), `"rule_set"`) {
			t.Fatalf("expected config.json restored without rule_set:\n%s", cfgBytes)
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if !strings.Contains(lastApply, "保持关闭状态") {
			t.Fatalf("expected degraded lastApply message, got %q", lastApply)
		}
	})

	t.Run("coreEnabled false imports without network and StartCore bootstraps", func(t *testing.T) {
		var ruleHits atomic.Int32
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ruleHits.Add(1)
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, proxyHits := newForwardProxy(t)
		app, core, _ := newFakeCoreEnv(t, nil, false)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = false

		summary, err := app.ImportBackup(context.Background(), payload)
		if err != nil {
			t.Fatalf("offline ImportBackup failed: %v", err)
		}
		if summary.Subscriptions != 2 || summary.Nodes != 6 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if ruleHits.Load() != 0 || proxyHits.Load() != 0 {
			t.Fatalf("offline import must not touch network: ruleHits=%d proxyHits=%d", ruleHits.Load(), proxyHits.Load())
		}
		if core.Running() {
			t.Fatal("core must remain stopped when CoreEnabled=false")
		}
		if !app.store.Snapshot().Settings.BypassChina {
			t.Fatal("offline import should preserve BypassChina=true")
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != pendingRuleSetsHint {
			t.Fatalf("lastApply = %q, want %q", lastApply, pendingRuleSetsHint)
		}

		// Subsequent StartCore must bootstrap rule sets through the proxy without deadlocking.
		if err := app.StartCore(context.Background()); err != nil {
			t.Fatalf("StartCore after offline bypassChina import failed: %v", err)
		}
		if !core.Running() {
			t.Fatal("expected core to be running after StartCore")
		}
		if proxyHits.Load() < 2 || !ruleSetsPresent(app.ruleSetDir) {
			t.Fatalf("expected StartCore to bootstrap rule sets via proxy, proxyHits=%d present=%v",
				proxyHits.Load(), ruleSetsPresent(app.ruleSetDir))
		}
		if !app.store.Snapshot().Settings.BypassChina {
			t.Fatal("expected BypassChina=true after StartCore bootstrap")
		}
		cfgBytes, err := os.ReadFile(app.configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cfgBytes), ruleSetGeositeCN) {
			t.Fatalf("config after StartCore missing rule sets:\n%s", cfgBytes)
		}
	})

	t.Run("coreEnabled true with no selectable nodes imports without network", func(t *testing.T) {
		var ruleHits atomic.Int32
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ruleHits.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		app, core, _ := newFakeCoreEnv(t, nil, false)
		payload := BackupPayload{
			Version:     backupVersion,
			Settings:    defaultSettings(),
			CoreEnabled: true,
			Subscriptions: []*Subscription{
				{
					ID:        "empty-sub",
					Name:      "Empty",
					URL:       "https://empty.example.com/sub",
					UpdateVia: updateViaAuto,
					Nodes:     []Node{},
				},
			},
		}
		payload.Settings.BypassChina = true

		summary, err := app.ImportBackup(context.Background(), payload)
		if err != nil {
			t.Fatalf("ImportBackup with no selectable nodes failed: %v", err)
		}
		if summary.Subscriptions != 1 || summary.Nodes != 0 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if ruleHits.Load() != 0 {
			t.Fatalf("expected zero rule downloads, got %d", ruleHits.Load())
		}
		if core.Running() || !app.store.Snapshot().Settings.BypassChina {
			t.Fatalf("unexpected state: running=%v bypassChina=%v", core.Running(), app.store.Snapshot().Settings.BypassChina)
		}
	})

	t.Run("coreEnabled true when all nodes rejected skips rule download", func(t *testing.T) {
		var ruleHits atomic.Int32
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ruleHits.Add(1)
			http.Error(w, "should not be called", http.StatusInternalServerError)
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		app, core, _ := newFakeCoreEnv(t, &fakeChecker{reject: map[string]bool{
			"vless": true, "hysteria2": true, "shadowsocks": true, "shadowtls": true, "snell": true,
		}}, false)
		payload := sampleValidBackup(t)
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		if _, err := app.ImportBackup(context.Background(), payload); err != nil {
			t.Fatalf("ImportBackup failed: %v", err)
		}
		if ruleHits.Load() != 0 || core.Running() {
			t.Fatalf("expected no download and stopped core, ruleHits=%d running=%v", ruleHits.Load(), core.Running())
		}
		if !app.store.Snapshot().Settings.BypassChina {
			t.Fatal("expected BypassChina=true preserved when no node passed check")
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != pendingRuleSetsHint {
			t.Fatalf("lastApply = %q, want %q", lastApply, pendingRuleSetsHint)
		}
	})
}

func TestBackupImportInvalidatesInFlightSubscriptionUpdate(t *testing.T) {
	defer func(saved func(int) time.Duration) { retryDelay = saved }(retryDelay)
	retryDelay = func(int) time.Duration { return time.Millisecond }

	t.Run("success writeback discarded", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"vless","tag":"stale-from-fetch","server":"203.0.113.99","server_port":443,"uuid":"00000000-0000-4000-8000-000000000009"}]}`))
		}))
		defer subSrv.Close()

		_, app, _ := newTestServer(t, nil, nil)
		initial := &Subscription{
			ID:        "sub001",
			Name:      "Initial",
			URL:       subSrv.URL + "/sub",
			UpdateVia: updateViaDirect,
			Nodes: []Node{
				sampleBackupNode("old-node", "vless", `{"type":"vless","tag":"old-node","server":"203.0.113.1","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001"}`),
			},
		}
		if err := app.store.Update(func(state *State) error {
			state.Subscriptions = []*Subscription{initial}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		updateErrCh := make(chan error, 1)
		go func() {
			updateErrCh <- app.UpdateSubscription(context.Background(), "sub001")
		}()
		<-started

		imported := sampleValidBackup(t)
		imported.Subscriptions = imported.Subscriptions[:1]
		imported.Favorites = nil
		imported.Subscriptions[0].URL = subSrv.URL + "/imported"
		importedUpdatedAt := imported.Subscriptions[0].UpdatedAt
		if _, err := app.ImportBackup(context.Background(), imported); err != nil {
			close(release)
			t.Fatalf("ImportBackup failed: %v", err)
		}

		close(release)
		if err := <-updateErrCh; err != nil {
			t.Fatalf("stale UpdateSubscription should return nil, got %v", err)
		}
		got := app.store.Snapshot().findSubscription("sub001")
		if got == nil {
			t.Fatal("imported subscription missing")
		}
		if len(got.Nodes) != 5 || got.Nodes[0].Tag == "stale-from-fetch" {
			t.Fatalf("stale fetch overwrote imported nodes: %+v", got.Nodes)
		}
		if !got.UpdatedAt.Equal(importedUpdatedAt) {
			t.Fatalf("UpdatedAt overwritten: got %v, want %v", got.UpdatedAt, importedUpdatedAt)
		}
	})

	t.Run("failure writeback discarded", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer subSrv.Close()

		_, app, _ := newTestServer(t, nil, nil)
		initial := &Subscription{
			ID:        "sub001",
			Name:      "Initial",
			URL:       subSrv.URL + "/sub",
			UpdateVia: updateViaDirect,
			Nodes: []Node{
				sampleBackupNode("old-node", "vless", `{"type":"vless","tag":"old-node","server":"203.0.113.1","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001"}`),
			},
		}
		if err := app.store.Update(func(state *State) error {
			state.Subscriptions = []*Subscription{initial}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		updateErrCh := make(chan error, 1)
		go func() {
			updateErrCh <- app.UpdateSubscription(context.Background(), "sub001")
		}()
		<-started

		imported := sampleValidBackup(t)
		imported.Subscriptions = imported.Subscriptions[:1]
		imported.Favorites = nil
		if _, err := app.ImportBackup(context.Background(), imported); err != nil {
			close(release)
			t.Fatalf("ImportBackup failed: %v", err)
		}
		importedAttemptedAt := app.store.Snapshot().findSubscription("sub001").AttemptedAt

		close(release)
		if err := <-updateErrCh; err != nil {
			t.Fatalf("stale failed UpdateSubscription should return nil, got %v", err)
		}
		got := app.store.Snapshot().findSubscription("sub001")
		if got == nil {
			t.Fatal("imported subscription missing")
		}
		if got.LastError != "" {
			t.Fatalf("stale failure wrote LastError onto imported subscription: %q", got.LastError)
		}
		if !got.AttemptedAt.Equal(importedAttemptedAt) {
			t.Fatalf("stale failure overwrote AttemptedAt: got %v, want %v", got.AttemptedAt, importedAttemptedAt)
		}
	})

	t.Run("rolled back import does not increment importGen", func(t *testing.T) {
		_, app, _ := newTestServer(t, nil, nil)
		app.checker = rejectingChecker{}
		app.mu.Lock()
		before := app.importGen
		app.mu.Unlock()
		if _, err := app.ImportBackup(context.Background(), sampleValidBackup(t)); err == nil {
			t.Fatal("expected ImportBackup to fail and roll back")
		}
		app.mu.Lock()
		after := app.importGen
		app.mu.Unlock()
		if after != before {
			t.Fatalf("importGen changed on rollback: before=%d after=%d", before, after)
		}
	})
}

func TestBackupImportResetsAttemptedAtAndLastError(t *testing.T) {
	_, app, _ := newTestServer(t, nil, nil)
	payload := sampleValidBackup(t)
	oldAttempt := time.Now().Add(-72 * time.Hour).UTC()
	oldUpdated := time.Date(2026, 12, 20, 4, 5, 6, 0, time.UTC)
	payload.Subscriptions[0].IntervalHours = 24
	payload.Subscriptions[0].AttemptedAt = oldAttempt
	payload.Subscriptions[0].LastError = "old host error with token"
	payload.Subscriptions[0].UpdatedAt = oldUpdated
	payload.Subscriptions[0].UpdatedVia = routeNameProxy

	before := time.Now().UTC()
	if _, err := app.ImportBackup(context.Background(), payload); err != nil {
		t.Fatalf("ImportBackup failed: %v", err)
	}
	after := time.Now().UTC()

	sub := app.store.Snapshot().findSubscription("sub001")
	if sub == nil {
		t.Fatal("imported subscription missing")
	}
	if sub.AttemptedAt.Location() != time.UTC {
		t.Fatalf("AttemptedAt location = %v, want UTC", sub.AttemptedAt.Location())
	}
	if sub.AttemptedAt.Before(before) || sub.AttemptedAt.After(after) {
		t.Fatalf("AttemptedAt = %v, want within [%v, %v]", sub.AttemptedAt, before, after)
	}
	if sub.LastError != "" {
		t.Fatalf("LastError = %q, want empty", sub.LastError)
	}
	if !sub.UpdatedAt.Equal(oldUpdated) || sub.UpdatedVia != routeNameProxy {
		t.Fatalf("historical display fields modified: updatedAt=%v updatedVia=%q", sub.UpdatedAt, sub.UpdatedVia)
	}
	if updateDue(sub, time.Now()) {
		t.Fatal("freshly imported subscription must not be immediately due for update")
	}
}

func TestBackupHTTPEndpointsAndSecurity(t *testing.T) {
	t.Setenv(allowedCIDRsEnv, "")
	allowedCIDRs, err := parseAllowedCIDRs("127.0.0.1/32,192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	srv, app, _ := newTestServer(t, nil, allowedCIDRs)
	h := srv.Handler()

	// Seed initial state on source.
	initial := sampleValidBackup(t)
	if err := app.store.Update(func(state *State) error {
		state.Settings = initial.Settings
		state.Subscriptions = initial.Subscriptions
		state.Selected = initial.Selected
		state.Favorites = append([]NodeRef(nil), initial.Favorites...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. GET /api/backup returns indented JSON with required security & download headers.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/backup", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/backup = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	dispPattern := regexp.MustCompile(`^attachment; filename="sbpanel-backup-\d{8}-\d{6}\.json"$`)
	if got := rec.Header().Get("Content-Disposition"); !dispPattern.MatchString(got) {
		t.Errorf("Content-Disposition = %q, want match %s", got, dispPattern)
	}
	if !strings.Contains(rec.Body.String(), "\n  \"version\": 1") {
		t.Errorf("expected readable indented JSON, got:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "clashSecret") || strings.Contains(rec.Body.String(), "super-secret-clash-token-12345") {
		t.Fatal("GET /api/backup leaked clashSecret")
	}
	exportedBody := rec.Body.Bytes()

	// 2. CIDR, Host, Origin, Sec-Fetch-Site, and CSRF protections on backup routes.
	t.Run("security enforcement", func(t *testing.T) {
		// Disallowed client IP on GET /api/backup
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/backup", nil)
		req.RemoteAddr = "10.0.0.9:50000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CIDR blocked GET /api/backup = %d, want 403", rec.Code)
		}

		// Disallowed client IP on POST /api/backup/import
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(exportedBody))
		req.RemoteAddr = "10.0.0.9:50000"
		req.Header.Set(csrfHeader, "1")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CIDR blocked POST /api/backup/import = %d, want 403", rec.Code)
		}

		// Disallowed Host (DNS rebinding)
		req = httptest.NewRequest(http.MethodPost, "http://evil.example:8091/api/backup/import", bytes.NewReader(exportedBody))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set(csrfHeader, "1")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Host blocked POST /api/backup/import = %d, want 403", rec.Code)
		}

		// Missing X-SBPanel header
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(exportedBody))
		req.RemoteAddr = "127.0.0.1:50000"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("missing CSRF header = %d, want 403", rec.Code)
		}

		// Cross-site Sec-Fetch-Site
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(exportedBody))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set(csrfHeader, "1")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-site Sec-Fetch-Site = %d, want 403", rec.Code)
		}

		// Cross-origin Origin header
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(exportedBody))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set(csrfHeader, "1")
		req.Header.Set("Origin", "http://attacker.example:8091")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin Origin = %d, want 403", rec.Code)
		}
	})

	// 3. POST /api/backup/import on a clean target server succeeds and returns view + summary.
	dstSrv, dstApp, _ := newTestServer(t, nil, allowedCIDRs)
	dstHandler := dstSrv.Handler()

	// Invalid JSON and trailing garbage return 400.
	for _, badBody := range []string{"{bad", string(exportedBody) + `{"trailing":1}`} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", strings.NewReader(badBody))
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set(csrfHeader, "1")
		rec := httptest.NewRecorder()
		dstHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad JSON status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	}

	// Oversized body (> maxBackupBytes) returns 413 without mutating state.
	oversized := bytes.Repeat([]byte(" "), maxBackupBytes+1)
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(oversized))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set(csrfHeader, "1")
	rec = httptest.NewRecorder()
	dstHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}

	// Valid import returns 200 with Cache-Control: no-store, summary counts, and updated StateView.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/backup/import", bytes.NewReader(exportedBody))
	req.RemoteAddr = "192.168.1.42:50000"
	req.Header.Set(csrfHeader, "1")
	req.Header.Set("Origin", "http://127.0.0.1:8091")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	dstHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/backup/import = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("import Cache-Control = %q, want no-store", got)
	}
	var resp struct {
		OK            bool      `json:"ok"`
		Subscriptions int       `json:"subscriptions"`
		Nodes         int       `json:"nodes"`
		View          StateView `json:"view"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode import response: %v", err)
	}
	if !resp.OK || resp.Subscriptions != 2 || resp.Nodes != 6 {
		t.Fatalf("unexpected import response: %+v", resp)
	}
	if resp.View.Settings.ListenPort != 10888 || len(resp.View.Subscriptions) != 2 {
		t.Fatalf("unexpected view after import: %+v", resp.View)
	}
	if !slices.Equal(resp.View.Favorites, initial.Favorites) {
		t.Fatalf("imported view Favorites = %+v, want %+v", resp.View.Favorites, initial.Favorites)
	}
	if dstApp.store.Snapshot().ClashSecret != "super-secret-clash-token-12345" {
		t.Fatal("target ClashSecret was overwritten by HTTP import")
	}

	// Confirm other endpoints still enforce maxRequestBytes (1 MiB).
	bigSettings := bytes.Repeat([]byte(" "), maxRequestBytes+10)
	req = httptest.NewRequest(http.MethodPut, "http://127.0.0.1:8091/api/settings", bytes.NewReader(bigSettings))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set(csrfHeader, "1")
	rec = httptest.NewRecorder()
	dstHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/settings > maxRequestBytes = %d, want 400", rec.Code)
	}
}

func TestBackupFavoritesPruningAndLegacyCompatibility(t *testing.T) {
	t.Run("prunes invalid duplicates helpers and preserves order", func(t *testing.T) {
		payload := sampleValidBackup(t)
		payload.Favorites = []NodeRef{
			{SubID: "", Tag: "hy2"},
			{SubID: "sub001", Tag: "   "},
			{SubID: "  sub001 ", Tag: "hy2"},
			{SubID: "sub001", Tag: "shadowtls-out"},
			{SubID: "missing-sub", Tag: "hy2"},
			{SubID: "sub001", Tag: "missing-node"},
			{SubID: "manual001", Tag: "manual-vless"},
			{SubID: "sub001", Tag: "hy2"},
			{SubID: "  manual001", Tag: "manual-vless"},
			{SubID: "sub001", Tag: "ss-over-shadowtls"},
		}

		validated, err := validateBackupPayload(payload)
		if err != nil {
			t.Fatalf("validateBackupPayload failed: %v", err)
		}
		want := []NodeRef{
			{SubID: "sub001", Tag: "hy2"},
			{SubID: "manual001", Tag: "manual-vless"},
			{SubID: "sub001", Tag: "ss-over-shadowtls"},
		}
		if !slices.Equal(validated.Favorites, want) {
			t.Fatalf("validated.Favorites = %+v, want %+v", validated.Favorites, want)
		}

		_, dstApp, _ := newTestServer(t, nil, nil)
		if _, err := dstApp.ImportBackup(context.Background(), payload); err != nil {
			t.Fatalf("ImportBackup failed: %v", err)
		}
		if got := dstApp.store.Snapshot().Favorites; !slices.Equal(got, want) {
			t.Fatalf("stored Favorites = %+v, want %+v", got, want)
		}
	})

	t.Run("all invalid favorites normalize to nil", func(t *testing.T) {
		payload := sampleValidBackup(t)
		payload.Favorites = []NodeRef{
			{SubID: "", Tag: ""},
			{SubID: "sub001", Tag: "shadowtls-out"},
			{SubID: "unknown", Tag: "hy2"},
		}
		validated, err := validateBackupPayload(payload)
		if err != nil {
			t.Fatalf("validateBackupPayload failed: %v", err)
		}
		if validated.Favorites != nil {
			t.Fatalf("validated.Favorites = %#v, want nil", validated.Favorites)
		}
	})

	t.Run("empty favorites omitted on export and legacy backup clears existing favorites", func(t *testing.T) {
		_, srcApp, _ := newTestServer(t, nil, nil)
		exported := srcApp.ExportBackup()
		if exported.Favorites != nil {
			t.Fatalf("empty store ExportBackup.Favorites = %#v, want nil", exported.Favorites)
		}
		exportedBytes, err := json.Marshal(exported)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(exportedBytes), `"favorites"`) {
			t.Fatalf("empty favorites should be omitted from JSON: %s", exportedBytes)
		}

		for _, mode := range []string{"omitted", "empty_array"} {
			t.Run(mode, func(t *testing.T) {
				_, dstApp, dstDir := newTestServer(t, nil, nil)
				oldSub := testSubscription(t, "old-sub", "Old", fscarmenStyleSubscription)
				oldSub.URL = "https://old.example.com/sub"
				if err := dstApp.store.Update(func(state *State) error {
					state.Subscriptions = []*Subscription{oldSub}
					state.Favorites = []NodeRef{{SubID: "old-sub", Tag: "hy2"}}
					return nil
				}); err != nil {
					t.Fatal(err)
				}

				base := sampleValidBackup(t)
				base.Favorites = nil
				rawJSON, err := json.Marshal(base)
				if err != nil {
					t.Fatal(err)
				}
				var obj map[string]any
				if err := json.Unmarshal(rawJSON, &obj); err != nil {
					t.Fatal(err)
				}
				if mode == "omitted" {
					delete(obj, "favorites")
				} else {
					obj["favorites"] = []any{}
				}
				legacyBytes, err := json.Marshal(obj)
				if err != nil {
					t.Fatal(err)
				}
				decoded, err := decodeBackupJSON(legacyBytes)
				if err != nil {
					t.Fatalf("decodeBackupJSON: %v", err)
				}
				if _, err := dstApp.ImportBackup(context.Background(), decoded); err != nil {
					t.Fatalf("ImportBackup(%s): %v", mode, err)
				}
				if got := dstApp.store.Snapshot().Favorites; got != nil {
					t.Fatalf("in-memory Favorites = %#v, want nil", got)
				}
				reopened, err := OpenStore(filepath.Join(dstDir, "state.json"))
				if err != nil {
					t.Fatal(err)
				}
				if got := reopened.Snapshot().Favorites; got != nil {
					t.Fatalf("on-disk Favorites = %#v, want nil", got)
				}
			})
		}
	})
}

func TestBackupClashYAMLToFavoritesAndSwitchEndToEnd(t *testing.T) {
	clashYAML := strings.Join([]string{
		"proxies:",
		"  - name: HK-Clash-VLESS",
		"    type: vless",
		"    server: 203.0.113.31",
		"    port: 443",
		"    uuid: 00000000-0000-4000-8000-000000000031",
		"    tls: true",
		"    servername: hk.example.com",
		"  - name: JP-Clash-Trojan",
		"    type: trojan",
		"    server: 203.0.113.32",
		"    port: 443",
		"    password: clash-trojan-secret",
		"    sni: jp.example.com",
	}, "\n")

	nodes, err := parseSubscription([]byte(clashYAML))
	if err != nil {
		t.Fatalf("parseSubscription(Clash YAML) failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("parsed %d Clash YAML nodes, want 2", len(nodes))
	}

	_, srcApp, _ := newTestServer(t, nil, nil)
	if err := srcApp.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{
			{
				ID:        "clash01",
				Name:      "Clash Airport",
				URL:       "https://clash.example.com/sub.yaml",
				UpdateVia: updateViaAuto,
				Nodes:     nodes,
			},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	favRef := NodeRef{SubID: "clash01", Tag: "JP-Clash-Trojan"}
	if err := srcApp.SetFavorite(context.Background(), favRef, true); err != nil {
		t.Fatalf("SetFavorite on Clash YAML node failed: %v", err)
	}

	// Export -> JSON round-trip -> import into fresh target panel.
	exported := srcApp.ExportBackup()
	rawBytes, err := json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeBackupJSON(rawBytes)
	if err != nil {
		t.Fatalf("decodeBackupJSON: %v", err)
	}

	dstSrv, dstApp, dstDir := newTestServer(t, nil, []netip.Prefix{})
	summary, err := dstApp.ImportBackup(context.Background(), decoded)
	if err != nil {
		t.Fatalf("ImportBackup(Clash YAML backup) failed: %v", err)
	}
	if summary.Subscriptions != 1 || summary.Nodes != 2 {
		t.Fatalf("summary = %+v, want subscriptions=1 nodes=2", summary)
	}

	view := dstApp.View(context.Background())
	if !slices.Equal(view.Favorites, []NodeRef{favRef}) {
		t.Fatalf("View.Favorites = %+v, want [%+v]", view.Favorites, favRef)
	}
	markedFavorite := false
	for _, node := range view.Subscriptions[0].Nodes {
		if node.Tag == favRef.Tag {
			markedFavorite = node.Favorite
		} else if node.Favorite {
			t.Fatalf("unexpected Favorite=true on non-favorited node %q", node.Tag)
		}
	}
	if !markedFavorite {
		t.Fatal("favorited Clash YAML node not marked Favorite=true in View")
	}

	// Serve target panel over HTTP and verify `sbpanel switch` lists the favorite star and switches to the Clash node.
	ts := httptest.NewServer(dstSrv.Handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	var listOut, listErr bytes.Buffer
	if err := runSwitchWith([]string{"--list", "--listen", listen}, strings.NewReader(""), &listOut, &listErr, false, dstDir, resolveCLILocalListen); err != nil {
		t.Fatalf("runSwitchWith(--list) failed: %v", err)
	}
	if !strings.Contains(listOut.String(), "★ Clash Airport · JP-Clash-Trojan") {
		t.Fatalf("switch --list missing favorite star on Clash YAML node:\n%s", listOut.String())
	}

	var switchOut, switchErr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", listen, "JP-Clash-Trojan"}, strings.NewReader(""), &switchOut, &switchErr, false, dstDir, resolveCLILocalListen); err != nil {
		t.Fatalf("runSwitchWith(JP-Clash-Trojan) failed: %v", err)
	}
	if !strings.Contains(switchOut.String(), "已切换到节点: Clash Airport · JP-Clash-Trojan") {
		t.Fatalf("unexpected switch stdout: %q", switchOut.String())
	}
	gotSelected := dstApp.store.Snapshot().Selected
	if gotSelected == nil || *gotSelected != favRef {
		t.Fatalf("Selected after switch = %+v, want %+v", gotSelected, favRef)
	}
}

func TestBackupExportImportRoundTripDropsStaleOrHelperSelected(t *testing.T) {
	t.Run("removed selected node is cleared on export and re-import succeeds", func(t *testing.T) {
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"vless","tag":"replacement","server":"203.0.113.55","server_port":443,"uuid":"00000000-0000-4000-8000-000000000055"}]}`))
		}))
		defer subSrv.Close()

		_, srcApp, _ := newTestServer(t, nil, nil)
		initial := sampleValidBackup(t)
		initial.Subscriptions = initial.Subscriptions[:1]
		initial.Subscriptions[0].URL = subSrv.URL + "/sub"
		initial.Subscriptions[0].UpdateVia = updateViaDirect
		initial.Selected = &NodeRef{SubID: "sub001", Tag: "hy2"}
		initial.Favorites = nil
		if err := srcApp.store.Update(func(state *State) error {
			state.Settings = initial.Settings
			state.Subscriptions = initial.Subscriptions
			state.Selected = initial.Selected
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Update removes "hy2" while state.Selected still references it.
		if err := srcApp.UpdateSubscription(context.Background(), "sub001"); err != nil {
			t.Fatalf("UpdateSubscription: %v", err)
		}
		if srcApp.store.Snapshot().Selected == nil {
			t.Fatal("precondition: expected live Selected to remain stale after update")
		}

		exported := srcApp.ExportBackup()
		if exported.Selected != nil {
			t.Fatalf("ExportBackup.Selected = %+v, want nil for removed node", exported.Selected)
		}
		if srcApp.store.Snapshot().Selected == nil {
			t.Fatal("ExportBackup must not mutate live store Selected")
		}

		raw, err := json.Marshal(exported)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeBackupJSON(raw)
		if err != nil {
			t.Fatalf("decodeBackupJSON: %v", err)
		}
		_, dstApp, _ := newTestServer(t, nil, nil)
		if _, err := dstApp.ImportBackup(context.Background(), decoded); err != nil {
			t.Fatalf("ImportBackup after clearing stale Selected failed: %v", err)
		}
		if dstApp.store.Snapshot().Selected != nil {
			t.Fatalf("imported Selected = %+v, want nil", dstApp.store.Snapshot().Selected)
		}
	})

	t.Run("helper-demoted selected node is cleared on export while validation still rejects tampered payloads", func(t *testing.T) {
		_, srcApp, _ := newTestServer(t, nil, nil)
		initial := sampleValidBackup(t)
		initial.Subscriptions = initial.Subscriptions[:1]
		initial.Favorites = nil
		initial.Selected = &NodeRef{SubID: "sub001", Tag: "shadowtls-out"}
		if err := srcApp.store.Update(func(state *State) error {
			state.Settings = initial.Settings
			state.Subscriptions = initial.Subscriptions
			state.Selected = initial.Selected
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		exported := srcApp.ExportBackup()
		if exported.Selected != nil {
			t.Fatalf("ExportBackup.Selected = %+v, want nil for helper node", exported.Selected)
		}
		raw, err := json.Marshal(exported)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeBackupJSON(raw)
		if err != nil {
			t.Fatalf("decodeBackupJSON: %v", err)
		}
		_, dstApp, _ := newTestServer(t, nil, nil)
		if _, err := dstApp.ImportBackup(context.Background(), decoded); err != nil {
			t.Fatalf("ImportBackup after clearing helper Selected failed: %v", err)
		}

		// Hand-tampered payloads referencing missing or helper nodes must still fail validation.
		tamperedMissing := exported
		tamperedMissing.Selected = &NodeRef{SubID: "sub001", Tag: "does-not-exist"}
		if _, err := validateBackupPayload(tamperedMissing); err == nil {
			t.Fatal("validateBackupPayload accepted missing Selected")
		}
		tamperedHelper := exported
		tamperedHelper.Selected = &NodeRef{SubID: "sub001", Tag: "shadowtls-out"}
		if _, err := validateBackupPayload(tamperedHelper); err == nil {
			t.Fatal("validateBackupPayload accepted helper Selected")
		}
	})
}

func TestBackupBypassChinaBootstrapRace(t *testing.T) {
	defer func(saved []ruleSetSpec) { chinaRuleSets = saved }(chinaRuleSets)
	defer func(saved func(int) time.Duration) { retryDelay = saved }(retryDelay)
	retryDelay = func(int) time.Duration { return time.Millisecond }

	seedApp := func(t *testing.T, proxyPort int) (*App, *Core) {
		t.Helper()
		app, core, _ := newFakeCoreEnv(t, nil, false)
		sub := testSubscription(t, "s1", "Airport", fscarmenStyleSubscription)
		sub.URL = "https://sub.example.com/list"
		if err := app.store.Update(func(state *State) error {
			state.Settings.ListenAddr = "127.0.0.1"
			state.Settings.ListenPort = proxyPort
			state.Settings.BypassChina = true
			state.CoreEnabled = false
			state.Subscriptions = []*Subscription{sub}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return app, core
	}

	t.Run("StartCore download interrupted by UpdateSettings(BypassChina false)", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, _ := newForwardProxy(t)
		app, core := seedApp(t, proxyPort)

		startErrCh := make(chan error, 1)
		go func() {
			startErrCh <- app.StartCore(context.Background())
		}()
		<-started

		settings := app.store.Snapshot().Settings
		settings.BypassChina = false
		if err := app.UpdateSettings(context.Background(), settings); err != nil {
			close(release)
			t.Fatalf("UpdateSettings(BypassChina=false) failed: %v", err)
		}

		close(release)
		if err := <-startErrCh; err != nil {
			t.Fatalf("StartCore returned unexpected error: %v", err)
		}
		snap := app.store.Snapshot()
		if snap.Settings.BypassChina {
			t.Fatal("stale bootstrap overwrote BypassChina back to true")
		}
		if !snap.CoreEnabled || !core.Running() {
			t.Fatalf("expected core to stay enabled and running: enabled=%v running=%v", snap.CoreEnabled, core.Running())
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != "" {
			t.Fatalf("stale bootstrap overwrote lastApply: %q", lastApply)
		}
	})

	t.Run("StartCore download interrupted by StopCore keeps core stopped", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			http.Error(w, "upstream failed", http.StatusBadGateway)
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, _ := newForwardProxy(t)
		app, core := seedApp(t, proxyPort)

		startErrCh := make(chan error, 1)
		go func() {
			startErrCh <- app.StartCore(context.Background())
		}()
		<-started

		if err := app.StopCore(context.Background()); err != nil {
			close(release)
			t.Fatalf("StopCore failed: %v", err)
		}

		close(release)
		if err := <-startErrCh; err != nil {
			t.Fatalf("StartCore returned unexpected error: %v", err)
		}
		snap := app.store.Snapshot()
		if snap.CoreEnabled || core.Running() {
			t.Fatalf("expected core to remain stopped: enabled=%v running=%v", snap.CoreEnabled, core.Running())
		}
		if snap.Settings.BypassChina {
			t.Fatal("stale bootstrap set BypassChina=true after StopCore")
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != "" {
			t.Fatalf("stale bootstrap overwrote lastApply after StopCore: %q", lastApply)
		}
	})

	t.Run("ImportBackup download interrupted by UpdateSettings(BypassChina false)", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() { close(started) })
			<-release
			_, _ = w.Write(append([]byte("SRS"), []byte(r.URL.Path)...))
		}))
		defer ruleSrv.Close()
		chinaRuleSets = []ruleSetSpec{
			{Tag: ruleSetGeositeCN, URL: ruleSrv.URL + "/geosite-cn.srs"},
			{Tag: ruleSetGeoIPCN, URL: ruleSrv.URL + "/geoip-cn.srs"},
		}

		_, proxyPort, _ := newForwardProxy(t)
		app, _, _ := newFakeCoreEnv(t, nil, false)
		payload := sampleValidBackup(t)
		payload.Settings.ListenAddr = "127.0.0.1"
		payload.Settings.ListenPort = proxyPort
		payload.Settings.BypassChina = true
		payload.CoreEnabled = true

		importErrCh := make(chan error, 1)
		go func() {
			_, err := app.ImportBackup(context.Background(), payload)
			importErrCh <- err
		}()
		<-started

		settings := app.store.Snapshot().Settings
		settings.BypassChina = false
		if err := app.UpdateSettings(context.Background(), settings); err != nil {
			close(release)
			t.Fatalf("UpdateSettings(BypassChina=false) failed: %v", err)
		}

		close(release)
		if err := <-importErrCh; err != nil {
			t.Fatalf("ImportBackup returned unexpected error: %v", err)
		}
		if app.store.Snapshot().Settings.BypassChina {
			t.Fatal("stale ImportBackup bootstrap overwrote BypassChina back to true")
		}
		app.mu.Lock()
		lastApply := app.lastApply
		app.mu.Unlock()
		if lastApply != "" {
			t.Fatalf("stale ImportBackup bootstrap overwrote lastApply: %q", lastApply)
		}
	})
}
