package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEnvUnset(t *testing.T) {
	var stdout bytes.Buffer
	err := runEnvWith([]string{"--unset"}, &stdout, filepath.Join(t.TempDir(), "missing"), func(string, string, string) string {
		t.Fatal("--unset must not resolve panel endpoint")
		return ""
	})
	if err != nil {
		t.Fatalf("runEnvWith(--unset) failed: %v", err)
	}
	want := "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY\n"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
	if strings.Contains(stdout.String(), "\033[") {
		t.Fatalf("stdout must not contain ANSI codes: %q", stdout.String())
	}
}

func TestEnvFromLivePanel(t *testing.T) {
	srv, app, dir := newTestServer(t, nil, []netip.Prefix{})
	if err := app.store.Update(func(state *State) error {
		state.Settings.ListenAddr = "0.0.0.0"
		state.Settings.ListenPort = 10888
		state.Settings.ProxyUser = "alice"
		state.Settings.ProxyPass = "p@ss:1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	// Write different settings in another data dir to verify live panel takes precedence.
	otherDir := t.TempDir()
	otherStore, err := OpenStore(filepath.Join(otherDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := otherStore.Update(func(state *State) error {
		state.Settings.ListenPort = 19999
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	err = runEnvWith([]string{"--data", otherDir, "--listen", listen}, &stdout, dir, resolveCLILocalListen)
	if err != nil {
		t.Fatalf("runEnvWith failed: %v", err)
	}
	out := stdout.String()
	wantHTTP := "'http://alice:p%40ss%3A1@127.0.0.1:10888'"
	wantSocks := "'socks5h://alice:p%40ss%3A1@127.0.0.1:10888'"
	wantLine := "export http_proxy=" + wantHTTP +
		" https_proxy=" + wantHTTP +
		" all_proxy=" + wantSocks +
		" HTTP_PROXY=" + wantHTTP +
		" HTTPS_PROXY=" + wantHTTP +
		" ALL_PROXY=" + wantSocks + "\n"
	if out != wantLine {
		t.Fatalf("stdout =\n%q\nwant:\n%q", out, wantLine)
	}
}

func TestEnvFallbackStateFileAndDefaults(t *testing.T) {
	// Unreachable auto-discovered panel address falls back to <data>/state.json.
	dataDir := t.TempDir()
	store, err := OpenStore(filepath.Join(dataDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.Settings.ListenAddr = "::1"
		state.Settings.ListenPort = 10829
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	if err := runEnvWith([]string{"--data", dataDir}, &stdout, dataDir, func(string, string, string) string { return "127.0.0.1:1" }); err != nil {
		t.Fatalf("fallback to state.json failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "http_proxy='http://[::1]:10829'") ||
		!strings.Contains(stdout.String(), "all_proxy='socks5h://[::1]:10829'") {
		t.Fatalf("IPv6 fallback output wrong: %q", stdout.String())
	}

	// Invalid auto-discovered address also falls back to state.json.
	stdout.Reset()
	if err := runEnvWith([]string{"--data", dataDir}, &stdout, dataDir, func(string, string, string) string { return "invalid-addr" }); err != nil {
		t.Fatalf("fallback on invalid auto-discovered listen failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "http_proxy='http://[::1]:10829'") {
		t.Fatalf("fallback output wrong: %q", stdout.String())
	}

	// Unspecified IPv6 ("::") must map to ::1.
	if err := store.Update(func(state *State) error {
		state.Settings.ListenAddr = "::"
		state.Settings.ListenPort = 10830
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := runEnvWith([]string{"--data", dataDir}, &stdout, dataDir, func(string, string, string) string { return "" }); err != nil {
		t.Fatalf("fallback :: failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "http_proxy='http://[::1]:10830'") ||
		!strings.Contains(stdout.String(), "all_proxy='socks5h://[::1]:10830'") {
		t.Fatalf(":: should map to ::1, got: %q", stdout.String())
	}

	// Missing state.json falls back to defaultSettings().
	emptyDir := t.TempDir()
	stdout.Reset()
	if err := runEnvWith([]string{"--data", emptyDir}, &stdout, emptyDir, func(string, string, string) string { return "" }); err != nil {
		t.Fatalf("fallback defaultSettings failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "http_proxy='http://127.0.0.1:10826'") ||
		!strings.Contains(stdout.String(), "ALL_PROXY='socks5h://127.0.0.1:10826'") {
		t.Fatalf("default settings output wrong: %q", stdout.String())
	}
}

func TestEnvExplicitListenErrors(t *testing.T) {
	dataDir := t.TempDir()
	store, err := OpenStore(filepath.Join(dataDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.Settings.ListenPort = 19991
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// HTTP 403 server.
	srv403, _, _ := newTestServer(t, nil, []netip.Prefix{netip.MustParsePrefix("10.255.0.0/16")})
	ts403 := httptest.NewServer(srv403.Handler())
	defer ts403.Close()

	// HTTP 500 server.
	ts500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusInternalServerError, "内部错误")
	}))
	defer ts500.Close()

	// Malformed JSON server.
	tsBadJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{broken"))
	}))
	defer tsBadJSON.Close()

	cases := []struct {
		name    string
		listen  string
		wantErr string
		lookup  func(string, string, string) string
	}{
		{name: "invalid format", listen: "not-a-host-port", wantErr: "无效的面板监听地址"},
		{name: "invalid port", listen: "127.0.0.1:99999", wantErr: "无效的面板监听地址"},
		{name: "invalid url", listen: "http://", wantErr: "无效的面板地址"},
		{name: "unreachable", listen: "127.0.0.1:1", wantErr: "无法连接本机面板"},
		{name: "http 403", listen: strings.TrimPrefix(ts403.URL, "http://"), wantErr: "HTTP 403"},
		{name: "http 500", listen: strings.TrimPrefix(ts500.URL, "http://"), wantErr: "HTTP 500"},
		{name: "malformed json", listen: strings.TrimPrefix(tsBadJSON.URL, "http://"), wantErr: "解析面板响应失败"},
		{
			name:    "empty lookup still enforces explicit listen",
			listen:  "127.0.0.1:1",
			wantErr: "无法连接本机面板",
			lookup:  func(string, string, string) string { return "" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lookup := tc.lookup
			if lookup == nil {
				lookup = resolveCLILocalListen
			}
			var stdout bytes.Buffer
			err := runEnvWith([]string{"--data", dataDir, "--listen", tc.listen}, &stdout, dataDir, lookup)
			if err == nil {
				t.Fatalf("expected error for --listen %q, got nil (stdout=%q)", tc.listen, stdout.String())
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout must remain empty on explicit --listen error, got %q", stdout.String())
			}
		})
	}
}

func TestEnvShellQuotingAndPOSIXEval(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "pwned")
	settings := Settings{
		ListenAddr: "0.0.0.0",
		ListenPort: 10826,
		ProxyUser:  "u'$(touch " + marker + ");`id`",
		ProxyPass:  "p'\"$HOME/@:/%",
	}
	exported := formatEnvExport(settings)
	if strings.Contains(exported, "\033[") {
		t.Fatalf("ANSI escape leaked into env output: %q", exported)
	}

	cmd := exec.Command("sh", "-c", `eval "$1"; printf '%s\n%s\n%s' "$http_proxy" "$all_proxy" "$HTTPS_PROXY"`, "sh", exported)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("POSIX sh eval failed: %v\noutput: %s\nexported: %s", err, output, exported)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("command injection occurred during shell eval")
	}
	lines := strings.Split(string(output), "\n")
	wantHTTP, wantSocks := buildProxyURLs(settings)
	if len(lines) != 3 || lines[0] != wantHTTP || lines[1] != wantSocks || lines[2] != wantHTTP {
		t.Fatalf("evaluated vars = %q, want [%q %q %q]", lines, wantHTTP, wantSocks, wantHTTP)
	}
}

func TestEnvIgnoresSystemProxyEnv(t *testing.T) {
	srv, app, dir := newTestServer(t, nil, []netip.Prefix{})
	if err := app.store.Update(func(state *State) error {
		state.Settings.ListenPort = 10901
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	t.Setenv("http_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("all_proxy", "socks5h://127.0.0.1:1")

	var stdout bytes.Buffer
	err := runEnvWith([]string{"--listen", strings.TrimPrefix(ts.URL, "http://")}, &stdout, dir, resolveCLILocalListen)
	if err != nil {
		t.Fatalf("runEnvWith should bypass system proxy env: %v", err)
	}
	if !strings.Contains(stdout.String(), "127.0.0.1:10901") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
}

type mockSwitchPanel struct {
	mu          sync.Mutex
	view        StateView
	delayCalled int
	selectCalls []NodeRef
	selectAuto  int
	delayErr    string
	forbidden   string
	lastCSRF    string
	onDelayTest func(*StateView)
}

func (m *mockSwitchPanel) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.forbidden != "" {
			http.Error(w, m.forbidden, http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, m.view)
	})
	mux.HandleFunc("POST /api/select", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastCSRF = r.Header.Get(csrfHeader)
		if m.forbidden != "" {
			http.Error(w, m.forbidden, http.StatusForbidden)
			return
		}
		if r.Header.Get(csrfHeader) != "1" {
			writeError(w, http.StatusForbidden, "请求缺少校验头")
			return
		}
		var body NodeRef
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		if body.Tag == "" {
			m.selectAuto++
			m.view.Selected = nil
		} else {
			ref := body
			m.selectCalls = append(m.selectCalls, ref)
			m.view.Selected = &ref
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/delay-test", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastCSRF = r.Header.Get(csrfHeader)
		if r.Header.Get(csrfHeader) != "1" {
			writeError(w, http.StatusForbidden, "请求缺少校验头")
			return
		}
		m.delayCalled++
		if m.delayErr != "" {
			writeError(w, http.StatusBadRequest, m.delayErr)
			return
		}
		if m.onDelayTest != nil {
			m.onDelayTest(&m.view)
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	return mux
}

func intPtr(v int) *int { return &v }

func sampleSwitchView() StateView {
	return StateView{
		Core:     CoreStatus{Running: true},
		Selected: &NodeRef{SubID: "s1", Tag: "HK"},
		Favorites: []NodeRef{
			{SubID: "s1", Tag: "HK"},
		},
		Subscriptions: []SubscriptionView{
			{
				ID:   "s1",
				Name: "Alpha",
				Nodes: []NodeView{
					{SubID: "s1", Tag: "Relay", Type: "vless", Helper: true},
					{SubID: "s1", Tag: "HK", Type: "vless", Favorite: true, Delay: intPtr(120)},
					{SubID: "s1", Tag: "HK-02", Type: "trojan", Delay: intPtr(-1)},
					{SubID: "s1", Tag: "Broken", Type: "vmess", Disabled: "不支持的协议"},
				},
			},
			{
				ID:   "s2",
				Name: "Beta",
				Nodes: []NodeView{
					{SubID: "s2", Tag: "SG-01", Type: "hysteria2", Delay: intPtr(45)},
					{SubID: "s2", Tag: "JP-01", Type: "vless"},
					{SubID: "s2", Tag: "Shared", Type: "vless", Delay: intPtr(90)},
				},
			},
			{
				ID:   "s3",
				Name: "Gamma",
				Nodes: []NodeView{
					{SubID: "s3", Tag: "Shared", Type: "vless", Delay: intPtr(70)},
				},
			},
		},
	}
}

func TestSwitchListAndNonTTY(t *testing.T) {
	mock := &mockSwitchPanel{view: sampleSwitchView()}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	for _, args := range [][]string{{"--listen", listen, "--list"}, {"--listen", listen}} {
		var stdout, stderr bytes.Buffer
		err := runSwitchWith(args, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen)
		if err != nil {
			t.Fatalf("runSwitchWith(%v) failed: %v", args, err)
		}
		out := stdout.String()
		if strings.Contains(out, "Relay") {
			t.Fatalf("helper node must not be listed:\n%s", out)
		}
		for _, want := range []string{"Alpha · HK", "★", "120 ms", "超时", "-", "不可用: 不支持的协议", "当前/手动"} {
			if !strings.Contains(out, want) {
				t.Errorf("args=%v missing %q in output:\n%s", args, want, out)
			}
		}
	}

	// Verify auto-pick annotation when Selected == nil.
	mock.mu.Lock()
	mock.view.Selected = nil
	mock.view.AutoPick = &NodeRef{SubID: "s2", Tag: "SG-01"}
	mock.mu.Unlock()
	var stdout, stderr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", listen, "--list"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "当前/自动") {
		t.Fatalf("expected auto-pick marker in:\n%s", stdout.String())
	}
}

func TestSwitchAuto(t *testing.T) {
	mock := &mockSwitchPanel{view: sampleSwitchView()}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()

	var stdout, stderr bytes.Buffer
	err := runSwitchWith([]string{"--listen", strings.TrimPrefix(ts.URL, "http://"), "--auto"},
		strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen)
	if err != nil {
		t.Fatalf("--auto failed: %v", err)
	}
	if mock.selectAuto != 1 || mock.lastCSRF != "1" {
		t.Fatalf("selectAuto=%d csrf=%q", mock.selectAuto, mock.lastCSRF)
	}
	if !strings.Contains(stdout.String(), "自动选择") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
}

func TestSwitchFastest(t *testing.T) {
	mock := &mockSwitchPanel{
		view: sampleSwitchView(),
		onDelayTest: func(v *StateView) {
			// Helper and disabled nodes have smaller delays but must be ignored.
			v.Subscriptions[0].Nodes[0].Delay = intPtr(5)   // Helper
			v.Subscriptions[0].Nodes[3].Delay = intPtr(10)  // Disabled
			v.Subscriptions[1].Nodes[0].Delay = intPtr(42)  // SG-01 (valid fastest)
			v.Subscriptions[0].Nodes[1].Delay = intPtr(110) // HK
		},
	}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	var stdout, stderr bytes.Buffer
	err := runSwitchWith([]string{"--listen", listen, "--fastest"},
		strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen)
	if err != nil {
		t.Fatalf("--fastest failed: %v", err)
	}
	if mock.delayCalled != 1 || len(mock.selectCalls) != 1 || mock.selectCalls[0] != (NodeRef{SubID: "s2", Tag: "SG-01"}) {
		t.Fatalf("delayCalled=%d selectCalls=%+v", mock.delayCalled, mock.selectCalls)
	}
	if !strings.Contains(stdout.String(), "SG-01") || !strings.Contains(stdout.String(), "42 ms") {
		t.Fatalf("stdout = %q", stdout.String())
	}

	// All timed out -> must return error and NOT call /api/select.
	mockAllFail := &mockSwitchPanel{
		view: StateView{
			Core: CoreStatus{Running: true},
			Subscriptions: []SubscriptionView{
				{
					ID:   "s1",
					Name: "Alpha",
					Nodes: []NodeView{
						{SubID: "s1", Tag: "A", Type: "vless", Delay: intPtr(-1)},
						{SubID: "s1", Tag: "B", Type: "vless", Delay: intPtr(0)},
						{SubID: "s1", Tag: "C", Type: "vless", Disabled: "bad", Delay: intPtr(10)},
					},
				},
			},
		},
	}
	tsFail := httptest.NewServer(mockAllFail.handler())
	defer tsFail.Close()
	stdout.Reset()
	stderr.Reset()
	err = runSwitchWith([]string{"--listen", strings.TrimPrefix(tsFail.URL, "http://"), "--fastest"},
		strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen)
	if err == nil {
		t.Fatal("--fastest with all timed out nodes must fail")
	}
	if len(mockAllFail.selectCalls) != 0 || mockAllFail.selectAuto != 0 {
		t.Fatalf("must not switch node when all timed out: calls=%+v auto=%d", mockAllFail.selectCalls, mockAllFail.selectAuto)
	}
}

func TestSwitchKeywordMatch(t *testing.T) {
	mock := &mockSwitchPanel{view: sampleSwitchView()}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	// Exact case-insensitive tag match ("hk") wins over substring ("HK-02").
	var stdout, stderr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", listen, "hk"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("exact match failed: %v", err)
	}
	if len(mock.selectCalls) != 1 || mock.selectCalls[0] != (NodeRef{SubID: "s1", Tag: "HK"}) {
		t.Fatalf("selectCalls = %+v", mock.selectCalls)
	}

	// Unique substring match ("sg-").
	stdout.Reset()
	if err := runSwitchWith([]string{"--listen", listen, "sg-"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("substring match failed: %v", err)
	}
	if mock.selectCalls[1] != (NodeRef{SubID: "s2", Tag: "SG-01"}) {
		t.Fatalf("selectCalls = %+v", mock.selectCalls)
	}

	// Ambiguous exact tag ("Shared") prints candidates to stderr and fails without switching.
	stdout.Reset()
	stderr.Reset()
	before := len(mock.selectCalls)
	if err := runSwitchWith([]string{"--listen", listen, "shared"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err == nil {
		t.Fatal("ambiguous match must fail")
	}
	if len(mock.selectCalls) != before {
		t.Fatal("ambiguous match must not select")
	}
	if !strings.Contains(stderr.String(), "Beta · Shared") || !strings.Contains(stderr.String(), "Gamma · Shared") {
		t.Fatalf("stderr should list candidates, got:\n%s", stderr.String())
	}

	// Disambiguate using "订阅名 · 节点名".
	stdout.Reset()
	stderr.Reset()
	if err := runSwitchWith([]string{"--listen", listen, "Gamma · Shared"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("full name match failed: %v", err)
	}
	if mock.selectCalls[before] != (NodeRef{SubID: "s3", Tag: "Shared"}) {
		t.Fatalf("selectCalls = %+v", mock.selectCalls)
	}

	// Disabled node match must fail clearly without calling /api/select.
	before = len(mock.selectCalls)
	if err := runSwitchWith([]string{"--listen", listen, "Broken"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err == nil || !strings.Contains(err.Error(), "不可用") {
		t.Fatalf("disabled node error = %v", err)
	}
	if len(mock.selectCalls) != before {
		t.Fatal("disabled node must not call select")
	}

	// Non-existent keyword must return error.
	if err := runSwitchWith([]string{"--listen", listen, "nonexistent-xyz"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err == nil {
		t.Fatal("missing keyword must fail")
	}
}

func TestSwitchInteractiveTTY(t *testing.T) {
	mock := &mockSwitchPanel{view: sampleSwitchView()}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	// Select 0 -> auto.
	var stdout, stderr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("0\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("interactive 0 failed: %v", err)
	}
	if mock.selectAuto != 1 {
		t.Fatalf("selectAuto = %d, want 1", mock.selectAuto)
	}

	// Select 4 -> Beta · SG-01 (1:HK, 2:HK-02, 3:Broken, 4:SG-01).
	stdout.Reset()
	if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("4\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("interactive 4 failed: %v", err)
	}
	if len(mock.selectCalls) != 1 || mock.selectCalls[0] != (NodeRef{SubID: "s2", Tag: "SG-01"}) {
		t.Fatalf("selectCalls = %+v", mock.selectCalls)
	}

	// Empty input -> cancel cleanly without error or switch.
	stdout.Reset()
	if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("empty input should cancel cleanly: %v", err)
	}
	if len(mock.selectCalls) != 1 || !strings.Contains(stdout.String(), "取消") {
		t.Fatalf("empty input stdout = %q, selectCalls = %+v", stdout.String(), mock.selectCalls)
	}

	// Invalid / out-of-range input -> error.
	for _, bad := range []string{"abc\n", "-1\n", "99\n"} {
		if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader(bad), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err == nil {
			t.Errorf("input %q should fail", bad)
		}
	}

	// Disabled node index (3: Broken) -> error without calling select.
	if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("3\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err == nil || !strings.Contains(err.Error(), "不可用") {
		t.Fatalf("disabled node selection err = %v", err)
	}
	if len(mock.selectCalls) != 1 {
		t.Fatalf("disabled node must not call select: %+v", mock.selectCalls)
	}
}

func TestSwitchPanelErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Mutually exclusive flags.
	if err := runSwitchWith([]string{"--listen", "127.0.0.1:8091", "--auto", "--fastest"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err == nil {
		t.Fatal("conflicting flags must fail")
	}

	// Unreachable panel.
	err := runSwitchWith([]string{"--listen", "127.0.0.1:1", "--list"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen)
	if err == nil || !strings.Contains(err.Error(), "无法连接本机面板") {
		t.Fatalf("unreachable error = %v", err)
	}

	// 403 blocked by SBPANEL_ALLOWED_CIDRS.
	srv, _, dir := newTestServer(t, nil, []netip.Prefix{netip.MustParsePrefix("10.255.0.0/16")})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	err = runSwitchWith([]string{"--listen", strings.TrimPrefix(ts.URL, "http://"), "--list"}, strings.NewReader(""), &stdout, &stderr, false, dir, resolveCLILocalListen)
	if err == nil || !strings.Contains(err.Error(), allowedCIDRsEnv) {
		t.Fatalf("403 CIDR error should mention %s, got: %v", allowedCIDRsEnv, err)
	}
}

func TestResolveCLILocalListenDiscovery(t *testing.T) {
	makeLayout := func(root string, system, writeBin, writeEnv bool, listen string) layout {
		bin := filepath.Join(root, "sbpanel")
		cfg := filepath.Join(root, "etc")
		envFile := filepath.Join(cfg, "sbpanel.env")
		dataDir := filepath.Join(root, "data")
		if err := os.MkdirAll(cfg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if writeBin {
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if writeEnv {
			content := "SBPANEL_LISTEN=" + listen + "\n"
			if listen == "" {
				content = "# empty\n"
			}
			if err := os.WriteFile(envFile, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return layout{
			System:    system,
			Binary:    bin,
			ConfigDir: cfg,
			EnvFile:   envFile,
			DataDir:   dataDir,
			LogFile:   filepath.Join(root, "sbpanel.log"),
			PIDFile:   filepath.Join(dataDir, "sbpanel.pid"),
		}
	}

	userDir := t.TempDir()
	sysDir := t.TempDir()
	otherDir := t.TempDir()
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}

	userUninstalled := makeLayout(userDir, false, false, false, "")
	userInstalled := makeLayout(t.TempDir(), false, true, true, "127.0.0.1:8101")
	sysInstalled := makeLayout(sysDir, true, true, true, "127.0.0.1:9101")
	sysEnvOnly := makeLayout(t.TempDir(), true, false, true, "127.0.0.1:9102")
	sysMissing := makeLayout(t.TempDir(), true, false, false, "")

	noEnv := func(string) string { return "" }

	t.Run("explicit flag and env take precedence", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel { return nil },
			fileReadable:  fileReadable,
			getenv: func(k string) string {
				if k == "SBPANEL_LISTEN" {
					return "127.0.0.1:7777"
				}
				return ""
			},
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "127.0.0.1:6666", deps); got != "127.0.0.1:6666" {
			t.Fatalf("got %q, want explicit flag", got)
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:7777" {
			t.Fatalf("got %q, want SBPANEL_LISTEN", got)
		}
	})

	t.Run("user installed target wins over system layout", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userInstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(l layout) (panelTarget, error) { return panelTarget{Listen: l.panelListen(), Installed: true}, nil },
			runningPanels: func() []runningPanel { return nil },
			fileReadable:  fileReadable,
			getenv:        noEnv,
		}
		if got := resolveCLILocalListenWith(userInstalled.DataDir, "", "", deps); got != "127.0.0.1:8101" {
			t.Fatalf("got %q, want 127.0.0.1:8101", got)
		}
	})

	t.Run("same user manual panel wins over system layout", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 200, DataDir: userUninstalled.DataDir, Listen: "127.0.0.1:8202"}}
			},
			fileReadable: fileReadable,
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:8202" {
			t.Fatalf("got %q, want 127.0.0.1:8202", got)
		}
	})

	t.Run("non-root discovers installed system panel", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel { return nil },
			fileReadable:  fileReadable,
			getenv:        noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:9101" {
			t.Fatalf("got %q, want 127.0.0.1:9101", got)
		}
	})

	t.Run("non-root discovers readable system env file", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysEnvOnly },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel { return nil },
			fileReadable:  fileReadable,
			getenv:        noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:9102" {
			t.Fatalf("got %q, want 127.0.0.1:9102", got)
		}
	})

	t.Run("non-root prefers live listen from running system panel", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 300, DataDir: sysInstalled.DataDir, Listen: "127.0.0.1:9303", OtherUser: true}}
			},
			fileReadable: fileReadable,
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:9303" {
			t.Fatalf("got %q, want 127.0.0.1:9303", got)
		}
	})

	t.Run("non-root falls back to readable env when running system panel listen is hidden", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 301, DataDir: sysInstalled.DataDir, Listen: "", OtherUser: true}}
			},
			fileReadable: fileReadable,
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:9101" {
			t.Fatalf("got %q, want 127.0.0.1:9101", got)
		}
	})

	t.Run("non-root falls back to sole other-user panel or default listen", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysMissing },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 400, DataDir: otherDir, Listen: "127.0.0.1:9404", OtherUser: true}}
			},
			fileReadable: func(string) bool { return false },
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "127.0.0.1:9404" {
			t.Fatalf("got %q, want 127.0.0.1:9404", got)
		}

		deps.runningPanels = func() []runningPanel {
			return []runningPanel{{PID: 401, DataDir: sysMissing.DataDir, Listen: "", OtherUser: true}}
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != defaultPanelListen {
			t.Fatalf("got %q, want %q", got, defaultPanelListen)
		}

		deps.runningPanels = func() []runningPanel {
			return []runningPanel{
				{PID: 402, DataDir: otherDir, Listen: "127.0.0.1:9405", OtherUser: true},
				{PID: 403, DataDir: t.TempDir(), Listen: "127.0.0.1:9406", OtherUser: true},
			}
		}
		if got := resolveCLILocalListenWith(userUninstalled.DataDir, "", "", deps); got != "" {
			t.Fatalf("ambiguous other-user panels must return empty, got %q", got)
		}
	})

	t.Run("custom data isolates unrelated system panel and allows explicit sys data", func(t *testing.T) {
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 500, DataDir: sysInstalled.DataDir, Listen: "127.0.0.1:9505", OtherUser: true}}
			},
			fileReadable: fileReadable,
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(otherDir, otherDir, "", deps); got != "" {
			t.Fatalf("custom --data must not connect to unrelated system panel, got %q", got)
		}
		if got := resolveCLILocalListenWith(sysInstalled.DataDir, sysInstalled.DataDir, "", deps); got != "127.0.0.1:9505" {
			t.Fatalf("explicit --data sys.DataDir should find system panel, got %q", got)
		}

		// Explicit --data sys.DataDir with no running panel reads sys.EnvFile.
		deps.runningPanels = func() []runningPanel { return nil }
		if got := resolveCLILocalListenWith(sysInstalled.DataDir, sysInstalled.DataDir, "", deps); got != "127.0.0.1:9101" {
			t.Fatalf("explicit --data sys.DataDir without running panel = %q, want 127.0.0.1:9101", got)
		}

		// Explicit --data sys.DataDir with hidden Listen ("") must still read sys.EnvFile instead of defaulting to 0.0.0.0:8091.
		deps.runningPanels = func() []runningPanel {
			return []runningPanel{{PID: 501, DataDir: sysInstalled.DataDir, Listen: "", OtherUser: true}}
		}
		if got := resolveCLILocalListenWith(sysInstalled.DataDir, sysInstalled.DataDir, "", deps); got != "127.0.0.1:9101" {
			t.Fatalf("explicit --data sys.DataDir with empty Listen = %q, want 127.0.0.1:9101", got)
		}

		// Explicit --data l.DataDir with hidden Listen ("") prefers panelTarget(l) before falling back to defaultPanelListen.
		userDeps := cliListenDeps{
			currentLayout: func() layout { return userInstalled },
			systemLayout:  func() layout { return sysInstalled },
			panelTarget:   func(l layout) (panelTarget, error) { return panelTarget{Listen: l.panelListen(), Installed: true}, nil },
			runningPanels: func() []runningPanel {
				return []runningPanel{{PID: 502, DataDir: userInstalled.DataDir, Listen: ""}}
			},
			fileReadable: fileReadable,
			getenv:       noEnv,
		}
		if got := resolveCLILocalListenWith(userInstalled.DataDir, userInstalled.DataDir, "", userDeps); got != "127.0.0.1:8101" {
			t.Fatalf("explicit --data l.DataDir with empty Listen = %q, want 127.0.0.1:8101", got)
		}

		// Unrelated custom dir falls back to defaultPanelListen only after layout probes do not apply.
		deps.runningPanels = func() []runningPanel {
			return []runningPanel{{PID: 503, DataDir: otherDir, Listen: ""}}
		}
		if got := resolveCLILocalListenWith(otherDir, otherDir, "", deps); got != defaultPanelListen {
			t.Fatalf("explicit --data otherDir with empty Listen = %q, want %q", got, defaultPanelListen)
		}

		// Later matching panel with explicit Listen wins over an earlier match with empty Listen.
		deps.runningPanels = func() []runningPanel {
			return []runningPanel{
				{PID: 504, DataDir: otherDir, Listen: ""},
				{PID: 505, DataDir: otherDir, Listen: "127.0.0.1:9601"},
			}
		}
		if got := resolveCLILocalListenWith(otherDir, otherDir, "", deps); got != "127.0.0.1:9601" {
			t.Fatalf("explicit --data otherDir should prefer non-empty Listen, got %q", got)
		}

		// SBPANEL_DATA env also triggers customData isolation.
		deps.runningPanels = func() []runningPanel {
			return []runningPanel{{PID: 500, DataDir: sysInstalled.DataDir, Listen: "127.0.0.1:9505", OtherUser: true}}
		}
		deps.getenv = func(k string) string {
			if k == "SBPANEL_DATA" {
				return otherDir
			}
			return ""
		}
		if got := resolveCLILocalListenWith(otherDir, "", "", deps); got != "" {
			t.Fatalf("SBPANEL_DATA must isolate unrelated system panel, got %q", got)
		}

		// STATE_DIRECTORY env also triggers customData isolation.
		deps.getenv = func(k string) string {
			if k == "STATE_DIRECTORY" {
				return otherDir
			}
			return ""
		}
		if got := resolveCLILocalListenWith(otherDir, "", "", deps); got != "" {
			t.Fatalf("STATE_DIRECTORY must isolate unrelated system panel, got %q", got)
		}
	})

	t.Run("end-to-end env and switch discover system panel via env file", func(t *testing.T) {
		mock := &mockSwitchPanel{view: sampleSwitchView()}
		mock.view.Settings = Settings{ListenAddr: "127.0.0.1", ListenPort: 10999}
		ts := httptest.NewServer(mock.handler())
		defer ts.Close()
		listen := strings.TrimPrefix(ts.URL, "http://")
		liveSys := makeLayout(t.TempDir(), true, false, true, listen)
		deps := cliListenDeps{
			currentLayout: func() layout { return userUninstalled },
			systemLayout:  func() layout { return liveSys },
			panelTarget:   func(layout) (panelTarget, error) { return panelTarget{}, errors.New("none") },
			runningPanels: func() []runningPanel { return nil },
			fileReadable:  fileReadable,
			getenv:        noEnv,
		}
		lookup := func(dataDir, dataFlag, listenFlag string) string {
			return resolveCLILocalListenWith(dataDir, dataFlag, listenFlag, deps)
		}

		var envOut bytes.Buffer
		if err := runEnvWith(nil, &envOut, userUninstalled.DataDir, lookup); err != nil {
			t.Fatalf("runEnvWith auto-discovery failed: %v", err)
		}
		if !strings.Contains(envOut.String(), "127.0.0.1:10999") {
			t.Fatalf("env output = %q, want port 10999", envOut.String())
		}

		var swOut, swErr bytes.Buffer
		if err := runSwitchWith([]string{"--list"}, strings.NewReader(""), &swOut, &swErr, false, userUninstalled.DataDir, lookup); err != nil {
			t.Fatalf("runSwitchWith auto-discovery failed: %v", err)
		}
		if !strings.Contains(swOut.String(), "Alpha · HK") {
			t.Fatalf("switch output = %q", swOut.String())
		}
	})
}

func TestCLIResponseBodyLimit(t *testing.T) {
	// Build a >1 MiB /api/state response containing thousands of nodes.
	nodes := make([]NodeView, 3000)
	padding := strings.Repeat("x", 450)
	for i := range nodes {
		nodes[i] = NodeView{
			SubID: "s1",
			Tag:   fmt.Sprintf("Node-%04d-%s", i, padding),
			Type:  "vless",
			Delay: intPtr(50 + i%100),
		}
	}
	bigView := StateView{
		Settings: Settings{ListenAddr: "127.0.0.1", ListenPort: 10955},
		Selected: &NodeRef{SubID: "s1", Tag: nodes[0].Tag},
		Subscriptions: []SubscriptionView{
			{ID: "s1", Name: "BigSub", Nodes: nodes},
		},
	}
	payload, err := json.Marshal(bigView)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= maxRequestBytes {
		t.Fatalf("expected payload > %d bytes, got %d", maxRequestBytes, len(payload))
	}

	tsBig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer tsBig.Close()
	bigListen := strings.TrimPrefix(tsBig.URL, "http://")

	var envOut bytes.Buffer
	if err := runEnvWith([]string{"--listen", bigListen}, &envOut, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("runEnvWith on >1 MiB payload failed: %v", err)
	}
	if !strings.Contains(envOut.String(), "127.0.0.1:10955") {
		t.Fatalf("env stdout = %q", envOut.String())
	}

	var swOut, swErr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", bigListen, "--list"}, strings.NewReader(""), &swOut, &swErr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("runSwitchWith on >1 MiB payload failed: %v", err)
	}
	if !strings.Contains(swOut.String(), "Node-2999-") {
		t.Fatalf("switch output truncated; missing last node")
	}

	// Stream > maxBackupBytes (16 MiB + 1) to verify explicit Chinese error without truncation.
	tsHuge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte(" "), 64<<10)
		remaining := maxBackupBytes + 1
		for remaining > 0 {
			n := len(chunk)
			if n > remaining {
				n = remaining
			}
			if _, err := w.Write(chunk[:n]); err != nil {
				return
			}
			remaining -= n
		}
	}))
	defer tsHuge.Close()
	hugeListen := strings.TrimPrefix(tsHuge.URL, "http://")

	envOut.Reset()
	err = runEnvWith([]string{"--listen", hugeListen}, &envOut, t.TempDir(), resolveCLILocalListen)
	if err == nil || !strings.Contains(err.Error(), "16 MiB") {
		t.Fatalf("expected 16 MiB limit error, got: %v", err)
	}
	if envOut.Len() != 0 {
		t.Fatalf("stdout must be empty when response exceeds limit, got %q", envOut.String())
	}
}

func TestSwitchTerminalSanitizationAndRawSelect(t *testing.T) {
	rawSub := "Sub\x1b]0;pwn\x07\x1b[31mOne\x1b[0m\r\n"
	rawTag := "\x1b[2J\x1b[H\x1b]8;;https://evil.example\x1b\\HK-01\x1b]8;;\x1b\\\x1bP1$r0m\x1b\\\x1bc\x1b(B\u009b31m\u009d0;x\u009c\t\x07\x08\x7f\u0085"
	rawType := "\x1b[32mvless\x1b[0m\n"
	rawDisabled := "bad\x1b[33m\r\n\x07reason"
	rawAutoTag := "Auto\x1b]52;c;ZXZpbA==\x07\x1b[1mPick\x1b[0m"

	mock := &mockSwitchPanel{
		view: StateView{
			Core:     CoreStatus{Running: true},
			Selected: nil,
			AutoPick: &NodeRef{SubID: "s1", Tag: rawAutoTag},
			Subscriptions: []SubscriptionView{
				{
					ID:   "s1",
					Name: rawSub,
					Nodes: []NodeView{
						{SubID: "s1", Tag: rawTag, Type: rawType, Delay: intPtr(35)},
						{SubID: "s1", Tag: rawAutoTag, Type: "trojan", Disabled: rawDisabled},
					},
				},
			},
		},
	}
	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	listen := strings.TrimPrefix(ts.URL, "http://")

	assertClean := func(label, s string) {
		t.Helper()
		for _, r := range s {
			if r == '\n' {
				continue
			}
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Fatalf("%s contains control rune %U in %q", label, r, s)
			}
		}
		for _, forbidden := range []string{"pwn", "evil.example", "1$r0m", "ZXZpbA=="} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("%s leaked escape sequence payload %q in %q", label, forbidden, s)
			}
		}
	}

	var stdout, stderr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", listen, "--list"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("--list failed: %v", err)
	}
	assertClean("--list stdout", stdout.String())
	if !strings.Contains(stdout.String(), "SubOne · HK-01") || !strings.Contains(stdout.String(), "AutoPick") || !strings.Contains(stdout.String(), "不可用: badreason") {
		t.Fatalf("sanitized text missing expected readable parts:\n%s", stdout.String())
	}

	// Interactive selection must sanitize output and still send RAW Tag to POST /api/select.
	stdout.Reset()
	stderr.Reset()
	if err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("1\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("interactive switch failed: %v", err)
	}
	assertClean("interactive stdout", stdout.String())
	if len(mock.selectCalls) != 1 || mock.selectCalls[0] != (NodeRef{SubID: "s1", Tag: rawTag}) {
		t.Fatalf("select sent %+v, want raw unsanitized Tag %q", mock.selectCalls, rawTag)
	}

	// Disabled node error must sanitize name and reason.
	stdout.Reset()
	stderr.Reset()
	err := runSwitchWith([]string{"--listen", listen}, strings.NewReader("2\n"), &stdout, &stderr, true, t.TempDir(), resolveCLILocalListen)
	if err == nil {
		t.Fatal("disabled node must fail")
	}
	assertClean("disabled error", err.Error())
}

func TestSwitchDisplayWidthAndTableAlignment(t *testing.T) {
	widthCases := []struct {
		text string
		want int
	}{
		{"ASCII", 5},
		{"香港", 4},
		{"🇭🇰", 2},
		{"🇺🇸", 2},
		{"🇭🇰🇺🇸", 4},
		{"🇭🇰 HK", 5},
		{"🇭🇰 香港", 7},
		{"🇭", 1},
		{"e\u0301", 1},
		{"中\u0301", 2},
		{"❤️", 2},
		{"✈️", 2},
		{"⭐️", 2},
		{"⚡", 2},
		{"⚡\uFE0E", 1},
		{"👋🏽", 2},
		{"👨‍👩‍👧‍👦", 2},
		{"👩‍❤️‍👨", 2},
		{"ｱｲｳ", 3},
		{"ＡＢＣ", 6},
		{"\x1b[31mHK\x1b[0m", 2},
		{"\x1b]0;title\x07SG", 2},
	}
	for _, tc := range widthCases {
		if got := displayWidth(tc.text); got != tc.want {
			t.Errorf("displayWidth(%q) = %d, want %d", tc.text, got, tc.want)
		}
	}

	view := StateView{
		Subscriptions: []SubscriptionView{
			{
				ID:   "s1",
				Name: "Sub",
				Nodes: []NodeView{
					{SubID: "s1", Tag: "🇭🇰 香港-01", Type: "vless", Delay: intPtr(40)},
					{SubID: "s1", Tag: "🇺🇸 US-01", Type: "trojan", Delay: intPtr(120)},
					{SubID: "s1", Tag: "👨‍👩‍👧‍👦 Fam", Type: "ss", Delay: intPtr(80)},
					{SubID: "s1", Tag: "e\u0301-Node", Type: "vmess", Delay: intPtr(60)},
					{SubID: "s1", Tag: "\x1b[31mSG\x1b[0m-01", Type: "hy2", Delay: intPtr(30)},
				},
			},
		},
	}
	var out bytes.Buffer
	writeSwitchTable(&out, view, collectSwitchCandidates(view), false)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d lines:\n%s", len(lines), out.String())
	}
	typeMarkers := []string{"  vless", "  trojan", "  ss", "  vmess", "  hy2"}
	var wantCol int
	for i, line := range lines {
		idx := strings.Index(line, typeMarkers[i])
		if idx < 0 {
			t.Fatalf("line %d missing %q: %q", i, typeMarkers[i], line)
		}
		col := displayWidth(line[:idx])
		if i == 0 {
			wantCol = col
		} else if col != wantCol {
			t.Fatalf("line %d type column = %d, want %d\nfull table:\n%s", i, col, wantCol, out.String())
		}
	}
}

func TestSwitchMatchTrimSpace(t *testing.T) {
	rawTag := "  HK-01  "
	mock := &mockSwitchPanel{
		view: StateView{
			Core: CoreStatus{Running: true},
			Subscriptions: []SubscriptionView{
				{
					ID:   "s1",
					Name: " Alpha ",
					Nodes: []NodeView{
						{SubID: "s1", Tag: rawTag, Type: "vless", Delay: intPtr(30)},
						{SubID: "s1", Tag: "HK-01-Backup", Type: "vless", Delay: intPtr(50)},
					},
				},
			},
		},
	}
	candidates := collectSwitchCandidates(mock.view)
	matches := matchSwitchCandidates(candidates, "hk-01")
	if len(matches) != 1 || matches[0].Node.Tag != rawTag {
		t.Fatalf("exact trimmed match = %+v, want single raw tag %q", matches, rawTag)
	}
	fullMatches := matchSwitchCandidates(candidates, "Alpha · HK-01")
	if len(fullMatches) != 1 || fullMatches[0].Node.Tag != rawTag {
		t.Fatalf("trimmed fullName match = %+v, want single raw tag %q", fullMatches, rawTag)
	}

	ts := httptest.NewServer(mock.handler())
	defer ts.Close()
	var stdout, stderr bytes.Buffer
	if err := runSwitchWith([]string{"--listen", strings.TrimPrefix(ts.URL, "http://"), "HK-01"}, strings.NewReader(""), &stdout, &stderr, false, t.TempDir(), resolveCLILocalListen); err != nil {
		t.Fatalf("switch with trimmed keyword failed: %v", err)
	}
	if len(mock.selectCalls) != 1 || mock.selectCalls[0] != (NodeRef{SubID: "s1", Tag: rawTag}) {
		t.Fatalf("select sent %+v, want original untrimmed Tag %q", mock.selectCalls, rawTag)
	}
}

func TestCLIPanelBaseURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"[::]:8091", "http://[::1]:8091"},
		{"[0:0:0:0:0:0:0:0]:8091", "http://[::1]:8091"},
		{"0.0.0.0:8091", "http://127.0.0.1:8091"},
		{":8091", "http://127.0.0.1:8091"},
		{"127.0.0.1:8091", "http://127.0.0.1:8091"},
		{"[::1]:8091", "http://[::1]:8091"},
		{"  [::]:9000  ", "http://[::1]:9000"},
		{"http://127.0.0.1:8091/", "http://127.0.0.1:8091"},
		{"https://panel.local:8443/", "https://panel.local:8443"},
	}
	for _, tc := range valid {
		got, err := panelBaseURL(tc.in)
		if err != nil {
			t.Errorf("panelBaseURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("panelBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"8091",
		"127.0.0.1:",
		"127.0.0.1:abc",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"http://",
	}
	for _, in := range invalid {
		if got, err := panelBaseURL(in); err == nil {
			t.Errorf("panelBaseURL(%q) = %q, want error", in, got)
		}
	}
}

func TestSwitchListFallbackWhenSelectedInvalidOrHelper(t *testing.T) {
	baseView := func(selected *NodeRef, autoPick *NodeRef) StateView {
		return StateView{
			Core:     CoreStatus{Running: true},
			Selected: selected,
			AutoPick: autoPick,
			Subscriptions: []SubscriptionView{
				{
					ID:   "s1",
					Name: "Alpha",
					Nodes: []NodeView{
						{SubID: "s1", Tag: "Relay", Type: "shadowtls", Helper: true},
						{SubID: "s1", Tag: "HK", Type: "vless", Delay: intPtr(60)},
						{SubID: "s1", Tag: "SG", Type: "trojan", Delay: intPtr(40)},
					},
				},
			},
		}
	}

	cases := []struct {
		name     string
		selected *NodeRef
	}{
		{name: "missing node", selected: &NodeRef{SubID: "s1", Tag: "Deleted"}},
		{name: "helper node", selected: &NodeRef{SubID: "s1", Tag: "Relay"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viewWithPick := baseView(tc.selected, &NodeRef{SubID: "s1", Tag: "SG"})
			candidates := collectSwitchCandidates(viewWithPick)

			var buf bytes.Buffer
			writeSwitchList(&buf, viewWithPick, candidates, false)
			out := buf.String()
			if !strings.Contains(out, "当前模式: 自动选择（当前节点: SG）") || strings.Contains(out, "手动选择") {
				t.Fatalf("non-numbered with AutoPick got:\n%s", out)
			}
			if !strings.Contains(out, "*   Alpha · SG") && !strings.Contains(out, "当前/自动") {
				t.Fatalf("table did not highlight AutoPick:\n%s", out)
			}
			if !strings.Contains(out, "当前/自动") || strings.Contains(out, "当前/手动") {
				t.Fatalf("table tags wrong:\n%s", out)
			}

			buf.Reset()
			writeSwitchList(&buf, viewWithPick, candidates, true)
			out = buf.String()
			if !strings.Contains(out, "0. 自动选择  [当前: SG]") || !strings.Contains(out, "当前/自动") {
				t.Fatalf("numbered with AutoPick got:\n%s", out)
			}

			viewNoPick := baseView(tc.selected, nil)
			buf.Reset()
			writeSwitchList(&buf, viewNoPick, candidates, false)
			out = buf.String()
			if !strings.Contains(out, "当前模式: 自动选择\n") || strings.Contains(out, "手动选择") {
				t.Fatalf("non-numbered without AutoPick got:\n%s", out)
			}

			buf.Reset()
			writeSwitchList(&buf, viewNoPick, candidates, true)
			out = buf.String()
			if !strings.Contains(out, "0. 自动选择  [当前]\n") {
				t.Fatalf("numbered without AutoPick got:\n%s", out)
			}

			buf.Reset()
			writeSwitchTable(&buf, viewWithPick, candidates, false)
			out = buf.String()
			if !strings.Contains(out, "当前/自动") || strings.Contains(out, "当前/手动") {
				t.Fatalf("writeSwitchTable did not fall back to AutoPick:\n%s", out)
			}
		})
	}
}

func TestBuildProxyURLsAndLocalProxyURL(t *testing.T) {
	cases := []struct {
		addr      string
		port      int
		wantHTTP  string
		wantSocks string
	}{
		{addr: "::", port: 10826, wantHTTP: "http://[::1]:10826", wantSocks: "socks5h://[::1]:10826"},
		{addr: "0:0:0:0:0:0:0:0", port: 10827, wantHTTP: "http://[::1]:10827", wantSocks: "socks5h://[::1]:10827"},
		{addr: "0.0.0.0", port: 10828, wantHTTP: "http://127.0.0.1:10828", wantSocks: "socks5h://127.0.0.1:10828"},
		{addr: "::1", port: 10829, wantHTTP: "http://[::1]:10829", wantSocks: "socks5h://[::1]:10829"},
		{addr: "127.0.0.1", port: 10830, wantHTTP: "http://127.0.0.1:10830", wantSocks: "socks5h://127.0.0.1:10830"},
		{addr: "", port: 0, wantHTTP: "http://127.0.0.1:10826", wantSocks: "socks5h://127.0.0.1:10826"},
		{addr: "not-an-ip", port: 10831, wantHTTP: "http://127.0.0.1:10831", wantSocks: "socks5h://127.0.0.1:10831"},
	}
	for _, tc := range cases {
		settings := Settings{ListenAddr: tc.addr, ListenPort: tc.port}
		gotHTTP, gotSocks := buildProxyURLs(settings)
		if gotHTTP != tc.wantHTTP || gotSocks != tc.wantSocks {
			t.Errorf("buildProxyURLs(%q, %d) = (%q, %q), want (%q, %q)",
				tc.addr, tc.port, gotHTTP, gotSocks, tc.wantHTTP, tc.wantSocks)
		}
		if tc.port > 0 {
			if got := localProxyURL(settings).String(); got != tc.wantHTTP {
				t.Errorf("localProxyURL(%q, %d) = %q, want %q", tc.addr, tc.port, got, tc.wantHTTP)
			}
		}
	}

	if got, err := panelBaseURL("panel.local:8091"); err != nil || got != "http://panel.local:8091" {
		t.Fatalf("panelBaseURL hostname = (%q, %v), want http://panel.local:8091", got, err)
	}
}
