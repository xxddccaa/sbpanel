package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ruleSetCheckerSpy delegates to a base Checker (such as fakeChecker) while letting
// a test inspect the generated check config and disk state before replacement runs.
type ruleSetCheckerSpy struct {
	base    Checker
	onCheck func(config []byte) error
	calls   int
	lastCfg []byte
}

func (s *ruleSetCheckerSpy) Check(ctx context.Context, config []byte) error {
	s.calls++
	s.lastCfg = append([]byte(nil), config...)
	if s.onCheck != nil {
		if err := s.onCheck(config); err != nil {
			return err
		}
	}
	if s.base != nil {
		return s.base.Check(ctx, config)
	}
	return nil
}

func withTestRuleSets(t *testing.T, baseURL string) {
	t.Helper()
	saved := chinaRuleSets
	chinaRuleSets = []ruleSetSpec{
		{Tag: ruleSetGeositeCN, URL: baseURL + "/" + ruleSetGeositeCN + ".srs"},
		{Tag: ruleSetGeoIPCN, URL: baseURL + "/" + ruleSetGeoIPCN + ".srs"},
	}
	t.Cleanup(func() { chinaRuleSets = saved })
}

func withFastRetry(t *testing.T) {
	t.Helper()
	saved := retryDelay
	retryDelay = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { retryDelay = saved })
}

func newRuleTestApp(t *testing.T, checker Checker) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	ruleDir := filepath.Join(dir, "rules")
	core := NewCore(fixedBinary("sing-box"), configPath, dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, checker, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: configPath, RuleSet: ruleDir, Temp: dir})
	return app, ruleDir
}

func seedRuleSetFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for tag, data := range files {
		if err := os.WriteFile(ruleSetPath(dir, tag), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNoStagedRuleFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".new") {
			t.Fatalf("staged file left behind: %s", entry.Name())
		}
	}
}

// startDummyCore starts a lightweight child process backed by a fake Clash API so
// core.Running() and core.Restart() behave like a live sing-box without needing one.
func startDummyCore(t *testing.T, dir string) (*Core, string, func(string)) {
	t.Helper()
	clash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"test"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(clash.Close)

	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	startLog := filepath.Join(dir, "starts.log")
	binaryPath := filepath.Join(dir, "fake-sing-box")
	writeScript := func(body string) {
		t.Helper()
		if err := os.WriteFile(binaryPath, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Replace the shell with sleep so SIGTERM terminates the child without orphans.
	writeScript("#!/bin/sh\necho started >> '" + startLog + "'\nexec sleep 30\n")

	clashAddr := strings.TrimPrefix(clash.URL, "http://")
	core := NewCore(fixedBinary(binaryPath), configPath, dir, clashAddr, "secret")
	if err := core.Start(context.Background()); err != nil {
		t.Fatalf("start dummy core: %v", err)
	}
	t.Cleanup(func() { _ = core.Stop() })
	return core, startLog, writeScript
}

func TestRuleSetsPresent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules")
	if ruleSetsPresent(dir) {
		t.Fatal("missing directory reported present")
	}
	seedRuleSetFiles(t, dir, map[string][]byte{
		ruleSetGeositeCN: []byte("SRS-geosite"),
	})
	if ruleSetsPresent(dir) {
		t.Fatal("partial rule sets reported present")
	}
	seedRuleSetFiles(t, dir, map[string][]byte{
		ruleSetGeositeCN: []byte("SRS-geosite"),
		ruleSetGeoIPCN:   {},
	})
	if ruleSetsPresent(dir) {
		t.Fatal("empty rule-set file reported present")
	}
	seedRuleSetFiles(t, dir, map[string][]byte{
		ruleSetGeositeCN: []byte("SRS-geosite"),
		ruleSetGeoIPCN:   []byte("SRS-geoip"),
	})
	if !ruleSetsPresent(dir) {
		t.Fatal("complete non-empty rule sets reported absent")
	}
}

func TestRuleSetsCheckFiles(t *testing.T) {
	spy := &ruleSetCheckerSpy{base: &fakeChecker{}}
	app, _ := newRuleTestApp(t, spy)

	paths := map[string]string{
		ruleSetGeositeCN: "/tmp/geosite-cn.srs.new",
		ruleSetGeoIPCN:   "/tmp/geoip-cn.srs.new",
	}
	if err := app.checkRuleSetFiles(context.Background(), paths); err != nil {
		t.Fatalf("checkRuleSetFiles failed: %v", err)
	}
	if spy.calls != 1 {
		t.Fatalf("checker calls = %d, want 1", spy.calls)
	}

	var doc struct {
		Route struct {
			RuleSet []struct {
				Type   string `json:"type"`
				Tag    string `json:"tag"`
				Format string `json:"format"`
				Path   string `json:"path"`
			} `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(spy.lastCfg, &doc); err != nil {
		t.Fatalf("invalid config json: %v", err)
	}
	if len(doc.Route.RuleSet) != len(paths) {
		t.Fatalf("rule_set count = %d, want %d", len(doc.Route.RuleSet), len(paths))
	}
	seen := map[string]string{}
	for _, entry := range doc.Route.RuleSet {
		if entry.Type != "local" || entry.Format != "binary" {
			t.Fatalf("unexpected rule_set entry: %+v", entry)
		}
		seen[entry.Tag] = entry.Path
	}
	for tag, wantPath := range paths {
		if seen[tag] != wantPath {
			t.Errorf("path for %s = %q, want %q", tag, seen[tag], wantPath)
		}
	}

	wantErr := errors.New("bad binary rule-set")
	failApp, _ := newRuleTestApp(t, &ruleSetCheckerSpy{
		onCheck: func([]byte) error { return wantErr },
	})
	if err := failApp.checkRuleSetFiles(context.Background(), paths); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}

func TestRuleSetsUpdateSuccessReplacesAtomically(t *testing.T) {
	oldGeosite := []byte("SRS-old-geosite")
	oldGeoIP := []byte("SRS-old-geoip")
	newGeosite := []byte("SRS\x01new-geosite-data")
	newGeoIP := []byte("SRS\x01new-geoip-data")

	var userAgent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgent = r.Header.Get("User-Agent")
		switch r.URL.Path {
		case "/" + ruleSetGeositeCN + ".srs":
			_, _ = w.Write(newGeosite)
		case "/" + ruleSetGeoIPCN + ".srs":
			_, _ = w.Write(newGeoIP)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	withTestRuleSets(t, server.URL)

	var ruleDir string
	checkedStagedBeforeSwap := false
	spy := &ruleSetCheckerSpy{
		base: &fakeChecker{},
		onCheck: func(config []byte) error {
			// Live files must remain untouched until sing-box check succeeds.
			live, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
			if err != nil || !bytes.Equal(live, oldGeosite) {
				t.Errorf("live file changed before check: %q (%v)", live, err)
			}
			staged, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN) + ".new")
			if err != nil || !bytes.Equal(staged, newGeosite) {
				t.Errorf("staged file missing during check: %q (%v)", staged, err)
			}
			checkedStagedBeforeSwap = true
			return nil
		},
	}

	app, dir := newRuleTestApp(t, spy)
	ruleDir = dir
	seedRuleSetFiles(t, ruleDir, map[string][]byte{
		ruleSetGeositeCN: oldGeosite,
		ruleSetGeoIPCN:   oldGeoIP,
	})

	before := time.Now().Add(-time.Second)
	if err := app.UpdateRuleSets(context.Background()); err != nil {
		t.Fatalf("UpdateRuleSets failed: %v", err)
	}
	if !checkedStagedBeforeSwap || spy.calls != 1 {
		t.Fatalf("expected staged validation before atomic swap (checked=%v calls=%d)", checkedStagedBeforeSwap, spy.calls)
	}
	if !strings.HasPrefix(userAgent, "sbpanel/") {
		t.Fatalf("User-Agent = %q, want sbpanel/ prefix", userAgent)
	}

	gotGeosite, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
	if err != nil || !bytes.Equal(gotGeosite, newGeosite) {
		t.Fatalf("geosite-cn = %q (%v), want %q", gotGeosite, err, newGeosite)
	}
	gotGeoIP, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeoIPCN))
	if err != nil || !bytes.Equal(gotGeoIP, newGeoIP) {
		t.Fatalf("geoip-cn = %q (%v), want %q", gotGeoIP, err, newGeoIP)
	}
	assertNoStagedRuleFiles(t, ruleDir)
	if !ruleSetsPresent(ruleDir) {
		t.Fatal("ruleSetsPresent returned false after update")
	}
	if updatedAt := app.store.Snapshot().RuleSetsUpdatedAt; updatedAt.Before(before) {
		t.Fatalf("RuleSetsUpdatedAt = %v, expected >= %v", updatedAt, before)
	}
}

func TestRuleSetsUpdateRejectsInvalidMagicAndKeepsExisting(t *testing.T) {
	oldGeosite := []byte("SRS-old-geosite")
	oldGeoIP := []byte("SRS-old-geoip")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + ruleSetGeositeCN + ".srs":
			_, _ = w.Write([]byte("SRS\x01valid-first"))
		case "/" + ruleSetGeoIPCN + ".srs":
			_, _ = w.Write([]byte("<html>not a sing-box rule-set</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	withTestRuleSets(t, server.URL)

	spy := &ruleSetCheckerSpy{base: &fakeChecker{}}
	app, ruleDir := newRuleTestApp(t, spy)
	seedRuleSetFiles(t, ruleDir, map[string][]byte{
		ruleSetGeositeCN: oldGeosite,
		ruleSetGeoIPCN:   oldGeoIP,
	})

	err := app.UpdateRuleSets(context.Background())
	if err == nil {
		t.Fatal("expected invalid SRS magic to fail")
	}
	if !strings.Contains(err.Error(), "下载到的不是 sing-box 规则文件") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(err.Error(), "代理还没启动") {
		t.Fatalf("expected stopped-core hint in error: %v", err)
	}
	if spy.calls != 0 {
		t.Fatalf("checker should not run on invalid magic, got %d calls", spy.calls)
	}

	gotGeosite, _ := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
	gotGeoIP, _ := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeoIPCN))
	if !bytes.Equal(gotGeosite, oldGeosite) || !bytes.Equal(gotGeoIP, oldGeoIP) {
		t.Fatalf("existing rule files were modified: geosite=%q geoip=%q", gotGeosite, gotGeoIP)
	}
	assertNoStagedRuleFiles(t, ruleDir)
	if !app.store.Snapshot().RuleSetsUpdatedAt.IsZero() {
		t.Fatalf("RuleSetsUpdatedAt should stay zero on failure")
	}
}

func TestRuleSetsUpdateCheckFailureKeepsExisting(t *testing.T) {
	oldGeosite := []byte("SRS-old-geosite")
	oldGeoIP := []byte("SRS-old-geoip")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SRS\x01corrupt-body"))
	}))
	defer server.Close()
	withTestRuleSets(t, server.URL)

	app, ruleDir := newRuleTestApp(t, rejectingChecker{})
	seedRuleSetFiles(t, ruleDir, map[string][]byte{
		ruleSetGeositeCN: oldGeosite,
		ruleSetGeoIPCN:   oldGeoIP,
	})

	err := app.UpdateRuleSets(context.Background())
	if err == nil {
		t.Fatal("expected sing-box check failure to abort update")
	}
	if !strings.Contains(err.Error(), "规则文件没有通过 sing-box 校验") {
		t.Fatalf("unexpected error: %v", err)
	}

	gotGeosite, _ := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
	gotGeoIP, _ := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeoIPCN))
	if !bytes.Equal(gotGeosite, oldGeosite) || !bytes.Equal(gotGeoIP, oldGeoIP) {
		t.Fatalf("existing rule files were overwritten on check failure: geosite=%q geoip=%q", gotGeosite, gotGeoIP)
	}
	assertNoStagedRuleFiles(t, ruleDir)
	if !app.store.Snapshot().RuleSetsUpdatedAt.IsZero() {
		t.Fatalf("RuleSetsUpdatedAt should stay zero on check failure")
	}
}

func TestRuleSetsUpdateProxyFirstAndFallbackToDirect(t *testing.T) {
	withFastRetry(t)

	var directHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		switch r.URL.Path {
		case "/" + ruleSetGeositeCN + ".srs":
			_, _ = w.Write([]byte("SRS\x01direct-geosite"))
		case "/" + ruleSetGeoIPCN + ".srs":
			_, _ = w.Write([]byte("SRS\x01direct-geoip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	withTestRuleSets(t, origin.URL)

	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	core, _, _ := startDummyCore(t, dir)
	ruleDir := filepath.Join(dir, "rules")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: ruleDir, Temp: dir})

	setProxyPort := func(t *testing.T, port int) {
		t.Helper()
		if err := store.Update(func(state *State) error {
			state.Settings.ListenAddr = "127.0.0.1"
			state.Settings.ListenPort = port
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("prefers_proxy_when_available", func(t *testing.T) {
		directHits.Store(0)
		var proxyHits atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			switch {
			case strings.HasSuffix(r.URL.Path, "/"+ruleSetGeositeCN+".srs"):
				_, _ = w.Write([]byte("SRS\x01proxy-geosite"))
			case strings.HasSuffix(r.URL.Path, "/"+ruleSetGeoIPCN+".srs"):
				_, _ = w.Write([]byte("SRS\x01proxy-geoip"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer proxy.Close()

		setProxyPort(t, proxy.Listener.Addr().(*net.TCPAddr).Port)
		if err := app.UpdateRuleSets(context.Background()); err != nil {
			t.Fatalf("UpdateRuleSets via proxy failed: %v", err)
		}
		if proxyHits.Load() != 2 || directHits.Load() != 0 {
			t.Fatalf("proxyHits=%d directHits=%d, want 2 and 0", proxyHits.Load(), directHits.Load())
		}
		got, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
		if err != nil || string(got) != "SRS\x01proxy-geosite" {
			t.Fatalf("geosite-cn = %q (%v), want proxy payload", got, err)
		}
	})

	t.Run("falls_back_to_direct_on_proxy_error", func(t *testing.T) {
		directHits.Store(0)
		var proxyHits atomic.Int32
		brokenProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			http.Error(w, "proxy down", http.StatusBadGateway)
		}))
		defer brokenProxy.Close()

		setProxyPort(t, brokenProxy.Listener.Addr().(*net.TCPAddr).Port)
		if err := app.UpdateRuleSets(context.Background()); err != nil {
			t.Fatalf("UpdateRuleSets fallback failed: %v", err)
		}
		if proxyHits.Load() == 0 {
			t.Fatal("proxy was not attempted before falling back to direct")
		}
		if directHits.Load() != 2 {
			t.Fatalf("directHits = %d, want 2", directHits.Load())
		}
		got, err := os.ReadFile(ruleSetPath(ruleDir, ruleSetGeositeCN))
		if err != nil || string(got) != "SRS\x01direct-geosite" {
			t.Fatalf("geosite-cn = %q (%v), want direct payload", got, err)
		}
	})

	t.Run("falls_back_to_direct_when_proxy_refuses_connection", func(t *testing.T) {
		directHits.Store(0)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedPort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		setProxyPort(t, closedPort)
		if err := app.UpdateRuleSets(context.Background()); err != nil {
			t.Fatalf("UpdateRuleSets fallback after ECONNREFUSED failed: %v", err)
		}
		if directHits.Load() != 2 {
			t.Fatalf("directHits = %d, want 2", directHits.Load())
		}
	})
}

func TestRuleSetsUpdateRestartsCoreWhenBypassChinaEnabled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SRS\x01updated"))
	}))
	defer server.Close()
	withTestRuleSets(t, server.URL)

	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.Settings.BypassChina = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	core, startLog, writeScript := startDummyCore(t, dir)
	ruleDir := filepath.Join(dir, "rules")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: ruleDir, Temp: dir})

	if err := app.UpdateRuleSets(context.Background()); err != nil {
		t.Fatalf("UpdateRuleSets with BypassChina enabled failed: %v", err)
	}
	logData, err := os.ReadFile(startLog)
	if err != nil {
		t.Fatal(err)
	}
	if starts := len(strings.Fields(string(logData))); starts != 2 {
		t.Fatalf("core start count = %d, want 2 (initial + restart)", starts)
	}

	// Next update replaces the files first, then surfaces the restart failure.
	writeScript("#!/bin/sh\nexit 1\n")
	err = app.UpdateRuleSets(context.Background())
	if err == nil || !strings.Contains(err.Error(), "规则文件已更新，但重启 sing-box 失败") {
		t.Fatalf("expected restart failure error, got: %v", err)
	}
}
