package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingChecker struct {
	inner Checker
	calls atomic.Int32
}

func (c *countingChecker) Check(ctx context.Context, config []byte) error {
	c.calls.Add(1)
	if c.inner == nil {
		return nil
	}
	return c.inner.Check(ctx, config)
}

func (c *countingChecker) count() int { return int(c.calls.Load()) }
func (c *countingChecker) reset()     { c.calls.Store(0) }

const multiIncompatibleSubscription = `{
  "outbounds": [
    {"type": "vless", "tag": "node-a 节点", "server": "203.0.113.10", "server_port": 443,
     "uuid": "00000000-0000-4000-8000-000000000001"},
    {"type": "hysteria2", "tag": "hy2", "server": "203.0.113.10", "server_port": 8882, "password": "pw"},
    {"type": "shadowsocks", "tag": "ss-over-shadowtls", "method": "2022-blake3-aes-128-gcm",
     "password": "8JCsPssfgS8tiRwiMlhARg==", "detour": "shadowtls-out"},
    {"type": "shadowtls", "tag": "shadowtls-out", "server": "203.0.113.10", "server_port": 8443,
     "version": 3, "password": "pw"},
    {"type": "snell", "tag": "snell-node", "server": "203.0.113.10", "server_port": 9000, "version": 6, "psk": "x"},
    {"type": "mieru", "tag": "mieru-node", "server": "203.0.113.10", "server_port": 9001}
  ]
}`

func readSelectorDefault(t *testing.T, configPath string) string {
	t.Helper()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config %s: %v", configPath, err)
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	for _, ob := range doc.Outbounds {
		if ob["tag"] == tagProxy {
			got, _ := ob["default"].(string)
			return got
		}
	}
	t.Fatalf("proxy selector outbound not found in %s", configPath)
	return ""
}

func writeDummyRuleSets(t *testing.T, dir string, suffix string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, spec := range chinaRuleSets {
		content := append([]byte("SRS"), []byte(spec.Tag+":"+suffix)...)
		if err := os.WriteFile(ruleSetPath(dir, spec.Tag), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeFakeKernelScript(t *testing.T, path, version string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'sing-box version " + version + "'\n  exit 0\nfi\nexec sleep 60\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

func newTestAppWithSub(t *testing.T, checker Checker, body string) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	sub := testSubscription(t, "s1", "home", body)
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "test-secret"
		state.Subscriptions = []*Subscription{sub}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	kernel := NewKernel("", filepath.Join(dir, "kernel"))
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(kernel.Active, configPath, dir, "127.0.0.1:19090", "test-secret")
	app := NewApp(store, core, checker, kernel, AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})
	return app, dir
}

func TestSelectSkipsRecheckWithIncompatibleNodes(t *testing.T) {
	ctx := context.Background()
	checker := &countingChecker{
		inner: &fakeChecker{reject: map[string]bool{
			"shadowtls": true,
			"snell":     true,
			"mieru":     true,
		}},
	}
	app, _ := newTestAppWithSub(t, checker, multiIncompatibleSubscription)

	// Initial apply must run K+1 (3 rejected + 1 passing = 4) checks.
	app.Startup(ctx)
	if got := checker.count(); got != 4 {
		t.Fatalf("initial startup checks = %d, want 4", got)
	}
	app.mu.Lock()
	initialGen := app.nodeGen
	app.mu.Unlock()

	checker.reset()

	// Switching between valid nodes and auto must not re-run Checker.Check.
	steps := []struct {
		ref     *NodeRef
		wantTag string
	}{
		{ref: &NodeRef{SubID: "s1", Tag: "hy2"}, wantTag: "hy2"},
		{ref: &NodeRef{SubID: "s1", Tag: "node-a 节点"}, wantTag: "node-a 节点"},
		{ref: nil, wantTag: tagAuto},
		{ref: &NodeRef{SubID: "s1", Tag: "hy2"}, wantTag: "hy2"},
	}
	for _, step := range steps {
		if err := app.Select(ctx, step.ref); err != nil {
			t.Fatalf("Select(%+v) failed: %v", step.ref, err)
		}
		if got := checker.count(); got != 0 {
			t.Fatalf("Select(%+v) triggered %d checks, want 0", step.ref, got)
		}
		if got := readSelectorDefault(t, app.configPath); got != step.wantTag {
			t.Fatalf("config selector.default = %q, want %q", got, step.wantTag)
		}
	}

	// Node outbounds did not change, so delay-test generation and exclusions remain intact.
	app.mu.Lock()
	gotGen := app.nodeGen
	excludedCopy := cloneExcluded(app.excluded)
	app.mu.Unlock()
	if gotGen != initialGen {
		t.Fatalf("nodeGen changed from %d to %d across Select", initialGen, gotGen)
	}
	for _, tag := range []string{"shadowtls-out", "ss-over-shadowtls", "snell-node", "mieru-node"} {
		if _, ok := excludedCopy[nodeKey{SubID: "s1", Tag: tag}]; !ok {
			t.Fatalf("expected %s to remain excluded, got %v", tag, excludedCopy)
		}
	}

	// Excluded, helper, and missing nodes must still be rejected by Select.
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "snell-node"}); err == nil {
		t.Fatal("Select accepted an excluded node")
	}
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "missing"}); err == nil {
		t.Fatal("Select accepted a missing node")
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("rejected Select calls triggered %d checks, want 0", got)
	}
}

func TestSelectInvalidatesCacheOnChanges(t *testing.T) {
	ctx := context.Background()
	checker := &countingChecker{
		inner: &fakeChecker{reject: map[string]bool{
			"shadowtls": true,
			"snell":     true,
		}},
	}
	app, _ := newTestAppWithSub(t, checker, fscarmenStyleSubscription)
	app.Startup(ctx)
	checker.reset()

	// Baseline cache hit.
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("baseline Select: %v", err)
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("baseline Select checks = %d, want 0", got)
	}

	// 1. Node set change (bypassing mutate) must invalidate cache on next Select.
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions[0].Nodes = append(state.Subscriptions[0].Nodes, Node{
			Tag:  "extra-vless",
			Type: "vless",
			Raw:  json.RawMessage(`{"type":"vless","tag":"extra-vless","server":"203.0.113.11","server_port":443,"uuid":"00000000-0000-4000-8000-000000000002"}`),
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "node-a 节点"}); err != nil {
		t.Fatalf("Select after node change: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after node change = %d, want 3 (K+1)", got)
	}
	checker.reset()
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("Select after re-caching node change: %v", err)
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("second Select after node change checks = %d, want 0", got)
	}

	// 2. Settings change via UpdateSettings runs buildChecked, then Select hits cache again.
	settings := app.store.Snapshot().Settings
	settings.LogLevel = "debug"
	if err := app.UpdateSettings(ctx, settings); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("UpdateSettings checks = %d, want 3", got)
	}
	checker.reset()
	// Settings mutated directly in store must also invalidate Select's cache.
	if err := app.store.Update(func(state *State) error {
		state.Settings.TestURL = "https://cp.cloudflare.com/generate_204"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, nil); err != nil {
		t.Fatalf("Select after settings mutation: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after settings mutation = %d, want 3", got)
	}
	checker.reset()

	// 3. Kernel version change must invalidate cache on next Select.
	writeFakeKernelScript(t, app.kernel.managedPath(), "1.11.0")
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("Select after installing kernel 1.11.0: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after kernel install = %d, want 3", got)
	}
	checker.reset()
	if err := app.Select(ctx, nil); err != nil {
		t.Fatalf("Select with unchanged kernel 1.11.0: %v", err)
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("checks with unchanged kernel = %d, want 0", got)
	}
	// Replace managed kernel with a new version and distinct timestamp/size.
	writeFakeKernelScript(t, app.kernel.managedPath(), "1.12.10")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(app.kernel.managedPath(), future, future); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("Select after kernel upgrade: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after kernel upgrade = %d, want 3", got)
	}
	checker.reset()

	// 4. Rule-set change (both BypassChina file content rewrite with identical length and timestamp bump).
	writeDummyRuleSets(t, app.ruleSetDir, "v001")
	settings = app.store.Snapshot().Settings
	settings.BypassChina = true
	if err := app.UpdateSettings(ctx, settings); err != nil {
		t.Fatalf("enable BypassChina: %v", err)
	}
	checker.reset()
	if err := app.Select(ctx, nil); err != nil {
		t.Fatalf("Select with BypassChina cached: %v", err)
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("cached BypassChina Select checks = %d, want 0", got)
	}
	// Rewrite rule-set file with identical byte length ("v001" -> "v002") and preserve mtime
	// to prove content hashing catches same-size rewrites within coarse filesystem mtime ticks.
	geositePath := ruleSetPath(app.ruleSetDir, ruleSetGeositeCN)
	infoBefore, err := os.Stat(geositePath)
	if err != nil {
		t.Fatal(err)
	}
	writeDummyRuleSets(t, app.ruleSetDir, "v002")
	if err := os.Chtimes(geositePath, infoBefore.ModTime(), infoBefore.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("Select after rule-set content change: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after rule-set content change = %d, want 3", got)
	}
	checker.reset()

	// Timestamp update alone (as in UpdateRuleSets) must also invalidate cache.
	if err := app.store.Update(func(state *State) error {
		state.RuleSetsUpdatedAt = time.Now()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, nil); err != nil {
		t.Fatalf("Select after RuleSetsUpdatedAt change: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after RuleSetsUpdatedAt change = %d, want 3", got)
	}

	// 5. A failed apply must invalidate the cache so the next Select re-runs buildChecked.
	origChecker := app.checker
	app.checker = rejectingChecker{}
	if err := app.apply(ctx, false); err == nil {
		t.Fatal("expected apply with rejectingChecker to fail")
	}
	app.checker = origChecker
	checker.reset()
	if err := app.Select(ctx, nil); err != nil {
		t.Fatalf("Select after failed apply: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("checks after failed apply = %d, want 3", got)
	}
}

func TestBuildCheckedFingerprintAndReuseEquivalence(t *testing.T) {
	ruleDir := t.TempDir()
	writeDummyRuleSets(t, ruleDir, "r1")
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	base := buildInput{
		Settings:          defaultSettings(),
		Subs:              []*Subscription{sub},
		Selected:          &NodeRef{SubID: "s1", Tag: "hy2"},
		ClashAddr:         "127.0.0.1:19090",
		ClashSecret:       "secret",
		RuleSetDir:        ruleDir,
		RuleSetsUpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		KernelStamp:       "managed|/k/sing-box|1.12.0|100|200",
	}
	basePrint := base.checkFingerprint()

	// Changing Selected or Excluded must not change checkFingerprint.
	otherSel := base
	otherSel.Selected = nil
	otherSel.Excluded = map[nodeKey]string{{SubID: "s1", Tag: "snell-node"}: "bad"}
	if got := otherSel.checkFingerprint(); got != basePrint {
		t.Fatalf("Selected/Excluded changed checkFingerprint: %s != %s", got, basePrint)
	}

	// Changing any config-relevant input must change checkFingerprint.
	variants := []struct {
		name   string
		mutate func(*buildInput)
	}{
		{"ListenAddr", func(in *buildInput) { in.Settings.ListenAddr = "0.0.0.0" }},
		{"ListenPort", func(in *buildInput) { in.Settings.ListenPort = 10827 }},
		{"ProxyUser", func(in *buildInput) { in.Settings.ProxyUser = "u" }},
		{"ProxyPass", func(in *buildInput) { in.Settings.ProxyPass = "p" }},
		{"DNSServer", func(in *buildInput) { in.Settings.DNSServer = "223.5.5.5" }},
		{"DNSStrategy", func(in *buildInput) { in.Settings.DNSStrategy = "ipv4_only" }},
		{"TestURL", func(in *buildInput) { in.Settings.TestURL = "https://example.com/204" }},
		{"LogLevel", func(in *buildInput) { in.Settings.LogLevel = "warn" }},
		{"BypassChina", func(in *buildInput) { in.Settings.BypassChina = true }},
		{"ClashAddr", func(in *buildInput) { in.ClashAddr = "127.0.0.1:19091" }},
		{"ClashSecret", func(in *buildInput) { in.ClashSecret = "other" }},
		{"KernelStamp", func(in *buildInput) { in.KernelStamp = "managed|/k/sing-box|1.13.0|100|200" }},
		{"RuleSetsUpdatedAt", func(in *buildInput) { in.RuleSetsUpdatedAt = in.RuleSetsUpdatedAt.Add(time.Minute) }},
		{"SubName", func(in *buildInput) {
			clone := cloneState(&State{Subscriptions: in.Subs})
			clone.Subscriptions[0].Name = "renamed"
			in.Subs = clone.Subscriptions
		}},
		{"NodeRaw", func(in *buildInput) {
			clone := cloneState(&State{Subscriptions: in.Subs})
			clone.Subscriptions[0].Nodes[0].Raw = json.RawMessage(`{"type":"vless","tag":"node-a 节点","server":"198.51.100.1","server_port":443}`)
			in.Subs = clone.Subscriptions
		}},
	}
	for _, tc := range variants {
		modified := base
		tc.mutate(&modified)
		if got := modified.checkFingerprint(); got == basePrint {
			t.Errorf("mutating %s did not change checkFingerprint", tc.name)
		}
	}

	// buildFromExcluded must match buildChecked byte-for-byte when given its validated exclusions.
	checker := &fakeChecker{reject: map[string]bool{"snell": true, "shadowtls": true}}
	checkedBuilt, checkedExcluded, err := buildChecked(context.Background(), checker, base)
	if err != nil {
		t.Fatalf("buildChecked: %v", err)
	}
	reusedBuilt, reusedExcluded, err := buildFromExcluded(base, checkedExcluded)
	if err != nil {
		t.Fatalf("buildFromExcluded: %v", err)
	}
	if !bytes.Equal(checkedBuilt.JSON, reusedBuilt.JSON) {
		t.Fatal("buildFromExcluded produced different JSON from buildChecked")
	}
	if checkedBuilt.NodeFingerprint != reusedBuilt.NodeFingerprint || checkedBuilt.SelectedTag != reusedBuilt.SelectedTag {
		t.Fatalf("metadata mismatch: checked=(%s,%s) reused=(%s,%s)",
			checkedBuilt.NodeFingerprint, checkedBuilt.SelectedTag, reusedBuilt.NodeFingerprint, reusedBuilt.SelectedTag)
	}
	if len(checkedExcluded) != len(reusedExcluded) {
		t.Fatalf("excluded len mismatch: %d != %d", len(checkedExcluded), len(reusedExcluded))
	}
	for key, want := range checkedExcluded {
		if reusedExcluded[key] != want {
			t.Fatalf("excluded[%v] = %q, want %q", key, reusedExcluded[key], want)
		}
	}
}

func TestViewIsolatesExcludedMap(t *testing.T) {
	ctx := context.Background()
	checker := &fakeChecker{reject: map[string]bool{"snell": true, "shadowtls": true}}
	app, _ := newTestAppWithSub(t, checker, fscarmenStyleSubscription)
	app.Startup(ctx)

	view := app.View(ctx)
	disabledByTag := map[string]string{}
	for _, node := range view.Subscriptions[0].Nodes {
		if node.Disabled != "" {
			disabledByTag[node.Tag] = node.Disabled
		}
	}
	if disabledByTag["snell-node"] == "" || disabledByTag["shadowtls-out"] == "" || disabledByTag["ss-over-shadowtls"] == "" {
		t.Fatalf("expected excluded nodes to be marked disabled in View, got %v", disabledByTag)
	}

	// Verify cloneExcluded returns an independent copy.
	app.mu.Lock()
	snap := cloneExcluded(app.excluded)
	app.mu.Unlock()
	snap[nodeKey{SubID: "s1", Tag: "hy2"}] = "mutated"
	app.mu.Lock()
	_, leaked := app.excluded[nodeKey{SubID: "s1", Tag: "hy2"}]
	app.mu.Unlock()
	if leaked {
		t.Fatal("mutating cloned excluded map leaked into App.excluded")
	}

	// Hammer App.View concurrently with in-place mutations to a.excluded under a.mu.
	// With shallow reference sharing this would trigger concurrent map read/write panic or -race failure.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			app.mu.Lock()
			app.excluded[nodeKey{SubID: "s1", Tag: "hy2"}] = "temp-" + strconv.Itoa(i)
			delete(app.excluded, nodeKey{SubID: "s1", Tag: "hy2"})
			app.mu.Unlock()
		}
		close(stop)
	}()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = app.View(ctx)
				}
			}
		}()
	}
	wg.Wait()
}

func TestCloneStateDeepCopyAndIsolation(t *testing.T) {
	if cloneState(nil) != nil {
		t.Fatal("cloneState(nil) must return nil")
	}

	orig := &State{
		Settings: Settings{
			ListenAddr:  "0.0.0.0",
			ListenPort:  10826,
			ProxyUser:   "alice",
			ProxyPass:   "secret",
			DNSServer:   "https://dns.alidns.com/dns-query",
			DNSStrategy: "prefer_ipv4",
			TestURL:     "https://www.gstatic.com/generate_204",
			LogLevel:    "debug",
			BypassChina: true,
		},
		Selected:          &NodeRef{SubID: "sub1", Tag: "node-1"},
		CoreEnabled:       true,
		ClashPort:         19090,
		ClashSecret:       "clash-secret",
		RuleSetsUpdatedAt: time.Date(2026, 12, 10, 8, 30, 0, 0, time.UTC),
		Subscriptions: []*Subscription{
			{
				ID:            "sub1",
				Name:          "Primary",
				URL:           "https://example.com/sub",
				UserAgent:     "custom-ua",
				IntervalHours: 12,
				UpdateVia:     updateViaProxy,
				UpdatedVia:    routeNameProxy,
				UpdatedAt:     time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC),
				AttemptedAt:   time.Date(2026, 12, 10, 7, 5, 0, 0, time.UTC),
				LastError:     "transient",
				Nodes: []Node{
					{
						Tag:    "node-1",
						Type:   "vless",
						Server: "203.0.113.10",
						Port:   443,
						Helper: false,
						Raw:    json.RawMessage(`{"type":"vless","tag":"node-1","server":"203.0.113.10","server_port":443}`),
					},
					{
						Tag:    "helper-1",
						Type:   "shadowtls",
						Helper: true,
						Raw:    nil,
					},
				},
			},
			{
				ID:        "sub2",
				Name:      "EmptyNodes",
				Kind:      subKindManual,
				UpdateVia: updateViaAuto,
				Nodes:     []Node{},
			},
			{
				ID:        "sub3",
				Name:      "NilNodes",
				UpdateVia: updateViaDirect,
				Nodes:     nil,
			},
		},
	}

	beforeJSON, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	cloned := cloneState(orig)
	clonedJSON, err := json.Marshal(cloned)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeJSON, clonedJSON) {
		t.Fatalf("clone JSON mismatch:\ngot:  %s\nwant: %s", clonedJSON, beforeJSON)
	}

	// Preserve nil vs non-nil empty slices.
	if cloned.Subscriptions[1].Nodes == nil {
		t.Fatal("non-nil empty Nodes slice became nil")
	}
	if cloned.Subscriptions[2].Nodes != nil {
		t.Fatal("nil Nodes slice became non-nil")
	}

	// Mutate every nested field, pointer, slice, and Raw byte buffer on cloned.
	cloned.Settings.ListenAddr = "127.0.0.1"
	cloned.Settings.ListenPort = 9999
	cloned.Settings.BypassChina = false
	cloned.Selected.SubID = "other"
	cloned.Selected.Tag = "other-tag"
	cloned.CoreEnabled = false
	cloned.ClashPort = 1
	cloned.ClashSecret = "mutated"
	cloned.RuleSetsUpdatedAt = time.Time{}
	cloned.Subscriptions[0].Name = "Mutated"
	cloned.Subscriptions[0].Nodes[0].Tag = "mutated-node"
	cloned.Subscriptions[0].Nodes[0].Raw[0] = 'X'
	cloned.Subscriptions[0].Nodes = append(cloned.Subscriptions[0].Nodes, Node{Tag: "added"})
	cloned.Subscriptions = append(cloned.Subscriptions, &Subscription{ID: "sub4"})

	afterJSON, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeJSON, afterJSON) {
		t.Fatalf("mutating clone modified original State:\nbefore: %s\nafter:  %s", beforeJSON, afterJSON)
	}

	// Edge cases: nil Subscriptions, empty Subscriptions, and nil element inside Subscriptions.
	emptySubs := cloneState(&State{Subscriptions: []*Subscription{}})
	if emptySubs.Subscriptions == nil || len(emptySubs.Subscriptions) != 0 {
		t.Fatalf("empty Subscriptions not preserved: %#v", emptySubs.Subscriptions)
	}
	withNilElem := cloneState(&State{Subscriptions: []*Subscription{nil}})
	if len(withNilElem.Subscriptions) != 1 || withNilElem.Subscriptions[0] != nil {
		t.Fatalf("nil Subscription element not preserved: %#v", withNilElem.Subscriptions)
	}
}

func TestUpdateSettingsValidationAndApply(t *testing.T) {
	ctx := context.Background()
	checker := &countingChecker{inner: &fakeChecker{}}
	app, _ := newTestAppWithSub(t, checker, fscarmenStyleSubscription)
	app.Startup(ctx)
	checker.reset()

	valid := defaultSettings()
	invalidCases := []struct {
		name   string
		mutate func(*Settings)
		want   string
	}{
		{"bad listen IP", func(s *Settings) { s.ListenAddr = "not-an-ip" }, "监听地址"},
		{"port too low", func(s *Settings) { s.ListenPort = 0 }, "代理端口"},
		{"port too high", func(s *Settings) { s.ListenPort = 70000 }, "代理端口"},
		{"port clashes with clash api", func(s *Settings) { s.ListenPort = 19090 }, "冲突"},
		{"user without pass", func(s *Settings) { s.ProxyUser = "u" }, "用户名和密码"},
		{"pass without user", func(s *Settings) { s.ProxyPass = "p" }, "用户名和密码"},
		{"bad DNS", func(s *Settings) { s.DNSServer = "ftp://1.1.1.1" }, "DNS"},
		{"bad DNS strategy", func(s *Settings) { s.DNSStrategy = "bogus" }, "DNS 策略"},
		{"bad log level", func(s *Settings) { s.LogLevel = "verbose" }, "日志级别"},
		{"bad test URL", func(s *Settings) { s.TestURL = "ftp://example.com" }, "测速地址"},
	}
	for _, tc := range invalidCases {
		candidate := valid
		tc.mutate(&candidate)
		err := app.UpdateSettings(ctx, candidate)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want substring %q", tc.name, err, tc.want)
		}
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("invalid UpdateSettings calls triggered %d checks, want 0", got)
	}

	// Valid settings update with pre-populated rule sets enables BypassChina cleanly.
	writeDummyRuleSets(t, app.ruleSetDir, "ok")
	updated := Settings{
		ListenAddr:  " 0.0.0.0 ",
		ListenPort:  10830,
		ProxyUser:   " user1 ",
		ProxyPass:   "pass1",
		DNSServer:   " 223.5.5.5 ",
		DNSStrategy: "prefer_ipv4",
		TestURL:     " https://cp.cloudflare.com/generate_204 ",
		LogLevel:    "warn",
		BypassChina: true,
	}
	if err := app.UpdateSettings(ctx, updated); err != nil {
		t.Fatalf("UpdateSettings(valid): %v", err)
	}
	if got := checker.count(); got != 1 {
		t.Fatalf("UpdateSettings checks = %d, want 1", got)
	}
	saved := app.store.Snapshot().Settings
	if saved.ListenAddr != "0.0.0.0" || saved.ListenPort != 10830 || saved.ProxyUser != "user1" || !saved.BypassChina {
		t.Fatalf("saved settings unexpected: %+v", saved)
	}
	rawCfg, err := os.ReadFile(app.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCfg), `"listen_port": 10830`) || !strings.Contains(string(rawCfg), `"geosite-cn"`) {
		t.Fatalf("updated config missing expected settings: %s", rawCfg)
	}
}

func TestUpdateSettingsCoreLifecycle(t *testing.T) {
	ctx := context.Background()

	// Mock Clash API backing our fake sing-box process.
	var (
		apiMu        sync.Mutex
		selectedName = tagAuto
		selectCalls  int
	)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/"+tagProxy:
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			apiMu.Lock()
			selectedName = body.Name
			selectCalls++
			apiMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/"+tagProxy:
			apiMu.Lock()
			now := selectedName
			apiMu.Unlock()
			_ = json.NewEncoder(w).Encode(ProxyGroup{Now: now, All: []string{tagAuto, "node-a 节点", "hy2"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	_, portStr, err := net.SplitHostPort(api.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clashPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.ClashPort = clashPort
		state.ClashSecret = "test-secret"
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	kernelDir := filepath.Join(dir, "kernel")
	kernel := NewKernel("", kernelDir)
	writeFakeKernelScript(t, kernel.managedPath(), "1.12.0")

	configPath := filepath.Join(dir, "config.json")
	core := NewCore(kernel.Active, configPath, dir, clashAddress(clashPort), "test-secret")
	t.Cleanup(func() { _ = core.Stop() })

	checker := &countingChecker{inner: &fakeChecker{reject: map[string]bool{"snell": true, "shadowtls": true}}}
	app := NewApp(store, core, checker, kernel, AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})

	// StartCore fails with errNoNodes when no nodes exist, and RestartCore fails when disabled.
	if err := app.StartCore(ctx); err != errNoNodes {
		t.Fatalf("StartCore(empty) = %v, want errNoNodes", err)
	}
	if err := app.RestartCore(ctx); err == nil {
		t.Fatal("RestartCore should fail when CoreEnabled is false")
	}

	// Add subscription and start core.
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	if err := store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.StartCore(ctx); err != nil {
		t.Fatalf("StartCore: %v", err)
	}
	status1 := core.Status()
	if !status1.Running || !app.store.Snapshot().CoreEnabled {
		t.Fatalf("core should be running and enabled: status=%+v", status1)
	}

	// Select while running must call Clash API, skip Checker.Check, and NOT restart core.
	checker.reset()
	if err := app.Select(ctx, &NodeRef{SubID: "s1", Tag: "hy2"}); err != nil {
		t.Fatalf("Select while running: %v", err)
	}
	if got := checker.count(); got != 0 {
		t.Fatalf("Select while running triggered %d checks, want 0", got)
	}
	if pid := core.Status().Pid; pid != status1.Pid {
		t.Fatalf("Select restarted core: pid %d != %d", pid, status1.Pid)
	}
	apiMu.Lock()
	gotSelected, gotSelectCalls := selectedName, selectCalls
	apiMu.Unlock()
	if gotSelected != "hy2" || gotSelectCalls != 1 {
		t.Fatalf("Clash API SelectNode got (%q, %d), want (hy2, 1)", gotSelected, gotSelectCalls)
	}

	// UpdateSettings on running core must re-check and restart core with a new PID.
	settings := app.store.Snapshot().Settings
	settings.LogLevel = "debug"
	if err := app.UpdateSettings(ctx, settings); err != nil {
		t.Fatalf("UpdateSettings while running: %v", err)
	}
	if got := checker.count(); got != 3 {
		t.Fatalf("UpdateSettings checks = %d, want 3", got)
	}
	status2 := core.Status()
	if !status2.Running || status2.Pid == status1.Pid {
		t.Fatalf("UpdateSettings should restart core: old pid %d, new status %+v", status1.Pid, status2)
	}

	// RestartCore must spawn a fresh process.
	if err := app.RestartCore(ctx); err != nil {
		t.Fatalf("RestartCore: %v", err)
	}
	status3 := core.Status()
	if !status3.Running || status3.Pid == status2.Pid {
		t.Fatalf("RestartCore should spawn new pid: old %d, new %+v", status2.Pid, status3)
	}

	// StopCore disables and stops the process.
	if err := app.StopCore(ctx); err != nil {
		t.Fatalf("StopCore: %v", err)
	}
	if core.Running() || app.store.Snapshot().CoreEnabled {
		t.Fatalf("StopCore did not stop/disable core: running=%v enabled=%v", core.Running(), app.store.Snapshot().CoreEnabled)
	}

	// StartCore must roll back CoreEnabled if sing-box exits immediately on startup.
	if err := os.WriteFile(kernel.managedPath(), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := app.StartCore(ctx); err == nil {
		t.Fatal("StartCore with crashing binary should fail")
	}
	if core.Running() || app.store.Snapshot().CoreEnabled {
		t.Fatalf("failed StartCore must roll back CoreEnabled: running=%v enabled=%v", core.Running(), app.store.Snapshot().CoreEnabled)
	}
}
