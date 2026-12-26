package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBypassChinaRoutesAndRealCheck(t *testing.T) {
	binary, err := exec.LookPath("sing-box")
	if err != nil {
		t.Skip("sing-box not installed")
	}
	// Point SBPANEL_TEST_RULESET_DIR at a directory holding geosite-cn.srs and
	// geoip-cn.srs (from SagerNet/sing-geosite and sing-geoip) to run this test.
	ruleDir := os.Getenv("SBPANEL_TEST_RULESET_DIR")
	if ruleDir == "" || !ruleSetsPresent(ruleDir) {
		t.Skip("SBPANEL_TEST_RULESET_DIR not set")
	}
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	settings := defaultSettings()
	settings.BypassChina = true
	input := buildInput{Settings: settings, Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:19090", ClashSecret: "x", RuleSetDir: ruleDir}
	built, _, err := buildChecked(context.Background(), &singBoxChecker{binary: fixedBinary(binary), tempDir: t.TempDir()}, input)
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	var config struct {
		Route struct {
			Rules   []map[string]any `json:"rules"`
			RuleSet []map[string]any `json:"rule_set"`
			Final   string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(built.JSON, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Route.RuleSet) != 2 || config.Route.Final != tagProxy {
		t.Fatalf("route = %+v", config.Route)
	}
	if config.Route.Rules[0]["action"] != "sniff" {
		t.Fatal("first rule must sniff so IP connections still match geosite")
	}
	// No rule may force a DNS lookup of every domain (that would leak foreign domains).
	for _, rule := range config.Route.Rules {
		if rule["action"] == "resolve" {
			t.Fatal("resolve action leaks DNS")
		}
	}
}

func TestBypassChinaOffKeepsSimpleRoute(t *testing.T) {
	rules := routeRules(defaultSettings())
	if len(rules) != 1 {
		t.Fatalf("rules = %v", rules)
	}
}

func TestMigrateStateMovesViaProxy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	old := `{"subscriptions":[{"id":"a","viaProxy":true,"intervalHours":24,"nodes":[]},{"id":"b","intervalHours":24,"nodes":[]}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state := store.Snapshot()
	if state.Subscriptions[0].UpdateVia != updateViaProxy || state.Subscriptions[1].UpdateVia != updateViaAuto {
		t.Fatalf("updateVia = %q, %q", state.Subscriptions[0].UpdateVia, state.Subscriptions[1].UpdateVia)
	}
	if state.Subscriptions[0].IntervalHours != 24 {
		t.Fatal("migration must not silently change an explicit interval")
	}
}

func TestNewSubscriptionsDefaultToManualUpdates(t *testing.T) {
	if defaultIntervalHour != 0 {
		t.Fatalf("default interval = %d, want manual (0)", defaultIntervalHour)
	}
}

func TestScheduleJitterIsStableAndBounded(t *testing.T) {
	attempted := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	first := jitterFor("abc", attempted)
	if first != jitterFor("abc", attempted) {
		t.Fatal("jitter must be stable for the same slot")
	}
	if first < 0 || first >= 1 {
		t.Fatalf("jitter out of range: %v", first)
	}
	sub := &Subscription{ID: "abc", IntervalHours: 24, AttemptedAt: attempted}
	if updateDue(sub, attempted.Add(24*time.Hour-time.Minute)) {
		t.Fatal("must not fire before the base interval")
	}
	if !updateDue(sub, attempted.Add(30*time.Hour+time.Minute)) {
		t.Fatal("must fire after interval + max jitter")
	}
}

func TestSubscriptionErrorsDoNotLeakURL(t *testing.T) {
	secret := "00000000-feed-face-secret"
	sub := &Subscription{URL: "http://127.0.0.1:1/" + secret + "/sing-box"}
	_, err := fetchSubscription(context.Background(), sub, nil)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks the subscription URL: %v", err)
	}
}

func TestSubscriptionFallsBackToDirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(fscarmenStyleSubscription))
	}))
	defer server.Close()
	dir := t.TempDir()
	store, _ := OpenStore(filepath.Join(dir, "state.json"))
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: filepath.Join(dir, "rules"), Temp: dir})
	id, err := app.AddSubscription(context.Background(), SubscriptionInput{URL: server.URL + "/x/sing-box"})
	if err != nil {
		t.Fatal(err)
	}
	sub := app.store.Snapshot().findSubscription(id)
	if sub.UpdatedVia != routeNameDirect || sub.IntervalHours != 0 || sub.UpdateVia != updateViaAuto || len(sub.Nodes) == 0 {
		t.Fatalf("sub = via %q interval %d mode %q nodes %d", sub.UpdatedVia, sub.IntervalHours, sub.UpdateVia, len(sub.Nodes))
	}
}

func makeTarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	buffer := &bytes.Buffer{}
	gzipWriter := gzip.NewWriter(buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, content := range files {
		tarWriter.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg})
		tarWriter.Write([]byte(content))
	}
	tarWriter.Close()
	gzipWriter.Close()
	return buffer.Bytes()
}

func TestDownloadVerifiedAndExtract(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarball(t, map[string]string{
		"sing-box-1.0.0-linux-amd64-musl/LICENSE":  "x",
		"sing-box-1.0.0-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.0.0'\n",
	})
	sum := sha256.Sum256(archive)
	path := filepath.Join(dir, "a.tar.gz")
	if err := downloadVerified(bytes.NewReader(archive), path, hex.EncodeToString(sum[:]), func(int64) {}); err != nil {
		t.Fatal(err)
	}
	if err := downloadVerified(bytes.NewReader(archive), path, strings.Repeat("0", 64), func(int64) {}); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	binary := filepath.Join(dir, "sing-box")
	if err := extractSingBox(path, binary); err != nil {
		t.Fatal(err)
	}
	version, err := binaryVersion(context.Background(), binary)
	if err != nil || version != "1.0.0" {
		t.Fatalf("version = %q, %v", version, err)
	}
	notSingBox := filepath.Join(dir, "other")
	os.WriteFile(notSingBox, []byte("#!/bin/sh\necho hello\n"), 0o700)
	if _, err := binaryVersion(context.Background(), notSingBox); err == nil {
		t.Fatal("non sing-box binary accepted")
	}
}

func TestReleaseAssetName(t *testing.T) {
	name, err := releaseAssetName("v1.14.4")
	if err != nil {
		t.Skip(err)
	}
	if !strings.HasPrefix(name, "sing-box-1.14.4-linux-") || !strings.HasSuffix(name, "-musl.tar.gz") {
		t.Fatalf("asset = %s", name)
	}
	for _, tag := range []string{"v1.14.4", "v1.15.0-alpha.13"} {
		if !releaseTagPattern.MatchString(tag) {
			t.Errorf("%s rejected", tag)
		}
	}
	for _, tag := range []string{"1.14.4", "v1.14.4/../x", "latest"} {
		if releaseTagPattern.MatchString(tag) {
			t.Errorf("%s accepted", tag)
		}
	}
}

// rejectingChecker fails every check, like a kernel that cannot parse the config.
type rejectingChecker struct{}

func (rejectingChecker) Check(context.Context, []byte) error {
	return errors.New("FATAL unknown field")
}

func TestSwitchKernelRestoresFilesWhenStartFails(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenStore(filepath.Join(dir, "state.json"))
	kernel := NewKernel("", filepath.Join(dir, "kernel"))
	os.MkdirAll(kernel.dir, 0o700)
	os.WriteFile(kernel.managedPath(), []byte("old"), 0o700)
	os.WriteFile(kernel.previousPath(), []byte("older"), 0o700)
	core := NewCore(kernel.Active, filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, &fakeChecker{}, kernel, AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: dir, Temp: dir})
	// Give the app nodes and enable the core so that apply has to start sing-box.
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		state.CoreEnabled = true
		return nil
	})

	err := app.RollbackKernel(context.Background())
	if err == nil {
		t.Fatal("rollback to a fake binary should fail to start")
	}
	if !strings.Contains(err.Error(), "新内核") {
		// "check" runs first with the candidate; the fake binary cannot even run.
		t.Logf("error: %v", err)
	}
	managed, _ := os.ReadFile(kernel.managedPath())
	previous, _ := os.ReadFile(kernel.previousPath())
	if string(managed) != "old" || string(previous) != "older" {
		t.Fatalf("files not restored: managed=%q previous=%q", managed, previous)
	}
}

func TestFetchRetryRecoversFromDroppedConnections(t *testing.T) {
	defer func(saved func(int) time.Duration) { retryDelay = saved }(retryDelay)
	retryDelay = func(int) time.Duration { return time.Millisecond }
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			// Promise more bytes than we send, then hang up: the client sees unexpected EOF.
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("partial"))
			return
		}
		w.Write([]byte("complete"))
	}))
	defer server.Close()
	var body []byte
	err := fetchRetry(context.Background(), server.Client(), server.URL, nil, func(response *http.Response) error {
		data, err := readLimited(response.Body, 1<<10)
		body = data
		return err
	})
	if err != nil || string(body) != "complete" || calls != 3 {
		t.Fatalf("err=%v body=%q calls=%d", err, body, calls)
	}
}

func TestFetchRetryDoesNotRepeatClientErrors(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.NotFound(w, r)
	}))
	defer server.Close()
	err := fetchRetry(context.Background(), server.Client(), server.URL, nil, func(*http.Response) error { return nil })
	if err == nil || calls != 1 {
		t.Fatalf("404 must fail at once: err=%v calls=%d", err, calls)
	}
}

type failOnReadReader struct{ readCalled bool }

func (r *failOnReadReader) Read([]byte) (int, error) {
	r.readCalled = true
	return 0, errors.New("reader should not be touched for invalid digest")
}

func TestDownloadVerifiedRejectsInvalidDigestsWithoutPanic(t *testing.T) {
	dir := t.TempDir()
	invalidDigests := []string{
		"",
		"abc",
		"0123456789ab",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("z", 64),
		" " + strings.Repeat("a", 63),
	}
	for _, digest := range invalidDigests {
		path := filepath.Join(dir, "unused.tar.gz")
		reader := &failOnReadReader{}
		err := downloadVerified(reader, path, digest, nil)
		if err == nil {
			t.Fatalf("downloadVerified(%q) accepted invalid digest", digest)
		}
		if reader.readCalled {
			t.Fatalf("downloadVerified(%q) read body despite invalid digest", digest)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("downloadVerified(%q) created destination file on invalid digest", digest)
		}
	}

	archive := makeTarball(t, map[string]string{
		"sing-box-1.0.0-linux-amd64-musl/sing-box": "payload",
	})
	sum := sha256.Sum256(archive)
	upperHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	path := filepath.Join(dir, "ok.tar.gz")
	if err := downloadVerified(bytes.NewReader(archive), path, upperHex, nil); err != nil {
		t.Fatalf("uppercase valid digest rejected: %v", err)
	}
	mismatchPath := filepath.Join(dir, "mismatch.tar.gz")
	err := downloadVerified(bytes.NewReader(archive), mismatchPath, strings.Repeat("F", 64), nil)
	if err == nil || !strings.Contains(err.Error(), "FFFFFFFFFFFF") {
		t.Fatalf("unexpected mismatch error: %v", err)
	}
	if got := shortDigest("abc"); got != "abc" {
		t.Fatalf("shortDigest(abc) = %q", got)
	}
	if got := shortDigest(""); got != "" {
		t.Fatalf("shortDigest(\"\") = %q", got)
	}
	if got := shortDigest("0123456789abcdef"); got != "0123456789ab" {
		t.Fatalf("shortDigest(16) = %q", got)
	}

	// Verify extractFromTarball handles valid archives, missing entries, and invalid gzip.
	extracted := filepath.Join(dir, "extracted")
	if err := extractFromTarball(path, "sing-box", extracted, 0o700); err != nil {
		t.Fatalf("extractFromTarball valid: %v", err)
	}
	content, err := os.ReadFile(extracted)
	if err != nil || string(content) != "payload" {
		t.Fatalf("extracted = %q, %v", content, err)
	}
	if err := extractFromTarball(path, "missing-file", extracted, 0o700); err == nil {
		t.Fatal("extractFromTarball accepted missing file")
	}
	badGzip := filepath.Join(dir, "bad.tar.gz")
	if err := os.WriteFile(badGzip, []byte("not-a-gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extractFromTarball(badGzip, "sing-box", extracted, 0o700); err == nil {
		t.Fatal("extractFromTarball accepted invalid gzip")
	}
}

func TestReleaseAssetNameCrossPlatform(t *testing.T) {
	savedOS, savedArch := kernelGOOS, kernelGOARCH
	defer func() { kernelGOOS, kernelGOARCH = savedOS, savedArch }()

	cases := []struct {
		goos, goarch string
		want         string
		wantErr      bool
	}{
		{"linux", "amd64", "sing-box-1.14.4-linux-amd64-musl.tar.gz", false},
		{"linux", "arm64", "sing-box-1.14.4-linux-arm64-musl.tar.gz", false},
		{"linux", "arm", "sing-box-1.14.4-linux-armv7-musl.tar.gz", false},
		{"linux", "386", "sing-box-1.14.4-linux-386-musl.tar.gz", false},
		{"darwin", "arm64", "", true},
		{"linux", "mips64", "", true},
	}
	for _, tc := range cases {
		kernelGOOS, kernelGOARCH = tc.goos, tc.goarch
		got, err := releaseAssetName("v1.14.4")
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s/%s: expected error, got %q", tc.goos, tc.goarch, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s/%s: got (%q, %v), want (%q, nil)", tc.goos, tc.goarch, got, err, tc.want)
		}
	}
}

func TestKernelGitHubHeaderTokens(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	if got := githubHeader().Get("Authorization"); got != "" {
		t.Fatalf("expected empty Authorization, got %q", got)
	}

	t.Setenv("GH_TOKEN", "gh-fallback-token")
	if got := githubHeader().Get("Authorization"); got != "Bearer gh-fallback-token" {
		t.Fatalf("GH_TOKEN Authorization = %q", got)
	}

	t.Setenv("GITHUB_TOKEN", "   ")
	if got := githubHeader().Get("Authorization"); got != "Bearer gh-fallback-token" {
		t.Fatalf("blank GITHUB_TOKEN should fall back to GH_TOKEN, got %q", got)
	}

	t.Setenv("GITHUB_TOKEN", "github-primary-token")
	if got := githubHeader().Get("Authorization"); got != "Bearer github-primary-token" {
		t.Fatalf("GITHUB_TOKEN should override GH_TOKEN, got %q", got)
	}
}

func newTestKernelApp(t *testing.T) (*App, *Kernel) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	kernel := NewKernel("", filepath.Join(dir, "kernel"))
	core := NewCore(kernel.Active, filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", "x")
	app := NewApp(store, core, &fakeChecker{}, kernel, AppPaths{
		Config:  filepath.Join(dir, "config.json"),
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})
	return app, kernel
}

func TestKernelReleaseCacheETagAndSkipTagLookup(t *testing.T) {
	savedAPI, savedOS, savedArch := singBoxReleasesAPI, kernelGOOS, kernelGOARCH
	defer func() {
		singBoxReleasesAPI = savedAPI
		kernelGOOS = savedOS
		kernelGOARCH = savedArch
	}()
	kernelGOOS, kernelGOARCH = "linux", "amd64"
	t.Setenv("GITHUB_TOKEN", "secret-gh-token")
	t.Setenv("GH_TOKEN", "")

	archiveV1 := makeTarball(t, map[string]string{
		"sing-box-1.14.4-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.14.4'\n",
	})
	sumV1 := sha256.Sum256(archiveV1)
	archiveV2 := makeTarball(t, map[string]string{
		"sing-box-1.13.0-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.13.0'\n",
	})
	sumV2 := sha256.Sum256(archiveV2)

	const etag = `"releases-etag-v1"`
	var listCalls, notModifiedCalls, tagV1Calls, tagV2Calls atomic.Int32
	var seenAuth, seenIfNoneMatch atomic.Value

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			seenAuth.Store(r.Header.Get("Authorization"))
			if inm := r.Header.Get("If-None-Match"); inm != "" {
				seenIfNoneMatch.Store(inm)
				if inm == etag {
					notModifiedCalls.Add(1)
					w.Header().Set("ETag", etag)
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
			listCalls.Add(1)
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode([]githubRelease{
				{
					TagName:     "v1.14.4",
					PublishedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
					Assets: []githubAsset{
						{
							Name:               "sing-box-1.14.4-linux-amd64-musl.tar.gz",
							Size:               int64(len(archiveV1)),
							BrowserDownloadURL: server.URL + "/download/v1.14.4.tar.gz",
							Digest:             "sha256:" + hex.EncodeToString(sumV1[:]),
						},
					},
				},
			})
		case "/releases/tags/v1.14.4":
			tagV1Calls.Add(1)
			http.Error(w, "should have used cached asset", http.StatusInternalServerError)
		case "/releases/tags/v1.13.0":
			tagV2Calls.Add(1)
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName:     "v1.13.0",
				PublishedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
				Assets: []githubAsset{
					{
						Name:               "sing-box-1.13.0-linux-amd64-musl.tar.gz",
						Size:               int64(len(archiveV2)),
						BrowserDownloadURL: server.URL + "/download/v1.13.0.tar.gz",
						Digest:             "sha256:" + hex.EncodeToString(sumV2[:]),
					},
				},
			})
		case "/download/v1.14.4.tar.gz":
			_, _ = w.Write(archiveV1)
		case "/download/v1.13.0.tar.gz":
			_, _ = w.Write(archiveV2)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	singBoxReleasesAPI = server.URL + "/releases"

	app, kernel := newTestKernelApp(t)
	if err := app.CheckKernelReleases(context.Background()); err != nil {
		t.Fatalf("first CheckKernelReleases: %v", err)
	}
	if auth, _ := seenAuth.Load().(string); auth != "Bearer secret-gh-token" {
		t.Fatalf("Authorization header = %q, want Bearer secret-gh-token", auth)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("listCalls = %d, want 1", listCalls.Load())
	}

	// Wind CheckedAt back so the 304 hit's timestamp update is unambiguous.
	past := time.Now().Add(-time.Minute)
	kernel.mu.Lock()
	kernel.releases.CheckedAt = past
	kernel.mu.Unlock()

	if err := app.CheckKernelReleases(context.Background()); err != nil {
		t.Fatalf("second CheckKernelReleases (304): %v", err)
	}
	if notModifiedCalls.Load() != 1 {
		t.Fatalf("notModifiedCalls = %d, want 1", notModifiedCalls.Load())
	}
	if inm, _ := seenIfNoneMatch.Load().(string); inm != etag {
		t.Fatalf("If-None-Match = %q, want %q", inm, etag)
	}
	view := kernel.View()
	if view.Releases == nil || view.Releases.Stable == nil || view.Releases.Stable.Tag != "v1.14.4" {
		t.Fatalf("unexpected cached releases after 304: %+v", view.Releases)
	}
	if !view.Releases.CheckedAt.After(past) {
		t.Fatalf("CheckedAt not updated on 304: %v <= %v", view.Releases.CheckedAt, past)
	}

	// Installing a cached tag must skip GET /releases/tags/<tag>.
	msg, err := app.installKernel(context.Background(), "v1.14.4")
	if err != nil {
		t.Fatalf("installKernel cached tag: %v", err)
	}
	if !strings.Contains(msg, "1.14.4") {
		t.Fatalf("install message = %q", msg)
	}
	if tagV1Calls.Load() != 0 {
		t.Fatalf("cached tag triggered %d secondary /releases/tags calls, want 0", tagV1Calls.Load())
	}
	if got := kernel.Version(kernel.managedPath()); got != "1.14.4" {
		t.Fatalf("installed version = %q, want 1.14.4", got)
	}

	// Installing an uncached tag must fall back to GET /releases/tags/<tag>.
	msg, err = app.installKernel(context.Background(), "v1.13.0")
	if err != nil {
		t.Fatalf("installKernel uncached tag: %v", err)
	}
	if !strings.Contains(msg, "1.13.0") {
		t.Fatalf("install message = %q", msg)
	}
	if tagV2Calls.Load() != 1 {
		t.Fatalf("uncached tag triggered %d /releases/tags calls, want 1", tagV2Calls.Load())
	}
	if got := kernel.Version(kernel.managedPath()); got != "1.13.0" {
		t.Fatalf("installed version = %q, want 1.13.0", got)
	}
}

func TestKernelGitHubRateLimit403FailsImmediately(t *testing.T) {
	savedAPI, savedOS, savedArch := singBoxReleasesAPI, kernelGOOS, kernelGOARCH
	defer func() {
		singBoxReleasesAPI = savedAPI
		kernelGOOS = savedOS
		kernelGOARCH = savedArch
	}()
	kernelGOOS, kernelGOARCH = "linux", "amd64"

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	singBoxReleasesAPI = server.URL + "/releases"

	app, _ := newTestKernelApp(t)
	err := app.CheckKernelReleases(context.Background())
	if err == nil {
		t.Fatal("expected HTTP 403 error")
	}
	if calls.Load() != 1 {
		t.Fatalf("HTTP 403 must not retry: calls = %d, want 1", calls.Load())
	}
	if !strings.Contains(err.Error(), "速率限制") || !strings.Contains(err.Error(), "GITHUB_TOKEN") || !strings.Contains(err.Error(), "GH_TOKEN") {
		t.Fatalf("unexpected 403 error message: %v", err)
	}

	calls.Store(0)
	_, err = app.installKernel(context.Background(), "v1.14.4")
	if err == nil {
		t.Fatal("expected HTTP 403 error on uncached tag lookup")
	}
	if calls.Load() != 1 {
		t.Fatalf("HTTP 403 on tag lookup must not retry: calls = %d, want 1", calls.Load())
	}
	if !strings.Contains(err.Error(), "速率限制") || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("unexpected 403 tag error message: %v", err)
	}
}

func TestKernelLifecycleContextCancelAndShutdown(t *testing.T) {
	savedAPI, savedOS, savedArch := singBoxReleasesAPI, kernelGOOS, kernelGOARCH
	defer func() {
		singBoxReleasesAPI = savedAPI
		kernelGOOS = savedOS
		kernelGOARCH = savedArch
	}()
	kernelGOOS, kernelGOARCH = "linux", "amd64"

	// 1. Pre-cancelled lifecycle context must reject StartKernelInstall immediately.
	appCanceled, kernelCanceled := newTestKernelApp(t)
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	kernelCanceled.SetContext(canceledCtx)
	if err := appCanceled.StartKernelInstall("v1.14.4"); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartKernelInstall on cancelled context = %v, want context.Canceled", err)
	}
	if kernelCanceled.View().Job.Running {
		t.Fatal("job should not be running after rejected start")
	}

	// 2. Cancelling the lifecycle context aborts an in-flight download promptly.
	started := make(chan struct{}, 1)
	releaseDownload := make(chan struct{})
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download/v1.14.4.tar.gz":
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-releaseDownload:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer func() {
		close(releaseDownload)
		server.Close()
	}()
	singBoxReleasesAPI = server.URL + "/releases"

	app, kernel := newTestKernelApp(t)
	kernel.mu.Lock()
	kernel.cachedAssets["v1.14.4"] = githubAsset{
		Name:               "sing-box-1.14.4-linux-amd64-musl.tar.gz",
		Size:               1024,
		BrowserDownloadURL: server.URL + "/download/v1.14.4.tar.gz",
		Digest:             "sha256:" + strings.Repeat("a", 64),
	}
	kernel.mu.Unlock()

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	defer lifeCancel()
	kernel.SetContext(lifeCtx)

	if err := app.StartKernelInstall("v1.14.4"); err != nil {
		t.Fatalf("StartKernelInstall: %v", err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("background kernel install did not start download in time")
	}

	lifeCancel()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer drainCancel()
	if err := kernel.Shutdown(drainCtx); err != nil {
		t.Fatalf("kernel.Shutdown did not drain promptly: %v", err)
	}
	job := kernel.View().Job
	if job.Running || job.Error == "" {
		t.Fatalf("expected stopped failed job after cancel, got %+v", job)
	}
	if fileExists(kernel.managedPath()) {
		t.Fatal("cancelled install must not leave a managed binary")
	}
	if app.core.Running() {
		t.Fatal("cancelled install must not start an orphan sing-box")
	}
	if err := app.StartKernelInstall("v1.14.4"); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartKernelInstall after Shutdown = %v, want context.Canceled", err)
	}
}

func TestSwitchKernelAbortsWhenContextCanceled(t *testing.T) {
	app, kernel := newTestKernelApp(t)
	if err := os.MkdirAll(kernel.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kernel.managedPath(), []byte("old-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	nextBin := filepath.Join(kernel.dir, "next-bin")
	if err := os.WriteFile(nextBin, []byte("#!/bin/sh\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		state.CoreEnabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Pre-cancelled context must abort before swap or starting sing-box.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	swapCalled := false
	err := app.switchKernel(canceledCtx, nextBin, func() (func() error, error) {
		swapCalled = true
		return func() error { return nil }, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("switchKernel with cancelled ctx = %v, want context.Canceled", err)
	}
	if swapCalled {
		t.Fatal("swap must not run when context is already cancelled")
	}
	if app.core.Running() {
		t.Fatal("sing-box must not be started when context is cancelled")
	}

	// Context cancelled during swap must undo swap and skip starting sing-box.
	// Clear subscriptions so buildChecked is skipped and execution reaches swap.
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	midCtx, midCancel := context.WithCancel(context.Background())
	undoCalled := false
	err = app.switchKernel(midCtx, nextBin, func() (func() error, error) {
		midCancel()
		return func() error {
			undoCalled = true
			return nil
		}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("switchKernel cancelled during swap = %v, want context.Canceled", err)
	}
	if !undoCalled {
		t.Fatal("undo must run when context cancels during swap")
	}
	if app.core.Running() {
		t.Fatal("sing-box must not be started after cancel during swap")
	}
}

func TestKernelServeAllowedCIDRsPassThrough(t *testing.T) {
	t.Run("default empty allows all", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "")
		opts, err := parseServeOptions(nil, flag.ContinueOnError)
		if err != nil {
			t.Fatalf("parseServeOptions: %v", err)
		}
		if opts.allowedCIDRs == nil || len(opts.allowedCIDRs) != 0 {
			t.Fatalf("allowedCIDRs = %#v, want non-nil empty slice", opts.allowedCIDRs)
		}
		handler := (&Server{allowedCIDRs: opts.allowedCIDRs}).Handler()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		req.RemoteAddr = "203.0.113.9:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("env default enforced", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "10.0.0.0/8")
		opts, err := parseServeOptions(nil, flag.ContinueOnError)
		if err != nil {
			t.Fatalf("parseServeOptions: %v", err)
		}
		handler := (&Server{allowedCIDRs: opts.allowedCIDRs}).Handler()

		allowed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		allowed.RemoteAddr = "10.1.2.3:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, allowed)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowed IP status = %d, want 200", rec.Code)
		}

		denied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		denied.RemoteAddr = "192.168.1.5:12345"
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, denied)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied IP status = %d, want 403", rec.Code)
		}
	})

	t.Run("explicit empty flag overrides env", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "10.0.0.0/8")
		opts, err := parseServeOptions([]string{"--allowed-cidrs", ""}, flag.ContinueOnError)
		if err != nil {
			t.Fatalf("parseServeOptions: %v", err)
		}
		if opts.allowedCIDRs == nil || len(opts.allowedCIDRs) != 0 {
			t.Fatalf("allowedCIDRs = %#v, want non-nil empty slice", opts.allowedCIDRs)
		}
		handler := (&Server{allowedCIDRs: opts.allowedCIDRs}).Handler()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		req.RemoteAddr = "203.0.113.9:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("explicit empty flag should allow all IPs, got status %d", rec.Code)
		}
	})

	t.Run("flag overrides env with new prefix", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "10.0.0.0/8")
		opts, err := parseServeOptions([]string{"--allowed-cidrs", "192.168.50.0/24"}, flag.ContinueOnError)
		if err != nil {
			t.Fatalf("parseServeOptions: %v", err)
		}
		handler := (&Server{allowedCIDRs: opts.allowedCIDRs}).Handler()

		allowed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		allowed.RemoteAddr = "192.168.50.10:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, allowed)
		if rec.Code != http.StatusOK {
			t.Fatalf("flag-allowed IP status = %d, want 200", rec.Code)
		}

		denied := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
		denied.RemoteAddr = "10.1.2.3:12345"
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, denied)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("env IP should be denied when overridden by flag, got %d", rec.Code)
		}
	})

	t.Run("invalid flag or env fails closed", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "")
		if _, err := parseServeOptions([]string{"--allowed-cidrs", "not-a-cidr"}, flag.ContinueOnError); err == nil {
			t.Fatal("expected error for invalid --allowed-cidrs flag")
		}
		t.Setenv(allowedCIDRsEnv, "not-a-cidr")
		if _, err := parseServeOptions(nil, flag.ContinueOnError); err == nil {
			t.Fatal("expected error for invalid SBPANEL_ALLOWED_CIDRS env")
		}
	})
}
