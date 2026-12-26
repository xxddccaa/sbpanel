package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestCompareSemverPrerelease(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// Numeric prerelease segments must compare by integer value, not lexicographically.
		{"v1.0.0-alpha.10", "v1.0.0-alpha.2", 1},
		{"v1.0.0-rc.10", "v1.0.0-rc.2", 1},
		{"v1.0.0-beta.11", "v1.0.0-beta.2", 1},
		{"v1.0.0-0", "v1.0.0-0", 0},
		{"v1.0.0-02", "v1.0.0-2", 0},
		{"v1.0.0-alpha.02.1", "v1.0.0-alpha.2.2", -1},
		{"v1.0.0-9999999999999999999999", "v1.0.0-10000000000000000000000", -1},

		// Numeric identifiers always sort before non-numeric identifiers (SemVer 2.0.0 §11.4.3).
		{"v1.0.0-1", "v1.0.0-alpha", -1},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1},
		{"v1.0.0-1", "v1.0.0--1", -1},
		{"v1.0.0-999", "v1.0.0-0a", -1},

		// Non-numeric identifiers compare in ASCII lexicographical order.
		{"v1.0.0-alpha", "v1.0.0-beta", -1},
		{"v1.0.0-beta.11", "v1.0.0-rc.1", -1},
		{"v1.0.0-Alpha", "v1.0.0-alpha", -1},

		// More prerelease fields sort higher when the shared prefix is equal.
		{"v1.0.0-alpha", "v1.0.0-alpha.1", -1},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.1.0", -1},

		// Stable release sorts higher than any prerelease of the same version.
		{"v1.0.0", "v1.0.0-rc.10", 1},
		{"v1.0.0", "v1.0.0-zzz", 1},
		{"v1.0.0-alpha.1", "v1.0.0", -1},

		// Build metadata is ignored and optional "v" prefix does not affect ordering.
		{"v1.0.0+build.1", "v1.0.0+build.2", 0},
		{"v1.0.0-alpha.2+build.99", "v1.0.0-alpha.10+build.1", -1},
		{"1.0.0-alpha.10", "v1.0.0-alpha.2", 1},

		// Unparseable versions sort lowest.
		{"dev", "", 0},
		{"dev", "v0.0.1-alpha.1", -1},
		{"v0.0.1-alpha.1", "dev", 1},
	}
	for _, c := range cases {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if rev := compareSemver(c.b, c.a); rev != -c.want {
			t.Errorf("compareSemver(%q, %q) = %d, want %d (symmetry)", c.b, c.a, rev, -c.want)
		}
	}

	// SemVer 2.0.0 specification ordering chain.
	chain := []string{
		"dev",
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.2",
		"v1.0.0-alpha.10",
		"v1.0.0-alpha.beta",
		"v1.0.0-beta",
		"v1.0.0-beta.2",
		"v1.0.0-beta.11",
		"v1.0.0-rc.1",
		"v1.0.0-rc.2",
		"v1.0.0-rc.10",
		"v1.0.0",
		"v1.0.1-alpha.1",
		"v1.0.1",
	}
	for i := 0; i < len(chain); i++ {
		for j := i + 1; j < len(chain); j++ {
			if got := compareSemver(chain[i], chain[j]); got != -1 {
				t.Errorf("chain: compareSemver(%q, %q) = %d, want -1", chain[i], chain[j], got)
			}
			if got := compareSemver(chain[j], chain[i]); got != 1 {
				t.Errorf("chain: compareSemver(%q, %q) = %d, want 1", chain[j], chain[i], got)
			}
		}
	}
}

func TestExecTempDirPrefersInstallDir(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	l := layout{
		Binary:  filepath.Join(binDir, "sbpanel"),
		DataDir: filepath.Join(root, "data"),
	}
	dir, err := execTempDir(l)
	if err != nil {
		t.Fatalf("execTempDir failed: %v", err)
	}
	defer os.RemoveAll(dir)

	wantParent, err := filepath.Abs(binDir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(dir) != wantParent {
		t.Fatalf("execTempDir chose %q, want child of %q", dir, wantParent)
	}
	if fileExists(filepath.Join(dir, "probe")) {
		t.Fatal("probe script must be removed after exec check")
	}
}

func TestExecTempDirFallbackOrder(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	tmpDir := filepath.Join(root, "tmpdir")
	homeDir := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "data")
	t.Setenv("TMPDIR", tmpDir)
	t.Setenv("HOME", homeDir)

	l := layout{
		Binary:  filepath.Join(binDir, "sbpanel"),
		DataDir: dataDir,
	}
	candidates := execTempCandidates(l)
	var dirs []string
	for _, c := range candidates {
		dirs = append(dirs, c.dir)
	}
	indexOf := func(target string) int {
		clean := filepath.Clean(target)
		for i, d := range dirs {
			if d == clean {
				return i
			}
		}
		return -1
	}
	binIdx := indexOf(binDir)
	tmpIdx := indexOf(tmpDir)
	varTmpIdx := indexOf("/var/tmp")
	cacheIdx := indexOf(filepath.Join(homeDir, ".cache"))
	if binIdx != 0 {
		t.Fatalf("install dir should be first candidate, got %v", dirs)
	}
	if !(binIdx < tmpIdx && tmpIdx < varTmpIdx && varTmpIdx < cacheIdx) {
		t.Fatalf("unexpected candidate order: %v", dirs)
	}

	// Simulate noexec on binDir and tmpDir, plus an unwritable path (a regular file),
	// verifying fallback succeeds on cacheDir and cleans up failed temp dirs.
	blockedFile := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(blockedFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(homeDir, ".cache")
	testCandidates := []tempCandidate{
		{dir: blockedFile, create: true},
		{dir: binDir, create: true},
		{dir: tmpDir, create: true},
		{dir: cacheDir, create: true},
	}
	var probed []string
	dir, err := execTempDirIn(testCandidates, func(d string) error {
		parent := filepath.Dir(d)
		probed = append(probed, parent)
		if parent != cacheDir {
			return syscall.EACCES
		}
		return probeExecDir(d)
	})
	if err != nil {
		t.Fatalf("execTempDirIn fallback failed: %v", err)
	}
	defer os.RemoveAll(dir)

	if filepath.Dir(dir) != cacheDir {
		t.Fatalf("chosen dir = %q, want child of %q", dir, cacheDir)
	}
	if len(probed) != 3 || probed[0] != binDir || probed[1] != tmpDir || probed[2] != cacheDir {
		t.Fatalf("probed order = %v, want [%s %s %s]", probed, binDir, tmpDir, cacheDir)
	}
	for _, failedBase := range []string{binDir, tmpDir} {
		entries, err := os.ReadDir(failedBase)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("failed candidate %s left temporary entries behind: %v", failedBase, entries)
		}
	}

	// When every candidate fails the exec probe, return an error and leave no dirs behind.
	allFailDir := filepath.Join(root, "all-fail")
	_, err = execTempDirIn([]tempCandidate{{dir: allFailDir, create: true}}, func(string) error {
		return syscall.EACCES
	})
	if err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Fatalf("all-fail err = %v, want message mentioning TMPDIR", err)
	}
	if entries, err := os.ReadDir(allFailDir); err != nil || len(entries) != 0 {
		t.Fatalf("all-fail left entries behind: %v (err=%v)", entries, err)
	}
}

func TestParseSHA256SumsEdgeCases(t *testing.T) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("b", 64)
	input := strings.Join([]string{
		"",
		"# comment line",
		sumA + "  sbpanel-linux-amd64.tar.gz\r",
		sumB + "\t*sbpanel-linux-arm64.tar.gz",
		strings.Repeat("c", 63) + "  too-short.tar.gz",
		strings.Repeat("d", 65) + "  too-long.tar.gz",
		sumA + "  extra field here",
		sumA,
	}, "\n")
	sums := parseSHA256Sums(input)
	if len(sums) != 2 {
		t.Fatalf("len(sums) = %d, want 2 (%v)", len(sums), sums)
	}
	if sums["sbpanel-linux-amd64.tar.gz"] != sumA {
		t.Fatalf("amd64 sum = %q", sums["sbpanel-linux-amd64.tar.gz"])
	}
	if sums["sbpanel-linux-arm64.tar.gz"] != sumB {
		t.Fatalf("arm64 sum = %q", sums["sbpanel-linux-arm64.tar.gz"])
	}
	if empty := parseSHA256Sums(""); len(empty) != 0 {
		t.Fatalf("empty input returned %v", empty)
	}
}

func TestMirrorURLsFallback(t *testing.T) {
	t.Setenv("GH_PROXY", "  https://mirror.example///  ")
	urls := mirrorURLs("https://github.com/xxddccaa/sbpanel/releases/latest")
	if len(urls) != 2 || urls[0] != "https://mirror.example/https://github.com/xxddccaa/sbpanel/releases/latest" || urls[1] != "https://github.com/xxddccaa/sbpanel/releases/latest" {
		t.Fatalf("mirrorURLs = %v", urls)
	}

	t.Setenv("GH_PROXY", "   ")
	if urls := mirrorURLs("https://github.com/x"); len(urls) != 1 || urls[0] != "https://github.com/x" {
		t.Fatalf("blank GH_PROXY urls = %v", urls)
	}

	// Verify cliGet tries GH_PROXY first and falls back to the direct URL on failure.
	var mirrorHits, directHits atomic.Int32
	var mirrorFail atomic.Bool
	mirrorFail.Store(true)

	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.Write([]byte("direct-ok"))
	}))
	defer direct.Close()

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/"+direct.URL) {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
			return
		}
		if mirrorFail.Load() {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("mirror-ok"))
	}))
	defer mirror.Close()

	t.Setenv("GH_PROXY", mirror.URL+"/")
	var body string
	err := cliGet(context.Background(), direct.URL+"/asset.tar.gz", plainHeader(), 5*time.Second, func(resp *http.Response) error {
		data, err := io.ReadAll(resp.Body)
		body = string(data)
		return err
	})
	if err != nil {
		t.Fatalf("cliGet fallback failed: %v", err)
	}
	if body != "direct-ok" || mirrorHits.Load() != 1 || directHits.Load() != 1 {
		t.Fatalf("body=%q mirrorHits=%d directHits=%d", body, mirrorHits.Load(), directHits.Load())
	}

	// When the mirror succeeds, direct must not be contacted.
	mirrorFail.Store(false)
	err = cliGet(context.Background(), direct.URL+"/asset.tar.gz", plainHeader(), 5*time.Second, func(resp *http.Response) error {
		data, err := io.ReadAll(resp.Body)
		body = string(data)
		return err
	})
	if err != nil {
		t.Fatalf("cliGet via mirror failed: %v", err)
	}
	if body != "mirror-ok" || mirrorHits.Load() != 2 || directHits.Load() != 1 {
		t.Fatalf("body=%q mirrorHits=%d directHits=%d", body, mirrorHits.Load(), directHits.Load())
	}
}

func TestUpdateFlowUsesExecTempDir(t *testing.T) {
	t.Setenv("GH_PROXY", "")
	origVersion := version
	version = "v1.0.0-alpha.2"
	t.Cleanup(func() { version = origVersion })

	root := t.TempDir()
	installDir := filepath.Join(root, "bin")
	marker := filepath.Join(root, "installed-from.txt")
	t.Setenv("TEST_UPDATE_MARKER", marker)

	script := "#!/bin/sh\n" +
		"if [ \"$1\" = version ]; then echo 'sbpanel v1.0.0-alpha.10'; exit 0; fi\n" +
		"if [ \"$1\" = install ]; then printf '%s' \"$0\" > \"$TEST_UPDATE_MARKER\"; exit 0; fi\n" +
		"exit 1\n"
	archive := tarGz(t, "sbpanel", script)
	assetName := "sbpanel-linux-amd64.tar.gz"
	fakeGitHub(t, "v1.0.0-alpha.10", map[string][]byte{
		assetName:        archive,
		"sha256sums.txt": []byte(sha256Hex(archive) + "  " + assetName + "\n"),
	})

	fetch := func(ctx context.Context, rawURL string, header http.Header, timeout time.Duration, consume func(*http.Response) error) (string, error) {
		return "", cliGet(ctx, rawURL, header, timeout, consume)
	}
	getAsset := func(ctx context.Context, fetch fetchFunc, tag string) (*githubAsset, error) {
		return &githubAsset{
			Name:               assetName,
			BrowserDownloadURL: sbpanelDownloadURL(tag, assetName),
			Digest:             "sha256:" + sha256Hex(archive),
		}, nil
	}

	l := layout{Binary: filepath.Join(installDir, "sbpanel"), DataDir: filepath.Join(root, "data")}
	if err := executeUpdate(context.Background(), l, "", false, fetch, getAsset, execTempDir); err != nil {
		t.Fatalf("executeUpdate failed: %v", err)
	}

	recorded, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("install step did not run: %v", err)
	}
	ranBinary := string(recorded)
	execDir := filepath.Dir(ranBinary)
	if filepath.Dir(execDir) != installDir {
		t.Fatalf("binary ran from %q, want inside %q", ranBinary, installDir)
	}
	if fileExists(execDir) {
		t.Fatalf("temporary update directory %q was not cleaned up", execDir)
	}
}

func TestUpdateSkipsWhenUpToDateAndHonorsForce(t *testing.T) {
	t.Setenv("GH_PROXY", "")
	origVersion := version
	version = "v1.0.0-alpha.10"
	t.Cleanup(func() { version = origVersion })

	fakeGitHub(t, "v1.0.0-alpha.2", nil)
	fetch := func(ctx context.Context, rawURL string, header http.Header, timeout time.Duration, consume func(*http.Response) error) (string, error) {
		return "", cliGet(ctx, rawURL, header, timeout, consume)
	}

	var assetCalled bool
	getAsset := func(ctx context.Context, fetch fetchFunc, tag string) (*githubAsset, error) {
		assetCalled = true
		return nil, errors.New("stop-after-check")
	}

	// v1.0.0-alpha.2 < v1.0.0-alpha.10, so update without --force must be a no-op.
	if err := executeUpdate(context.Background(), layout{}, "", false, fetch, getAsset, execTempDir); err != nil {
		t.Fatalf("up-to-date update returned error: %v", err)
	}
	if assetCalled {
		t.Fatal("up-to-date check must not fetch release asset")
	}

	// --force proceeds even when latest <= current version.
	if err := executeUpdate(context.Background(), layout{}, "", true, fetch, getAsset, execTempDir); err == nil || !strings.Contains(err.Error(), "stop-after-check") {
		t.Fatalf("forced update err = %v", err)
	}
	if !assetCalled {
		t.Fatal("forced update must fetch release asset")
	}

	// Invalid explicit --version is rejected before hitting the network.
	if err := executeUpdate(context.Background(), layout{}, "../../evil", false, fetch, getAsset, execTempDir); err == nil || !strings.Contains(err.Error(), "版本号格式不对") {
		t.Fatalf("bad version err = %v", err)
	}
}

func TestUpdateRejectsInvalidArchiveAndCleansTempDir(t *testing.T) {
	t.Setenv("GH_PROXY", "")
	root := t.TempDir()
	installDir := filepath.Join(root, "bin")
	l := layout{Binary: filepath.Join(installDir, "sbpanel")}

	badBinaryArchive := tarGz(t, "sbpanel", "#!/bin/sh\necho 'not-sbpanel'\n")
	assetName := "sbpanel-linux-amd64.tar.gz"
	fakeGitHub(t, "v9.9.9", map[string][]byte{
		assetName: badBinaryArchive,
	})
	fetch := func(ctx context.Context, rawURL string, header http.Header, timeout time.Duration, consume func(*http.Response) error) (string, error) {
		return "", cliGet(ctx, rawURL, header, timeout, consume)
	}

	// 1. Bad SHA-256 checksum fails and cleans up temp dir.
	var createdDir string
	trackExecDir := func(l layout) (string, error) {
		d, err := execTempDir(l)
		createdDir = d
		return d, err
	}
	badChecksumAsset := func(ctx context.Context, fetch fetchFunc, tag string) (*githubAsset, error) {
		return &githubAsset{
			Name:               assetName,
			BrowserDownloadURL: sbpanelDownloadURL(tag, assetName),
			Digest:             "sha256:" + strings.Repeat("0", 64),
		}, nil
	}
	err := executeUpdate(context.Background(), l, "v9.9.9", false, fetch, badChecksumAsset, trackExecDir)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("bad checksum err = %v", err)
	}
	if createdDir == "" || fileExists(createdDir) {
		t.Fatalf("temp dir %q was not cleaned up after checksum error", createdDir)
	}

	// 2. Binary whose `version` output does not start with "sbpanel " is rejected and cleaned up.
	createdDir = ""
	goodChecksumAsset := func(ctx context.Context, fetch fetchFunc, tag string) (*githubAsset, error) {
		return &githubAsset{
			Name:               assetName,
			BrowserDownloadURL: sbpanelDownloadURL(tag, assetName),
			Digest:             "sha256:" + sha256Hex(badBinaryArchive),
		}, nil
	}
	err = executeUpdate(context.Background(), l, "v9.9.9", false, fetch, goodChecksumAsset, trackExecDir)
	if err == nil || !strings.Contains(err.Error(), "不是 sbpanel") {
		t.Fatalf("non-sbpanel err = %v", err)
	}
	if createdDir == "" || fileExists(createdDir) {
		t.Fatalf("temp dir %q was not cleaned up after version check failure", createdDir)
	}

	// 3. Failure to find an executable temp dir propagates cleanly.
	err = executeUpdate(context.Background(), l, "v9.9.9", false, fetch, goodChecksumAsset, func(layout) (string, error) {
		return "", errors.New("noexec")
	})
	if err == nil || !strings.Contains(err.Error(), "noexec") {
		t.Fatalf("execTempDir failure err = %v", err)
	}
}

func TestInstallUnitFilesAndUninstall(t *testing.T) {
	savedUnit, savedPriv, savedLog := unitPath, systemPrivateDataDir, systemLogDir
	t.Cleanup(func() {
		unitPath, systemPrivateDataDir, systemLogDir = savedUnit, savedPriv, savedLog
	})

	root := t.TempDir()
	unitPath = filepath.Join(root, "etc", "sbpanel.service")
	systemPrivateDataDir = filepath.Join(root, "private-data")
	systemLogDir = filepath.Join(root, "log")
	t.Setenv(serviceManagerEnv, managerDirect)

	l := layout{
		System:    true,
		Binary:    filepath.Join(root, "bin", "sbpanel"),
		ConfigDir: filepath.Join(root, "config"),
		EnvFile:   filepath.Join(root, "config", "sbpanel.env"),
		DataDir:   filepath.Join(root, "data"),
		LogFile:   filepath.Join(systemLogDir, "sbpanel.log"),
		PIDFile:   filepath.Join(root, "data", "sbpanel.pid"),
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if unitIsPlain() {
		t.Fatal("missing unit must not report plain")
	}
	if err := writeUnitVariant(l, true); err != nil {
		t.Fatalf("writeUnitVariant sandbox: %v", err)
	}
	if unitIsPlain() {
		t.Fatal("sandbox unit must not report plain")
	}
	if err := writeUnit(l); err != nil {
		t.Fatalf("writeUnit: %v", err)
	}
	if err := writeUnitVariant(l, false); err != nil {
		t.Fatalf("writeUnitVariant plain: %v", err)
	}
	if !unitIsPlain() {
		t.Fatal("plain unit must report plain")
	}

	// dataLocation prefers systemPrivateDataDir when state.json lives there.
	if got := dataLocation(l); got != l.DataDir {
		t.Fatalf("dataLocation default = %q, want %q", got, l.DataDir)
	}
	if err := os.MkdirAll(systemPrivateDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(systemPrivateDataDir, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := dataLocation(l); got != systemPrivateDataDir {
		t.Fatalf("dataLocation private = %q, want %q", got, systemPrivateDataDir)
	}

	// uninstall(purge=false) removes unit, binary, and sbpanel-installed sing-box while keeping data.
	for _, dir := range []string{filepath.Dir(l.Binary), l.ConfigDir, l.DataDir, systemLogDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{l.Binary, l.singBoxPath(), l.singBoxMarker(), l.LogFile, l.LogFile + ".1", l.PIDFile} {
		if err := os.WriteFile(f, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := uninstall(l, false); err != nil {
		t.Fatalf("uninstall keep data: %v", err)
	}
	if fileExists(unitPath) || fileExists(l.Binary) || fileExists(l.singBoxPath()) || fileExists(l.singBoxMarker()) || fileExists(l.PIDFile) {
		t.Fatal("uninstall did not remove expected files")
	}
	if !fileExists(l.LogFile) {
		t.Fatal("uninstall(purge=false) should leave logs/data untouched")
	}

	// uninstall(purge=true) also removes config, data (symlink case), private data, and logs.
	if err := os.RemoveAll(l.DataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(systemPrivateDataDir, l.DataDir); err != nil {
		t.Fatal(err)
	}
	if err := uninstall(l, true); err != nil {
		t.Fatalf("uninstall purge: %v", err)
	}
	for _, p := range []string{l.ConfigDir, l.DataDir, systemPrivateDataDir, systemLogDir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("purge did not remove %s (err=%v)", p, err)
		}
	}
	// Removing non-existent unit is a no-op.
	removeUnit()
}

func TestInstallSelfOnPathAndChooseListen(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if !onPath(binDir) {
		t.Fatalf("expected %s on PATH", binDir)
	}
	if onPath(filepath.Join(root, "not-on-path")) {
		t.Fatal("unexpected PATH match")
	}

	// systemSingBox finds sing-box next to sbpanel or on PATH.
	l := layout{
		Binary:    filepath.Join(binDir, "sbpanel"),
		ConfigDir: filepath.Join(root, "config"),
		EnvFile:   filepath.Join(root, "config", "sbpanel.env"),
		DataDir:   filepath.Join(root, "data"),
		LogFile:   filepath.Join(root, "data", "sbpanel.log"),
		PIDFile:   filepath.Join(root, "data", "sbpanel.pid"),
	}
	t.Setenv("PATH", filepath.Join(root, "empty-path"))
	if got := systemSingBox(l); got != "" {
		t.Fatalf("expected empty systemSingBox, got %q", got)
	}
	pathDir := filepath.Join(root, "path-bin")
	if err := os.MkdirAll(pathDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pathSB := filepath.Join(pathDir, "sing-box")
	if err := os.WriteFile(pathSB, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir)
	if got := systemSingBox(l); got != pathSB {
		t.Fatalf("systemSingBox PATH = %q, want %q", got, pathSB)
	}

	// installSelf copies current executable cleanly.
	if err := installSelf(l); err != nil {
		t.Fatalf("installSelf: %v", err)
	}
	if !fileExists(l.Binary) {
		t.Fatal("installSelf did not write target binary")
	}

	// otherPanelError covers both same-user and other-user formatting.
	msg := otherPanelError(l, runningPanel{PID: 77, DataDir: "", OtherUser: true}, "0.0.0.0:8091")
	if !strings.Contains(msg.Error(), "另一个用户") || !strings.Contains(msg.Error(), "它的默认目录") || !strings.Contains(msg.Error(), "77") {
		t.Fatalf("unexpected otherPanelError: %v", msg)
	}

	// chooseListen handles explicit listen, port override, invalid listen, and busy port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busyAddr := ln.Addr().String()
	_, busyPortStr, _ := net.SplitHostPort(busyAddr)
	ln.Close()

	got, err := chooseListen(l, busyAddr, 0)
	if err != nil || got != busyAddr {
		t.Fatalf("chooseListen free addr = (%q, %v), want %q", got, err, busyAddr)
	}
	var portNum int
	for _, ch := range busyPortStr {
		portNum = portNum*10 + int(ch-'0')
	}
	got, err = chooseListen(l, "", portNum)
	if err != nil || !strings.HasSuffix(got, ":"+busyPortStr) {
		t.Fatalf("chooseListen portFlag = (%q, %v)", got, err)
	}
	if _, err := chooseListen(l, "not-an-addr", 0); err == nil {
		t.Fatal("invalid listen accepted")
	}
	ln, err = net.Listen("tcp", busyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := chooseListen(l, busyAddr, 0); err == nil || !strings.Contains(err.Error(), "占用了") {
		t.Fatalf("busy port err = %v", err)
	}
}

func TestInstallGitHubReleaseAndSingBox(t *testing.T) {
	savedAPI := githubAPIBaseURL
	savedOS, savedArch := kernelGOOS, kernelGOARCH
	savedColor := useColor
	t.Cleanup(func() {
		githubAPIBaseURL = savedAPI
		kernelGOOS, kernelGOARCH = savedOS, savedArch
		useColor = savedColor
	})
	kernelGOOS, kernelGOARCH = "linux", "amd64"
	t.Setenv("GH_PROXY", "")

	archive := makeTarball(t, map[string]string{
		"sing-box-1.14.4-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.14.4'\n",
	})
	sum := sha256Hex(archive)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.14.4",
				Assets: []githubAsset{{
					Name:               "sing-box-1.14.4-linux-amd64-musl.tar.gz",
					Size:               int64(len(archive)),
					BrowserDownloadURL: srv.URL + "/download/sing-box.tar.gz",
					Digest:             "sha256:" + sum,
				}},
			})
		case "/repos/SagerNet/sing-box/releases/tags/v1.0.0":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v1.0.0"})
		case "/download/sing-box.tar.gz":
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	githubAPIBaseURL = srv.URL

	rel, err := cliGitHubRelease(context.Background(), "SagerNet/sing-box", "")
	if err != nil || rel.TagName != "v1.14.4" {
		t.Fatalf("cliGitHubRelease latest = (%+v, %v)", rel, err)
	}
	tagged, err := cliGitHubRelease(context.Background(), "SagerNet/sing-box", "v1.0.0")
	if err != nil || tagged.TagName != "v1.0.0" {
		t.Fatalf("cliGitHubRelease tag = (%+v, %v)", tagged, err)
	}
	if _, err := findAsset(rel, "sing-box-1.14.4-linux-amd64-musl.tar.gz"); err != nil {
		t.Fatalf("findAsset existing: %v", err)
	}
	if _, err := findAsset(rel, "missing.tar.gz"); err == nil {
		t.Fatal("findAsset accepted missing asset")
	}

	// cliDownloadAsset: missing digest, sums fallback, download error.
	dlDir := t.TempDir()
	noDigest := &githubAsset{Name: "a.tar.gz", BrowserDownloadURL: srv.URL + "/download/sing-box.tar.gz"}
	if _, err := cliDownloadAsset(context.Background(), noDigest, dlDir, nil); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("missing digest err = %v", err)
	}
	useColor = true
	gotPath, err := cliDownloadAsset(context.Background(), noDigest, dlDir, map[string]string{"a.tar.gz": sum})
	if err != nil || !fileExists(gotPath) {
		t.Fatalf("sums fallback download = (%q, %v)", gotPath, err)
	}
	badURL := &githubAsset{Name: "b.tar.gz", BrowserDownloadURL: srv.URL + "/missing", Digest: "sha256:" + sum}
	if _, err := cliDownloadAsset(context.Background(), badURL, dlDir, nil); err == nil || !strings.Contains(err.Error(), "下载") {
		t.Fatalf("404 download err = %v", err)
	}

	// Full installSingBox flow against local server.
	root := t.TempDir()
	l := layout{
		Binary:    filepath.Join(root, "bin", "sbpanel"),
		ConfigDir: filepath.Join(root, "config"),
		EnvFile:   filepath.Join(root, "config", "sbpanel.env"),
		DataDir:   filepath.Join(root, "data"),
		LogFile:   filepath.Join(root, "data", "sbpanel.log"),
		PIDFile:   filepath.Join(root, "data", "sbpanel.pid"),
	}
	if err := os.MkdirAll(filepath.Dir(l.Binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installSingBox(l); err != nil {
		t.Fatalf("installSingBox: %v", err)
	}
	if got, err := binaryVersion(context.Background(), l.singBoxPath()); err != nil || got != "1.14.4" {
		t.Fatalf("installed sing-box version = (%q, %v)", got, err)
	}
	if !fileExists(l.singBoxMarker()) {
		t.Fatal("installSingBox did not write marker file")
	}

	// Capture printInstallSummary output for non-system, off-PATH, unspecified listen layout.
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	printInstallSummary(l, fakeServiceManager{running: true}, "0.0.0.0:8091", false)
	printInstallSummary(l, fakeServiceManager{running: true}, "127.0.0.1:8091", true)
	_ = w.Close()
	os.Stdout = origStdout
	var out bytes.Buffer
	_, _ = io.Copy(&out, r)
	_ = r.Close()
	if !strings.Contains(out.String(), "已安装并启动") || !strings.Contains(out.String(), "已更新并重新启动") || !strings.Contains(out.String(), "SSH 隧道") {
		t.Fatalf("unexpected printInstallSummary output:\n%s", out.String())
	}
}
