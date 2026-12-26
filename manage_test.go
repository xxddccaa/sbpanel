package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0", "v0.1.0", 0},
		{"v0.2.0", "v0.1.9", 1},
		{"v1.0.0", "v1.0.0-rc.1", 1},
		{"v1.0.0-rc.1", "v1.0.0", -1},
		{"v0.1.0", "dev", 1},
		{"dev", "v0.1.0", -1},
		{"v0.10.0", "v0.9.0", 1},
	}
	for _, c := range cases {
		if got := compareSemver(c.a, c.b); got != c.want {
			t.Errorf("compareSemver(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	sum := strings.Repeat("a", 64)
	sums := parseSHA256Sums(sum + "  sbpanel-linux-amd64.tar.gz\n" + sum + " *sbpanel-linux-arm64.tar.gz\nnot a line\n")
	if sums["sbpanel-linux-amd64.tar.gz"] != sum || sums["sbpanel-linux-arm64.tar.gz"] != sum || len(sums) != 2 {
		t.Fatalf("sums = %v", sums)
	}
}

func TestValidateListen(t *testing.T) {
	for _, ok := range []string{"0.0.0.0:8091", "127.0.0.1:1", "[::]:8091"} {
		if err := validateListen(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"8091", "localhost:8091", "0.0.0.0:0", "0.0.0.0:70000", "0.0.0.0:abc"} {
		if err := validateListen(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestWriteListenToEnvFileKeepsOtherLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbpanel.env")
	if err := writeListenToEnvFile(path, "0.0.0.0:8091"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "SBPANEL_LISTEN=0.0.0.0:8091") || !strings.HasPrefix(string(data), "#") {
		t.Fatalf("new file = %q", data)
	}
	os.WriteFile(path, []byte("SBPANEL_SECURE_COOKIE=1\nSBPANEL_LISTEN=0.0.0.0:8091\n"), 0o644)
	if err := writeListenToEnvFile(path, "127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if string(data) != "SBPANEL_SECURE_COOKIE=1\nSBPANEL_LISTEN=127.0.0.1:9000\n" {
		t.Fatalf("rewritten = %q", data)
	}
	if match := envListenPattern.FindSubmatch(data); match == nil || string(match[1]) != "127.0.0.1:9000" {
		t.Fatal("env pattern did not read the value back")
	}
}

func TestLegacyUnitListenIsUnderstood(t *testing.T) {
	unit := "ExecStart=/usr/local/bin/sbpanel serve --listen 0.0.0.0:8091\n"
	if match := unitListenPattern.FindStringSubmatch(unit); match == nil || match[1] != "0.0.0.0:8091" {
		t.Fatalf("match = %v", match)
	}
}

func TestPanelURLsForSpecificAddress(t *testing.T) {
	urls := panelURLs("127.0.0.1:8091")
	if len(urls) != 1 || urls[0] != "http://127.0.0.1:8091" {
		t.Fatalf("urls = %v", urls)
	}
	if urls := panelURLs("0.0.0.0:8091"); len(urls) == 0 {
		t.Fatal("unspecified address should list at least one URL")
	}
}

func TestMirrorURLs(t *testing.T) {
	t.Setenv("GH_PROXY", "")
	if urls := mirrorURLs("https://github.com/x"); len(urls) != 1 {
		t.Fatalf("urls = %v", urls)
	}
	t.Setenv("GH_PROXY", "https://mirror.example/")
	urls := mirrorURLs("https://github.com/x")
	if len(urls) != 2 || urls[0] != "https://mirror.example/https://github.com/x" || urls[1] != "https://github.com/x" {
		t.Fatalf("urls = %v", urls)
	}
}

func TestUnitContentVariants(t *testing.T) {
	l := systemLayout()
	sandboxed := unitContent(l, true)
	plain := unitContent(l, false)
	for _, unit := range []string{sandboxed, plain} {
		if !strings.Contains(unit, "EnvironmentFile=-"+l.EnvFile) || !strings.Contains(unit, "ExecStart="+l.Binary+" serve") || strings.Contains(unit, "--listen") {
			t.Fatalf("unit must take its settings from the env file:\n%s", unit)
		}
	}
	if !strings.Contains(sandboxed, "DynamicUser=yes") || strings.Contains(plain, "DynamicUser") {
		t.Fatal("only the sandboxed unit uses DynamicUser")
	}
	if !strings.Contains(plain, "SBPANEL_DATA="+systemDataDir) {
		t.Fatal("the plain unit must point at the same data directory")
	}
}

func TestLayouts(t *testing.T) {
	system := systemLayout()
	if !system.System || system.Binary != "/usr/local/bin/sbpanel" || system.DataDir != "/var/lib/sbpanel" {
		t.Fatalf("system layout = %+v", system)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	user := userLayout()
	if user.System || user.Binary != filepath.Join(home, ".local/bin/sbpanel") ||
		user.DataDir != filepath.Join(home, ".local/share/sbpanel") || user.EnvFile != filepath.Join(home, ".config/sbpanel/sbpanel.env") {
		t.Fatalf("user layout = %+v", user)
	}
	if user.installed() {
		t.Fatal("empty home must not count as installed")
	}
	if err := writeListenToEnvFile(user.EnvFile, "127.0.0.1:9100"); err != nil {
		t.Fatal(err)
	}
	if user.installed() || user.panelListen() != "127.0.0.1:9100" {
		t.Fatal("settings kept after an uninstall must not count as installed, but must still be read")
	}
	os.MkdirAll(filepath.Dir(user.Binary), 0o755)
	os.WriteFile(user.Binary, []byte("#!/bin/sh\n"), 0o755)
	if !user.installed() {
		t.Fatal("binary plus settings file is an installation")
	}
}

func TestReadEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbpanel.env")
	os.WriteFile(path, []byte("# comment\n\nSBPANEL_LISTEN=0.0.0.0:8091\n  SBPANEL_SECURE_COOKIE = \"1\"\nbroken line\n"), 0o644)
	settings, err := readEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(settings, ";") != "SBPANEL_LISTEN=0.0.0.0:8091;SBPANEL_SECURE_COOKIE=1" {
		t.Fatalf("settings = %v", settings)
	}
	if missing, err := readEnvFile(filepath.Join(t.TempDir(), "none")); err != nil || missing != nil {
		t.Fatal("a missing env file is not an error")
	}
}

func TestSystemdUsableHonoursOverride(t *testing.T) {
	t.Setenv(serviceManagerEnv, managerDirect)
	if systemdUsable() {
		t.Fatal("SBPANEL_SERVICE_MANAGER=direct must disable systemd")
	}
}

func TestCoreArgsUseConfig(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(dir, link)
	config := resolvedFile(filepath.Join(link, "config.json"))
	args := []string{"/usr/bin/sing-box", "--disable-color", "run", "-c", filepath.Join(dir, "config.json"), "-D", dir}
	if !coreArgsUseConfig(args, config) {
		t.Fatal("same file through a symlinked directory must match")
	}
	if coreArgsUseConfig([]string{"sing-box", "run", "-c", "/etc/sing-box/config.json"}, config) {
		t.Fatal("other configs must not match")
	}
}

func TestPIDFileIsVerified(t *testing.T) {
	dir := t.TempDir()
	m := directManager{l: layout{PIDFile: filepath.Join(dir, "sbpanel.pid"), DataDir: dir}}
	os.WriteFile(m.l.PIDFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
	if m.pid() != 0 {
		t.Fatal("a live PID that is not `sbpanel serve` must be ignored")
	}
	os.WriteFile(m.l.PIDFile, []byte("999999999\n"), 0o644)
	if m.pid() != 0 || m.Status().Running {
		t.Fatal("a dead PID must count as stopped")
	}
}

func TestPadDisplayCountsWideCharacters(t *testing.T) {
	if got := padDisplay("代理", 8); got != "代理    " {
		t.Fatalf("got %q", got)
	}
	if got := padDisplay("sing-box", 8); got != "sing-box" {
		t.Fatalf("got %q", got)
	}
}

func TestDefaultProxyPort(t *testing.T) {
	if defaultSettings().ListenPort != 10826 {
		t.Fatalf("default proxy port = %d, want 10826", defaultSettings().ListenPort)
	}
}

func TestAlignOwnershipLeavesMatchingFilesAlone(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "state.json"), []byte("{}"), 0o600)
	alignOwnership(dir) // same owner already: must be a no-op and not fail
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
}

func TestFindManualPanel(t *testing.T) {
	dirA := filepath.Join(t.TempDir(), "a")
	dirB := filepath.Join(t.TempDir(), "b")
	panels := []runningPanel{
		{PID: 101, DataDir: dirA, Listen: "127.0.0.1:8091"},
		{PID: 102, DataDir: dirB, Listen: "127.0.0.1:8092", OtherUser: true},
	}
	if got := findManualPanel(dirA, panels); got == nil || got.PID != 101 {
		t.Fatalf("exact data dir match = %+v, want PID 101", got)
	}
	// When no panel matches dataDir directly, fall back to a unique same-user panel.
	if got := findManualPanel(filepath.Join(t.TempDir(), "other"), panels); got == nil || got.PID != 101 {
		t.Fatalf("single same-user fallback = %+v, want PID 101", got)
	}
	ambiguous := []runningPanel{
		{PID: 101, DataDir: dirA, Listen: "127.0.0.1:8091"},
		{PID: 103, DataDir: dirB, Listen: "127.0.0.1:8093"},
	}
	if got := findManualPanel(filepath.Join(t.TempDir(), "other"), ambiguous); got != nil {
		t.Fatalf("multiple unrelated same-user panels should not be guessed: %+v", got)
	}
}

func TestResolvePanelTarget(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	l := userLayout()

	// Uninstalled and not running -> error.
	if _, err := resolvePanelTarget(l, nil, false); err == nil {
		t.Fatal("uninstalled and stopped must fail")
	}

	// Uninstalled but manually running -> uses running panel address.
	manual := &runningPanel{PID: 42, DataDir: l.DataDir, Listen: "127.0.0.1:18091"}
	target, err := resolvePanelTarget(l, manual, false)
	if err != nil || target.Installed || !target.Running || target.PID != 42 || target.Listen != "127.0.0.1:18091" {
		t.Fatalf("manual target = %+v, err = %v", target, err)
	}

	// Installed -> uses configured listen address and service running flag.
	if err := writeListenToEnvFile(l.EnvFile, "127.0.0.1:9091"); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(l.Binary), 0o755)
	os.WriteFile(l.Binary, []byte("#!/bin/sh\n"), 0o755)
	target, err = resolvePanelTarget(l, nil, false)
	if err != nil || !target.Installed || target.Running || target.Listen != "127.0.0.1:9091" {
		t.Fatalf("installed stopped target = %+v, err = %v", target, err)
	}
}

func TestSSHTunnelHint(t *testing.T) {
	if got := sshTunnelHint("127.0.0.1:8091"); got != "ssh -L 8091:127.0.0.1:8091 用户@服务器" {
		t.Fatalf("ipv4 loopback = %q", got)
	}
	if got := sshTunnelHint("[::1]:8092"); got != "ssh -L 8092:[::1]:8092 用户@服务器" {
		t.Fatalf("ipv6 loopback = %q", got)
	}
	if got := sshTunnelHint("0.0.0.0:8091"); got != "" {
		t.Fatalf("non-loopback should have no tunnel hint, got %q", got)
	}
}

func TestWritePanelURLs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	target := panelTarget{Listen: "127.0.0.1:8091", Running: false, Installed: true}
	if err := writePanelURLs(&stdout, &stderr, target, true); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "http://127.0.0.1:8091\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "sbpanel start") || !strings.Contains(stderr.String(), "ssh -L 8091:127.0.0.1:8091") {
		t.Fatalf("stderr = %q", stderr.String())
	}

	// Non-terminal stdout keeps stderr quiet for running loopback services.
	stdout.Reset()
	stderr.Reset()
	target.Running = true
	if err := writePanelURLs(&stdout, &stderr, target, false); err != nil {
		t.Fatal(err)
	}
	if stdout.String() != "http://127.0.0.1:8091\n" || stderr.Len() != 0 {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestBrowserCommand(t *testing.T) {
	found := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	noEnv := func(string) string { return "" }
	hasDisplay := func(key string) string {
		if key == "DISPLAY" {
			return ":0"
		}
		return ""
	}

	cmd, args, ok := browserCommand("darwin", noEnv, found, "http://127.0.0.1:8091")
	if !ok || cmd != "/usr/bin/open" || strings.Join(args, " ") != "http://127.0.0.1:8091" {
		t.Fatalf("darwin = %q %v %v", cmd, args, ok)
	}
	if _, _, ok := browserCommand("linux", noEnv, found, "http://127.0.0.1:8091"); ok {
		t.Fatal("headless linux without DISPLAY/WAYLAND_DISPLAY must not pick a browser")
	}
	cmd, args, ok = browserCommand("linux", hasDisplay, found, "http://127.0.0.1:8091")
	if !ok || cmd != "/usr/bin/xdg-open" || strings.Join(args, " ") != "http://127.0.0.1:8091" {
		t.Fatalf("linux desktop = %q %v %v", cmd, args, ok)
	}
	if _, _, ok := browserCommand("linux", hasDisplay, missing, "http://127.0.0.1:8091"); ok {
		t.Fatal("missing xdg-open must return ok=false")
	}
}

func TestOpenPanelHeadlessAndDesktop(t *testing.T) {
	target := panelTarget{Listen: "127.0.0.1:8091", Running: true, Installed: true}
	var stdout, stderr bytes.Buffer

	// Headless fallback prints URLs and returns nil.
	err := openPanelTarget(target, &stdout, &stderr, "linux", func(string) string { return "" },
		func(name string) (string, error) { return "/usr/bin/" + name, nil },
		func(string, ...string) error { t.Fatal("should not launch browser on headless linux"); return nil })
	if err != nil {
		t.Fatalf("headless err = %v", err)
	}
	if stdout.String() != "http://127.0.0.1:8091\n" || !strings.Contains(stderr.String(), "ssh -L 8091:127.0.0.1:8091") {
		t.Fatalf("headless stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	// Desktop invokes browser opener with the panel URL.
	stdout.Reset()
	stderr.Reset()
	var launched string
	err = openPanelTarget(target, &stdout, &stderr, "darwin", func(string) string { return "" },
		func(name string) (string, error) { return "/usr/bin/" + name, nil },
		func(name string, args ...string) error {
			launched = name + " " + strings.Join(args, " ")
			return nil
		})
	if err != nil {
		t.Fatalf("desktop err = %v", err)
	}
	if launched != "/usr/bin/open http://127.0.0.1:8091" {
		t.Fatalf("launched = %q", launched)
	}

	// Stopped service returns an actionable error.
	stopped := panelTarget{Listen: "127.0.0.1:8091", Running: false, Installed: true}
	if err := openPanelTarget(stopped, &stdout, &stderr, "darwin", func(string) string { return "" },
		func(name string) (string, error) { return "/usr/bin/" + name, nil },
		func(string, ...string) error { return nil }); err == nil {
		t.Fatal("stopped panel must return error on open")
	}
}

func TestWriteMenuPanelURLsListsAllAndTunnelHint(t *testing.T) {
	var buf bytes.Buffer
	writeMenuPanelURLs(&buf, "127.0.0.1:8091", []string{"http://127.0.0.1:8091"})
	got := stripANSI(buf.String())
	if !strings.Contains(got, "面板: http://127.0.0.1:8091") || !strings.Contains(got, "隧道: ssh -L 8091:127.0.0.1:8091") {
		t.Fatalf("single loopback menu urls = %q", got)
	}

	buf.Reset()
	writeMenuPanelURLs(&buf, "0.0.0.0:8091", []string{"http://192.168.1.10:8091", "http://10.0.0.5:8091"})
	got = stripANSI(buf.String())
	if !strings.Contains(got, "http://192.168.1.10:8091") || !strings.Contains(got, "http://10.0.0.5:8091") || strings.Contains(got, "隧道:") {
		t.Fatalf("multi urls = %q", got)
	}
}

type fakeServiceManager struct {
	running bool
}

func (f fakeServiceManager) Describe() string                { return "fake" }
func (f fakeServiceManager) Start() error                    { return nil }
func (f fakeServiceManager) Stop() error                     { return nil }
func (f fakeServiceManager) Restart() error                  { return nil }
func (f fakeServiceManager) Status() serviceStatus           { return serviceStatus{Running: f.running} }
func (f fakeServiceManager) Logs(bool, int) error            { return nil }
func (f fakeServiceManager) Autostart() (bool, bool)         { return false, false }
func (f fakeServiceManager) SetAutostart(enabled bool) error { return nil }

func TestChangePanelListenSamePortSkipsProbe(t *testing.T) {
	newLayout := func(t *testing.T, listen string) layout {
		t.Helper()
		dir := t.TempDir()
		l := layout{
			Binary:    filepath.Join(dir, "sbpanel"),
			ConfigDir: dir,
			EnvFile:   filepath.Join(dir, "sbpanel.env"),
			DataDir:   filepath.Join(dir, "data"),
			LogFile:   filepath.Join(dir, "sbpanel.log"),
			PIDFile:   filepath.Join(dir, "sbpanel.pid"),
		}
		if listen != "" {
			if err := writeListenToEnvFile(l.EnvFile, listen); err != nil {
				t.Fatal(err)
			}
		}
		return l
	}

	t.Run("running same port narrows 0.0.0.0 to 127.0.0.1 without probing", func(t *testing.T) {
		l := newLayout(t, "0.0.0.0:8091")
		probed := false
		restarted := false
		err := changePanelListenWith(l, "127.0.0.1:8091", fakeServiceManager{running: true},
			func(string) bool {
				probed = true
				return false
			},
			func() error {
				restarted = true
				return nil
			})
		if err != nil {
			t.Fatalf("changePanelListenWith err = %v", err)
		}
		if probed {
			t.Fatal("same-port switch while running must skip canListen probe")
		}
		if !restarted {
			t.Fatal("running service must be restarted after listen change")
		}
		if got := l.panelListen(); got != "127.0.0.1:8091" {
			t.Fatalf("panelListen = %q, want 127.0.0.1:8091", got)
		}
	})

	t.Run("running same port widens 127.0.0.1 to 0.0.0.0 without probing", func(t *testing.T) {
		l := newLayout(t, "127.0.0.1:8091")
		probed := false
		restarted := false
		err := changePanelListenWith(l, "8091", fakeServiceManager{running: true},
			func(string) bool {
				probed = true
				return false
			},
			func() error {
				restarted = true
				return nil
			})
		if err != nil {
			t.Fatalf("changePanelListenWith err = %v", err)
		}
		if probed || !restarted || l.panelListen() != "0.0.0.0:8091" {
			t.Fatalf("probed=%v restarted=%v listen=%q", probed, restarted, l.panelListen())
		}
	})

	t.Run("running different port still probes and rejects busy port", func(t *testing.T) {
		l := newLayout(t, "0.0.0.0:8091")
		probed := false
		restarted := false
		err := changePanelListenWith(l, "0.0.0.0:8092", fakeServiceManager{running: true},
			func(string) bool {
				probed = true
				return false
			},
			func() error {
				restarted = true
				return nil
			})
		if err == nil {
			t.Fatal("busy different port must fail")
		}
		if !probed || restarted || l.panelListen() != "0.0.0.0:8091" {
			t.Fatalf("probed=%v restarted=%v listen=%q", probed, restarted, l.panelListen())
		}
	})

	t.Run("stopped service still probes even on same port", func(t *testing.T) {
		l := newLayout(t, "0.0.0.0:8091")
		probed := false
		err := changePanelListenWith(l, "127.0.0.1:8091", fakeServiceManager{running: false},
			func(string) bool {
				probed = true
				return false
			},
			func() error {
				t.Fatal("stopped service should not restart")
				return nil
			})
		if err == nil {
			t.Fatal("stopped service with busy port must fail")
		}
		if !probed || l.panelListen() != "0.0.0.0:8091" {
			t.Fatalf("probed=%v listen=%q", probed, l.panelListen())
		}
	})
}

func TestChangePanelListenRollbackOnRestartFailure(t *testing.T) {
	t.Run("restores existing env file content and permissions", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, "sbpanel.env")
		original := "# keep comment\nSBPANEL_ALLOWED_HOSTS=panel.example.com\nSBPANEL_LISTEN=0.0.0.0:8091\n"
		if err := os.WriteFile(envPath, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		l := layout{ConfigDir: dir, EnvFile: envPath, DataDir: filepath.Join(dir, "data")}

		restartErr := errors.New("restart failed")
		var listenDuringRestart string
		err := changePanelListenWith(l, "127.0.0.1:8091", fakeServiceManager{running: true},
			func(string) bool { return false },
			func() error {
				listenDuringRestart = l.panelListen()
				return restartErr
			})
		if !errors.Is(err, restartErr) {
			t.Fatalf("err = %v, want %v", err, restartErr)
		}
		if listenDuringRestart != "127.0.0.1:8091" {
			t.Fatalf("listen during restart = %q, want 127.0.0.1:8091", listenDuringRestart)
		}
		data, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != original {
			t.Fatalf("env file after rollback = %q, want %q", string(data), original)
		}
		info, err := os.Stat(envPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("env file perm after rollback = %o, want 600", info.Mode().Perm())
		}
	})

	t.Run("removes env file when it did not exist before", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, "sbpanel.env")
		l := layout{ConfigDir: dir, EnvFile: envPath, DataDir: filepath.Join(dir, "data")}

		restartErr := errors.New("restart failed")
		err := changePanelListenWith(l, "127.0.0.1:8091", fakeServiceManager{running: true},
			func(string) bool { return false },
			func() error { return restartErr })
		if !errors.Is(err, restartErr) {
			t.Fatalf("err = %v, want %v", err, restartErr)
		}
		if _, err := os.Stat(envPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("env file should be removed on rollback, stat err = %v", err)
		}
	})
}

func TestWaitForCoreRequiresSecondProbe(t *testing.T) {
	writeState := func(t *testing.T, dataDir string, enabled bool, port int, secret string) layout {
		t.Helper()
		state := &State{
			Settings:    defaultSettings(),
			CoreEnabled: enabled,
			ClashPort:   port,
			ClashSecret: secret,
			Subscriptions: []*Subscription{
				{ID: "sub1", Nodes: []Node{{Tag: "node1"}}},
			},
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "state.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return layout{DataDir: dataDir}
	}

	serverPort := func(t *testing.T, srv *httptest.Server) int {
		t.Helper()
		_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		return port
	}

	t.Run("first probe succeeds but second probe fails returns false", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/version" || r.Header.Get("Authorization") != "Bearer test-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if hits.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"version":"1.10.0"}`))
				return
			}
			http.Error(w, "crashed", http.StatusInternalServerError)
		}))
		defer srv.Close()

		l := writeState(t, t.TempDir(), true, serverPort(t, srv), "test-secret")
		started := time.Now()
		wanted, up := waitForCore(l, 5*time.Second)
		elapsed := time.Since(started)
		if !wanted || up {
			t.Fatalf("waitForCore = (wanted=%v, up=%v), want (true, false)", wanted, up)
		}
		if hits.Load() != 2 {
			t.Fatalf("probe hits = %d, want 2", hits.Load())
		}
		if elapsed < coreStayUpTime {
			t.Fatalf("elapsed = %v, want >= %v", elapsed, coreStayUpTime)
		}
	})

	t.Run("first probe succeeds then server closes connection returns false", func(t *testing.T) {
		var hits atomic.Int32
		firstHit := make(chan struct{}, 1)
		stopCloser := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"version":"1.10.0"}`))
				select {
				case firstHit <- struct{}{}:
				default:
				}
				return
			}
			http.Error(w, "gone", http.StatusServiceUnavailable)
		}))
		done := make(chan struct{})
		go func() {
			defer close(done)
			select {
			case <-firstHit:
			case <-stopCloser:
			}
			srv.Close()
		}()
		defer func() {
			close(stopCloser)
			<-done
		}()

		l := writeState(t, t.TempDir(), true, serverPort(t, srv), "test-secret")
		wanted, up := waitForCoreStayUp(l, 2*time.Second, 80*time.Millisecond)
		if !wanted || up {
			t.Fatalf("waitForCoreStayUp = (wanted=%v, up=%v), want (true, false)", wanted, up)
		}
	})

	t.Run("both probes succeed returns true", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/version" || r.Header.Get("Authorization") != "Bearer test-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"version":"1.10.0"}`))
		}))
		defer srv.Close()

		l := writeState(t, t.TempDir(), true, serverPort(t, srv), "test-secret")
		wanted, up := waitForCoreStayUp(l, 2*time.Second, 30*time.Millisecond)
		if !wanted || !up {
			t.Fatalf("waitForCoreStayUp = (wanted=%v, up=%v), want (true, true)", wanted, up)
		}
		if hits.Load() != 2 {
			t.Fatalf("probe hits = %d, want 2", hits.Load())
		}
	})

	t.Run("core disabled returns not wanted", func(t *testing.T) {
		l := writeState(t, t.TempDir(), false, 0, "")
		wanted, up := waitForCoreStayUp(l, time.Second, 10*time.Millisecond)
		if wanted || up {
			t.Fatalf("waitForCoreStayUp = (wanted=%v, up=%v), want (false, false)", wanted, up)
		}
	})
}

func TestWaitForPanelAndRunningPanelVersion(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		if hits.Add(1) == 1 {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"version":"v0.4.0"}`))
	}))
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	if !waitForPanel(addr, 2*time.Second) {
		t.Fatal("waitForPanel should succeed after transient 503")
	}
	if got := runningPanelVersion(addr); got != "v0.4.0" {
		t.Fatalf("runningPanelVersion = %q, want v0.4.0", got)
	}
	if waitForPanel("not-an-address", 100*time.Millisecond) {
		t.Fatal("invalid listen address must fail waitForPanel")
	}
	if got := runningPanelVersion("not-an-address"); got != "" {
		t.Fatalf("invalid listen address must return empty version, got %q", got)
	}

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer plainSrv.Close()
	if !waitForPanel(plainSrv.Listener.Addr().String(), time.Second) {
		t.Fatal("waitForPanel should treat any HTTP 200 on /api/health as healthy")
	}
	if got := runningPanelVersion(plainSrv.Listener.Addr().String()); got != "" {
		t.Fatalf("non-JSON health body must return empty version, got %q", got)
	}
}

func TestSSHTunnelHintInPrintStatus(t *testing.T) {
	t.Setenv(serviceManagerEnv, managerDirect)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")

	l := userLayout()
	if err := os.MkdirAll(filepath.Dir(l.Binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("installed loopback ipv4 prints ssh tunnel hint", func(t *testing.T) {
		if err := writeListenToEnvFile(l.EnvFile, "127.0.0.1:8091"); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		writeStatus(&buf, l)
		got := stripANSI(buf.String())
		if !strings.Contains(got, "http://127.0.0.1:8091") {
			t.Fatalf("status missing panel url:\n%s", got)
		}
		if !strings.Contains(got, "SSH 隧道") || !strings.Contains(got, "ssh -L 8091:127.0.0.1:8091 用户@服务器") {
			t.Fatalf("status missing ssh tunnel hint:\n%s", got)
		}
	})

	t.Run("installed loopback ipv6 prints ssh tunnel hint", func(t *testing.T) {
		if err := writeListenToEnvFile(l.EnvFile, "[::1]:8092"); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		writeStatus(&buf, l)
		got := stripANSI(buf.String())
		if !strings.Contains(got, "SSH 隧道") || !strings.Contains(got, "ssh -L 8092:[::1]:8092 用户@服务器") {
			t.Fatalf("status missing ipv6 ssh tunnel hint:\n%s", got)
		}
	})

	t.Run("installed wildcard address omits ssh tunnel hint", func(t *testing.T) {
		if err := writeListenToEnvFile(l.EnvFile, "0.0.0.0:8091"); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		writeStatus(&buf, l)
		got := stripANSI(buf.String())
		if strings.Contains(got, "SSH 隧道") {
			t.Fatalf("wildcard status should not show ssh tunnel hint:\n%s", got)
		}
	})
}

func TestManageFormattingAndServiceDescribe(t *testing.T) {
	savedColor := useColor
	t.Cleanup(func() { useColor = savedColor })

	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{10 * time.Second, "不到 1 分钟"},
		{12 * time.Minute, "12 分钟"},
		{5 * time.Hour, "5 小时"},
		{72 * time.Hour, "3 天"},
	} {
		if got := humanDuration(tc.d); got != tc.want {
			t.Errorf("humanDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}

	useColor = true
	if !strings.Contains(colorRed("err"), "\033[31m") {
		t.Fatal("colorRed should emit ANSI red when useColor is true")
	}
	useColor = false
	if got := colorRed("err"); got != "err" {
		t.Fatalf("colorRed without color = %q", got)
	}

	runningNew := describeService(serviceStatus{Running: true, Since: time.Now(), MemoryMB: 42})
	if !strings.Contains(runningNew, "刚刚启动") || !strings.Contains(runningNew, "42 MB") {
		t.Fatalf("runningNew = %q", runningNew)
	}
	runningOld := describeService(serviceStatus{Running: true, Since: time.Now().Add(-3 * time.Hour)})
	if !strings.Contains(runningOld, "已运行 3 小时") {
		t.Fatalf("runningOld = %q", runningOld)
	}
	if !strings.Contains(describeService(serviceStatus{Starting: true}), "正在启动") {
		t.Fatal("missing starting text")
	}
	if !strings.Contains(describeService(serviceStatus{Failed: true}), "启动失败") {
		t.Fatal("missing failed text")
	}

	for _, tc := range []struct {
		sup, en bool
		want    string
	}{
		{false, false, "不支持"},
		{true, true, "已开启"},
		{true, false, "未开启"},
	} {
		if got := describeAutostart(autostartManager{supported: tc.sup, enabled: tc.en}); !strings.Contains(got, tc.want) {
			t.Errorf("describeAutostart(%v,%v) = %q, want %q", tc.sup, tc.en, got, tc.want)
		}
	}
}

type autostartManager struct {
	fakeServiceManager
	supported bool
	enabled   bool
}

func (a autostartManager) Autostart() (bool, bool) { return a.supported, a.enabled }

func TestManageWriteStatusCurrentNodeAndProxy(t *testing.T) {
	savedConnURL := connectivityURL
	savedStartTimeout := panelStartTimeout
	t.Cleanup(func() {
		connectivityURL = savedConnURL
		panelStartTimeout = savedStartTimeout
	})
	panelStartTimeout = 60 * time.Millisecond

	t.Setenv(serviceManagerEnv, managerDirect)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	l := userLayout()

	// Uninstalled status output.
	var buf bytes.Buffer
	writeStatus(&buf, l)
	if !strings.Contains(stripANSI(buf.String()), "未安装") {
		t.Fatalf("uninstalled status = %q", buf.String())
	}

	// Installed with kernel binary and state.json containing normal + helper nodes.
	if err := os.MkdirAll(filepath.Dir(l.Binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l.DataDir, "kernel"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeListenToEnvFile(l.EnvFile, "127.0.0.1:8091"); err != nil {
		t.Fatal(err)
	}
	managedSB := filepath.Join(l.DataDir, "kernel", "sing-box")
	writeFakeSingBoxScript(t, managedSB, "1.14.4", "ok")
	state := &State{
		Settings:    defaultSettings(),
		CoreEnabled: true,
		Subscriptions: []*Subscription{{
			ID: "s1",
			Nodes: []Node{
				{Tag: "node-a"},
				{Tag: "helper-1", Helper: true},
			},
		}},
	}
	state.Settings.BypassChina = true
	data, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(l.DataDir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	writeStatus(&buf, l)
	got := stripANSI(buf.String())
	if !strings.Contains(got, "1.14.4") || !strings.Contains(got, "1 个，共 1 个节点") || !strings.Contains(got, "开") {
		t.Fatalf("unexpected installed status:\n%s", got)
	}

	// activeKernelPath detects managed, system, and missing.
	if p, src := activeKernelPath(l); p != managedSB || src != "面板安装" {
		t.Fatalf("activeKernelPath managed = (%q, %q)", p, src)
	}
	_ = os.Remove(managedSB)
	if p, src := activeKernelPath(l); p != "" && src == "面板安装" {
		t.Fatalf("activeKernelPath after removal = (%q, %q)", p, src)
	}

	// currentNodeName covers ClashPort==0, manual selection, auto selection, and auto fallback.
	if currentNodeName(&State{}) != "" {
		t.Fatal("zero ClashPort must return empty node name")
	}
	var mode atomic.Value
	mode.Store("manual")
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies/" + tagProxy:
			if mode.Load().(string) == "manual" {
				_, _ = w.Write([]byte(`{"now":"HK-1"}`))
				return
			}
			_, _ = w.Write([]byte(`{"now":"` + tagAuto + `"}`))
		case "/proxies/" + tagAuto:
			if mode.Load().(string) == "auto-pick" {
				_, _ = w.Write([]byte(`{"now":"SG-1"}`))
				return
			}
			http.Error(w, "nope", http.StatusNotFound)
		}
	}))
	t.Cleanup(clashSrv.Close)
	_, portStr, _ := net.SplitHostPort(clashSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	s := &State{ClashPort: port, ClashSecret: "sec"}
	if got := stripANSI(currentNodeName(s)); !strings.Contains(got, "HK-1") || !strings.Contains(got, "手动选择") {
		t.Fatalf("manual currentNodeName = %q", got)
	}
	mode.Store("auto-pick")
	if got := stripANSI(currentNodeName(s)); !strings.Contains(got, "SG-1") || !strings.Contains(got, "自动选择") {
		t.Fatalf("auto pick currentNodeName = %q", got)
	}
	mode.Store("auto-none")
	if got := stripANSI(currentNodeName(s)); got != "自动选择" {
		t.Fatalf("auto fallback currentNodeName = %q", got)
	}

	// testProxy against a local proxy httptest server and a target httptest server.
	var targetCode atomic.Int32
	targetCode.Store(http.StatusOK)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(targetCode.Load()))
	}))
	t.Cleanup(targetSrv.Close)
	connectivityURL = targetSrv.URL + "/"

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxySrv.Close)
	proxyURL, _ := url.Parse(proxySrv.URL)
	if _, err := testProxy(proxyURL); err != nil {
		t.Fatalf("testProxy ok failed: %v", err)
	}
	targetCode.Store(http.StatusBadGateway)
	if _, err := testProxy(proxyURL); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("testProxy 502 err = %v", err)
	}

	// reportCore logs warning promptly when core stays unreachable.
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	unreachable := &State{Settings: defaultSettings(), CoreEnabled: true, ClashPort: 1, Subscriptions: []*Subscription{{ID: "s1", Nodes: []Node{{Tag: "n"}}}}}
	badData, _ := json.Marshal(unreachable)
	_ = os.WriteFile(filepath.Join(l.DataDir, "state.json"), badData, 0o600)
	reportCore(l)
	_ = w.Close()
	os.Stdout = origStdout
	var warnBuf bytes.Buffer
	_, _ = io.Copy(&warnBuf, r)
	_ = r.Close()
	if !strings.Contains(warnBuf.String(), "没有启动成功") {
		t.Fatalf("expected reportCore warning, got %q", warnBuf.String())
	}
}

func TestManageListenHelpersAndSnapshots(t *testing.T) {
	savedUnit := unitPath
	t.Cleanup(func() { unitPath = savedUnit })

	// canListen: occupied vs free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if canListen(addr) {
		ln.Close()
		t.Fatalf("canListen(%s) returned true for occupied port", addr)
	}
	ln.Close()
	if !canListen(addr) {
		t.Fatalf("canListen(%s) returned false for free port", addr)
	}

	// panelListen falls back to legacy unitPath and defaultPanelListen; writeListenToEnvFile appends.
	root := t.TempDir()
	unitPath = filepath.Join(root, "sbpanel.service")
	l := layout{System: true, EnvFile: filepath.Join(root, "sbpanel.env"), DataDir: filepath.Join(root, "data")}
	if got := l.panelListen(); got != defaultPanelListen {
		t.Fatalf("default panelListen = %q", got)
	}
	if err := os.WriteFile(unitPath, []byte("ExecStart=/usr/local/bin/sbpanel serve --listen 127.0.0.1:9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.panelListen(); got != "127.0.0.1:9999" {
		t.Fatalf("legacy unit panelListen = %q", got)
	}
	if err := os.WriteFile(l.EnvFile, []byte("FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeListenToEnvFile(l.EnvFile, "127.0.0.1:8888"); err != nil {
		t.Fatal(err)
	}
	envData, _ := os.ReadFile(l.EnvFile)
	if !strings.Contains(string(envData), "FOO=bar\nSBPANEL_LISTEN=127.0.0.1:8888\n") {
		t.Fatalf("appended env = %q", envData)
	}

	// snapshotFile / restoreFile for missing and existing files (including perm==0 fallback).
	missingPath := filepath.Join(root, "missing.env")
	snap, err := snapshotFile(missingPath)
	if err != nil || snap.exists {
		t.Fatalf("snapshot missing = (%+v, %v)", snap, err)
	}
	if err := os.WriteFile(missingPath, []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreFile(missingPath, snap); err != nil || fileExists(missingPath) {
		t.Fatalf("restore missing failed: err=%v exists=%v", err, fileExists(missingPath))
	}
	if err := restoreFile(missingPath, fileSnapshot{exists: true, data: []byte("ok"), perm: 0}); err != nil {
		t.Fatalf("restore with zero perm: %v", err)
	}
	if got, _ := os.ReadFile(missingPath); string(got) != "ok" {
		t.Fatalf("restored content = %q", got)
	}

	// changePanelListenWith no-op and invalid address.
	if err := changePanelListenWith(l, "127.0.0.1:8888", fakeServiceManager{}, canListen, func() error { return nil }); err != nil {
		t.Fatalf("unchanged listen err = %v", err)
	}
	if err := changePanelListenWith(l, "bad-host:8091", fakeServiceManager{}, canListen, func() error { return nil }); err == nil {
		t.Fatal("invalid listen accepted")
	}

	// Edge cases for panelURLs, panelHealthURL, writePanelURLs, openPanelTarget, readServiceState, sshTunnelHint.
	if panelURLs("invalid") != nil {
		t.Fatal("invalid panelURLs should be nil")
	}
	if u, ok := panelHealthURL("0.0.0.0:8091"); !ok || u != "http://127.0.0.1:8091/api/health" {
		t.Fatalf("panelHealthURL wildcard = (%q, %v)", u, ok)
	}
	if _, ok := panelHealthURL("invalid"); ok {
		t.Fatal("invalid panelHealthURL should return false")
	}
	if sshTunnelHint("invalid") != "" {
		t.Fatal("invalid sshTunnelHint should be empty")
	}
	var out, errOut bytes.Buffer
	if err := writePanelURLs(&out, &errOut, panelTarget{Listen: "invalid"}, false); err == nil {
		t.Fatal("invalid writePanelURLs should fail")
	}
	if err := openPanelTarget(panelTarget{Listen: "invalid", Running: true}, &out, &errOut, "darwin", os.Getenv,
		func(string) (string, error) { return "/usr/bin/open", nil },
		func(string, ...string) error { return nil }); err == nil {
		t.Fatal("invalid openPanelTarget should fail")
	}
	if err := openPanelTarget(panelTarget{Listen: "127.0.0.1:8091", Running: true}, &out, &errOut, "darwin", os.Getenv,
		func(string) (string, error) { return "/usr/bin/open", nil },
		func(string, ...string) error { return errors.New("launch failed") }); err == nil || !strings.Contains(err.Error(), "launch failed") {
		t.Fatalf("openPanelTarget launch error = %v", err)
	}
	if _, err := readServiceState(l); err == nil {
		t.Fatal("missing state.json should fail")
	}
	if err := os.MkdirAll(l.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.DataDir, "state.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readServiceState(l); err == nil {
		t.Fatal("invalid state.json should fail")
	}
}

func TestCurrentNodeNameSanitizesTerminalEscapes(t *testing.T) {
	savedColor := useColor
	useColor = true
	t.Cleanup(func() { useColor = savedColor })

	rawManual := "\x1b[2J\x1b]0;pwn\x07\x1bP1$r0m\x1b\\\x1b[31mHK-01\x1b[0m\r\n\x07\x08\x7f\u009b32m\u009d0;x\u009c\u0085"
	rawAuto := "SG\x1b]8;;https://evil.example\x1b\\\x1bPsecret\x1b\\\x1b[1m-02\x1b[0m\r\t\u009b33m\u0085"
	var mode atomic.Value
	mode.Store("manual")
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies/" + tagProxy:
			if mode.Load().(string) == "manual" {
				writeJSON(w, http.StatusOK, map[string]string{"now": rawManual})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"now": tagAuto})
		case "/proxies/" + tagAuto:
			writeJSON(w, http.StatusOK, map[string]string{"now": rawAuto})
		}
	}))
	defer clashSrv.Close()
	_, portStr, err := net.SplitHostPort(clashSrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	state := &State{ClashPort: port, ClashSecret: "sec"}

	gotManual := currentNodeName(state)
	wantManualSuffix := colorDim("（手动选择）")
	if !strings.HasSuffix(gotManual, wantManualSuffix) {
		t.Fatalf("manual output lost colorDim suffix: %q", gotManual)
	}
	manualName := strings.TrimSuffix(gotManual, wantManualSuffix)
	if manualName != "HK-01" {
		t.Fatalf("manual node name = %q, want %q", manualName, "HK-01")
	}

	mode.Store("auto")
	gotAuto := currentNodeName(state)
	wantAutoSuffix := colorDim("（自动选择）")
	if !strings.HasSuffix(gotAuto, wantAutoSuffix) {
		t.Fatalf("auto output lost colorDim suffix: %q", gotAuto)
	}
	autoName := strings.TrimSuffix(gotAuto, wantAutoSuffix)
	if autoName != "SG-02" {
		t.Fatalf("auto node name = %q, want %q", autoName, "SG-02")
	}
}

func TestPanelHealthURLAndTestProxyLoopback(t *testing.T) {
	healthCases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"[::]:8091", "http://[::1]:8091/api/health", true},
		{"[0:0:0:0:0:0:0:0]:8091", "http://[::1]:8091/api/health", true},
		{"0.0.0.0:8091", "http://127.0.0.1:8091/api/health", true},
		{":8091", "http://127.0.0.1:8091/api/health", true},
		{"[::1]:8091", "http://[::1]:8091/api/health", true},
		{"127.0.0.1:8091", "http://127.0.0.1:8091/api/health", true},
		{"invalid", "", false},
	}
	for _, tc := range healthCases {
		got, ok := panelHealthURL(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("panelHealthURL(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	loopbackCases := []struct {
		in   string
		want string
	}{
		{"", "127.0.0.1"},
		{"   ", "127.0.0.1"},
		{"not-an-ip", "127.0.0.1"},
		{"0.0.0.0", "127.0.0.1"},
		{"::", "::1"},
		{"0:0:0:0:0:0:0:0", "::1"},
		{" :: ", "::1"},
		{"::1", "::1"},
		{"127.0.0.1", "127.0.0.1"},
		{"192.168.1.20", "192.168.1.20"},
	}
	for _, tc := range loopbackCases {
		if got := loopbackForListen(tc.in); got != tc.want {
			t.Errorf("loopbackForListen(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	savedConnURL := connectivityURL
	t.Cleanup(func() { connectivityURL = savedConnURL })
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(targetSrv.Close)
	connectivityURL = targetSrv.URL + "/"

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(r.URL.String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
	}))
	t.Cleanup(proxySrv.Close)
	_, port, err := net.SplitHostPort(proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wildcardProxy, err := url.Parse("http://0.0.0.0:" + port)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testProxy(wildcardProxy); err != nil {
		t.Fatalf("testProxy(0.0.0.0) failed: %v", err)
	}
	if wildcardProxy.Host != "0.0.0.0:"+port {
		t.Fatalf("testProxy mutated caller URL host: got %q", wildcardProxy.Host)
	}
}
