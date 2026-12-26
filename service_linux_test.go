package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A test binary started with SBPANEL_FAKE_SERVE=1 stands in for a running panel.
func init() {
	if os.Getenv("SBPANEL_FAKE_SERVE") == "1" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

// startFakeServe runs this test binary as `<dir>/sbpanel serve args...`.
func startFakeServe(t *testing.T, dir string, env []string, args ...string) int {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sbpanel")
	if _, err := os.Lstat(link); err != nil {
		if err := os.Symlink(self, link); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(link, append([]string{"serve"}, args...)...)
	command.Dir = dir
	command.Env = append(os.Environ(), append(env, "SBPANEL_FAKE_SERVE=1")...)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { command.Process.Kill(); command.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for !isServeProcess(command.Process.Pid) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	return command.Process.Pid
}

func TestFindRunningPanel(t *testing.T) {
	dir := t.TempDir()
	byFlag := startFakeServe(t, dir, nil, "--data", "flagdata", "--listen=127.0.0.1:18093")
	byEnv := startFakeServe(t, dir, []string{"SBPANEL_DATA=" + filepath.Join(dir, "envdata"), "SBPANEL_LISTEN=0.0.0.0:18094"})

	panel := findRunningPanel(filepath.Join(dir, "flagdata"))
	if panel == nil || panel.PID != byFlag || panel.Listen != "127.0.0.1:18093" {
		t.Fatalf("by flag: %+v", panel)
	}
	panel = findRunningPanel(filepath.Join(dir, "envdata"))
	if panel == nil || panel.PID != byEnv || panel.Listen != "0.0.0.0:18094" {
		t.Fatalf("by environment: %+v", panel)
	}
	if panel := findRunningPanel(filepath.Join(dir, "elsewhere")); panel != nil {
		t.Fatalf("matched a panel with another data directory: %+v", panel)
	}
	if !samePort("0.0.0.0:8091", "127.0.0.1:8091") || samePort("0.0.0.0:8091", "0.0.0.0:8092") {
		t.Fatal("samePort")
	}
}

func TestRunningPanelDefaultDataDir(t *testing.T) {
	panel := runningPanel{PID: 1}
	if !panel.uses(defaultDataDir()) || panel.uses(t.TempDir()) {
		t.Fatal("a panel without --data uses the default data directory only")
	}
	panel.OtherUser = true
	if panel.uses(defaultDataDir()) {
		t.Fatal("another user's default is not ours")
	}
}

func TestFindRunningPanelProcessMetrics(t *testing.T) {
	dir := t.TempDir()
	pid := startFakeServe(t, dir, nil, "--data", "metricsdata")
	if !processAlive(pid) {
		t.Fatalf("expected pid %d to be alive", pid)
	}
	started := processStartTime(pid)
	if started.IsZero() || started.After(time.Now().Add(time.Minute)) {
		t.Fatalf("unexpected start time %v", started)
	}
	if rss := processTreeRSS(pid); rss <= 0 {
		t.Fatalf("processTreeRSS(%d) = %d, want > 0", pid, rss)
	}
}

func TestPanelDirectManagerLogsWithoutTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sbpanel.log")
	if err := os.WriteFile(logPath, []byte("l1\nl2\nl3\nl4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := writeLastLines(&buf, logPath, 2); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "l3\nl4\n" {
		t.Fatalf("writeLastLines = %q, want %q", got, "l3\nl4\n")
	}
	// With PATH cleared, directManager.Logs falls back to printLastLines.
	t.Setenv("PATH", "")
	m := directManager{l: layout{LogFile: logPath, DataDir: dir}}
	if err := m.Logs(false, 2); err != nil {
		t.Fatalf("Logs without tail failed: %v", err)
	}
	if err := m.Logs(false, -1); err != nil {
		t.Fatalf("Logs with negative count failed: %v", err)
	}
	missing := directManager{l: layout{LogFile: filepath.Join(dir, "missing.log"), DataDir: dir}}
	if err := missing.Logs(false, 10); err == nil || !strings.Contains(err.Error(), "还没有日志") {
		t.Fatalf("missing log error = %v", err)
	}
}
