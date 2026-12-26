package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakePanel writes a shell script that answers `version` like sbpanel and otherwise
// appends its name to $FAKE_PANEL_LOG and runs body (fd 3 is the ready pipe).
func fakePanel(t *testing.T, path, version, name, body string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = version ]; then echo \"sbpanel " + version + "\"; exit 0; fi\n" +
		"echo " + name + " >> \"$FAKE_PANEL_LOG\"\n" + body + "\n"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

type supervisorFixture struct {
	t   *testing.T
	dir string // <data>/panel
	log string
	sup *panelSupervisor
}

func newSupervisorFixture(t *testing.T, baseBody string) *supervisorFixture {
	root := t.TempDir()
	f := &supervisorFixture{t: t, dir: filepath.Join(root, "panel"), log: filepath.Join(root, "runs.log")}
	t.Setenv("FAKE_PANEL_LOG", f.log)
	t.Setenv("FAKE_PANEL_ROOT", root)
	base := filepath.Join(root, "bin", "sbpanel")
	fakePanel(t, base, "v1.0.0", "base", baseBody)
	f.sup = &panelSupervisor{
		dir: f.dir, self: base, selfVersion: "v1.0.0",
		readyTimeout: 5 * time.Second, signals: make(chan os.Signal, 1),
	}
	return f
}

func (f *supervisorFixture) runs() string {
	data, _ := os.ReadFile(f.log)
	return strings.Join(strings.Fields(string(data)), ",")
}

func (f *supervisorFixture) run() error {
	f.t.Helper()
	done := make(chan error, 1)
	go func() { done <- f.sup.run() }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		f.t.Fatal("supervisor did not finish")
		return nil
	}
}

const (
	readyAndExit = "echo ready >&3; exit 0"
	crashEarly   = "exit 3"
)

func TestSupervisorRevertsVersionThatFailsToStart(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	fakePanel(t, panelBinaryPath(f.dir), "v2.0.0", "new", crashEarly)
	os.WriteFile(panelPendingPath(f.dir), nil, 0o600)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "new,base" {
		t.Fatalf("runs = %s", got)
	}
	if fileExists(panelBinaryPath(f.dir)) || fileExists(panelPendingPath(f.dir)) {
		t.Fatal("failed version must be removed together with the trial marker")
	}
	reason, _ := os.ReadFile(panelLastErrorPath(f.dir))
	if !strings.Contains(string(reason), "退出码 3") {
		t.Fatalf("last error = %q", reason)
	}
}

func TestSupervisorRestoresPreviousPanelInstalledVersion(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	fakePanel(t, panelBinaryPath(f.dir), "v3.0.0", "new", crashEarly)
	fakePanel(t, panelPreviousPath(f.dir), "v2.0.0", "previous", readyAndExit)
	os.WriteFile(panelPendingPath(f.dir), nil, 0o600)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "new,previous" {
		t.Fatalf("runs = %s", got)
	}
	if got, _ := sbpanelBinaryVersion(panelBinaryPath(f.dir)); got != "v2.0.0" {
		t.Fatalf("panel-installed version after revert = %q", got)
	}
	if fileExists(panelPreviousPath(f.dir)) {
		t.Fatal("previous should have moved back into place")
	}
}

func TestSupervisorKeepsVersionThatStarts(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	// Reports ready and exits at once: the supervisor must still see "ready".
	fakePanel(t, panelBinaryPath(f.dir), "v2.0.0", "new", readyAndExit)
	os.WriteFile(panelPendingPath(f.dir), nil, 0o600)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "new" {
		t.Fatalf("runs = %s", got)
	}
	if !fileExists(panelBinaryPath(f.dir)) || fileExists(panelPendingPath(f.dir)) {
		t.Fatal("a version that started must stay, and leave its trial")
	}
}

func TestSupervisorRevertsVersionThatHangs(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	f.sup.readyTimeout = 300 * time.Millisecond
	fakePanel(t, panelBinaryPath(f.dir), "v2.0.0", "new", "exec sleep 30")
	os.WriteFile(panelPendingPath(f.dir), nil, 0o600)

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "new,base" {
		t.Fatalf("runs = %s", got)
	}
	reason, _ := os.ReadFile(panelLastErrorPath(f.dir))
	if !strings.Contains(string(reason), "内没有启动完成") {
		t.Fatalf("last error = %q", reason)
	}
}

func TestSupervisorRestartsOnRequest(t *testing.T) {
	// First run asks for a restart, the second exits normally.
	f := newSupervisorFixture(t, `if [ ! -e "$FAKE_PANEL_ROOT/restarted" ]; then
  touch "$FAKE_PANEL_ROOT/restarted"; echo ready >&3; exit 75
fi
echo ready >&3; exit 0`)
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "base,base" {
		t.Fatalf("runs = %s", got)
	}
}

func TestSupervisorPrefersNewerProgram(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	// `sbpanel update` installed v1.0.0 after an older version came from the panel.
	fakePanel(t, panelBinaryPath(f.dir), "v0.9.0", "old", readyAndExit)
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if got := f.runs(); got != "base" {
		t.Fatalf("runs = %s", got)
	}
}

func TestSupervisorReportsCrash(t *testing.T) {
	f := newSupervisorFixture(t, "echo ready >&3; exit 4")
	if err := f.run(); err == nil || !strings.Contains(err.Error(), "4") {
		t.Fatalf("err = %v", err)
	}
}

func TestSupervisorForwardsStop(t *testing.T) {
	f := newSupervisorFixture(t, "echo ready >&3; exec sleep 30")
	go func() {
		time.Sleep(300 * time.Millisecond)
		f.sup.signals <- syscall.SIGTERM
	}()
	started := time.Now()
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > 10*time.Second {
		t.Fatal("stop took too long")
	}
}

func waitForFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fileExists(path) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}

func TestSupervisorForceKillsUnresponsiveWorkerOnStop(t *testing.T) {
	f := newSupervisorFixture(t, `trap '' TERM
touch "$FAKE_PANEL_ROOT/started"
echo ready >&3
exec sleep 30`)
	f.sup.stopTimeout = 250 * time.Millisecond
	startedFile := filepath.Join(filepath.Dir(f.dir), "started")

	done := make(chan error, 1)
	go func() { done <- f.sup.run() }()
	waitForFile(t, startedFile, 5*time.Second)

	signaled := time.Now()
	f.sup.signals <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run() = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor blocked instead of force-killing unresponsive worker")
	}
	elapsed := time.Since(signaled)
	if elapsed < 150*time.Millisecond {
		t.Fatalf("worker exited too early (%v), expected stopTimeout wait before SIGKILL", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("force kill took too long: %v", elapsed)
	}
}

func TestSupervisorCancelsKillTimerWhenWorkerExitsEarly(t *testing.T) {
	t.Run("stop_signal", func(t *testing.T) {
		f := newSupervisorFixture(t, `touch "$FAKE_PANEL_ROOT/started"
echo ready >&3
exec sleep 30`)
		f.sup.stopTimeout = 10 * time.Second
		startedFile := filepath.Join(filepath.Dir(f.dir), "started")

		done := make(chan error, 1)
		go func() { done <- f.sup.run() }()
		waitForFile(t, startedFile, 5*time.Second)

		signaled := time.Now()
		f.sup.signals <- syscall.SIGTERM
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("run() = %v, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("supervisor waited for stopTimeout despite early worker exit")
		}
		if elapsed := time.Since(signaled); elapsed > 2*time.Second {
			t.Fatalf("early exit took too long: %v", elapsed)
		}
	})

	t.Run("trial_timeout", func(t *testing.T) {
		f := newSupervisorFixture(t, readyAndExit)
		f.sup.readyTimeout = 200 * time.Millisecond
		f.sup.stopTimeout = 10 * time.Second
		fakePanel(t, panelBinaryPath(f.dir), "v2.0.0", "new", "exec sleep 30")
		if err := os.WriteFile(panelPendingPath(f.dir), nil, 0o600); err != nil {
			t.Fatal(err)
		}

		started := time.Now()
		if err := f.run(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(started); elapsed > 3*time.Second {
			t.Fatalf("trial revert waited too long: %v", elapsed)
		}
		if got := f.runs(); got != "new,base" {
			t.Fatalf("runs = %s, want new,base", got)
		}
	})
}

func TestSupervisorForceKillsUnresponsiveTrialWorker(t *testing.T) {
	f := newSupervisorFixture(t, readyAndExit)
	f.sup.readyTimeout = 200 * time.Millisecond
	f.sup.stopTimeout = 250 * time.Millisecond
	fakePanel(t, panelBinaryPath(f.dir), "v2.0.0", "new", "trap '' TERM\nexec sleep 30")
	if err := os.WriteFile(panelPendingPath(f.dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("unresponsive trial worker revert took too long: %v", elapsed)
	}
	if got := f.runs(); got != "new,base" {
		t.Fatalf("runs = %s, want new,base", got)
	}
	reason, _ := os.ReadFile(panelLastErrorPath(f.dir))
	if !strings.Contains(string(reason), "内没有启动完成") {
		t.Fatalf("last error = %q", reason)
	}
}

func TestSupervisorRotatesWorkerLogOutput(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "sbpanel.log")
	writer, err := newRotatingLogWriter(logPath, 160)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	f := newSupervisorFixture(t, `for i in 1 2 3 4 5 6 7 8; do
  echo "worker-log-line-$i-0123456789abcdefghijklmnopqrstuvwxyz"
done
echo "worker-stderr-final-line" >&2
echo ready >&3
exit 0`)
	f.sup.logOutput = writer

	if err := f.run(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	active, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("active log missing: %v", err)
	}
	backup, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("rotated backup log missing: %v", err)
	}
	if len(active) == 0 || len(active) > 160 {
		t.Fatalf("active log size = %d, want in (0, 160]", len(active))
	}
	if len(backup) == 0 || len(backup) > 160 {
		t.Fatalf("backup log size = %d, want in (0, 160]", len(backup))
	}
	if !strings.Contains(string(active), "worker-stderr-final-line") {
		t.Fatalf("active log missing final line: %q", string(active))
	}
}

func TestPanelLastLinesChunked(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cases := []struct {
		name    string
		content string
		count   int
		want    string
	}{
		{name: "empty_file", content: "", count: 10, want: ""},
		{name: "zero_count", content: "a\nb\n", count: 0, want: ""},
		{name: "negative_count", content: "a\nb\n", count: -3, want: ""},
		{name: "single_line_newline", content: "only\n", count: 5, want: "only\n"},
		{name: "single_line_no_newline", content: "only", count: 5, want: "only\n"},
		{name: "fewer_than_count_trailing_nl", content: "one\ntwo\n", count: 5, want: "one\ntwo\n"},
		{name: "fewer_than_count_no_nl", content: "one\ntwo", count: 5, want: "one\ntwo\n"},
		{name: "exact_count", content: "l1\nl2\nl3\n", count: 3, want: "l1\nl2\nl3\n"},
		{name: "more_than_count_trailing_nl", content: "l1\nl2\nl3\nl4\n", count: 2, want: "l3\nl4\n"},
		{name: "more_than_count_no_nl", content: "l1\nl2\nl3\nl4", count: 2, want: "l3\nl4\n"},
		{name: "blank_trailing_line_one", content: "a\n\n", count: 1, want: "\n"},
		{name: "blank_trailing_line_two", content: "a\n\n", count: 2, want: "a\n\n"},
		{name: "single_blank_line", content: "\n", count: 1, want: "\n"},
	}

	for _, tc := range cases {
		path := writeFile(tc.name+".log", tc.content)
		for _, chunkSize := range []int{1, 3, 4, 7, lastLinesChunkSize} {
			var buf bytes.Buffer
			if err := writeLastLinesChunked(&buf, path, tc.count, chunkSize); err != nil {
				t.Fatalf("%s (chunk=%d): err = %v", tc.name, chunkSize, err)
			}
			if got := buf.String(); got != tc.want {
				t.Fatalf("%s (chunk=%d): got %q, want %q", tc.name, chunkSize, got, tc.want)
			}
		}
	}

	// Large multi-chunk file with default 32 KiB chunk size.
	var large bytes.Buffer
	const totalLines = 3000
	for i := 1; i <= totalLines; i++ {
		fmt.Fprintf(&large, "line-%05d-%s\n", i, strings.Repeat("x", 32))
	}
	largePath := writeFile("large.log", large.String())
	var out bytes.Buffer
	if err := writeLastLines(&out, largePath, 15); err != nil {
		t.Fatal(err)
	}
	gotLines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(gotLines) != 15 {
		t.Fatalf("large file lines = %d, want 15", len(gotLines))
	}
	if !strings.HasPrefix(gotLines[0], "line-02986-") || !strings.HasPrefix(gotLines[14], "line-03000-") {
		t.Fatalf("large file head=%q tail=%q", gotLines[0], gotLines[14])
	}

	if err := writeLastLines(&out, filepath.Join(dir, "missing.log"), 10); err == nil {
		t.Fatal("missing file must return error")
	}
}

func TestPanelRotatingLogWriterAndRotateLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sbpanel.log")

	// Below limit: rotateLogFile leaves file alone.
	if err := os.WriteFile(logPath, []byte("small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateLogFile(logPath, 64)
	if fileExists(logPath + ".1") {
		t.Fatal("file smaller than limit must not rotate")
	}

	// At/above limit: rotates to .1.
	if err := os.WriteFile(logPath, bytes.Repeat([]byte("a"), 64), 0o600); err != nil {
		t.Fatal(err)
	}
	rotateLogFile(logPath, 64)
	if fileExists(logPath) || !fileExists(logPath+".1") {
		t.Fatal("oversized file must rotate to .1")
	}

	// Runtime rotatingLogWriter keeps active and backup bounded under concurrent writes.
	w, err := newRotatingLogWriter(logPath, 100)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				_, _ = fmt.Fprintf(w, "g%d-msg-%02d-payload\n", id, i)
			}
		}(g)
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close() = %v, want nil", err)
	}

	activeInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	backupInfo, err := os.Stat(logPath + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if activeInfo.Size() == 0 || activeInfo.Size() > 100 {
		t.Fatalf("active size = %d, want in (0, 100]", activeInfo.Size())
	}
	if backupInfo.Size() == 0 || backupInfo.Size() > 100 {
		t.Fatalf("backup size = %d, want in (0, 100]", backupInfo.Size())
	}

	// Fallback truncation when rename to ".1" fails (non-empty directory at ".1").
	fallbackDir := t.TempDir()
	fallbackLog := filepath.Join(fallbackDir, "sbpanel.log")
	blockingBackup := fallbackLog + ".1"
	if err := os.MkdirAll(filepath.Join(blockingBackup, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	fw, err := newRotatingLogWriter(fallbackLog, 50)
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if _, err := fw.Write([]byte("0123456789abcdefghij\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(fallbackLog)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 || info.Size() > 50 {
		t.Fatalf("fallback truncated size = %d, want in (0, 50]", info.Size())
	}
}

func TestPanelProcParsingBoundaries(t *testing.T) {
	fakeProc := t.TempDir()
	prevProc := procRoot
	procRoot = fakeProc
	t.Cleanup(func() { procRoot = prevProc })

	writeProc := func(rel, content string) {
		path := filepath.Join(fakeProc, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	makeStat := func(pid int, comm, state string, ppid int, startTicks int64) string {
		// Fields after ")": 0=state 1=ppid 2..18=zeros 19=starttime.
		zeros := strings.Repeat("0 ", 17)
		return fmt.Sprintf("%d (%s) %s %d %s%d 0\n", pid, comm, state, ppid, zeros, startTicks)
	}

	// Invalid PIDs must fail closed.
	if procCmdline(0) != nil || procCmdline(-1) != nil || procStat(0) != nil || processAlive(0) || processAlive(-5) || processRSS(-1) != 0 || processTreeRSS(0) != 0 {
		t.Fatal("non-positive PIDs must return empty/false/zero")
	}

	// Comm containing spaces and parentheses + malformed stat entries.
	writeProc("101/stat", makeStat(101, "sbpanel (v1)", "S", 1, 500))
	if fields := procStat(101); len(fields) < 20 || fields[0] != "S" || fields[1] != "1" {
		t.Fatalf("procStat with parens = %v", fields)
	}
	writeProc("102/stat", "102 broken-no-parens S 1 0\n")
	writeProc("103/stat", "103 )reversed( S 1 0\n")
	if procStat(102) != nil || procStat(103) != nil {
		t.Fatal("malformed stat must return nil")
	}

	// Zombie/dead detection.
	writeProc("104/stat", makeStat(104, "sbpanel", "Z", 1, 100))
	writeProc("105/stat", makeStat(105, "sbpanel", "X", 1, 100))
	writeProc("106/stat", makeStat(106, "sbpanel", "x", 1, 100))
	if !processAlive(101) || processAlive(104) || processAlive(105) || processAlive(106) {
		t.Fatal("zombie/dead processes must not count as alive")
	}

	// NUL-only cmdline returns nil; serveSetting stops at "--" and falls back to environ.
	writeProc("107/cmdline", "\x00\x00")
	if got := procCmdline(107); got != nil {
		t.Fatalf("NUL-only cmdline = %v, want nil", got)
	}
	writeProc("101/cmdline", "/usr/local/bin/sbpanel\x00serve\x00--listen=127.0.0.1:9001\x00--\x00--data\x00/ignored\x00")
	writeProc("101/environ", "FOO=bar\x00SBPANEL_DATA=/var/lib/sbpanel\x00")
	if got := serveSetting(101, "listen", "SBPANEL_LISTEN"); got != "127.0.0.1:9001" {
		t.Fatalf("listen = %q", got)
	}
	if got := serveSetting(101, "data", "SBPANEL_DATA"); got != "/var/lib/sbpanel" {
		t.Fatalf("data after -- must fall back to environ, got %q", got)
	}

	// Supervisor (101) + worker child (108) + unrelated non-dir file in procRoot.
	writeProc("108/stat", makeStat(108, "sbpanel", "S", 101, 600))
	writeProc("108/cmdline", "/var/lib/sbpanel/panel/sbpanel\x00serve\x00--data\x00/var/lib/sbpanel\x00")
	writeProc("not-a-pid", "noise")
	panels := runningPanels()
	if len(panels) != 1 || panels[0].PID != 101 || panels[0].DataDir != "/var/lib/sbpanel" || panels[0].Listen != "127.0.0.1:9001" {
		t.Fatalf("runningPanels = %+v", panels)
	}

	// processTreeRSS: cycle (201 <-> 202), self-parent (203 -> 203), negative statm (204).
	pageSize := int64(os.Getpagesize())
	writeProc("201/stat", makeStat(201, "a", "S", 202, 100))
	writeProc("201/statm", "100 10 0 0 0 0 0\n")
	writeProc("202/stat", makeStat(202, "b", "S", 201, 100))
	writeProc("202/statm", "100 20 0 0 0 0 0\n")
	writeProc("203/stat", makeStat(203, "c", "S", 203, 100))
	writeProc("203/statm", "100 5 0 0 0 0 0\n")
	writeProc("204/stat", makeStat(204, "d", "S", 201, 100))
	writeProc("204/statm", "100 -99 0 0 0 0 0\n")
	if got, want := processTreeRSS(201), int64(30)*pageSize; got != want {
		t.Fatalf("cyclic processTreeRSS(201) = %d, want %d", got, want)
	}
	if got, want := processTreeRSS(203), int64(5)*pageSize; got != want {
		t.Fatalf("self-parent processTreeRSS(203) = %d, want %d", got, want)
	}

	// bootTime & processStartTime: multi-year uptime (5 years) must not overflow int64.
	fiveYearsSec := 5.0 * 365 * 86400
	fiveYearsTicks := int64(5*365*86400*clockTicks) - 6000 // started 60s ago
	writeProc("uptime", fmt.Sprintf("%.2f 0.00\n", fiveYearsSec))
	writeProc("301/stat", makeStat(301, "sbpanel", "S", 1, fiveYearsTicks))
	start := processStartTime(301)
	if start.IsZero() || time.Since(start) < 30*time.Second || time.Since(start) > 2*time.Minute {
		t.Fatalf("multi-year processStartTime = %v (ago=%v)", start, time.Since(start))
	}

	// Negative ticks or malformed uptime return zero time.
	writeProc("302/stat", makeStat(302, "sbpanel", "S", 1, -10))
	if got := processStartTime(302); !got.IsZero() {
		t.Fatalf("negative ticks start time = %v, want zero", got)
	}
	for _, badUptime := range []string{"NaN 0\n", "Inf 0\n", "-5.0 0\n", "not-a-number\n"} {
		writeProc("uptime", badUptime)
		if _, ok := bootTime(); ok {
			t.Fatalf("malformed uptime %q must not succeed", badUptime)
		}
		if got := processStartTime(301); !got.IsZero() {
			t.Fatalf("malformed uptime %q must produce zero start time, got %v", badUptime, got)
		}
	}
}

func TestCoreArgsUseConfigVariants(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	resolved := resolvedFile(cfg)

	for _, args := range [][]string{
		{"sing-box", "run", "-c", cfg},
		{"sing-box", "run", "--config", cfg},
		{"sing-box", "run", "-c=" + cfg},
		{"sing-box", "run", "--config=" + cfg},
	} {
		if !coreArgsUseConfig(args, resolved) {
			t.Fatalf("expected match for %v", args)
		}
	}
	for _, args := range [][]string{
		{"sing-box", "run", "-c"},
		{"sing-box", "run", "--config="},
		{"sing-box", "run", "-c", filepath.Join(dir, "other.json")},
	} {
		if coreArgsUseConfig(args, resolved) {
			t.Fatalf("unexpected match for %v", args)
		}
	}
	if coreArgsUseConfig([]string{"sing-box", "run", "-c", cfg}, "") {
		t.Fatal("empty target config must not match")
	}
}

func TestPanelSwapInAndRollback(t *testing.T) {
	savedDelay := panelRestartDelay
	panelRestartDelay = time.Millisecond
	t.Cleanup(func() { panelRestartDelay = savedDelay })

	dir := t.TempDir()
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		data, _ := os.ReadFile(path)
		return string(data)
	}
	restarted := make(chan struct{}, 4)
	p := &PanelUpdater{dir: dir, supervised: true, restart: func() { restarted <- struct{}{} }, baseVersion: "v1.0.0"}

	// Running the base program: stale panel-installed files are dropped.
	write(panelBinaryPath(dir), "stale")
	write(panelPreviousPath(dir), "stale previous")
	write(panelLastErrorPath(dir), "old failure")
	write(panelCandidatePath(dir), "v2")
	if err := p.swapIn(panelCandidatePath(dir)); err != nil {
		t.Fatal(err)
	}
	if read(panelBinaryPath(dir)) != "v2" || fileExists(panelPreviousPath(dir)) || fileExists(panelLastErrorPath(dir)) || !fileExists(panelPendingPath(dir)) {
		t.Fatal("swap from the base program")
	}

	// Running the panel-installed v2: it becomes the rollback target.
	p.running = true
	os.Remove(panelPendingPath(dir))
	write(panelCandidatePath(dir), "v3")
	if err := p.swapIn(panelCandidatePath(dir)); err != nil {
		t.Fatal(err)
	}
	if read(panelBinaryPath(dir)) != "v3" || read(panelPreviousPath(dir)) != "v2" || !fileExists(panelPendingPath(dir)) {
		t.Fatal("swap from a panel-installed program")
	}

	app := &App{panel: p}
	if err := app.RollbackPanel(); err != nil {
		t.Fatal(err)
	}
	if read(panelBinaryPath(dir)) != "v2" || fileExists(panelPreviousPath(dir)) || fileExists(panelPendingPath(dir)) {
		t.Fatal("rollback to the previous panel-installed program")
	}
	<-restarted

	p.job = PanelJob{}
	if err := app.RollbackPanel(); err != nil {
		t.Fatal(err)
	}
	if fileExists(panelBinaryPath(dir)) {
		t.Fatal("rollback without a previous version goes back to the base program")
	}
	<-restarted

	p.running = false
	p.job = PanelJob{}
	if err := app.RollbackPanel(); err == nil {
		t.Fatal("nothing to roll back from the base program")
	}
}

func TestStartPanelInstallRejects(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	panelGOOS, panelGOARCH = "linux", "amd64"
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	original := version
	version = "v1.0.0"
	defer func() { version = original }()
	app := &App{panel: &PanelUpdater{dir: t.TempDir(), ctx: context.Background(), supervised: false}}
	if err := app.StartPanelInstall("v99.0.0"); err == nil {
		t.Fatal("an unsupervised panel cannot restart into a new version")
	}
	app.panel.supervised = true
	for _, tag := range []string{"latest", "../../x", "v0.9.0", "v1.0.0"} {
		if err := app.StartPanelInstall(tag); err == nil {
			t.Fatalf("tag %q accepted", tag)
		}
	}
	panelGOOS = "darwin"
	if err := app.StartPanelInstall("v99.0.0"); err == nil || !strings.Contains(err.Error(), "暂不支持") {
		t.Fatalf("unsupported platform err = %v", err)
	}
}

func TestHostAllowed(t *testing.T) {
	allowed := parseAllowedHosts("Panel.Example.com, other.example.com")
	for host, want := range map[string]bool{
		"192.168.1.10:8091":           true,
		"[::1]:8091":                  true,
		"localhost:8091":              true,
		"app.localhost":               true,
		"":                            false,
		"panel.example.com":           true,
		"panel.example.com.:443":      true,
		"attacker.example:8091":       false,
		"192.168.1.10.nip.io:8091":    false,
		"other.example.com.evil.test": false,
	} {
		if got := hostAllowed(host, allowed); got != want {
			t.Errorf("hostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	if !hostAllowed("anything.test", parseAllowedHosts("*")) {
		t.Error("* allows every host")
	}
}

func TestHandlerOpenWithoutLogin(t *testing.T) {
	handler := (&Server{}).Handler()
	do := func(method, host string, header map[string]string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://"+host+"/api/health", nil)
		for key, value := range header {
			request.Header.Set(key, value)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	if code := do(http.MethodGet, "192.168.1.10:8091", nil).Code; code != http.StatusOK {
		t.Fatalf("health by IP = %d", code)
	}
	if code := do(http.MethodGet, "rebind.attacker.test:8091", nil).Code; code != http.StatusForbidden {
		t.Fatalf("health by unknown name = %d", code)
	}
	cross := map[string]string{"Origin": "http://evil.test", "X-SBPanel": "1"}
	if code := do(http.MethodGet, "192.168.1.10:8091", cross).Code; code != http.StatusForbidden {
		t.Fatalf("cross-origin request = %d", code)
	}
	if code := do(http.MethodGet, "192.168.1.10:8091", map[string]string{"Sec-Fetch-Site": "cross-site"}).Code; code != http.StatusForbidden {
		t.Fatalf("cross-site request = %d", code)
	}
}

// fakeGitHub serves the github.com pages the release lookup uses: /releases/latest
// redirecting to the tag, and the release downloads.
func fakeGitHub(t *testing.T, tag string, files map[string][]byte) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/releases/latest":
			http.Redirect(w, r, "/releases/tag/"+tag, http.StatusFound)
		case r.URL.Path == "/releases/tag/"+tag:
			w.Write([]byte("<html>release page</html>"))
		case strings.HasPrefix(r.URL.Path, "/releases/download/"+tag+"/"):
			data, ok := files[strings.TrimPrefix(r.URL.Path, "/releases/download/"+tag+"/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	original := sbpanelWebURL
	sbpanelWebURL = server.URL
	t.Cleanup(func() { sbpanelWebURL = original })
}

// TestInstallPanelFromRelease runs the whole download against a fake github.com:
// the latest tag from the redirect, the SHA-256 from sha256sums.txt, extraction,
// the version check and the swap into place. No GitHub API is involved.
func TestInstallPanelFromRelease(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	panelGOOS, panelGOARCH = "linux", "amd64"
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	assetName, err := sbpanelAssetName()
	if err != nil {
		t.Fatalf("sbpanelAssetName() on linux/amd64: %v", err)
	}
	archive := tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v9.9.9'\n")
	fakeGitHub(t, "v9.9.9", map[string][]byte{
		assetName:        archive,
		"sha256sums.txt": []byte(sha256Hex(archive) + "  " + assetName + "\n"),
	})

	dir := t.TempDir()
	app := &App{core: &Core{}, panel: &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true}}
	if err := app.CheckPanelRelease(context.Background()); err != nil {
		t.Fatal(err)
	}
	if release := app.panel.View().Release; release == nil || release.Tag != "v9.9.9" || release.Via != routeNameDirect {
		t.Fatalf("release = %+v", release)
	}
	message, err := app.installPanel(context.Background(), "v9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := sbpanelBinaryVersion(panelBinaryPath(dir)); got != "v9.9.9" || !fileExists(panelPendingPath(dir)) {
		t.Fatalf("installed %q, pending %v (%s)", got, fileExists(panelPendingPath(dir)), message)
	}
	if fileExists(panelArchivePath(dir)) || fileExists(panelCandidatePath(dir)) {
		t.Fatal("temporary files left behind")
	}
}

func TestInstallPanelRejectsBadChecksum(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	panelGOOS, panelGOARCH = "linux", "amd64"
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	assetName, err := sbpanelAssetName()
	if err != nil {
		t.Fatalf("sbpanelAssetName() on linux/amd64: %v", err)
	}
	fakeGitHub(t, "v9.9.9", map[string][]byte{
		assetName:        tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v9.9.9'\n"),
		"sha256sums.txt": []byte(strings.Repeat("0", 64) + "  " + assetName + "\n"),
	})
	dir := t.TempDir()
	app := &App{core: &Core{}, panel: &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true}}
	if _, err := app.installPanel(context.Background(), "v9.9.9"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("err = %v", err)
	}
	if fileExists(panelBinaryPath(dir)) {
		t.Fatal("unverified download must not be installed")
	}
	if _, err := app.installPanel(context.Background(), "v9.9.8"); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("missing release: err = %v", err)
	}
}

func TestLatestTagThroughMirror(t *testing.T) {
	// A GH_PROXY mirror keeps the github.com URL in its path.
	request := httptest.NewRequest(http.MethodGet, "https://ghfast.top/https://github.com/x/sbpanel/releases/tag/v1.2.3", nil)
	if match := releaseTagURLPattern.FindStringSubmatch(request.URL.Path); match == nil || match[1] != "v1.2.3" {
		t.Fatalf("match = %v", match)
	}
}

func tarGz(t *testing.T, name, content string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(content))
	tw.Close()
	gz.Close()
	return buffer.Bytes()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPanelAssetNameCrossPlatform(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	cases := []struct {
		goos, goarch string
		want         string
		wantErr      bool
	}{
		{"linux", "amd64", "sbpanel-linux-amd64.tar.gz", false},
		{"linux", "arm64", "sbpanel-linux-arm64.tar.gz", false},
		{"linux", "arm", "sbpanel-linux-armv7.tar.gz", false},
		{"linux", "386", "sbpanel-linux-386.tar.gz", false},
		{"darwin", "arm64", "", true},
		{"linux", "mips64", "", true},
	}
	for _, tc := range cases {
		panelGOOS, panelGOARCH = tc.goos, tc.goarch
		got, err := sbpanelAssetName()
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

func TestPanelCheckReleaseAndErrors(t *testing.T) {
	t.Run("valid redirect records release metadata", func(t *testing.T) {
		fakeGitHub(t, "v2.3.4", nil)
		app := &App{core: &Core{}, panel: &PanelUpdater{dir: t.TempDir(), ctx: context.Background(), supervised: true}}
		if err := app.CheckPanelRelease(context.Background()); err != nil {
			t.Fatalf("CheckPanelRelease: %v", err)
		}
		release := app.panel.View().Release
		if release == nil || release.Tag != "v2.3.4" || release.Version != "2.3.4" || release.Via != routeNameDirect {
			t.Fatalf("unexpected release: %+v", release)
		}
		if !strings.HasSuffix(release.URL, "/releases/tag/v2.3.4") || release.CheckedAt.IsZero() {
			t.Fatalf("unexpected release url/time: %+v", release)
		}
	})

	t.Run("no redirect returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		saved := sbpanelWebURL
		sbpanelWebURL = srv.URL
		t.Cleanup(func() { sbpanelWebURL = saved })

		app := &App{core: &Core{}, panel: &PanelUpdater{dir: t.TempDir(), ctx: context.Background()}}
		if err := app.CheckPanelRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "没有跳转") {
			t.Fatalf("expected no-redirect error, got %v", err)
		}
	})

	t.Run("invalid tag format returns error", func(t *testing.T) {
		fakeGitHub(t, "not-a-semver", nil)
		app := &App{core: &Core{}, panel: &PanelUpdater{dir: t.TempDir(), ctx: context.Background()}}
		if err := app.CheckPanelRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "格式不对") {
			t.Fatalf("expected bad-tag error, got %v", err)
		}
	})

	t.Run("network failure returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close()
		saved := sbpanelWebURL
		sbpanelWebURL = srv.URL
		t.Cleanup(func() { sbpanelWebURL = saved })

		app := &App{core: &Core{}, panel: &PanelUpdater{dir: t.TempDir(), ctx: context.Background()}}
		if err := app.CheckPanelRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "获取 sbpanel 最新版本失败") {
			t.Fatalf("expected network error, got %v", err)
		}
	})
}

func TestPanelReleaseAssetEdges(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	panelGOOS, panelGOARCH = "linux", "arm64"
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	sum := strings.Repeat("a", 64)
	const wantAsset = "sbpanel-linux-arm64.tar.gz"
	fetchWithBody := func(status int, body string, fetchErr error) fetchFunc {
		return func(_ context.Context, _ string, _ http.Header, _ time.Duration, consume func(*http.Response) error) (string, error) {
			if fetchErr != nil {
				return "", fetchErr
			}
			if status != http.StatusOK {
				return "", &httpStatusError{code: status}
			}
			rec := httptest.NewRecorder()
			rec.WriteString(body)
			return routeNameDirect, consume(rec.Result())
		}
	}

	asset, err := sbpanelReleaseAsset(context.Background(), fetchWithBody(http.StatusOK, sum+" *"+wantAsset+"\n", nil), "v1.2.3")
	if err != nil {
		t.Fatalf("valid sha256sums failed: %v", err)
	}
	if asset.Name != wantAsset || asset.Digest != "sha256:"+sum {
		t.Fatalf("unexpected asset: %+v", asset)
	}

	if _, err := sbpanelReleaseAsset(context.Background(), fetchWithBody(http.StatusNotFound, "", nil), "v1.2.3"); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("404 err = %v", err)
	}
	if _, err := sbpanelReleaseAsset(context.Background(), fetchWithBody(http.StatusInternalServerError, "", nil), "v1.2.3"); err == nil || !strings.Contains(err.Error(), "sha256sums.txt") {
		t.Fatalf("500 err = %v", err)
	}
	if _, err := sbpanelReleaseAsset(context.Background(), fetchWithBody(http.StatusOK, sum+"  sbpanel-linux-amd64.tar.gz\n", nil), "v1.2.3"); err == nil || !strings.Contains(err.Error(), "无法校验") {
		t.Fatalf("missing arch err = %v", err)
	}

	panelGOOS = "darwin"
	if _, err := sbpanelReleaseAsset(context.Background(), fetchWithBody(http.StatusOK, "", nil), "v1.2.3"); err == nil || !strings.Contains(err.Error(), "暂不支持") {
		t.Fatalf("unsupported os err = %v", err)
	}
}

func TestPanelStartInstallFullFlowAndErrors(t *testing.T) {
	savedOS, savedArch := panelGOOS, panelGOARCH
	savedDelay, savedVer := panelRestartDelay, version
	panelGOOS, panelGOARCH = "linux", "amd64"
	panelRestartDelay = time.Millisecond
	version = "v1.0.0"
	t.Cleanup(func() {
		panelGOOS, panelGOARCH = savedOS, savedArch
		panelRestartDelay, version = savedDelay, savedVer
	})

	waitJobDone := func(t *testing.T, p *PanelUpdater) PanelJob {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			job := p.View().Job
			if !job.Running && job.FinishedAt != nil {
				return job
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for panel job: %+v", p.View().Job)
		return PanelJob{}
	}

	t.Run("success downloads verifies swaps and restarts", func(t *testing.T) {
		archive := tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v2.0.0'\n")
		fakeGitHub(t, "v2.0.0", map[string][]byte{
			"sbpanel-linux-amd64.tar.gz": archive,
			"sha256sums.txt":             []byte(sha256Hex(archive) + "  sbpanel-linux-amd64.tar.gz\n"),
		})
		dir := t.TempDir()
		restarted := make(chan struct{}, 1)
		p := &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true, baseVersion: "v1.0.0", restart: func() {
			restarted <- struct{}{}
		}}
		app := &App{core: &Core{}, panel: p}
		if err := app.StartPanelInstall("v2.0.0"); err != nil {
			t.Fatalf("StartPanelInstall: %v", err)
		}
		if err := app.StartPanelInstall("v2.0.0"); err == nil || !strings.Contains(err.Error(), "已经有一个升级任务") {
			t.Fatalf("concurrent StartPanelInstall err = %v", err)
		}
		select {
		case <-restarted:
		case <-time.After(5 * time.Second):
			t.Fatalf("restart callback not invoked; job = %+v", p.View().Job)
		}
		job := p.View().Job
		if job.Stage != "重启中" || !strings.Contains(job.Message, "v2.0.0") || !strings.Contains(job.Message, "SHA-256") {
			t.Fatalf("unexpected job state: %+v", job)
		}
		if got, err := sbpanelBinaryVersion(panelBinaryPath(dir)); err != nil || got != "v2.0.0" {
			t.Fatalf("installed version = %q, err = %v", got, err)
		}
		if !fileExists(panelPendingPath(dir)) {
			t.Fatal("pending marker missing after swapIn")
		}
	})

	t.Run("checksum failure records job error", func(t *testing.T) {
		archive := tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v2.0.0'\n")
		fakeGitHub(t, "v2.0.0", map[string][]byte{
			"sbpanel-linux-amd64.tar.gz": archive,
			"sha256sums.txt":             []byte(strings.Repeat("0", 64) + "  sbpanel-linux-amd64.tar.gz\n"),
		})
		dir := t.TempDir()
		p := &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true, baseVersion: "v1.0.0", restart: func() {
			t.Error("restart must not run on checksum mismatch")
		}}
		app := &App{core: &Core{}, panel: p}
		if err := app.StartPanelInstall("v2.0.0"); err != nil {
			t.Fatalf("StartPanelInstall: %v", err)
		}
		job := waitJobDone(t, p)
		if !strings.Contains(job.Error, "SHA-256") {
			t.Fatalf("expected SHA-256 error, got %+v", job)
		}
		if fileExists(panelBinaryPath(dir)) {
			t.Fatal("failed install must not leave target binary")
		}
	})

	t.Run("rejects corrupt archive missing binary non-sbpanel and version mismatch", func(t *testing.T) {
		cases := []struct {
			name    string
			archive []byte
			wantErr string
		}{
			{"corrupt gzip", []byte("not-gzip"), "解压失败"},
			{"missing binary", tarGz(t, "other-file", "hello"), "解压失败"},
			{"not sbpanel", tarGz(t, "sbpanel", "#!/bin/sh\necho hello\n"), "不是 sbpanel"},
			{"version mismatch", tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v9.8.7'\n"), "不一致"},
		}
		for _, tc := range cases {
			fakeGitHub(t, "v2.0.0", map[string][]byte{
				"sbpanel-linux-amd64.tar.gz": tc.archive,
				"sha256sums.txt":             []byte(sha256Hex(tc.archive) + "  sbpanel-linux-amd64.tar.gz\n"),
			})
			dir := t.TempDir()
			app := &App{core: &Core{}, panel: &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true}}
			_, err := app.installPanel(context.Background(), "v2.0.0")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
			if fileExists(panelBinaryPath(dir)) || fileExists(panelArchivePath(dir)) || fileExists(panelCandidatePath(dir)) {
				t.Errorf("%s: left files behind in %s", tc.name, dir)
			}
		}
	})

	t.Run("swapIn failure restores managed binary and rollback guards reject", func(t *testing.T) {
		dir := t.TempDir()
		current := panelBinaryPath(dir)
		if err := os.WriteFile(current, []byte("existing"), 0o700); err != nil {
			t.Fatal(err)
		}
		p := &PanelUpdater{dir: dir, ctx: context.Background(), supervised: true, running: true}
		if err := p.swapIn(filepath.Join(dir, "missing-candidate")); err == nil {
			t.Fatal("swapIn with missing candidate should fail")
		}
		data, err := os.ReadFile(current)
		if err != nil || string(data) != "existing" || fileExists(panelPreviousPath(dir)) {
			t.Fatalf("managed binary not restored after swapIn failure: data=%q err=%v", data, err)
		}

		app := &App{panel: &PanelUpdater{dir: dir, supervised: false}}
		if err := app.RollbackPanel(); err == nil || !strings.Contains(err.Error(), "sbpanel serve") {
			t.Fatalf("unsupervised rollback err = %v", err)
		}
		app.panel.supervised = true
		app.panel.running = true
		app.panel.job = PanelJob{Running: true}
		if err := app.RollbackPanel(); err == nil || !strings.Contains(err.Error(), "还在进行") {
			t.Fatalf("busy rollback err = %v", err)
		}
	})
}

func TestPanelReadySignalAndView(t *testing.T) {
	// Unset and invalid fd values produce an unsupervised signal whose send is a no-op.
	for _, raw := range []string{"", "abc", "2"} {
		t.Setenv(panelReadyFDEnv, raw)
		sig := takePanelReadySignal()
		if sig.supervised() {
			t.Fatalf("fd=%q should not be supervised", raw)
		}
		if err := sig.send(); err != nil {
			t.Fatalf("unsupervised send() err = %v", err)
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	// Duplicate w's fd and close w immediately so only panelReadySignal owns dupFD,
	// preventing w's GC finalizer from closing a reused fd later.
	dupFD, err := syscall.Dup(int(w.Fd()))
	if err != nil {
		_ = w.Close()
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		_ = syscall.Close(dupFD)
		t.Fatal(err)
	}
	t.Setenv(panelReadyFDEnv, fmt.Sprintf("%d", dupFD))
	sig := takePanelReadySignal()
	if !sig.supervised() {
		_ = syscall.Close(dupFD)
		t.Fatal("valid pipe fd >= 3 should be supervised")
	}
	if err := sig.send(); err != nil {
		t.Fatalf("send() err = %v", err)
	}
	buf := make([]byte, 16)
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "ready\n" {
		t.Fatalf("pipe read = %q, err = %v", buf[:n], err)
	}

	savedOS, savedArch := panelGOOS, panelGOARCH
	t.Cleanup(func() { panelGOOS, panelGOARCH = savedOS, savedArch })

	dir := t.TempDir()
	panelGOOS = "darwin"
	p := &PanelUpdater{dir: dir, supervised: true, baseVersion: "v1.0.0"}
	if v := p.View(); v.Supported || !strings.Contains(v.Unsupported, "暂不支持") {
		t.Fatalf("unsupported platform View = %+v", v)
	}

	panelGOOS, panelGOARCH = "linux", "amd64"
	p.supervised = false
	if v := p.View(); v.Supported || !strings.Contains(v.Unsupported, "sbpanel serve") {
		t.Fatalf("unsupervised View = %+v", v)
	}

	p.supervised = true
	p.running = true
	fakePanel(t, panelPreviousPath(dir), "v1.5.0", "prev", readyAndExit)
	if err := os.WriteFile(panelLastErrorPath(dir), []byte("previous start failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.release = &PanelRelease{Tag: "v2.0.0", Version: "2.0.0"}
	view := p.View()
	if !view.Supported || !view.Managed || view.Previous != "v1.5.0" || view.LastError != "previous start failed" {
		t.Fatalf("unexpected View = %+v", view)
	}
	view.Release.Tag = "mutated"
	if p.View().Release.Tag != "v2.0.0" {
		t.Fatal("PanelUpdater.View must copy release")
	}

	// Older previous binary falls back to baseVersion.
	fakePanel(t, panelPreviousPath(dir), "v0.9.0", "prev-old", readyAndExit)
	if got := p.View().Previous; got != "v1.0.0" {
		t.Fatalf("older previous should report baseVersion v1.0.0, got %q", got)
	}

	if sameFile("", panelBinaryPath(dir)) {
		t.Fatal("sameFile must return false for empty path")
	}
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	// sameFile expects its first argument to be resolved like executablePath(),
	// and EvalSymlinks requires the target file to exist.
	if err := os.WriteFile(panelBinaryPath(dir), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !sameFile(panelBinaryPath(resolvedDir), panelBinaryPath(linkDir)) {
		t.Fatal("sameFile should resolve symlinks")
	}
}
