package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeFakeCoreScript(t *testing.T, dir, body string) (binaryPath, configPath string) {
	t.Helper()
	configPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryPath = filepath.Join(dir, "fake-sing-box")
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(binaryPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return binaryPath, configPath
}

func waitUntil(t *testing.T, what string, timeout time.Duration, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func readRunCount(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return len(strings.Fields(string(data)))
}

func TestClashRequestReusesConnectionAndTerminateClosesIdle(t *testing.T) {
	var newConns atomic.Int64
	closed := make(chan struct{}, 16)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			newConns.Add(1)
		case http.StateClosed:
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	server.Start()
	defer server.Close()

	dir := t.TempDir()
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, strings.TrimPrefix(server.URL, "http://"), "test-secret")
	transport, ok := core.clashHTTPClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", core.clashHTTPClient().Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("clash HTTP transport must disable proxy lookup")
	}
	if transport.IdleConnTimeout != 30*time.Second {
		t.Fatalf("IdleConnTimeout = %v, want 30s", transport.IdleConnTimeout)
	}
	if transport.MaxIdleConnsPerHost != 16 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want 16", transport.MaxIdleConnsPerHost)
	}

	ctx := context.Background()
	for i := range 10 {
		var version map[string]string
		if err := core.clashRequest(ctx, http.MethodGet, "/version", nil, &version); err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if version["version"] != "1.12.0" {
			t.Fatalf("version = %q, want 1.12.0", version["version"])
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("opened %d TCP connections for 10 sequential requests, want 1", got)
	}
	select {
	case <-closed:
		t.Fatal("pooled connection closed before terminate()")
	default:
	}

	if err := core.terminate(); err != nil {
		t.Fatalf("terminate() failed: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("terminate() did not close idle HTTP connections")
	}

	// Verify the client remains usable after closing idle connections.
	var version map[string]string
	if err := core.clashRequest(ctx, http.MethodGet, "/version", nil, &version); err != nil {
		t.Fatalf("post-terminate request failed: %v", err)
	}
	if got := newConns.Load(); got != 2 {
		t.Fatalf("opened %d TCP connections after reconnect, want 2", got)
	}
	_ = core.terminate()
}

func TestClashRequestZeroValueCoreAndContextCancel(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }

	var newConns atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-started:
			default:
				close(started)
			}
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"now":"node-a","all":["node-a"]}`))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	t.Cleanup(unlock)

	// CLI commands construct &Core{} directly without NewCore.
	core := &Core{clashAddr: strings.TrimPrefix(server.URL, "http://"), secret: "s"}
	t.Cleanup(func() { _ = core.terminate() })

	for range 3 {
		group, err := core.Group(context.Background(), tagProxy)
		if err != nil {
			t.Fatalf("Group() failed: %v", err)
		}
		if group.Now != "node-a" {
			t.Fatalf("group.Now = %q, want node-a", group.Now)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("zero-value Core opened %d connections for 3 requests, want 1", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- core.clashRequest(ctx, http.MethodGet, "/slow", nil, nil)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow request did not reach server")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, errCoreNotRunning) {
			t.Fatalf("err = %v, want errCoreNotRunning", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("clashRequest did not abort on context cancellation")
	}
}

func TestCoreCrashBackoffExponentialAndCaps(t *testing.T) {
	dir := t.TempDir()
	runsFile := filepath.Join(dir, "runs.log")
	binary, config := writeFakeCoreScript(t, dir, `echo run >> "`+runsFile+`"; exit 1`)

	core := NewCore(fixedBinary(binary), config, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 30 * time.Millisecond
	core.backoffMax = 120 * time.Millisecond
	core.healthyAfter = 5 * time.Second
	t.Cleanup(func() { _ = core.Stop() })

	start := time.Now()
	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("spawnLocked() failed: %v", err)
	}
	core.mu.Unlock()

	// 1 initial run + 4 crash restarts (30ms + 60ms + 120ms + 120ms = 330ms minimum).
	waitUntil(t, "5 crash-loop launches", 5*time.Second, func() bool {
		return readRunCount(runsFile) >= 5
	})
	elapsed := time.Since(start)

	core.mu.Lock()
	gotDelay := core.restartDelay
	core.mu.Unlock()
	if gotDelay != core.backoffMax {
		t.Fatalf("restartDelay = %v, want backoffMax (%v)", gotDelay, core.backoffMax)
	}
	// A non-backing-off 30ms loop would finish 4 restarts in ~120ms; 30+60+120+120ms is 330ms.
	if elapsed < 270*time.Millisecond {
		t.Fatalf("5 launches finished in %v, expected exponential backoff >= 270ms", elapsed)
	}
}

func TestCoreCrashBackoffResetsAfterHealthyRun(t *testing.T) {
	dir := t.TempDir()
	runsFile := filepath.Join(dir, "runs.log")
	// Runs 1-2 crash immediately; run 3 stays up past healthyAfter (150ms) then crashes;
	// run 4 stays alive so the test can inspect the reset backoff state cleanly.
	script := `
echo run >> "` + runsFile + `"
count=$(wc -l < "` + runsFile + `" | tr -d ' ')
if [ "$count" -eq 3 ]; then
	sleep 0.25
	exit 1
fi
if [ "$count" -ge 4 ]; then
	exec sleep 30
fi
exit 1
`
	binary, config := writeFakeCoreScript(t, dir, script)

	core := NewCore(fixedBinary(binary), config, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 30 * time.Millisecond
	core.backoffMax = 240 * time.Millisecond
	core.healthyAfter = 150 * time.Millisecond
	t.Cleanup(func() { _ = core.Stop() })

	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("spawnLocked() failed: %v", err)
	}
	core.mu.Unlock()

	// Wait until run 3 is running; prior fast crashes should have backed off to 60ms.
	waitUntil(t, "run 3 to start", 5*time.Second, func() bool {
		return readRunCount(runsFile) >= 3
	})
	core.mu.Lock()
	delayAtRun3 := core.restartDelay
	core.mu.Unlock()
	if delayAtRun3 != 60*time.Millisecond {
		t.Fatalf("restartDelay at run 3 = %v, want 60ms", delayAtRun3)
	}

	// After run 3 survives >= healthyAfter and crashes, run 4 must restart with backoffMin.
	waitUntil(t, "run 4 to start after healthy run", 5*time.Second, func() bool {
		return readRunCount(runsFile) >= 4
	})
	core.mu.Lock()
	delayAtRun4 := core.restartDelay
	core.mu.Unlock()
	if delayAtRun4 != core.backoffMin {
		t.Fatalf("restartDelay after healthy run = %v, want backoffMin (%v)", delayAtRun4, core.backoffMin)
	}
}

func TestCoreBackoffResetsOnStartStopRestart(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.12.0"}`))
	}))
	defer server.Close()

	binary, config := writeFakeCoreScript(t, dir, `exec sleep 30`)
	core := NewCore(fixedBinary(binary), config, dir, strings.TrimPrefix(server.URL, "http://"), "secret")
	t.Cleanup(func() { _ = core.Stop() })

	// Start resets prior backoff state.
	core.mu.Lock()
	core.restartDelay = 16 * time.Second
	core.mu.Unlock()
	if err := core.Start(context.Background()); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	core.mu.Lock()
	if core.restartDelay != 0 {
		t.Fatalf("restartDelay after Start() = %v, want 0", core.restartDelay)
	}
	// Calling Start() again while running also resets backoff without invalidating restartGen.
	core.restartDelay = 8 * time.Second
	genBeforeNoopStart := core.restartGen
	core.mu.Unlock()
	if err := core.Start(context.Background()); err != nil {
		t.Fatalf("second Start() failed: %v", err)
	}
	core.mu.Lock()
	if core.restartDelay != 0 {
		t.Fatalf("restartDelay after no-op Start() = %v, want 0", core.restartDelay)
	}
	if core.restartGen != genBeforeNoopStart {
		t.Fatalf("no-op Start() changed restartGen from %d to %d", genBeforeNoopStart, core.restartGen)
	}
	// Restart resets backoff state.
	core.restartDelay = 32 * time.Second
	core.mu.Unlock()
	if err := core.Restart(context.Background()); err != nil {
		t.Fatalf("Restart() failed: %v", err)
	}
	core.mu.Lock()
	if core.restartDelay != 0 {
		t.Fatalf("restartDelay after Restart() = %v, want 0", core.restartDelay)
	}
	// Stop resets backoff state.
	core.restartDelay = 60 * time.Second
	core.mu.Unlock()
	if err := core.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.restartDelay != 0 {
		t.Fatalf("restartDelay after Stop() = %v, want 0", core.restartDelay)
	}
}

func TestCoreStopInterruptsBackoffWait(t *testing.T) {
	dir := t.TempDir()
	runsFile := filepath.Join(dir, "runs.log")
	binary, config := writeFakeCoreScript(t, dir, `echo run >> "`+runsFile+`"; exit 1`)

	core := NewCore(fixedBinary(binary), config, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 30 * time.Second
	core.backoffMax = time.Minute
	t.Cleanup(func() { _ = core.Stop() })

	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("spawnLocked() failed: %v", err)
	}
	core.mu.Unlock()

	// Wait until the crashed child exited and restartAfterCrash entered its 30s backoff wait.
	waitUntil(t, "restartAfterCrash to enter backoff wait", 5*time.Second, func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.command == nil && core.restartDelay == 30*time.Second
	})

	stoppedAt := time.Now()
	if err := core.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if elapsed := time.Since(stoppedAt); elapsed > time.Second {
		t.Fatalf("Stop() took %v, expected immediate return", elapsed)
	}

	time.Sleep(100 * time.Millisecond)
	if got := readRunCount(runsFile); got != 1 {
		t.Fatalf("run count after Stop() during backoff = %d, want 1", got)
	}

	// Directly confirm restartAfterCrash returns promptly when Stop() closes stopCh.
	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	gen := core.restartGen
	stopCh := core.stopChannelLocked()
	core.mu.Unlock()

	exited := make(chan struct{})
	go func() {
		core.restartAfterCrash(gen, 0, stopCh)
		close(exited)
	}()

	waitUntil(t, "direct restartAfterCrash to enter backoff wait", 2*time.Second, func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.restartDelay == 30*time.Second
	})

	if err := core.Stop(); err != nil {
		t.Fatalf("second Stop() failed: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("restartAfterCrash did not exit promptly after Stop()")
	}
}

func TestCoreCrashBackoffContinuesAcrossSpawnErrors(t *testing.T) {
	dir := t.TempDir()
	missingConfig := filepath.Join(dir, "missing.json")
	core := NewCore(fixedBinary("true"), missingConfig, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 20 * time.Millisecond
	core.backoffMax = 80 * time.Millisecond
	t.Cleanup(func() { _ = core.Stop() })

	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	gen := core.restartGen
	stopCh := core.stopChannelLocked()
	core.mu.Unlock()

	exited := make(chan struct{})
	go func() {
		core.restartAfterCrash(gen, 0, stopCh)
		close(exited)
	}()

	waitUntil(t, "spawn-error backoff to reach backoffMax", 3*time.Second, func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.restartDelay == core.backoffMax
	})

	if err := core.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("restartAfterCrash did not exit after Stop() during spawn-error backoff")
	}
}

func TestCoreStopPreventsOrphanRespawnWhenRunning(t *testing.T) {
	dir := t.TempDir()
	runsFile := filepath.Join(dir, "runs.log")
	binary, config := writeFakeCoreScript(t, dir, `echo run >> "`+runsFile+`"; exec sleep 30`)

	core := NewCore(fixedBinary(binary), config, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 30 * time.Millisecond
	core.backoffMax = 60 * time.Millisecond
	t.Cleanup(func() { _ = core.Stop() })

	// First confirm Stop() clears wanted and prevents wait() from respawning after SIGTERM.
	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("spawnLocked() failed: %v", err)
	}
	core.mu.Unlock()

	waitUntil(t, "first process start", 3*time.Second, func() bool {
		return readRunCount(runsFile) == 1
	})
	if err := core.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if status := core.Status(); status.Wanted || core.Running() {
		t.Fatalf("after Stop(): wanted=%v running=%v, want false, false", status.Wanted, core.Running())
	}
	time.Sleep(150 * time.Millisecond)
	if got := readRunCount(runsFile); got != 1 {
		t.Fatalf("run count after Stop() while running = %d, want 1", got)
	}

	// Regression contrast: terminate() alone leaves wanted=true, so wait() respawns.
	if err := os.Remove(runsFile); err != nil {
		t.Fatal(err)
	}
	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("second spawnLocked() failed: %v", err)
	}
	core.mu.Unlock()

	waitUntil(t, "contrast process start", 3*time.Second, func() bool {
		return readRunCount(runsFile) == 1
	})
	if err := core.terminate(); err != nil {
		t.Fatalf("terminate() failed: %v", err)
	}
	if !core.Status().Wanted {
		t.Fatal("terminate() unexpectedly cleared wanted")
	}
	waitUntil(t, "terminate() to trigger respawn", 3*time.Second, func() bool {
		return readRunCount(runsFile) >= 2
	})
	if err := core.Stop(); err != nil {
		t.Fatalf("cleanup Stop() failed: %v", err)
	}
}

func TestCoreStopVsTerminateInBackoff(t *testing.T) {
	dir := t.TempDir()
	runsFile := filepath.Join(dir, "runs.log")
	binary, config := writeFakeCoreScript(t, dir, `echo run >> "`+runsFile+`"; exit 1`)

	core := NewCore(fixedBinary(binary), config, dir, "127.0.0.1:1", "secret")
	core.backoffMin = 30 * time.Second
	core.backoffMax = time.Minute
	t.Cleanup(func() { _ = core.Stop() })

	core.mu.Lock()
	core.wanted = true
	core.advanceGenerationLocked()
	gen := core.restartGen
	stopCh := core.stopChannelLocked()
	core.mu.Unlock()

	exited := make(chan struct{})
	go func() {
		core.restartAfterCrash(gen, 0, stopCh)
		close(exited)
	}()

	waitUntil(t, "backoff wait started", 2*time.Second, func() bool {
		core.mu.Lock()
		defer core.mu.Unlock()
		return core.restartDelay == 30*time.Second
	})

	// terminate() is a no-op when command == nil and leaves the backoff goroutine alive.
	if err := core.terminate(); err != nil {
		t.Fatalf("terminate() during backoff failed: %v", err)
	}
	if !core.Status().Wanted {
		t.Fatal("terminate() unexpectedly cleared wanted during backoff")
	}
	select {
	case <-exited:
		t.Fatal("terminate() unexpectedly stopped backoff goroutine")
	case <-time.After(50 * time.Millisecond):
	}

	// Stop() clears wanted, closes stopCh, and exits the backoff goroutine immediately.
	if err := core.Stop(); err != nil {
		t.Fatalf("Stop() during backoff failed: %v", err)
	}
	if core.Status().Wanted {
		t.Fatal("Stop() did not clear wanted during backoff")
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("Stop() did not terminate backoff goroutine")
	}
	if got := readRunCount(runsFile); got != 0 {
		t.Fatalf("backoff spawned %d processes after Stop(), want 0", got)
	}
}

func TestLineBufferRedactionAndConcurrentRace(t *testing.T) {
	buf := newLineBuffer(logBufferLines)
	input := []string{"abc", "node-secret-password", "node-secret-password", "longer-node-secret-password"}
	buf.SetSecrets(input)
	// Mutating the caller slice must not affect the stored secret list.
	input[1] = "mutated-secret-value"

	_, err := buf.Write([]byte(
		"\x1b[31mINFO node password=longer-node-secret-password\x1b[0m\r\n" +
			"INFO second password=node-secret-password\n" +
			"INFO header Authorization: Bearer bearer-secret-token\n" +
			"INFO proxy Proxy-Authorization: Basic cHJveHk6cGFzcw==\n" +
			"INFO normal line with short literal abc and salamander\n",
	))
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"INFO node password=" + maskSecret("longer-node-secret-password"),
		"INFO second password=" + maskSecret("node-secret-password"),
		"INFO header Authorization: Bearer " + maskSecret("bearer-secret-token"),
		"INFO proxy Proxy-Authorization: Basic " + maskSecret("cHJveHk6cGFzcw=="),
		"INFO normal line with short literal abc and salamander",
	}
	if got := buf.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("buf.Lines() =\n%#v\nwant\n%#v", got, want)
	}

	// Concurrent SetSecrets, Write, Lines and LinesSince must remain race-free.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 100 {
				buf.SetSecrets([]string{fmt.Sprintf("secret-%d-%d-value", id, j), "short", "node-secret-password"})
			}
		}(i)
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 100 {
				_, _ = fmt.Fprintf(buf, "w=%d i=%d secret-0-%d-value Authorization: Bearer tok-%d-%d\n", id, j, j, id, j)
			}
		}(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var seq uint64
			for {
				lines, next := buf.LinesSince(seq)
				if next < seq {
					t.Errorf("non-monotonic seq: %d < %d", next, seq)
					return
				}
				if lines == nil {
					t.Error("LinesSince returned nil slice")
					return
				}
				seq = next
				_ = buf.Lines()
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	// Wait for the 4 writers (400 lines on top of the 5 initial lines) to finish.
	waitUntil(t, "concurrent redaction writes", 5*time.Second, func() bool {
		_, next := buf.LinesSince(0)
		return next >= 405
	})
	close(stop)
	wg.Wait()
}

func TestCoreLogRedactionEndToEnd(t *testing.T) {
	dir := t.TempDir()
	missingConfig := filepath.Join(dir, "missing.json")
	clashSecret := "clash-api-super-secret-token"

	// NewCore pre-injects clash secret even before config.json exists.
	coreNoCfg := NewCore(fixedBinary("true"), missingConfig, dir, "127.0.0.1:1", clashSecret)
	_, _ = coreNoCfg.logs.Write([]byte("WARN leaked " + clashSecret + "\n"))
	if got := coreNoCfg.lastLogLine(); strings.Contains(got, clashSecret) {
		t.Fatalf("lastLogLine leaked clash secret before config existed: %q", got)
	}

	const (
		proxyPass  = "inbound-proxy-pass-987654"
		nodeUUID   = "00000000-0000-4000-8000-000000000001"
		nodePass   = "outbound-node-password-xyz"
		publicKey  = "reality-public-key-secret-value"
		privateKey = "wg-private-key-secret-value"
		hy1Obfs    = "hy1-obfs-plain-secret"
		hy2ObfsPwd = "hy2-salamander-obfs-pass"
		authVal    = "configured-auth-value-123"
		proxyAuth  = "configured-proxy-auth-456"
		cookieVal  = "session=configured-cookie-789"
		bearerVal  = "runtime-bearer-token-value"
		rawAuthVal = "runtime-raw-auth-header-val"
		shortVal   = "abc"
	)

	configPath := filepath.Join(dir, "config.json")
	configJSON := `{
  "inbounds": [
    {"type": "mixed", "users": [{"username": "alice", "password": "` + proxyPass + `"}]}
  ],
  "outbounds": [
    {"type": "vless", "uuid": "` + nodeUUID + `", "password": "` + nodePass + `", "tls": {"reality": {"public_key": "` + publicKey + `", "short_id": "` + shortVal + `"}}},
    {"type": "wireguard", "private_key": "` + privateKey + `"},
    {"type": "hysteria", "obfs": "` + hy1Obfs + `"},
    {"type": "hysteria2", "obfs": {"type": "salamander", "password": "` + hy2ObfsPwd + `"}},
    {"type": "http", "headers": {"Authorization": "` + authVal + `", "Proxy-Authorization": "` + proxyAuth + `", "Cookie": "` + cookieVal + `"}}
  ],
  "experimental": {
    "clash_api": {"secret": "` + clashSecret + `"}
  }
}`
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	binaryPath := filepath.Join(dir, "fake-sing-box")
	script := `#!/bin/sh
echo "INFO normal startup line with short ` + shortVal + ` and obfs type salamander"
echo "DEBUG proxyPass=` + proxyPass + ` uuid=` + nodeUUID + ` pass=` + nodePass + `"
echo "DEBUG pub=` + publicKey + ` priv=` + privateKey + ` clash=` + clashSecret + `"
echo "DEBUG hy1=` + hy1Obfs + ` hy2=` + hy2ObfsPwd + ` cookie=` + cookieVal + `"
echo "DEBUG auth=` + authVal + ` proxy_auth=` + proxyAuth + `"
echo "DEBUG Bearer ` + bearerVal + `"
echo "DEBUG Authorization: ` + rawAuthVal + `"
echo "ERROR Proxy-Authorization: Basic cHJveHk6cGFzcw=="
exit 1
`
	if err := os.WriteFile(binaryPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	core := NewCore(fixedBinary(binaryPath), configPath, dir, "127.0.0.1:1", clashSecret)
	t.Cleanup(func() { _ = core.Stop() })

	// Update config with a newer secret after NewCore to verify spawnLocked() refreshes secrets.
	rotatedPass := "rotated-proxy-pass-value-999"
	updatedConfig := strings.Replace(configJSON, proxyPass, rotatedPass, 1)
	if err := os.WriteFile(configPath, []byte(updatedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	updatedScript := strings.Replace(script, proxyPass, rotatedPass, 1)
	if err := os.WriteFile(binaryPath, []byte(updatedScript), 0o700); err != nil {
		t.Fatal(err)
	}

	core.mu.Lock()
	core.wanted = false
	core.advanceGenerationLocked()
	if err := core.spawnLocked(); err != nil {
		core.mu.Unlock()
		t.Fatalf("spawnLocked() failed: %v", err)
	}
	done := core.done
	core.mu.Unlock()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fake sing-box did not exit")
	}

	forbidden := []string{
		rotatedPass,
		nodeUUID,
		nodePass,
		publicKey,
		privateKey,
		clashSecret,
		hy1Obfs,
		hy2ObfsPwd,
		cookieVal,
		authVal,
		proxyAuth,
		bearerVal,
		rawAuthVal,
		"cHJveHk6cGFzcw==",
	}
	checkScrubbed := func(label, text string) {
		t.Helper()
		for _, secret := range forbidden {
			if strings.Contains(text, secret) {
				t.Errorf("%s leaked secret %q:\n%s", label, secret, text)
			}
		}
		if !strings.Contains(text, "salamander") {
			t.Errorf("%s altered non-secret salamander:\n%s", label, text)
		}
		if !strings.Contains(text, "short "+shortVal) {
			t.Errorf("%s altered short literal %q:\n%s", label, shortVal, text)
		}
	}

	last := core.lastLogLine()
	if strings.Contains(last, "cHJveHk6cGFzcw==") || !strings.Contains(last, maskSecret("cHJveHk6cGFzcw==")) {
		t.Fatalf("lastLogLine() = %q, expected redacted Proxy-Authorization", last)
	}
	checkScrubbed("core.Logs()", strings.Join(core.Logs(), "\n"))

	sinceLines, nextSeq := core.LogsSince(0)
	if nextSeq == 0 || len(sinceLines) == 0 {
		t.Fatalf("LogsSince(0) returned empty: lines=%v nextSeq=%d", sinceLines, nextSeq)
	}
	checkScrubbed("core.LogsSince(0)", strings.Join(sinceLines, "\n"))

	handler := (&Server{app: &App{core: core}}).Handler()
	for _, path := range []string{"/api/logs", "/api/logs?since=0"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "127.0.0.1:8091"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		var payload struct {
			Lines []string `json:"lines"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", path, err)
		}
		checkScrubbed("GET "+path, strings.Join(payload.Lines, "\n"))
	}
}

func TestClashRequestAndMethodsSanitizeSecret(t *testing.T) {
	const secret = "test-clash-secret-value-9999"
	var status atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(status.Load())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code >= 300 {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"message": "upstream echoed secret: " + secret,
			})
			return
		}
		_, _ = w.Write([]byte(`{"delay":123`))
	}))
	defer server.Close()

	core := NewCore(fixedBinary("true"), "", t.TempDir(), strings.TrimPrefix(server.URL, "http://"), secret)
	t.Cleanup(func() { _ = core.terminate() })
	ctx := context.Background()

	assertSanitizedClashError := func(t *testing.T, label string, err error, wantStatus int) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error, got nil", label)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s leaked secret: %q", label, err.Error())
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("%s missing [REDACTED]: %q", label, err.Error())
		}
		var apiErr *clashError
		if !errors.As(err, &apiErr) || apiErr.status != wantStatus {
			t.Fatalf("%s err = %#v, want *clashError with status %d", label, err, wantStatus)
		}
	}

	status.Store(http.StatusUnauthorized)
	assertSanitizedClashError(t, "SelectNode 401", core.SelectNode(ctx, "node-a"), http.StatusUnauthorized)
	if delay, err := core.Delay(ctx, "node-a", "https://example.com", time.Second); delay != -1 {
		t.Fatalf("Delay 401 delay = %d, want -1", delay)
	} else {
		assertSanitizedClashError(t, "Delay 401", err, http.StatusUnauthorized)
	}
	if _, err := core.Group(ctx, tagProxy); err == nil {
		t.Fatal("Group 401: expected error")
	} else {
		assertSanitizedClashError(t, "Group 401", err, http.StatusUnauthorized)
	}

	status.Store(http.StatusNotFound)
	if delay, err := core.Delay(ctx, "node-a", "https://example.com", time.Second); delay != -1 {
		t.Fatalf("Delay 404 delay = %d, want -1", delay)
	} else {
		assertSanitizedClashError(t, "Delay 404", err, http.StatusNotFound)
	}

	status.Store(http.StatusInternalServerError)
	assertSanitizedClashError(t, "SelectNode 500", core.SelectNode(ctx, "node-a"), http.StatusInternalServerError)
	assertSanitizedClashError(t, "Group 500", func() error {
		_, err := core.Group(ctx, tagProxy)
		return err
	}(), http.StatusInternalServerError)
	// Delay keeps returning (-1, nil) for upstream statuses other than 401 and 404.
	if delay, err := core.Delay(ctx, "node-a", "https://example.com", time.Second); delay != -1 || err != nil {
		t.Fatalf("Delay 500 = (%d, %v), want (-1, nil)", delay, err)
	}

	status.Store(http.StatusOK)
	var out map[string]any
	if err := core.clashRequest(ctx, http.MethodGet, "/version", nil, &out); err == nil {
		t.Fatal("expected JSON unmarshal error")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("unmarshal error leaked secret: %q", err.Error())
	}

	// Force http.NewRequestWithContext to fail with the secret present in the URL.
	err := core.clashRequest(ctx, http.MethodGet, "/bad\x7f"+secret, nil, nil)
	if err == nil {
		t.Fatal("expected NewRequestWithContext error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("request construction error leaked secret: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("request construction error missing [REDACTED]: %q", err.Error())
	}
}
