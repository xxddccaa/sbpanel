package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLogsBufferLinesSinceAndCoreCompatibility(t *testing.T) {
	buf := newLineBuffer(logBufferLines)

	// Empty buffer: since=0 and since>0 both return non-nil empty slice and nextSeq=0.
	lines, next := buf.LinesSince(0)
	if lines == nil || len(lines) != 0 || next != 0 {
		t.Fatalf("empty since=0: lines=%#v next=%d, want []string{}, 0", lines, next)
	}
	lines, next = buf.LinesSince(42)
	if lines == nil || len(lines) != 0 || next != 0 {
		t.Fatalf("empty since=42: lines=%#v next=%d, want []string{}, 0", lines, next)
	}

	// Write incomplete line followed by complete lines (including CRLF and ANSI escape).
	if _, err := buf.Write([]byte("part1-")); err != nil {
		t.Fatal(err)
	}
	lines, next = buf.LinesSince(0)
	if len(lines) != 0 || next != 0 {
		t.Fatalf("partial line should not advance seq: lines=%#v next=%d", lines, next)
	}
	if _, err := buf.Write([]byte("end\r\n\x1b[32mline-2\x1b[0m\nline-3\n")); err != nil {
		t.Fatal(err)
	}

	wantAll := []string{"part1-end", "line-2", "line-3"}
	lines, next = buf.LinesSince(0)
	if next != 3 || !reflect.DeepEqual(lines, wantAll) {
		t.Fatalf("since=0: lines=%v next=%d, want %v, 3", lines, next, wantAll)
	}

	// Mutating returned slice must not corrupt buffer state.
	lines[0] = "mutated"
	if got := buf.Lines(); !reflect.DeepEqual(got, wantAll) {
		t.Fatalf("buffer mutated via returned slice: %v", got)
	}

	// Incremental slice: (1, 3] -> line-2, line-3.
	lines, next = buf.LinesSince(1)
	if next != 3 || !reflect.DeepEqual(lines, []string{"line-2", "line-3"}) {
		t.Fatalf("since=1: lines=%v next=%d", lines, next)
	}

	// since == nextSeq and since > nextSeq return non-nil empty slice.
	for _, since := range []uint64{3, 4, 999} {
		lines, next = buf.LinesSince(since)
		if lines == nil || len(lines) != 0 || next != 3 {
			t.Fatalf("since=%d: lines=%#v next=%d, want []string{}, 3", since, lines, next)
		}
	}

	// Ring overflow beyond 500 lines: total 505 lines -> retained seqs (5, 505].
	for i := 4; i <= 505; i++ {
		if _, err := fmt.Fprintf(buf, "line-%d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	if got := buf.Lines(); len(got) != logBufferLines || got[0] != "line-6" || got[len(got)-1] != "line-505" {
		t.Fatalf("ring buffer Lines() len=%d first=%q last=%q", len(got), got[0], got[len(got)-1])
	}

	// Stale since (earlier than oldest=5) returns full retained buffer copy.
	for _, staleSince := range []uint64{0, 2, 5} {
		lines, next = buf.LinesSince(staleSince)
		if next != 505 || len(lines) != logBufferLines || lines[0] != "line-6" || lines[len(lines)-1] != "line-505" {
			t.Fatalf("overflow since=%d: len=%d next=%d first=%q last=%q", staleSince, len(lines), next, lines[0], lines[len(lines)-1])
		}
	}

	// In-window since after overflow.
	lines, next = buf.LinesSince(503)
	if next != 505 || !reflect.DeepEqual(lines, []string{"line-504", "line-505"}) {
		t.Fatalf("overflow since=503: lines=%v next=%d", lines, next)
	}
	lines, next = buf.LinesSince(505)
	if lines == nil || len(lines) != 0 || next != 505 {
		t.Fatalf("overflow since=505: lines=%#v next=%d", lines, next)
	}

	// Core.LogsSince on zero-value Core with nil logs does not panic.
	zeroCore := &Core{}
	lines, next = zeroCore.LogsSince(0)
	if lines == nil || len(lines) != 0 || next != 0 {
		t.Fatalf("zeroCore.LogsSince(0) = %#v, %d", lines, next)
	}
}

func TestLogsBufferConcurrentReadWriteRace(t *testing.T) {
	dir := t.TempDir()
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, "127.0.0.1:19090", "secret")

	var wg sync.WaitGroup
	const writers = 4
	const linesPerWriter = 200
	for w := range writers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range linesPerWriter {
				_, _ = fmt.Fprintf(core.logs, "writer-%d line-%d\n", id, i)
			}
		}(w)
	}

	done := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var seq uint64
			for {
				lines, next := core.LogsSince(seq)
				if next < seq {
					t.Errorf("non-monotonic seq: %d < %d", next, seq)
					return
				}
				if lines == nil {
					t.Error("LogsSince returned nil slice")
					return
				}
				seq = next
				_ = core.Logs()
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}

	// Wait until all writers finish, then signal readers.
	total := uint64(writers * linesPerWriter)
	waitUntil(t, "all log lines written", 5*1e9, func() bool {
		_, next := core.LogsSince(total)
		return next == total
	})
	close(done)
	wg.Wait()

	lines, next := core.LogsSince(0)
	if next != total || len(lines) != logBufferLines {
		t.Fatalf("final LogsSince(0): len=%d next=%d, want %d, %d", len(lines), next, logBufferLines, total)
	}
}

func TestLogsHTTPHandlerCompatibilityAndIncremental(t *testing.T) {
	srv, app, _ := newTestServer(t, nil, nil)
	handler := srv.Handler()

	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "127.0.0.1:8091"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Empty buffer with ?since=0 must return JSON array [] (not null) and no-store header.
	rec := call("/api/logs?since=0")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs?since=0 = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if !strings.Contains(rec.Body.String(), `"lines":[]`) {
		t.Fatalf("empty ?since=0 body = %s, want empty JSON array []", rec.Body.String())
	}

	_, _ = app.core.logs.Write([]byte("alpha\nbeta\n"))

	// Legacy GET /api/logs without since preserves exact {"lines":[...]} schema (no nextSeq).
	rec = call("/api/logs")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs = %d %s", rec.Code, rec.Body.String())
	}
	var legacy map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &legacy); err != nil {
		t.Fatal(err)
	}
	if _, hasNext := legacy["nextSeq"]; hasNext {
		t.Fatalf("legacy GET /api/logs unexpectedly included nextSeq: %s", rec.Body.String())
	}
	var legacyTyped struct {
		Lines []string `json:"lines"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &legacyTyped); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(legacyTyped.Lines, []string{"alpha", "beta"}) {
		t.Fatalf("legacy lines = %v, want [alpha beta]", legacyTyped.Lines)
	}

	// Incremental fetch from 0, then append one line and fetch from previous nextSeq.
	rec = call("/api/logs?since=0")
	var page1 struct {
		NextSeq uint64   `json:"nextSeq"`
		Lines   []string `json:"lines"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page1); err != nil {
		t.Fatal(err)
	}
	if page1.NextSeq != 2 || !reflect.DeepEqual(page1.Lines, []string{"alpha", "beta"}) {
		t.Fatalf("page1 = %+v", page1)
	}

	_, _ = app.core.logs.Write([]byte("gamma\n"))
	rec = call("/api/logs?since=2")
	var page2 struct {
		NextSeq uint64   `json:"nextSeq"`
		Lines   []string `json:"lines"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page2); err != nil {
		t.Fatal(err)
	}
	if page2.NextSeq != 3 || !reflect.DeepEqual(page2.Lines, []string{"gamma"}) {
		t.Fatalf("page2 = %+v", page2)
	}

	// Caught up: ?since=3 returns empty array [].
	rec = call("/api/logs?since=3")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"lines":[]`) {
		t.Fatalf("caught-up response = %d %s", rec.Code, rec.Body.String())
	}

	// Invalid since values return 400 Bad Request.
	for _, bad := range []string{
		"/api/logs?since=",
		"/api/logs?since=-1",
		"/api/logs?since=abc",
		"/api/logs?since=%2B1",
		"/api/logs?since=1&since=2",
		"/api/logs?since=999999999999999999999999999999",
	} {
		rec = call(bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d %s, want 400", bad, rec.Code, rec.Body.String())
		}
	}
}

func TestConnectionsCoreClient(t *testing.T) {
	const secret = "clash-super-secret-xyz"
	var (
		mu             sync.Mutex
		closedIDs      []string
		closedAll      int
		nextStatus     int
		nextErrBody    string
		nullConnsReply bool
		newTCPConns    atomic.Int64
	)

	mockClash := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"unauthorized: bad token ` + secret + `"}`))
			return
		}
		mu.Lock()
		status := nextStatus
		errBody := nextErrBody
		nullReply := nullConnsReply
		mu.Unlock()

		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(errBody))
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			w.Header().Set("Content-Type", "application/json")
			if nullReply {
				_, _ = w.Write([]byte(`{"downloadTotal":0,"uploadTotal":0,"connections":null}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"downloadTotal": 1048576,
				"uploadTotal": 262144,
				"connections": [
					{
						"id": "conn-1",
						"metadata": {
							"network": "tcp",
							"type": "mixed",
							"sourceIP": "127.0.0.1",
							"sourcePort": "54321",
							"destinationIP": "93.184.216.34",
							"destinationPort": "443",
							"host": "example.com",
							"processPath": "/usr/bin/curl"
						},
						"upload": 1024,
						"download": 4096,
						"start": "2026-12-25T16:00:00Z",
						"chains": ["HK-01", "proxy"],
						"rule": "domain_suffix",
						"rulePayload": "example.com"
					},
					{
						"id": "conn-2",
						"metadata": {"network": "udp", "destinationIP": "1.1.1.1", "destinationPort": "53"},
						"upload": 64,
						"download": 128,
						"start": "2026-12-25T16:01:00Z",
						"chains": null,
						"rule": "final",
						"rulePayload": ""
					}
				]
			}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			mu.Lock()
			closedAll++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			closedIDs = append(closedIDs, r.URL.EscapedPath())
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	mockClash.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newTCPConns.Add(1)
		}
	}
	mockClash.Start()
	defer mockClash.Close()

	dir := t.TempDir()
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, strings.TrimPrefix(mockClash.URL, "http://"), secret)
	ctx := context.Background()

	// Snapshot parsing + non-nil Chains normalization.
	snap, err := core.Connections(ctx)
	if err != nil {
		t.Fatalf("Connections failed: %v", err)
	}
	if snap.DownloadTotal != 1048576 || snap.UploadTotal != 262144 || len(snap.Connections) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	first := snap.Connections[0]
	if first.ID != "conn-1" || first.Metadata.Host != "example.com" || first.Metadata.ProcessPath != "/usr/bin/curl" ||
		first.Metadata.SourceIP != "127.0.0.1" || first.Metadata.SourcePort != "54321" ||
		first.Metadata.DestinationIP != "93.184.216.34" || first.Metadata.DestinationPort != "443" ||
		first.Metadata.Network != "tcp" || first.Metadata.Type != "mixed" ||
		first.Rule != "domain_suffix" || first.RulePayload != "example.com" ||
		!reflect.DeepEqual(first.Chains, []string{"HK-01", "proxy"}) {
		t.Fatalf("unexpected first connection: %+v", first)
	}
	if snap.Connections[1].Chains == nil || len(snap.Connections[1].Chains) != 0 {
		t.Fatalf("expected non-nil empty Chains slice, got %#v", snap.Connections[1].Chains)
	}

	// Null connections list from Clash API normalized to non-nil empty slice.
	mu.Lock()
	nullConnsReply = true
	mu.Unlock()
	emptySnap, err := core.Connections(ctx)
	if err != nil {
		t.Fatalf("Connections(null) failed: %v", err)
	}
	if emptySnap.Connections == nil || len(emptySnap.Connections) != 0 {
		t.Fatalf("expected non-nil empty connections slice, got %#v", emptySnap.Connections)
	}
	mu.Lock()
	nullConnsReply = false
	mu.Unlock()

	// CloseConnection URL escaping and blank/control ID rejection.
	if err := core.CloseConnection(ctx, ""); !errors.Is(err, errInvalidConnectionID) {
		t.Fatalf("empty id err = %v, want errInvalidConnectionID", err)
	}
	if err := core.CloseConnection(ctx, "   \t "); !errors.Is(err, errInvalidConnectionID) {
		t.Fatalf("blank id err = %v, want errInvalidConnectionID", err)
	}
	if err := core.CloseConnection(ctx, "bad\nid"); !errors.Is(err, errInvalidConnectionID) {
		t.Fatalf("control-char id err = %v, want errInvalidConnectionID", err)
	}
	if err := core.CloseConnection(ctx, "conn/1?x=2 a"); err != nil {
		t.Fatalf("CloseConnection escaped id failed: %v", err)
	}
	if err := core.CloseAllConnections(ctx); err != nil {
		t.Fatalf("CloseAllConnections failed: %v", err)
	}

	mu.Lock()
	gotClosedIDs := append([]string(nil), closedIDs...)
	gotClosedAll := closedAll
	mu.Unlock()
	if !reflect.DeepEqual(gotClosedIDs, []string{"/connections/conn%2F1%3Fx=2%20a"}) {
		t.Fatalf("closed escaped paths = %v, want [/connections/conn%%2F1%%3Fx=2%%20a]", gotClosedIDs)
	}
	if gotClosedAll != 1 {
		t.Fatalf("closedAll = %d, want 1", gotClosedAll)
	}

	// Reused persistent HTTP client across multiple calls (single keep-alive TCP connection).
	if conns := newTCPConns.Load(); conns != 1 {
		t.Fatalf("opened %d TCP connections across Clash API calls, want 1", conns)
	}

	// Upstream 404 and 500 error handling + secret redaction.
	mu.Lock()
	nextStatus = http.StatusNotFound
	nextErrBody = `{"message":"connection not found"}`
	mu.Unlock()
	err = core.CloseConnection(ctx, "missing")
	var apiErr *clashError
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusNotFound {
		t.Fatalf("404 err = %v, want *clashError(404)", err)
	}

	mu.Lock()
	nextStatus = http.StatusInternalServerError
	nextErrBody = `{"message":"boom with ` + secret + ` inside"}`
	mu.Unlock()
	err = core.CloseAllConnections(ctx)
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusInternalServerError {
		t.Fatalf("500 err = %v, want *clashError(500)", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked Clash secret: %q", err.Error())
	}

	// Wrong secret returns 401 and still scrubs secret.
	wrongCore := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, strings.TrimPrefix(mockClash.URL, "http://"), "wrong-secret")
	mu.Lock()
	nextStatus = 0
	mu.Unlock()
	if _, err := wrongCore.Connections(ctx); !errors.As(err, &apiErr) || apiErr.status != http.StatusUnauthorized {
		t.Fatalf("401 err = %v, want *clashError(401)", err)
	}

	// Unreachable Clash API returns errCoreNotRunning.
	deadCore := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", secret)
	if _, err := deadCore.Connections(ctx); !errors.Is(err, errCoreNotRunning) {
		t.Fatalf("unreachable Connections err = %v, want errCoreNotRunning", err)
	}
	if err := deadCore.CloseConnection(ctx, "c1"); !errors.Is(err, errCoreNotRunning) {
		t.Fatalf("unreachable CloseConnection err = %v, want errCoreNotRunning", err)
	}
}

func TestConnectionsHTTPHandlersAndSecurityGuards(t *testing.T) {
	const secret = "super-secret-clash-token-12345"
	var (
		mu             sync.Mutex
		upstreamStatus int
		upstreamBody   string
		deletedPaths   []string
		deletedAll     int
	)
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		status := upstreamStatus
		body := upstreamBody
		mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"downloadTotal": 2048,
				"uploadTotal": 512,
				"connections": [{
					"id": "abc-123",
					"metadata": {"network": "tcp", "host": "github.com", "destinationPort": "443"},
					"upload": 128,
					"download": 512,
					"start": "2026-12-25T16:05:00Z",
					"chains": ["JP-01", "proxy"],
					"rule": "final",
					"rulePayload": ""
				}]
			}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			mu.Lock()
			deletedAll++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			deletedPaths = append(deletedPaths, r.URL.EscapedPath())
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockClash.Close()

	srv, app, _ := newTestServer(t, nil, nil)
	app.core.clashAddr = strings.TrimPrefix(mockClash.URL, "http://")
	handler := srv.Handler()

	doReq := func(method, path string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Host = "127.0.0.1:8091"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	csrfHeaders := map[string]string{csrfHeader: "1"}

	// 1. Core not running: GET returns 200 {running:false, connections:[]} without erroring; DELETE returns 400.
	rec := doReq(http.MethodGet, "/api/connections", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/connections (stopped) = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var stoppedView ConnectionsView
	if err := json.Unmarshal(rec.Body.Bytes(), &stoppedView); err != nil {
		t.Fatal(err)
	}
	if stoppedView.Running || stoppedView.Connections == nil || len(stoppedView.Connections) != 0 {
		t.Fatalf("stopped view = %+v", stoppedView)
	}
	if !strings.Contains(rec.Body.String(), `"connections":[]`) {
		t.Fatalf("stopped view JSON should have []: %s", rec.Body.String())
	}

	rec = doReq(http.MethodDelete, "/api/connections", csrfHeaders)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sing-box 没有在运行") {
		t.Fatalf("DELETE /api/connections (stopped) = %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodDelete, "/api/connections/abc-123", csrfHeaders)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sing-box 没有在运行") {
		t.Fatalf("DELETE /api/connections/abc-123 (stopped) = %d %s", rec.Code, rec.Body.String())
	}

	// 2. CSRF / cross-site guards on DELETE routes (missing X-SBPanel: 1 returns 403).
	for _, path := range []string{"/api/connections", "/api/connections/abc-123"} {
		rec = doReq(http.MethodDelete, path, nil)
		if rec.Code != http.StatusForbidden {
			t.Errorf("DELETE %s without CSRF header = %d, want 403", path, rec.Code)
		}
		rec = doReq(http.MethodDelete, path, map[string]string{
			csrfHeader:       "1",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("DELETE %s cross-site = %d, want 403", path, rec.Code)
		}
		rec = doReq(http.MethodDelete, path, map[string]string{
			csrfHeader: "1",
			"Origin":   "http://evil.example",
		})
		if rec.Code != http.StatusForbidden {
			t.Errorf("DELETE %s bad origin = %d, want 403", path, rec.Code)
		}
	}

	// 3. Mark core as running (pointing at mockClash) and exercise end-to-end GET & DELETE routes.
	app.core.mu.Lock()
	app.core.command = &exec.Cmd{}
	app.core.mu.Unlock()
	t.Cleanup(func() {
		app.core.mu.Lock()
		app.core.command = nil
		app.core.mu.Unlock()
	})

	rec = doReq(http.MethodGet, "/api/connections", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/connections (running) = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var runningView ConnectionsView
	if err := json.Unmarshal(rec.Body.Bytes(), &runningView); err != nil {
		t.Fatal(err)
	}
	if !runningView.Running || runningView.DownloadTotal != 2048 || runningView.UploadTotal != 512 || len(runningView.Connections) != 1 {
		t.Fatalf("running view = %+v", runningView)
	}
	if runningView.Connections[0].ID != "abc-123" || runningView.Connections[0].Metadata.Host != "github.com" {
		t.Fatalf("unexpected connection entry: %+v", runningView.Connections[0])
	}

	// Blank/whitespace id returns 400 Bad Request.
	rec = doReq(http.MethodDelete, "/api/connections/%20%20", csrfHeaders)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE blank id = %d %s, want 400", rec.Code, rec.Body.String())
	}

	// Single connection close with valid CSRF header.
	rec = doReq(http.MethodDelete, "/api/connections/abc-123", csrfHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/connections/abc-123 = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("DELETE Cache-Control = %q, want no-store", got)
	}

	// Close all connections with valid CSRF header.
	rec = doReq(http.MethodDelete, "/api/connections", csrfHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/connections = %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	gotDeletedPaths := append([]string(nil), deletedPaths...)
	gotDeletedAll := deletedAll
	mu.Unlock()
	if !reflect.DeepEqual(gotDeletedPaths, []string{"/connections/abc-123"}) || gotDeletedAll != 1 {
		t.Fatalf("deletedPaths=%v deletedAll=%d", gotDeletedPaths, gotDeletedAll)
	}

	// Upstream 404 maps to 404 Not Found.
	mu.Lock()
	upstreamStatus = http.StatusNotFound
	upstreamBody = `{"message":"not found"}`
	mu.Unlock()
	rec = doReq(http.MethodDelete, "/api/connections/gone", csrfHeaders)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing connection = %d %s, want 404", rec.Code, rec.Body.String())
	}

	// Upstream 500 maps to 502 Bad Gateway and never leaks ClashSecret.
	mu.Lock()
	upstreamStatus = http.StatusInternalServerError
	upstreamBody = `{"message":"internal failure ` + secret + `"}`
	mu.Unlock()
	rec = doReq(http.MethodGet, "/api/connections", nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("GET /api/connections 500 = %d %s, want 502", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("GET /api/connections leaked ClashSecret: %s", rec.Body.String())
	}
	rec = doReq(http.MethodDelete, "/api/connections", csrfHeaders)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("DELETE /api/connections 500 = %d %s, want 502", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("DELETE /api/connections leaked ClashSecret: %s", rec.Body.String())
	}
}
