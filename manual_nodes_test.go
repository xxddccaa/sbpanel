package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newManualTestApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	core := NewCore(fixedBinary("true"), filepath.Join(dir, "config.json"), dir, "127.0.0.1:1", "x")
	return NewApp(store, core, &fakeChecker{}, NewKernel("", filepath.Join(dir, "kernel")),
		AppPaths{Config: filepath.Join(dir, "config.json"), RuleSet: filepath.Join(dir, "rules"), Temp: dir})
}

const testTrojanLink = "trojan://pw@203.0.113.3:443?sni=t.example.com#tj"

func TestImportLinksCreatesGroupAndSkipsDuplicates(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()

	result, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink)
	if err != nil || result.Added != 2 || result.Skipped != 0 {
		t.Fatalf("first import = %+v, %v", result, err)
	}
	group := app.store.Snapshot().manualGroup()
	if group == nil || group.Name != manualGroupName || group.URL != "" || len(group.Nodes) != 2 {
		t.Fatalf("group = %+v", group)
	}
	if _, err := os.Stat(app.configPath); err != nil {
		t.Fatalf("config was not generated: %v", err)
	}

	// Same server under another name is the same node; a different server under a taken name is renamed.
	renamed := strings.Replace(testTrojanLink, "#tj", "#other-name", 1)
	different := "trojan://pw@203.0.113.99:443?sni=t.example.com#tj"
	result, err = app.ImportLinks(ctx, renamed+"\n"+different)
	if err != nil || result.Added != 1 || result.Skipped != 1 {
		t.Fatalf("second import = %+v, %v", result, err)
	}
	group = app.store.Snapshot().manualGroup()
	if len(group.Nodes) != 3 || group.Nodes[2].Tag != "tj 2" {
		t.Fatalf("nodes = %+v", group.Nodes)
	}
	if len(app.store.Snapshot().Subscriptions) != 1 {
		t.Fatal("imports must share one manual group")
	}
}

func TestImportLinksReportsFailuresWithoutEchoingLinks(t *testing.T) {
	app := newManualTestApp(t)
	result, err := app.ImportLinks(context.Background(), testTrojanLink+"\nvless://SECRETUUID@:443")
	if err != nil || result.Added != 1 || len(result.Failed) != 1 || !strings.HasPrefix(result.Failed[0], "第 2 条") {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if strings.Contains(strings.Join(result.Failed, ""), "SECRETUUID") {
		t.Fatal("failure text echoes the link")
	}

	_, err = app.ImportLinks(context.Background(), "just some text")
	if err == nil || !strings.Contains(err.Error(), "第 1 条") {
		t.Fatalf("all-invalid import should fail, got %v", err)
	}
	if _, err = app.ImportLinks(context.Background(), "  \n "); err == nil || !strings.Contains(err.Error(), "没有找到分享链接") {
		t.Fatalf("empty import should explain itself, got %v", err)
	}
}

func TestManualGroupIsSkippedByUpdatesAndEdits(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()

	if err := app.UpdateSubscription(ctx, group.ID); err != errManualGroup {
		t.Fatalf("update = %v", err)
	}
	if failures := app.UpdateAll(ctx); len(failures) != 0 {
		t.Fatalf("update-all must skip the manual group: %v", failures)
	}
	if !app.store.Snapshot().manualGroup().AttemptedAt.IsZero() {
		t.Fatal("manual group must never be marked as attempted")
	}
	if updateDue(&Subscription{Kind: subKindManual, IntervalHours: 1}, time.Now().Add(100*time.Hour)) {
		t.Fatal("the scheduler must not update the manual group")
	}
	input := SubscriptionInput{Name: "x", URL: "https://example.com/sub"}
	if err := app.EditSubscription(ctx, group.ID, input); err != errManualGroup {
		t.Fatalf("edit = %v", err)
	}
	if err := app.DeleteSubscription(ctx, group.ID); err != nil {
		t.Fatalf("deleting the whole group must work: %v", err)
	}
	if app.store.Snapshot().manualGroup() != nil {
		t.Fatal("group still there")
	}
}

func TestManualGroupDoesNotBlockSubscriptionWithSameName(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = append(state.Subscriptions, &Subscription{ID: "s1", Name: manualGroupName, URL: "https://example.com/a", Nodes: []Node{}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ImportLinks(ctx, testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	if group.Name != manualGroupName+" 2" {
		t.Fatalf("name = %q", group.Name)
	}
}

func TestDeleteNodeResetsSelectionAndDropsEmptyGroup(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	if err := app.Select(ctx, &NodeRef{SubID: group.ID, Tag: "tj"}); err != nil {
		t.Fatalf("a manual node must be selectable: %v", err)
	}

	if err := app.DeleteNode(ctx, group.ID, "tj"); err != nil {
		t.Fatal(err)
	}
	state := app.store.Snapshot()
	if state.Selected != nil || len(state.manualGroup().Nodes) != 1 {
		t.Fatalf("selected = %v, nodes = %d", state.Selected, len(state.manualGroup().Nodes))
	}
	if err := app.DeleteNode(ctx, group.ID, "tj"); err == nil {
		t.Fatal("deleting a missing node must fail")
	}
	if err := app.DeleteNode(ctx, group.ID, "by-hy2-30022"); err != nil {
		t.Fatal(err)
	}
	if app.store.Snapshot().manualGroup() != nil {
		t.Fatal("the empty manual group should be removed")
	}
	if _, err := os.Stat(app.configPath); !os.IsNotExist(err) {
		t.Fatalf("no nodes left, config should be removed: %v", err)
	}
}

func TestSelectRejectsNodeRemovedWithTheLastOne(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	ref := &NodeRef{SubID: group.ID, Tag: "tj"}
	if err := app.DeleteNode(ctx, group.ID, "tj"); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, ref); err == nil {
		t.Fatal("a stale page must not be able to select a deleted node")
	}
	if app.store.Snapshot().Selected != nil {
		t.Fatal("selection was written for a node that no longer exists")
	}
}

func TestDeleteNodeRefusesURLSubscriptions(t *testing.T) {
	app := newManualTestApp(t)
	if err := app.store.Update(func(state *State) error {
		sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
		sub.URL = "https://example.com/a"
		state.Subscriptions = append(state.Subscriptions, sub)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.DeleteNode(context.Background(), "s1", "hy2"); err == nil {
		t.Fatal("nodes of a URL subscription come from the server and must not be deleted one by one")
	}
}

func TestManualNodesAppearInViewAndSurviveRestart(t *testing.T) {
	app := newManualTestApp(t)
	if _, err := app.ImportLinks(context.Background(), testHy2Link); err != nil {
		t.Fatal(err)
	}
	view := app.View(context.Background())
	if len(view.Subscriptions) != 1 || view.Subscriptions[0].Kind != subKindManual || len(view.Subscriptions[0].Nodes) != 1 {
		t.Fatalf("view = %+v", view.Subscriptions)
	}

	reopened, err := OpenStore(app.store.path)
	if err != nil {
		t.Fatal(err)
	}
	group := reopened.Snapshot().manualGroup()
	if group == nil || group.UpdateVia != updateViaAuto || group.Nodes[0].Server != "203.0.113.7" {
		t.Fatalf("reloaded group = %+v", group)
	}
}

func TestNodeImportEndpoints(t *testing.T) {
	app := newManualTestApp(t)
	handler := (&Server{app: app}).Handler()
	post := func(path, body string, withHeader bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091"+path, strings.NewReader(body))
		if withHeader {
			request.Header.Set(csrfHeader, "1")
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	payload := func(links string) string {
		data, _ := json.Marshal(map[string]string{"links": links})
		return string(data)
	}

	if code := post("/api/nodes/import", payload(testTrojanLink), false).Code; code != http.StatusForbidden {
		t.Fatalf("import without the CSRF header = %d", code)
	}
	response := post("/api/nodes/import", payload(testTrojanLink+"\nnonsense"), true)
	var result ImportResult
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Added != 1 || len(result.Failed) != 1 {
		t.Fatalf("import = %d %s", response.Code, response.Body.String())
	}
	if response := post("/api/nodes/import", payload("nonsense"), true); response.Code != http.StatusBadRequest {
		t.Fatalf("all-invalid import = %d", response.Code)
	}

	group := app.store.Snapshot().manualGroup()
	body, _ := json.Marshal(map[string]string{"subId": group.ID, "tag": "tj"})
	if code := post("/api/nodes/delete", string(body), true).Code; code != http.StatusOK {
		t.Fatalf("delete = %d", code)
	}
	if app.store.Snapshot().manualGroup() != nil {
		t.Fatal("node not deleted")
	}
}

func TestSelectRejectsNodeMissingFromStoredState(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testTrojanLink+"\n"+testHy2Link); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	// Remove the node behind the app's back, the way a failed apply leaves things:
	// the tag table still lists it, the stored state does not.
	if err := app.store.Update(func(state *State) error {
		state.manualGroup().Nodes = state.manualGroup().Nodes[1:]
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Select(ctx, &NodeRef{SubID: group.ID, Tag: "tj"}); err == nil {
		t.Fatal("Select must check the stored state, not only the cached tag table")
	}
	if app.store.Snapshot().Selected != nil {
		t.Fatal("selection written for a node that is not stored")
	}
}

// fakeClash answers delay requests. gate(tag, n) may block the n-th request for a tag
// (counted from 1) and returns the delay to report for it.
type fakeClash struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  map[string]int
	gate   func(tag string, n int) int
}

func newFakeClash(t *testing.T, gate func(tag string, n int) int) *fakeClash {
	t.Helper()
	clash := &fakeClash{calls: map[string]int{}, gate: gate}
	clash.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/proxies/"), "/")[0]
		clash.mu.Lock()
		clash.calls[tag]++
		n := clash.calls[tag]
		clash.mu.Unlock()
		fmt.Fprintf(w, `{"delay": %d}`, clash.gate(tag, n))
	}))
	t.Cleanup(clash.server.Close)
	return clash
}

// waitFor fails the test instead of hanging when a request never arrives.
func waitFor(t *testing.T, what string, channel <-chan struct{}) {
	t.Helper()
	select {
	case <-channel:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func newDelayTestApp(t *testing.T, clash *fakeClash) *App {
	t.Helper()
	app := newManualTestApp(t)
	app.core.clashAddr = strings.TrimPrefix(clash.server.URL, "http://")
	app.core.command = &exec.Cmd{} // only Running() looks at it
	return app
}

// The stored node was replaced but no new config reached the core (a failed apply leaves
// exactly that). The core still answers for the old server, so the result must not be
// shown for the node the state now holds.
func TestDelayResultIsDroppedWhenStoredNodeWasReplacedDuringTest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	open := func() { releaseOnce.Do(func() { close(release) }) }
	clash := newFakeClash(t, func(tag string, _ int) int {
		if tag == "tj" {
			close(started)
			<-release
		}
		return 42
	})
	// Registered after newFakeClash, so it runs first: a blocked handler must be
	// released before the server waits for it to finish.
	t.Cleanup(open)

	app := newDelayTestApp(t, clash)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()

	done := make(chan error, 1)
	go func() { done <- app.TestDelays(ctx) }()
	waitFor(t, "the delay request for tj", started)
	replacement := mustParseLink(t, "trojan://pw@203.0.113.99:443?sni=t.example.com#tj")
	if err := app.store.Update(func(state *State) error {
		nodes := state.manualGroup().Nodes
		for i := range nodes {
			if nodes[i].Tag == "tj" {
				nodes[i] = replacement
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	open()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TestDelays did not finish")
	}

	app.mu.Lock()
	defer app.mu.Unlock()
	if _, ok := app.delays[nodeKey{SubID: group.ID, Tag: "tj"}]; ok {
		t.Fatal("the old node's delay was recorded for the replacement")
	}
	if result, ok := app.delays[nodeKey{SubID: group.ID, Tag: "by-hy2-30022"}]; !ok || result.Delay != 42 {
		t.Fatalf("an unchanged node keeps its result: %+v %v", result, ok)
	}
}

// A queued delay request names a sing-box tag. When a change to the node list may have
// moved tags to other nodes while the test runs, the whole batch is discarded and the
// user is told to test again; the API must not answer "ok" with nothing stored.
func TestDelayResultsAreDroppedAndReportedWhenTagsMoveDuringTest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	open := func() { releaseOnce.Do(func() { close(release) }) }
	clash := newFakeClash(t, func(tag string, _ int) int {
		if tag == "tj" {
			close(started)
			<-release
		}
		return 731
	})
	t.Cleanup(open)

	app := newDelayTestApp(t, clash)
	handler := (&Server{app: app}).Handler()
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()

	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/delay-test", nil)
	request.Header.Set(csrfHeader, "1")
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(recorder, request)
		close(done)
	}()
	waitFor(t, "the delay request for tj", started)
	if err := app.DeleteNode(ctx, group.ID, "tj"); err != nil {
		t.Fatal(err)
	}
	if result, err := app.ImportLinks(ctx, "trojan://pw@203.0.113.99:443?sni=t.example.com#tj"); err != nil || result.Added != 1 {
		t.Fatalf("re-import = %+v, %v", result, err)
	}
	open()
	waitFor(t, "the delay-test response", done)

	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "请重新测速") {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if len(app.delays) != 0 {
		t.Fatalf("results from before the change must be dropped: %+v", app.delays)
	}
}

// A server that changes and then changes back while the test runs leaves the same tags and
// the same node settings at both ends of it; the measurement in between belongs to the
// other server, so only a version of what the core actually ran can reject it. This is
// what two ordinary subscription refreshes do.
func TestDelayResultsAreDroppedWhenNodeChangesAndComesBack(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	open := func() { releaseOnce.Do(func() { close(release) }) }
	clash := newFakeClash(t, func(tag string, _ int) int {
		if tag == "tj" {
			close(started)
			<-release
		}
		return 731
	})
	t.Cleanup(open)

	app := newDelayTestApp(t, clash)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	original := app.store.Snapshot().manualGroup().Nodes[1]
	other := mustParseLink(t, "trojan://pw@192.0.2.20:443?sni=t.example.com#tj")
	replaceTJ := func(node Node) {
		t.Helper()
		if err := app.mutate(ctx, true, func(state *State) error {
			nodes := state.manualGroup().Nodes
			for i := range nodes {
				if nodes[i].Tag == "tj" {
					nodes[i] = node
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan error, 1)
	go func() { done <- app.TestDelays(ctx) }()
	waitFor(t, "the delay request for tj", started)
	replaceTJ(other)
	replaceTJ(original)
	open()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "请重新测速") {
			t.Fatalf("a result measured against the in-between server must be rejected, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TestDelays did not finish")
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if len(app.delays) != 0 {
		t.Fatalf("results %+v were stored for group %s", app.delays, group.ID)
	}
}

// Switching the selected node rewrites the config but leaves every tag where it was, so a
// running delay test stays valid and must keep its results.
func TestSwitchingSelectionDuringDelayTestKeepsResults(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	open := func() { releaseOnce.Do(func() { close(release) }) }
	clash := newFakeClash(t, func(tag string, _ int) int {
		if tag == "tj" {
			close(started)
			<-release
		}
		return 42
	})
	t.Cleanup(open)

	app := newDelayTestApp(t, clash)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()

	done := make(chan error, 1)
	go func() { done <- app.TestDelays(ctx) }()
	waitFor(t, "the delay request for tj", started)
	before, _ := os.ReadFile(app.configPath)
	if err := app.Select(ctx, &NodeRef{SubID: group.ID, Tag: "by-hy2-30022"}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(app.configPath); string(after) == string(before) {
		t.Fatal("selecting a node should have rewritten the config; the test would prove nothing")
	}
	open()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a selection change must not invalidate the test: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TestDelays did not finish")
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	for _, tag := range []string{"tj", "by-hy2-30022"} {
		if got := app.delays[nodeKey{SubID: group.ID, Tag: tag}]; got.Delay != 42 {
			t.Fatalf("%s: result lost: %+v", tag, got)
		}
	}
}

// Two overlapping tests finish in any order. The first one measures tj early (100 ms) but
// is held up by another node; the second one measures tj later (10 ms) and finishes first.
// When the first one finally stores its results, the newer 10 ms must stay.
func TestOlderDelayResultDoesNotOverwriteNewerOne(t *testing.T) {
	hold := make(chan struct{})
	holding := make(chan struct{})
	var releaseOnce sync.Once
	open := func() { releaseOnce.Do(func() { close(hold) }) }
	clash := newFakeClash(t, func(tag string, n int) int {
		switch {
		case n > 1:
			return 10
		case tag == "by-hy2-30022":
			close(holding)
			<-hold
			return 42
		}
		return 100
	})
	t.Cleanup(open)

	app := newDelayTestApp(t, clash)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()
	tj := nodeKey{SubID: group.ID, Tag: "tj"}
	hy2 := nodeKey{SubID: group.ID, Tag: "by-hy2-30022"}

	first := make(chan error, 1)
	go func() { first <- app.TestDelays(ctx) }()
	waitFor(t, "the first test to reach the held node", holding)
	time.Sleep(20 * time.Millisecond) // the first test has measured tj by now
	if err := app.TestDelays(ctx); err != nil {
		t.Fatal(err)
	}
	app.mu.Lock()
	newer := app.delays[tj]
	app.mu.Unlock()
	if newer.Delay != 10 {
		t.Fatalf("second test result = %+v", newer)
	}

	open()
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first TestDelays did not finish")
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if got := app.delays[tj]; got.Delay != 10 || !got.At.Equal(newer.At) {
		t.Fatalf("the older measurement overwrote the newer one: %+v (was %+v)", got, newer)
	}
	if got := app.delays[hy2]; got.Delay != 42 || !got.At.After(newer.At) {
		t.Fatalf("the later measurement of the other node must still be stored: %+v", got)
	}
}

// What sing-box quotes in a rejection is a value the user pasted: here a password put
// into the shadowsocks method slot. None of the kernel's wording may reach the API.
func TestKernelDiagnosticsOfManualNodesAreFixedText(t *testing.T) {
	const pasted = "review-fixture.example"
	node := mustParseLink(t, "ss://"+pasted+":demo@server.example:443#sample")
	good := mustParseLink(t, testTrojanLink) // keeps the config buildable while "sample" is rejected
	manual := &Subscription{ID: "m1", Name: manualGroupName, Kind: subKindManual, Nodes: []Node{node, good}}
	remote := &Subscription{ID: "s1", Name: "remote", URL: "https://example.com/a", Nodes: []Node{node, good}}

	// The second message is cut at a line break and quotes a one-character value: the cases
	// a filter that looks for whole, long values misses.
	for _, quote := range []string{pasted, pasted + "\nsuffix", "xy", "x"} {
		checker := &echoChecker{quote: quote, tag: "sample"}
		_, excluded, err := buildChecked(context.Background(), checker,
			buildInput{Settings: defaultSettings(), Subs: []*Subscription{manual, remote}, ClashAddr: "127.0.0.1:1", ClashSecret: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if reason := excluded[nodeKey{"m1", "sample"}]; reason != manualRejection {
			t.Fatalf("quote %q: manual node reason = %q", quote, reason)
		}
		if !strings.Contains(excluded[nodeKey{"s1", "sample"}], strings.SplitN(quote, "\n", 2)[0]) {
			t.Fatalf("subscription nodes keep the kernel's original wording: %q", excluded[nodeKey{"s1", "sample"}])
		}
	}
}

func TestUnsupportedProtocolStaysReadableForManualNodes(t *testing.T) {
	node := mustParseLink(t, testTrojanLink)
	friendly := friendlyCheckError("FATAL[0000] decode config at x.json: outbounds[0]: unknown outbound type: trojan")
	if got := manualRejectionReason(friendly, &node); got != friendly {
		t.Fatalf("the type-only message carries no pasted value and stays: %q", got)
	}
	// A type that the node does not have cannot come from the parser, so it is not trusted.
	if got := manualRejectionReason("当前 sing-box 版本不支持 evil 协议", &node); got != manualRejection {
		t.Fatalf("got %q", got)
	}
	if got := manualRejectionReason("anything", nil); got != manualRejection {
		t.Fatalf("got %q", got)
	}
}

// The real kernel quotes whatever sits in the wrong slot, cut at line breaks and for any
// length; nothing of it may be shown. Skipped like the other real-kernel tests when no
// sing-box is on PATH.
func TestManualNodeRejectionsDoNotEchoPastedValuesRealKernel(t *testing.T) {
	binary, err := exec.LookPath("sing-box")
	if err != nil {
		t.Skip("sing-box not installed")
	}
	enc := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	links := map[string]string{
		"method":      "ss://review-fixture.example:demo@server.example:443#sample",
		"line break":  "ss://review-fixture.example%0Asuffix:demo@server.example:443#sample2",
		"short value": "ss://" + enc("xy:demo") + "@server.example:443#sample3",
		"flow":        "vless://" + testUUID + "@203.0.113.9:443?security=tls&flow=review-fixture.example#sample4",
		"fingerprint": "vless://" + testUUID + "@203.0.113.9:443?security=tls&fp=review-fixture.example#sample5",
	}
	var text string
	for _, link := range links {
		text += link + "\n"
	}
	nodes, failures := parseShareLinks(text + testTrojanLink + "\n")
	if len(failures) != 0 || len(nodes) != len(links)+1 {
		t.Fatalf("nodes=%d failures=%v", len(nodes), failures)
	}
	sub := &Subscription{ID: "m1", Name: manualGroupName, Kind: subKindManual, Nodes: nodes}
	_, excluded, err := buildChecked(context.Background(), &singBoxChecker{binary: fixedBinary(binary), tempDir: t.TempDir()},
		buildInput{Settings: defaultSettings(), Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:19090", ClashSecret: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if len(excluded) != len(links) {
		t.Fatalf("the kernel should reject all %d nodes, rejected %v", len(links), excluded)
	}
	for key, reason := range excluded {
		if reason != manualRejection {
			t.Errorf("%s: %q", key.Tag, reason)
		}
	}
}

// echoChecker rejects every outbound tagged tag with a message that quotes a value, the
// way sing-box does ("unknown method: <value>").
type echoChecker struct{ quote, tag string }

func (c *echoChecker) Check(_ context.Context, config []byte) error {
	var document struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(config, &document); err != nil {
		return err
	}
	for i, outbound := range document.Outbounds {
		if outbound["tag"] == c.tag || strings.HasSuffix(fmt.Sprint(outbound["tag"]), "· "+c.tag) {
			return &checkError{message: fmt.Sprintf("FATAL[0000] decode config at x.json: outbounds[%d]: initialize outbound[%d]: unknown method: %s", i, i, c.quote)}
		}
	}
	return nil
}

// A delay test that starts while a config change is still being applied must wait for it:
// the core would otherwise answer from the old config for a node the new state replaced.
func TestDelayTestWaitsForAnApplyInFlight(t *testing.T) {
	clash := newFakeClash(t, func(string, int) int { return 71 })
	app := newDelayTestApp(t, clash)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testHy2Link+"\n"+testTrojanLink); err != nil {
		t.Fatal(err)
	}
	group := app.store.Snapshot().manualGroup()

	app.applyMu.Lock() // an apply is running
	done := make(chan error, 1)
	go func() { done <- app.TestDelays(ctx) }()
	time.Sleep(100 * time.Millisecond)
	clash.mu.Lock()
	early := len(clash.calls)
	clash.mu.Unlock()
	if early != 0 {
		app.applyMu.Unlock()
		t.Fatalf("the delay test sent %d requests while an apply was in flight", early)
	}
	// The change the apply is about to finish: tj now points at another server.
	replacement := mustParseLink(t, "trojan://pw@203.0.113.99:443?sni=t.example.com#tj")
	if err := app.store.Update(func(state *State) error {
		nodes := state.manualGroup().Nodes
		for i := range nodes {
			if nodes[i].Tag == "tj" {
				nodes[i] = replacement
			}
		}
		return nil
	}); err != nil {
		app.applyMu.Unlock()
		t.Fatal(err)
	}
	app.applyMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TestDelays did not finish")
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	if got := app.delays[nodeKey{SubID: group.ID, Tag: "tj"}]; got.Delay != 71 {
		t.Fatalf("the replacement is measured from the state the apply left behind: %+v", got)
	}
}

// An unattributable kernel failure must not hand the kernel's text to the API when
// pasted nodes are in the config: it could quote one of them.
func TestUnattributedCheckErrorsAreFixedTextWithManualNodes(t *testing.T) {
	app := newManualTestApp(t)
	ctx := context.Background()
	if _, err := app.ImportLinks(ctx, testTrojanLink); err != nil {
		t.Fatal(err)
	}
	app.checker = &rawErrChecker{err: errors.New("FATAL[0000] start service: tag \"review-node-name\" conflicts")}

	_, err := app.ImportLinks(ctx, testHy2Link)
	if err == nil || strings.Contains(err.Error(), "review-node-name") {
		t.Fatalf("import error = %v", err)
	}
	if configError := app.View(ctx).ConfigError; configError == "" || strings.Contains(configError, "review-node-name") {
		t.Fatalf("configError = %q", configError)
	}

	// Our own missing-kernel message names nothing the user pasted and stays readable.
	app.checker = &rawErrChecker{err: errNoSingBox}
	if _, err := app.ImportLinks(ctx, "trojan://pw@203.0.113.50:443#third"); err == nil || !strings.Contains(err.Error(), "还没有安装 sing-box") {
		t.Fatalf("missing kernel error = %v", err)
	}
}

func TestUnattributedCheckErrorsStayVerbatimWithoutManualNodes(t *testing.T) {
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	sub.URL = "https://example.com/a"
	_, _, err := buildChecked(context.Background(), &rawErrChecker{err: errors.New("FATAL[0000] dns: broken")},
		buildInput{Settings: defaultSettings(), Subs: []*Subscription{sub}, ClashAddr: "127.0.0.1:1", ClashSecret: "x"})
	if err == nil || !strings.Contains(err.Error(), "dns: broken") {
		t.Fatalf("subscription-only configs keep the kernel's wording, got %v", err)
	}
}

type rawErrChecker struct{ err error }

func (c *rawErrChecker) Check(context.Context, []byte) error { return c.err }
