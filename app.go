package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	failedUpdateRetry = time.Hour
	delayTestTimeout  = 5 * time.Second
	delayTestWorkers  = 8
	// Subscriptions update only when asked by default: a fetch on a fixed schedule is
	// a recognisable pattern, and the URL carries the account secret.
	defaultIntervalHour = 0
	// Scheduled updates (when enabled) start at a random point up to this fraction of
	// the interval later, so they do not happen at the same minute every day.
	scheduleJitterFraction = 0.25

	pendingRuleSetsHint = "当前启用了“绕过大陆”，但缺少规则文件。启动代理后将自动通过代理下载，也可在设置页点击“更新规则文件”"
)

// Replaced in tests so RunScheduler ticks without waiting a full minute.
var schedulerTick = time.Minute

// App ties the stored state, the generated sing-box config and the running core together.
type App struct {
	store      *Store
	core       *Core
	checker    Checker
	configPath string
	kernel     *Kernel
	panel      *PanelUpdater
	ruleSetDir string
	tempDir    string

	// applyMu serialises every change that rebuilds the config or restarts the core.
	applyMu sync.Mutex

	mu       sync.Mutex
	excluded map[nodeKey]string
	tags     map[nodeKey]string
	// nodeGen counts changes of the node outbounds the core runs (tags and settings). A
	// delay request names a sing-box tag, and any config in between may have given that
	// tag, or the server behind it, to something else - even if the original comes back
	// before the result is stored. Changes that leave the outbounds alone (switching the
	// selected node, a kernel restart) do not count.
	nodeGen      uint64
	importGen    uint64
	settingsGen  uint64
	subGen       map[string]uint64
	nodePrint    string
	checkedPrint string
	checkedValid bool
	delays       map[nodeKey]delayResult
	updating     map[string]bool
	lastApply    string

	ruleSetMu sync.Mutex
}

type delayResult struct {
	Delay int       `json:"delay"`
	At    time.Time `json:"at"`
}

type AppPaths struct {
	Config  string
	RuleSet string
	Temp    string
}

func NewApp(store *Store, core *Core, checker Checker, kernel *Kernel, paths AppPaths) *App {
	return &App{
		store:      store,
		core:       core,
		checker:    checker,
		kernel:     kernel,
		configPath: paths.Config,
		ruleSetDir: paths.RuleSet,
		tempDir:    paths.Temp,
		excluded:   map[nodeKey]string{},
		tags:       map[nodeKey]string{},
		delays:     map[nodeKey]delayResult{},
		updating:   map[string]bool{},
		subGen:     map[string]uint64{},
	}
}

type startFailure struct{ err error }

func (e *startFailure) Error() string { return e.err.Error() }
func (e *startFailure) Unwrap() error { return e.err }

// apply regenerates the config from the stored state. When restart is true and the
// core should run, it is restarted if the config changed; otherwise the file is only
// rewritten so the next start picks it up.
func (a *App) apply(ctx context.Context, restart bool) error {
	return a.applyWithOptions(ctx, restart, false)
}

func (a *App) applyWithOptions(ctx context.Context, restart, reuseChecked bool) error {
	state := a.store.Snapshot()
	deferRuleSets := false
	if state.Settings.BypassChina && !ruleSetsPresent(a.ruleSetDir) {
		if state.CoreEnabled && hasSelectableNodes(state) {
			return errors.New("“绕过大陆”需要的规则文件不在了，请在设置里点“更新规则文件”")
		}
		// Allow offline imports and no-node states to validate configs before rule sets
		// exist; StartCore bootstraps the rule sets through the proxy once runnable.
		deferRuleSets = true
		state.Settings.BypassChina = false
	}
	input := a.buildInput(state)
	fingerprint := input.checkFingerprint()

	var (
		built    *builtConfig
		excluded map[nodeKey]string
		err      error
		reused   bool
	)
	if reuseChecked {
		a.mu.Lock()
		if a.checkedValid && a.checkedPrint == fingerprint {
			excluded = cloneExcluded(a.excluded)
			reused = true
		}
		a.mu.Unlock()
	}
	if reused {
		built, excluded, err = buildFromExcluded(input, excluded)
		if err != nil {
			reused = false
		}
	}
	if !reused {
		built, excluded, err = buildChecked(ctx, a.checker, input)
	}

	a.mu.Lock()
	a.excluded = excluded
	if built != nil && err == nil {
		a.tags = built.Tags
		a.noteNodeOutbounds(built.NodeFingerprint)
		a.checkedPrint = fingerprint
		a.checkedValid = true
	} else {
		a.checkedPrint = ""
		a.checkedValid = false
		if errors.Is(err, errNoNodes) {
			// Stale tags would let Select accept a node that was just removed.
			a.tags = map[nodeKey]string{}
			a.noteNodeOutbounds("")
		}
	}
	a.lastApply = ""
	if err != nil && !errors.Is(err, errNoNodes) {
		a.lastApply = err.Error()
	} else if deferRuleSets {
		a.lastApply = pendingRuleSetsHint
	}
	a.mu.Unlock()

	if errors.Is(err, errNoNodes) {
		// Nothing to proxy through: keep CoreEnabled so sing-box comes back with the next nodes.
		if a.core.Running() {
			_ = a.core.Stop()
		}
		_ = os.Remove(a.configPath)
		return nil
	}
	if err != nil {
		return err
	}

	changed := configChanged(a.configPath, built.JSON)
	if changed {
		if err := writeFileAtomic(a.configPath, built.JSON, 0o600); err != nil {
			return err
		}
	}
	if !state.CoreEnabled {
		return nil
	}
	if !a.core.Running() {
		err = a.core.Start(ctx)
	} else if changed && restart {
		err = a.core.Restart(ctx)
	}
	if err != nil {
		a.mu.Lock()
		a.lastApply = "sing-box 启动失败: " + err.Error()
		a.mu.Unlock()
		return &startFailure{err}
	}
	return nil
}

// mutate changes the state and applies it. If sing-box fails to start with the new
// config, both the state and the config are rolled back and the old core restarted.
func (a *App) mutate(ctx context.Context, restart bool, change func(*State) error) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	return a.mutateLocked(ctx, restart, change)
}

func (a *App) mutateLocked(ctx context.Context, restart bool, change func(*State) error) error {
	_, err := a.mutateLockedCommitted(ctx, restart, change)
	return err
}

func (a *App) mutateLockedCommitted(ctx context.Context, restart bool, change func(*State) error) (bool, error) {
	previous := a.store.Snapshot()
	previousConfig, previousConfigErr := os.ReadFile(a.configPath)
	if err := a.store.Update(change); err != nil {
		return false, err
	}
	err := a.apply(ctx, restart)
	var failure *startFailure
	if !errors.As(err, &failure) {
		return true, err
	}
	log.Printf("新配置启动失败，回滚: %v", err)
	if restoreErr := a.store.Update(func(state *State) error { *state = *previous; return nil }); restoreErr != nil {
		return true, fmt.Errorf("%w（回滚状态也失败: %v）", err, restoreErr)
	}
	if previousConfigErr == nil && previous.CoreEnabled {
		if writeErr := writeFileAtomic(a.configPath, previousConfig, 0o600); writeErr == nil {
			if restartErr := a.core.Restart(ctx); restartErr != nil {
				return false, fmt.Errorf("%w（旧配置也启动失败: %v）", err, restartErr)
			}
		}
	}
	_ = a.apply(ctx, false)
	return false, fmt.Errorf("%w。已恢复到修改之前的状态", err)
}

func (a *App) buildInput(state *State) buildInput {
	return buildInput{
		Settings:          state.Settings,
		Subs:              state.Subscriptions,
		Selected:          state.Selected,
		ClashAddr:         clashAddress(state.ClashPort),
		ClashSecret:       state.ClashSecret,
		RuleSetDir:        a.ruleSetDir,
		RuleSetsUpdatedAt: state.RuleSetsUpdatedAt,
		KernelStamp:       a.kernelStamp(),
	}
}

func (a *App) kernelStamp() string {
	if a.kernel == nil {
		return ""
	}
	active := a.kernel.Active()
	source := a.kernel.Source()
	if active == "" {
		return source
	}
	version := a.kernel.Version(active)
	info, err := os.Stat(active)
	if err != nil {
		return fmt.Sprintf("%s|%s|%s|missing", source, active, version)
	}
	return fmt.Sprintf("%s|%s|%s|%d|%d", source, active, version, info.Size(), info.ModTime().UnixNano())
}

func clashAddress(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

func (a *App) Startup(ctx context.Context) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if err := a.apply(ctx, true); err != nil {
		log.Printf("启动时应用配置失败: %v", err)
	}
}

// ---- subscriptions ----

type SubscriptionInput struct {
	Name            string   `json:"name"`
	URL             string   `json:"url"`
	UserAgent       string   `json:"userAgent"`
	IntervalHours   *int     `json:"intervalHours"`
	UpdateVia       string   `json:"updateVia"`
	ExcludeKeywords []string `json:"excludeKeywords,omitempty"`
}

func (input *SubscriptionInput) validate() error {
	switch input.UpdateVia {
	case "":
		input.UpdateVia = updateViaAuto
	case updateViaAuto, updateViaProxy, updateViaDirect:
	default:
		return errors.New("更新方式不对")
	}
	input.Name = strings.TrimSpace(input.Name)
	input.URL = strings.TrimSpace(input.URL)
	input.UserAgent = strings.TrimSpace(input.UserAgent)
	if input.ExcludeKeywords != nil {
		cleaned := normalizeKeywords(input.ExcludeKeywords)
		if cleaned == nil {
			// Keep a non-nil empty slice so EditSubscription can tell an explicit
			// clear ("excludeKeywords": []) apart from an omitted field.
			cleaned = []string{}
		}
		input.ExcludeKeywords = cleaned
	}
	parsed, err := url.Parse(input.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("订阅地址要以 http:// 或 https:// 开头")
	}
	if input.Name == "" {
		input.Name = parsed.Hostname()
	}
	if input.IntervalHours != nil && (*input.IntervalHours < 0 || *input.IntervalHours > 24*30) {
		return errors.New("自动更新间隔要在 0 到 720 小时之间")
	}
	return nil
}

func (a *App) AddSubscription(ctx context.Context, input SubscriptionInput) (string, error) {
	if err := input.validate(); err != nil {
		return "", err
	}
	id := strings.ToLower(randomPassword(10))
	interval := defaultIntervalHour
	if input.IntervalHours != nil {
		interval = *input.IntervalHours
	}
	err := a.store.Update(func(state *State) error {
		for _, sub := range state.Subscriptions {
			if sub.URL == input.URL {
				return fmt.Errorf("这个订阅地址已经添加过了（%s）", sub.Name)
			}
		}
		state.Subscriptions = append(state.Subscriptions, &Subscription{
			ID:              id,
			Name:            uniqueSubscriptionName(state, input.Name, ""),
			URL:             input.URL,
			UserAgent:       input.UserAgent,
			IntervalHours:   interval,
			UpdateVia:       input.UpdateVia,
			ExcludeKeywords: normalizeKeywords(input.ExcludeKeywords),
			Nodes:           []Node{},
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, a.UpdateSubscription(ctx, id)
}

func uniqueSubscriptionName(state *State, name, selfID string) string {
	taken := map[string]bool{}
	for _, sub := range state.Subscriptions {
		if sub.ID != selfID {
			taken[sub.Name] = true
		}
	}
	candidate := name
	for n := 2; taken[candidate]; n++ {
		candidate = fmt.Sprintf("%s %d", name, n)
	}
	return candidate
}

type subFetchParams struct {
	URL             string
	UserAgent       string
	ExcludeKeywords []string
}

func snapshotSubFetchParams(sub *Subscription) subFetchParams {
	return subFetchParams{
		URL:             sub.URL,
		UserAgent:       sub.UserAgent,
		ExcludeKeywords: slices.Clone(sub.ExcludeKeywords),
	}
}

func (p subFetchParams) matches(sub *Subscription) bool {
	return sub != nil &&
		sub.URL == p.URL &&
		sub.UserAgent == p.UserAgent &&
		slices.Equal(sub.ExcludeKeywords, p.ExcludeKeywords)
}

func (a *App) EditSubscription(ctx context.Context, id string, input SubscriptionInput) error {
	if err := input.validate(); err != nil {
		return err
	}
	needsUpdate := false
	// Increment subGen while still holding applyMu so an in-flight UpdateSubscription cannot
	// slip between commit and generation bump, including on A -> B -> A edits.
	a.applyMu.Lock()
	committed, err := a.mutateLockedCommitted(ctx, true, func(state *State) error {
		sub := state.findSubscription(id)
		if sub == nil {
			return errNotFound
		}
		if sub.isManual() {
			return errManualGroup
		}
		for _, other := range state.Subscriptions {
			if other.ID != id && !other.isManual() && other.URL == input.URL {
				return fmt.Errorf("这个订阅地址已经添加过了（%s）", other.Name)
			}
		}
		keywordsChanged := false
		if input.ExcludeKeywords != nil {
			cleaned := normalizeKeywords(input.ExcludeKeywords)
			keywordsChanged = !slices.Equal(sub.ExcludeKeywords, cleaned)
			sub.ExcludeKeywords = cleaned
		}
		needsUpdate = sub.URL != input.URL || sub.UserAgent != input.UserAgent || keywordsChanged
		sub.Name = uniqueSubscriptionName(state, input.Name, id)
		sub.URL = input.URL
		sub.UserAgent = input.UserAgent
		sub.UpdateVia = input.UpdateVia
		if input.IntervalHours != nil {
			sub.IntervalHours = *input.IntervalHours
		}
		return nil
	})
	if committed && needsUpdate {
		a.mu.Lock()
		if a.subGen == nil {
			a.subGen = map[string]uint64{}
		}
		a.subGen[id]++
		a.mu.Unlock()
	}
	a.applyMu.Unlock()
	if err != nil || !needsUpdate {
		return err
	}
	return a.UpdateSubscription(ctx, id)
}

var (
	errNotFound     = errors.New("找不到这个订阅")
	errNodeNotFound = errors.New("找不到这个节点")
	errManualGroup  = errors.New("手动添加的节点没有订阅地址，不能更新或编辑")
	errStaleUpdate  = errors.New("订阅更新期间配置已变更")
)

func (a *App) DeleteSubscription(ctx context.Context, id string) error {
	return a.mutate(ctx, true, func(state *State) error {
		index := -1
		for i, sub := range state.Subscriptions {
			if sub.ID == id {
				index = i
			}
		}
		if index < 0 {
			return errNotFound
		}
		state.Subscriptions = append(state.Subscriptions[:index], state.Subscriptions[index+1:]...)
		if state.Selected != nil && state.Selected.SubID == id {
			state.Selected = nil
		}
		state.pruneFavorites()
		return nil
	})
}

// UpdateSubscription downloads one subscription and applies it. A failed download
// keeps the old nodes and records the error on the subscription.
func (a *App) UpdateSubscription(ctx context.Context, id string) error {
	a.mu.Lock()
	if a.updating[id] {
		a.mu.Unlock()
		return errors.New("这个订阅正在更新中")
	}
	a.updating[id] = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.updating, id)
		a.mu.Unlock()
	}()

	// Capture state and generations under applyMu so a concurrent EditSubscription or
	// ImportBackup cannot interleave between reading fetch parameters and generations.
	a.applyMu.Lock()
	state := a.store.Snapshot()
	a.mu.Lock()
	importGen := a.importGen
	subGen := a.subGen[id]
	a.mu.Unlock()
	a.applyMu.Unlock()

	sub := state.findSubscription(id)
	if sub == nil {
		return errNotFound
	}
	if sub.isManual() {
		return errManualGroup
	}
	expected := snapshotSubFetchParams(sub)
	routes, err := a.subscriptionRoutes(sub.UpdateVia)
	if err != nil {
		return a.recordUpdateFailure(id, importGen, subGen, expected, err)
	}
	var nodes []Node
	var userInfo *SubscriptionUserInfo
	var via string
	var failures []error
	for _, route := range routes {
		body, meta, err := fetchSubscriptionWithMeta(ctx, sub, route.proxy)
		if err == nil {
			nodes, err = parseSubscription(body)
		}
		if err == nil {
			nodes, err = filterNodesByKeywords(nodes, sub.ExcludeKeywords)
		}
		if err == nil {
			via = route.name
			userInfo = meta.UserInfo
			break
		}
		if len(routes) > 1 {
			err = fmt.Errorf("通过%s: %w", route.name, err)
		}
		failures = append(failures, err)
		if ctx.Err() != nil {
			break
		}
	}
	if via == "" {
		return a.recordUpdateFailure(id, importGen, subGen, expected, errors.Join(failures...))
	}
	err = a.mutate(ctx, true, func(state *State) error {
		a.mu.Lock()
		stale := a.importGen != importGen || a.subGen[id] != subGen
		a.mu.Unlock()
		if stale {
			return errStaleUpdate
		}
		current := state.findSubscription(id)
		if current == nil {
			return errNotFound
		}
		if !expected.matches(current) {
			return errStaleUpdate
		}
		current.Nodes = nodes
		if userInfo != nil {
			info := *userInfo
			current.UserInfo = &info
		} else {
			current.UserInfo = nil
		}
		current.UpdatedVia = via
		current.UpdatedAt = time.Now()
		current.AttemptedAt = current.UpdatedAt
		current.LastError = ""
		state.pruneFavorites()
		return nil
	})
	if errors.Is(err, errStaleUpdate) {
		return nil
	}
	return err
}

// subscriptionRoutes picks how to reach the subscription server.
func (a *App) subscriptionRoutes(updateVia string) ([]transferRoute, error) {
	proxyRoute := transferRoute{name: routeNameProxy, proxy: localProxyURL(a.store.Snapshot().Settings)}
	directRoute := transferRoute{name: routeNameDirect}
	switch updateVia {
	case updateViaDirect:
		return []transferRoute{directRoute}, nil
	case updateViaProxy:
		if !a.core.Running() {
			return nil, errors.New("这个订阅设置为“只通过代理更新”，但代理没有在运行")
		}
		return []transferRoute{proxyRoute}, nil
	default:
		if a.core.Running() {
			return []transferRoute{proxyRoute, directRoute}, nil
		}
		return []transferRoute{directRoute}, nil
	}
}

func (a *App) recordUpdateFailure(id string, importGen, subGen uint64, expected subFetchParams, cause error) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.mu.Lock()
	stale := a.importGen != importGen || a.subGen[id] != subGen
	a.mu.Unlock()
	if stale {
		return nil
	}
	err := a.store.Update(func(state *State) error {
		sub := state.findSubscription(id)
		if sub == nil {
			return nil
		}
		if !expected.matches(sub) {
			return errStaleUpdate
		}
		sub.AttemptedAt = time.Now()
		sub.LastError = cause.Error()
		return nil
	})
	if errors.Is(err, errStaleUpdate) {
		return nil
	}
	return cause
}

func localProxyURL(settings Settings) *url.URL {
	host := loopbackForListen(settings.ListenAddr)
	proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(settings.ListenPort))}
	if settings.ProxyUser != "" {
		proxy.User = url.UserPassword(settings.ProxyUser, settings.ProxyPass)
	}
	return proxy
}

// UpdateAll updates every subscription and returns the failures by name.
func (a *App) UpdateAll(ctx context.Context) map[string]string {
	failures := map[string]string{}
	for _, sub := range a.store.Snapshot().Subscriptions {
		if sub.isManual() {
			continue
		}
		if err := a.UpdateSubscription(ctx, sub.ID); err != nil {
			failures[sub.Name] = err.Error()
		}
	}
	return failures
}

func (a *App) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(schedulerTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		for _, sub := range a.store.Snapshot().Subscriptions {
			if !updateDue(sub, now) {
				continue
			}
			if err := a.UpdateSubscription(ctx, sub.ID); err != nil {
				log.Printf("自动更新订阅 %s 失败: %v", sub.Name, err)
			} else {
				log.Printf("自动更新订阅 %s 成功", sub.Name)
			}
		}
	}
}

func updateDue(sub *Subscription, now time.Time) bool {
	if sub.isManual() || sub.IntervalHours <= 0 {
		return false
	}
	interval := time.Duration(sub.IntervalHours) * time.Hour
	interval += time.Duration(float64(interval) * scheduleJitterFraction * jitterFor(sub.ID, sub.AttemptedAt))
	if sub.LastError != "" {
		interval = min(interval, failedUpdateRetry)
	}
	return now.Sub(sub.AttemptedAt) >= interval
}

// ---- selection, core control, delay tests ----

// Select switches the outbound used by the "proxy" selector; ref == nil means automatic.
func (a *App) Select(ctx context.Context, ref *NodeRef) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	state := a.store.Snapshot()
	target := tagAuto
	if ref != nil {
		a.mu.Lock()
		tag, ok := a.tags[ref.key()]
		_, excluded := a.excluded[ref.key()]
		a.mu.Unlock()
		if !ok {
			return errors.New("找不到这个节点")
		}
		if excluded {
			return errors.New("这个节点当前不可用")
		}
		// a.tags can lag behind the stored state when the last apply failed.
		found := false
		if sub := state.findSubscription(ref.SubID); sub != nil {
			for _, node := range sub.Nodes {
				if node.Tag != ref.Tag {
					continue
				}
				found = true
				if node.Helper {
					return errors.New("这是其他节点的前置节点，不能单独选择")
				}
			}
		}
		if !found {
			return errors.New("找不到这个节点")
		}
		target = tag
	}
	if a.core.Running() {
		if err := a.core.SelectNode(ctx, target); err != nil {
			return fmt.Errorf("切换节点失败: %w", err)
		}
	}
	var selected *NodeRef
	if ref != nil {
		copyRef := *ref
		selected = &copyRef
	}
	if err := a.store.Update(func(state *State) error { state.Selected = selected; return nil }); err != nil {
		return err
	}
	// Only the selector's default changes, so reuse validated exclusions and avoid restarting the core.
	return a.applyWithOptions(ctx, false, true)
}

// SetFavorite updates the persisted favorite list without regenerating or restarting sing-box.
func (a *App) SetFavorite(_ context.Context, ref NodeRef, favorite bool) error {
	// Hold applyMu so subscription updates or deletions cannot race with favorite validation.
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if favorite && (ref.SubID == "" || ref.Tag == "") {
		return errors.New("缺少节点标识")
	}
	return a.store.Update(func(state *State) error {
		if !favorite {
			if len(state.Favorites) == 0 {
				return nil
			}
			kept := make([]NodeRef, 0, len(state.Favorites))
			for _, item := range state.Favorites {
				if item != ref {
					kept = append(kept, item)
				}
			}
			if len(kept) == 0 {
				state.Favorites = nil
			} else {
				state.Favorites = kept
			}
			return nil
		}
		sub := state.findSubscription(ref.SubID)
		if sub == nil {
			return errNodeNotFound
		}
		found := false
		for _, node := range sub.Nodes {
			if node.Tag != ref.Tag {
				continue
			}
			found = true
			if node.Helper {
				return errors.New("这是其他节点的前置节点，不能收藏")
			}
			break
		}
		if !found {
			return errNodeNotFound
		}
		for _, item := range state.Favorites {
			if item == ref {
				return nil
			}
		}
		state.Favorites = append(state.Favorites, ref)
		return nil
	})
}

func (a *App) StartCore(ctx context.Context) error {
	bootstrap, importGen, settingsGen, err := a.startCoreLocked(ctx)
	if err != nil {
		return err
	}
	if bootstrap {
		a.bootstrapBypassChinaRules(ctx, importGen, settingsGen, "已启动代理")
	}
	return nil
}

func (a *App) startCoreLocked(ctx context.Context) (bool, uint64, uint64, error) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	previous := a.store.Snapshot()
	if !hasSelectableNodes(previous) {
		return false, 0, 0, errNoNodes
	}
	if !(previous.Settings.BypassChina && !ruleSetsPresent(a.ruleSetDir)) {
		return false, 0, 0, a.mutateLocked(ctx, true, func(state *State) error {
			state.CoreEnabled = true
			return nil
		})
	}
	previousConfig, previousConfigErr := os.ReadFile(a.configPath)
	wasRunning := a.core.Running()
	// Start without BypassChina first so UpdateRuleSets can fetch rule files through the proxy.
	if err := a.store.Update(func(state *State) error {
		state.CoreEnabled = true
		state.Settings.BypassChina = false
		return nil
	}); err != nil {
		return false, 0, 0, err
	}
	if err := a.apply(ctx, true); err != nil {
		log.Printf("启动代理失败，回滚: %v", err)
		if restoreErr := a.store.Update(func(state *State) error {
			*state = *cloneState(previous)
			return nil
		}); restoreErr != nil {
			return false, 0, 0, fmt.Errorf("%w（回滚状态也失败: %v）", err, restoreErr)
		}
		var configRestoreErr error
		switch {
		case previousConfigErr == nil:
			if configChanged(a.configPath, previousConfig) {
				configRestoreErr = writeFileAtomic(a.configPath, previousConfig, 0o600)
			}
		case errors.Is(previousConfigErr, fs.ErrNotExist):
			if removeErr := os.Remove(a.configPath); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				configRestoreErr = removeErr
			}
		}
		if configRestoreErr != nil {
			return false, 0, 0, fmt.Errorf("%w（恢复旧配置文件也失败: %v）", err, configRestoreErr)
		}
		if wasRunning && previousConfigErr == nil {
			if restartErr := a.core.Restart(ctx); restartErr != nil {
				return false, 0, 0, fmt.Errorf("%w（旧配置也启动失败: %v）", err, restartErr)
			}
		} else if !wasRunning && (a.core.Running() || !previous.CoreEnabled) {
			_ = a.core.Stop()
		}
		_ = a.apply(ctx, false)
		return false, 0, 0, fmt.Errorf("%w。已恢复到修改之前的状态", err)
	}
	if !a.core.Running() {
		if err := a.store.Update(func(state *State) error {
			state.Settings.BypassChina = true
			return nil
		}); err != nil {
			log.Printf("恢复“绕过大陆”待启用状态失败: %v", err)
		}
		_ = a.core.Stop()
		a.mu.Lock()
		a.lastApply = pendingRuleSetsHint
		a.mu.Unlock()
		return false, 0, 0, nil
	}
	a.mu.Lock()
	importGen := a.importGen
	settingsGen := a.settingsGen
	a.mu.Unlock()
	return true, importGen, settingsGen, nil
}

func hasSelectableNodes(state *State) bool {
	for _, sub := range state.Subscriptions {
		for _, node := range sub.Nodes {
			if !node.Helper {
				return true
			}
		}
	}
	return false
}

func (a *App) StopCore(ctx context.Context) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if err := a.store.Update(func(state *State) error { state.CoreEnabled = false; return nil }); err != nil {
		return err
	}
	a.mu.Lock()
	a.settingsGen++
	a.mu.Unlock()
	return a.core.Stop()
}

func (a *App) RestartCore(ctx context.Context) error {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if !a.store.Snapshot().CoreEnabled {
		return errors.New("sing-box 没有启用")
	}
	wasRunning := a.core.Running()
	if err := a.apply(ctx, false); err != nil {
		return err
	}
	if !wasRunning {
		return nil // apply has just started it
	}
	return a.core.Restart(ctx)
}

var errDelayTestStale = errors.New("节点列表在测速期间变了，本次测速结果已丢弃，请重新测速")

// noteNodeOutbounds records the fingerprint of the node outbounds that were just applied;
// callers hold a.mu.
func (a *App) noteNodeOutbounds(fingerprint string) {
	if fingerprint != a.nodePrint {
		a.nodeGen++
		a.nodePrint = fingerprint
	}
}

func (a *App) TestDelays(ctx context.Context) error {
	if !a.core.Running() {
		return errors.New("先启动 sing-box 才能测速")
	}
	// Tags, exclusions and node settings must come from the same applied state. An apply
	// in flight holds applyMu, so waiting here means the core already runs what the
	// stored nodes describe, and a request cannot be bound to the wrong server.
	type job struct {
		key nodeKey
		tag string
		raw json.RawMessage
	}
	a.applyMu.Lock()
	state := a.store.Snapshot()
	a.mu.Lock()
	generation := a.nodeGen
	var jobs []job
	for _, sub := range state.Subscriptions {
		for _, node := range sub.Nodes {
			key := nodeKey{SubID: sub.ID, Tag: node.Tag}
			if _, skip := a.excluded[key]; skip || node.Helper {
				continue
			}
			jobs = append(jobs, job{key: key, tag: a.tags[key], raw: node.Raw})
		}
	}
	a.mu.Unlock()
	a.applyMu.Unlock()

	queue := make(chan job)
	var wait sync.WaitGroup
	var firstErr error
	var resultMu sync.Mutex
	results := map[nodeKey]delayResult{}
	for range min(delayTestWorkers, max(len(jobs), 1)) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for item := range queue {
				delay, err := a.core.Delay(ctx, item.tag, state.Settings.TestURL, delayTestTimeout)
				resultMu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					results[item.key] = delayResult{Delay: delay, At: time.Now()}
				}
				resultMu.Unlock()
			}
		}()
	}
	for _, item := range jobs {
		queue <- item
	}
	close(queue)
	wait.Wait()

	// A node may have been deleted, or deleted and re-added under the same tag with other
	// settings, while the test ran; its delay would then be shown for the wrong server.
	// Every node change runs under applyMu, so checking and storing under it leaves no
	// gap for a replacement to slip in between.
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	current := map[nodeKey]json.RawMessage{}
	for _, sub := range a.store.Snapshot().Subscriptions {
		for _, node := range sub.Nodes {
			current[nodeKey{SubID: sub.ID, Tag: node.Tag}] = node.Raw
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.nodeGen != generation {
		// Tags may have moved to other nodes while the test ran, so none of these
		// measurements can be attributed with certainty.
		if firstErr != nil {
			return firstErr
		}
		return errDelayTestStale
	}
	for _, item := range jobs {
		result, ok := results[item.key]
		if !ok || !bytes.Equal(current[item.key], item.raw) {
			continue
		}
		// Two overlapping tests finish in any order; the older measurement must not win.
		if existing, found := a.delays[item.key]; found && existing.At.After(result.At) {
			continue
		}
		a.delays[item.key] = result
	}
	return firstErr
}

// ---- settings ----

var (
	validLogLevels     = []string{"trace", "debug", "info", "warn", "error", "fatal", "panic"}
	validDNSStrategies = []string{"", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"}
)

func validateSettings(settings Settings) (Settings, error) {
	settings.ListenAddr = strings.TrimSpace(settings.ListenAddr)
	settings.ProxyUser = strings.TrimSpace(settings.ProxyUser)
	settings.DNSServer = strings.TrimSpace(settings.DNSServer)
	settings.TestURL = strings.TrimSpace(settings.TestURL)
	if net.ParseIP(settings.ListenAddr) == nil {
		return Settings{}, errors.New("监听地址要填 IP，例如 127.0.0.1 或 0.0.0.0")
	}
	if settings.ListenPort < 1 || settings.ListenPort > 65535 {
		return Settings{}, errors.New("代理端口要在 1 到 65535 之间")
	}
	if (settings.ProxyUser == "") != (settings.ProxyPass == "") {
		return Settings{}, errors.New("代理用户名和密码要么都填，要么都不填")
	}
	if _, err := dnsServerOptions(settings.DNSServer); err != nil {
		return Settings{}, err
	}
	if !contains(validDNSStrategies, settings.DNSStrategy) {
		return Settings{}, errors.New("DNS 策略不对")
	}
	if !contains(validLogLevels, settings.LogLevel) {
		return Settings{}, errors.New("日志级别不对")
	}
	testURL, err := url.Parse(settings.TestURL)
	if err != nil || (testURL.Scheme != "http" && testURL.Scheme != "https") || testURL.Host == "" {
		return Settings{}, errors.New("测速地址要以 http:// 或 https:// 开头")
	}
	return settings, nil
}

func (a *App) UpdateSettings(ctx context.Context, settings Settings) error {
	var err error
	settings, err = validateSettings(settings)
	if err != nil {
		return err
	}
	// Turning on China bypass needs the rule-set files first.
	if settings.BypassChina && !ruleSetsPresent(a.ruleSetDir) {
		if err := a.UpdateRuleSets(ctx); err != nil {
			return fmt.Errorf("开启“绕过大陆”需要先下载规则文件，但下载失败了: %w", err)
		}
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	committed, err := a.mutateLockedCommitted(ctx, true, func(state *State) error {
		if settings.ListenPort == state.ClashPort {
			return errors.New("代理端口和内部 API 端口冲突，请换一个")
		}
		state.Settings = settings
		return nil
	})
	if committed {
		a.mu.Lock()
		a.settingsGen++
		a.mu.Unlock()
	}
	return err
}

func (a *App) ExportBackup() BackupPayload {
	return buildBackupPayload(a.store.Snapshot())
}

func (a *App) ImportBackup(ctx context.Context, payload BackupPayload) (BackupImportSummary, error) {
	validated, err := validateBackupPayload(payload)
	if err != nil {
		return BackupImportSummary{}, err
	}
	bootstrapRules, importGen, settingsGen, err := a.commitImportLocked(ctx, validated)
	if err != nil {
		return BackupImportSummary{}, err
	}
	// Run outside applyMu because UpdateRuleSets acquires ruleSetMu -> applyMu.
	if bootstrapRules {
		a.bootstrapBypassChinaRules(ctx, importGen, settingsGen, "已导入配置并启动代理")
	}
	return validated.Summary, nil
}

func (a *App) commitImportLocked(ctx context.Context, validated *validatedBackup) (bool, uint64, uint64, error) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()

	previous := a.store.Snapshot()
	if validated.Settings.ListenPort == previous.ClashPort {
		return false, 0, 0, errors.New("代理端口和内部 API 端口冲突，请换一个")
	}
	needsRuleSets := validated.Settings.BypassChina && !ruleSetsPresent(a.ruleSetDir)
	hasSelectable := hasSelectableNodes(&State{Subscriptions: validated.Subscriptions})
	bootstrapRules := needsRuleSets && validated.CoreEnabled && hasSelectable
	initialSettings := validated.Settings
	if bootstrapRules {
		// Start sing-box before fetching rules so a fresh host without direct GitHub access can bootstrap.
		initialSettings.BypassChina = false
	}

	previousConfig, previousConfigErr := os.ReadFile(a.configPath)
	wasRunning := a.core.Running()
	a.mu.Lock()
	prevTags := maps.Clone(a.tags)
	prevExcluded := cloneExcluded(a.excluded)
	prevCheckedPrint := a.checkedPrint
	prevCheckedValid := a.checkedValid
	prevLastApply := a.lastApply
	prevNodePrint := a.nodePrint
	prevNodeGen := a.nodeGen
	a.mu.Unlock()

	if err := a.store.Update(func(state *State) error {
		state.Settings = initialSettings
		state.Subscriptions = validated.Subscriptions
		state.Selected = validated.Selected
		state.Favorites = append([]NodeRef(nil), validated.Favorites...)
		state.CoreEnabled = validated.CoreEnabled
		// Preserve host-local runtime secrets and rule-set state across migration.
		state.ClashPort = previous.ClashPort
		state.ClashSecret = previous.ClashSecret
		state.RuleSetsUpdatedAt = previous.RuleSetsUpdatedAt
		return nil
	}); err != nil {
		return false, 0, 0, err
	}

	applyErr := a.apply(ctx, true)
	if applyErr == nil && (!validated.CoreEnabled || (needsRuleSets && !hasSelectable)) {
		// Always Stop when disabled (or when BypassChina waits for rules with no runnable nodes)
		// so c.wanted is cleared and any crash-restart backoff timer is cancelled.
		applyErr = a.core.Stop()
	}
	if applyErr != nil {
		log.Printf("导入配置应用失败，回滚: %v", applyErr)
		if restoreErr := a.store.Update(func(state *State) error {
			*state = *cloneState(previous)
			return nil
		}); restoreErr != nil {
			return false, 0, 0, fmt.Errorf("导入配置失败: %w（回滚状态也失败: %v）", applyErr, restoreErr)
		}
		var configRestoreErr error
		switch {
		case previousConfigErr == nil:
			if configChanged(a.configPath, previousConfig) {
				configRestoreErr = writeFileAtomic(a.configPath, previousConfig, 0o600)
			}
		case errors.Is(previousConfigErr, fs.ErrNotExist):
			if err := os.Remove(a.configPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				configRestoreErr = err
			}
		}
		a.mu.Lock()
		a.tags = prevTags
		a.excluded = prevExcluded
		a.checkedPrint = prevCheckedPrint
		a.checkedValid = prevCheckedValid
		a.lastApply = prevLastApply
		a.nodePrint = prevNodePrint
		a.nodeGen = prevNodeGen
		a.mu.Unlock()

		if configRestoreErr != nil {
			return false, 0, 0, fmt.Errorf("导入配置失败: %w（恢复旧配置文件也失败: %v）", applyErr, configRestoreErr)
		}
		if wasRunning && previousConfigErr == nil {
			if !a.core.Running() {
				if restartErr := a.core.Restart(ctx); restartErr != nil {
					return false, 0, 0, fmt.Errorf("导入配置失败: %w（旧配置也启动失败: %v）", applyErr, restartErr)
				}
			}
		} else if !wasRunning && (a.core.Running() || !previous.CoreEnabled) {
			// Also clear c.wanted when Start failed in spawnLocked before waitReadyOrStop.
			_ = a.core.Stop()
		}
		return false, 0, 0, fmt.Errorf("导入配置失败: %w。已恢复到导入之前的状态", applyErr)
	}

	if bootstrapRules && !a.core.Running() {
		// Every node was excluded by sing-box check, so no proxy is available to download rule sets.
		if err := a.store.Update(func(state *State) error {
			state.Settings.BypassChina = true
			return nil
		}); err != nil {
			log.Printf("恢复“绕过大陆”待启用状态失败: %v", err)
		}
		_ = a.core.Stop()
		a.mu.Lock()
		a.lastApply = pendingRuleSetsHint
		a.mu.Unlock()
		bootstrapRules = false
	}

	a.mu.Lock()
	a.importGen++
	importGen := a.importGen
	a.settingsGen++
	settingsGen := a.settingsGen
	a.delays = map[nodeKey]delayResult{}
	if a.nodeGen == prevNodeGen {
		// Invalidate any in-flight TestDelays even when imported outbounds match the previous fingerprint.
		a.nodeGen++
	}
	a.mu.Unlock()
	return bootstrapRules, importGen, settingsGen, nil
}

// bootstrapBypassChinaRules fetches missing rule sets through the running proxy and enables
// BypassChina on success. Callers must not hold applyMu, mu, or ruleSetMu.
func (a *App) bootstrapBypassChinaRules(ctx context.Context, expectedImportGen, expectedSettingsGen uint64, startedLabel string) {
	dlErr := a.UpdateRuleSets(ctx)

	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	a.mu.Lock()
	stale := a.importGen != expectedImportGen || a.settingsGen != expectedSettingsGen
	a.mu.Unlock()
	if stale || !a.store.Snapshot().CoreEnabled {
		return
	}
	if dlErr != nil {
		log.Printf("%s，但下载“绕过大陆”规则文件失败，暂时保持关闭: %v", startedLabel, dlErr)
		a.mu.Lock()
		a.lastApply = fmt.Sprintf("%s，但下载“绕过大陆”规则文件失败，已暂时关闭“绕过大陆”；请稍后在设置页点击“更新规则文件”后重新开启: %v", startedLabel, dlErr)
		a.mu.Unlock()
		return
	}
	if !ruleSetsPresent(a.ruleSetDir) {
		log.Printf("%s，但规则文件仍不完整，保持“绕过大陆”关闭状态", startedLabel)
		a.mu.Lock()
		a.lastApply = fmt.Sprintf("%s，但“绕过大陆”规则文件仍不完整，已暂时关闭“绕过大陆”；请稍后在设置页点击“更新规则文件”后重新开启", startedLabel)
		a.mu.Unlock()
		return
	}

	prevConfig, prevConfigErr := os.ReadFile(a.configPath)
	if err := a.store.Update(func(state *State) error {
		state.Settings.BypassChina = true
		return nil
	}); err != nil {
		log.Printf("规则文件已下载，但保存“绕过大陆”设置失败，保持关闭状态: %v", err)
		a.mu.Lock()
		a.lastApply = fmt.Sprintf("规则文件已下载，但保存“绕过大陆”设置失败，已保持关闭状态: %v", err)
		a.mu.Unlock()
		return
	}
	if applyErr := a.apply(ctx, true); applyErr != nil {
		log.Printf("规则文件已下载，但启用“绕过大陆”失败，保持降级关闭状态: %v", applyErr)
		if restoreErr := a.store.Update(func(state *State) error {
			state.Settings.BypassChina = false
			return nil
		}); restoreErr != nil {
			log.Printf("恢复“绕过大陆”关闭状态也失败: %v", restoreErr)
		}
		if prevConfigErr == nil && configChanged(a.configPath, prevConfig) {
			if writeErr := writeFileAtomic(a.configPath, prevConfig, 0o600); writeErr != nil {
				log.Printf("恢复启用“绕过大陆”前的配置文件失败: %v", writeErr)
			}
		}
		var failure *startFailure
		if errors.As(applyErr, &failure) && prevConfigErr == nil && a.store.Snapshot().CoreEnabled {
			if restartErr := a.core.Restart(ctx); restartErr != nil {
				log.Printf("恢复旧代理运行失败: %v", restartErr)
			}
		}
		_ = a.apply(ctx, false)
		a.mu.Lock()
		a.lastApply = fmt.Sprintf("规则文件已下载，但启用“绕过大陆”失败，已保持关闭状态: %v", applyErr)
		a.mu.Unlock()
	}
}

// ---- view model for the web UI ----

type NodeView struct {
	SubID    string `json:"subId"`
	Tag      string `json:"tag"`
	Type     string `json:"type"`
	Server   string `json:"server,omitempty"`
	Port     int    `json:"port,omitempty"`
	Helper   bool   `json:"helper,omitempty"`
	Favorite bool   `json:"favorite,omitempty"`
	Disabled string `json:"disabled,omitempty"`
	Delay    *int   `json:"delay,omitempty"`
}

type SubscriptionView struct {
	ID              string                `json:"id"`
	Name            string                `json:"name"`
	Kind            string                `json:"kind,omitempty"`
	URL             string                `json:"url"`
	UserAgent       string                `json:"userAgent"`
	IntervalHours   int                   `json:"intervalHours"`
	UpdateVia       string                `json:"updateVia"`
	UpdatedVia      string                `json:"updatedVia,omitempty"`
	UpdatedAt       *time.Time            `json:"updatedAt,omitempty"`
	LastError       string                `json:"lastError,omitempty"`
	UserInfo        *SubscriptionUserInfo `json:"userInfo,omitempty"`
	ExcludeKeywords []string              `json:"excludeKeywords,omitempty"`
	Updating        bool                  `json:"updating"`
	Nodes           []NodeView            `json:"nodes"`
}

type StateView struct {
	Settings      Settings           `json:"settings"`
	Subscriptions []SubscriptionView `json:"subscriptions"`
	Favorites     []NodeRef          `json:"favorites"`
	Selected      *NodeRef           `json:"selected"`
	Current       *NodeRef           `json:"current"`
	AutoPick      *NodeRef           `json:"autoPick"`
	Core          CoreStatus         `json:"core"`
	CoreEnabled   bool               `json:"coreEnabled"`
	ProxyURL      string             `json:"proxyUrl"`
	ConfigError   string             `json:"configError,omitempty"`
	RuleSets      RuleSetsView       `json:"ruleSets"`
}

type RuleSetsView struct {
	Present   bool       `json:"present"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
}

func (a *App) View(ctx context.Context) StateView {
	state := a.store.Snapshot()
	a.mu.Lock()
	tagToKey := map[string]nodeKey{}
	for key, tag := range a.tags {
		tagToKey[tag] = key
	}
	excluded := cloneExcluded(a.excluded)
	delays := map[nodeKey]delayResult{}
	for key, result := range a.delays {
		delays[key] = result
	}
	updating := map[string]bool{}
	for id := range a.updating {
		updating[id] = true
	}
	configError := a.lastApply
	a.mu.Unlock()

	favorites := make([]NodeRef, len(state.Favorites))
	copy(favorites, state.Favorites)
	favoriteSet := make(map[nodeKey]bool, len(favorites))
	for _, ref := range favorites {
		favoriteSet[ref.key()] = true
	}

	view := StateView{
		// Always an array, never null: the web UI reads .length on it.
		Subscriptions: []SubscriptionView{},
		Favorites:     favorites,
		Settings:      state.Settings,
		Selected:      state.Selected,
		Core:          a.core.Status(),
		CoreEnabled:   state.CoreEnabled,
		ConfigError:   configError,
		RuleSets:      RuleSetsView{Present: ruleSetsPresent(a.ruleSetDir)},
	}
	if !state.RuleSetsUpdatedAt.IsZero() {
		updatedAt := state.RuleSetsUpdatedAt
		view.RuleSets.UpdatedAt = &updatedAt
	}
	proxy := localProxyURL(state.Settings)
	proxy.User = nil
	view.ProxyURL = proxy.String()

	for _, sub := range state.Subscriptions {
		subView := SubscriptionView{
			ID: sub.ID, Name: sub.Name, Kind: sub.Kind, URL: sub.URL, UserAgent: sub.UserAgent,
			IntervalHours: sub.IntervalHours, UpdateVia: sub.UpdateVia, UpdatedVia: sub.UpdatedVia,
			LastError: sub.LastError, UserInfo: sub.UserInfo, ExcludeKeywords: sub.ExcludeKeywords,
			Updating: updating[sub.ID], Nodes: []NodeView{},
		}
		if !sub.UpdatedAt.IsZero() {
			updatedAt := sub.UpdatedAt
			subView.UpdatedAt = &updatedAt
		}
		for _, node := range sub.Nodes {
			key := nodeKey{SubID: sub.ID, Tag: node.Tag}
			nodeView := NodeView{
				SubID: sub.ID, Tag: node.Tag, Type: node.Type, Server: node.Server,
				Port: node.Port, Helper: node.Helper, Favorite: !node.Helper && favoriteSet[key],
				Disabled: excluded[key],
			}
			if result, ok := delays[key]; ok {
				delay := result.Delay
				nodeView.Delay = &delay
			}
			subView.Nodes = append(subView.Nodes, nodeView)
		}
		view.Subscriptions = append(view.Subscriptions, subView)
	}
	if view.Core.Running {
		lookup := func(tag string) *NodeRef {
			if key, ok := tagToKey[tag]; ok {
				return &NodeRef{SubID: key.SubID, Tag: key.Tag}
			}
			return nil
		}
		requestCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if group, err := a.core.Group(requestCtx, tagProxy); err == nil {
			view.Current = lookup(group.Now)
			if group.Now == tagAuto {
				if auto, err := a.core.Group(requestCtx, tagAuto); err == nil {
					view.AutoPick = lookup(auto.Now)
				}
			}
		}
	}
	return view
}

func (a *App) GeneratedConfig() ([]byte, error) {
	return os.ReadFile(a.configPath)
}

// jitterFor returns a stable pseudo-random number in [0,1) for one schedule slot, so
// the delay does not change every minute the scheduler looks at it.
func jitterFor(id string, attempted time.Time) float64 {
	sum := sha256.Sum256([]byte(id + "|" + attempted.UTC().Format(time.RFC3339Nano)))
	return float64(binary.BigEndian.Uint64(sum[:8])>>11) / float64(1<<53)
}
