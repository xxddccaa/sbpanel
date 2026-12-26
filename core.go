package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	logBufferLines    = 500
	coreStartTimeout  = 15 * time.Second
	coreStopTimeout   = 10 * time.Second
	restartBackoffMin = 2 * time.Second
	restartBackoffMax = time.Minute
	healthyRunTime    = 30 * time.Second
	coreStayUpTime    = time.Second
)

// Core supervises one sing-box child process and talks to its clash API.
type Core struct {
	binary       func() string // resolved at every start, so a kernel switch applies on restart
	configPath   string
	workDir      string
	clashAddr    string
	secret       string
	backoffMin   time.Duration
	backoffMax   time.Duration
	healthyAfter time.Duration

	mu           sync.Mutex
	httpClient   *http.Client
	command      *exec.Cmd
	done         chan struct{}
	wanted       bool
	startedAt    time.Time
	lastExit     string
	restartGen   int
	restartDelay time.Duration
	stopCh       chan struct{}

	logs *lineBuffer
}

func newClashHTTPClient() *http.Client {
	// Reuse loopback keep-alive connections and never route Clash API calls through proxy env vars.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	transport.IdleConnTimeout = 30 * time.Second
	transport.MaxIdleConnsPerHost = 16
	return &http.Client{Transport: transport}
}

func NewCore(binary func() string, configPath, workDir, clashAddr, secret string) *Core {
	core := &Core{
		binary:       binary,
		configPath:   configPath,
		workDir:      workDir,
		clashAddr:    clashAddr,
		secret:       secret,
		httpClient:   newClashHTTPClient(),
		backoffMin:   restartBackoffMin,
		backoffMax:   restartBackoffMax,
		healthyAfter: healthyRunTime,
		logs:         newLineBuffer(logBufferLines),
	}
	if secret != "" {
		core.refreshLogSecrets()
	}
	return core
}

func (c *Core) refreshLogSecrets() {
	if c.logs == nil {
		return
	}
	var secrets []string
	if c.configPath != "" {
		if data, err := os.ReadFile(c.configPath); err == nil {
			secrets = extractConfigSecrets(data)
		}
	}
	if c.secret != "" {
		secrets = append(secrets, c.secret)
	}
	c.logs.SetSecrets(secrets)
}

func (c *Core) clashHTTPClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient == nil {
		// CLI helpers construct &Core{clashAddr: ...} directly without NewCore.
		c.httpClient = newClashHTTPClient()
	}
	return c.httpClient
}

func (c *Core) minBackoff() time.Duration {
	if c.backoffMin > 0 {
		return c.backoffMin
	}
	return restartBackoffMin
}

func (c *Core) maxBackoff() time.Duration {
	if c.backoffMax > 0 {
		return c.backoffMax
	}
	return restartBackoffMax
}

func (c *Core) healthyWindow() time.Duration {
	if c.healthyAfter > 0 {
		return c.healthyAfter
	}
	return healthyRunTime
}

func (c *Core) advanceGenerationLocked() {
	c.restartGen++
	c.restartDelay = 0
	if c.stopCh != nil {
		close(c.stopCh)
		c.stopCh = nil
	}
}

func (c *Core) stopChannelLocked() chan struct{} {
	if c.stopCh == nil {
		c.stopCh = make(chan struct{})
	}
	return c.stopCh
}

func (c *Core) nextRestartDelayLocked(ranFor time.Duration) time.Duration {
	if ranFor >= c.healthyWindow() {
		c.restartDelay = 0
	}
	if c.restartDelay == 0 {
		c.restartDelay = c.minBackoff()
	} else {
		c.restartDelay = min(c.restartDelay*2, c.maxBackoff())
	}
	return c.restartDelay
}

type CoreStatus struct {
	Running   bool       `json:"running"`
	Wanted    bool       `json:"wanted"`
	Pid       int        `json:"pid,omitempty"`
	StartedAt *time.Time `json:"startedAt,omitempty"`
	LastExit  string     `json:"lastExit,omitempty"`
}

func (c *Core) Status() CoreStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	status := CoreStatus{Wanted: c.wanted, LastExit: c.lastExit}
	if c.command != nil {
		status.Running = true
		status.Pid = c.command.Process.Pid
		startedAt := c.startedAt
		status.StartedAt = &startedAt
	}
	return status
}

func (c *Core) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.command != nil
}

// Start launches sing-box and waits until its API answers. It is a no-op when running.
func (c *Core) Start(ctx context.Context) error {
	c.mu.Lock()
	c.wanted = true
	c.restartDelay = 0
	if c.command != nil {
		c.mu.Unlock()
		return nil
	}
	c.advanceGenerationLocked()
	err := c.spawnLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.waitReadyOrStop(ctx)
}

func (c *Core) Stop() error {
	c.mu.Lock()
	c.wanted = false
	c.advanceGenerationLocked()
	c.mu.Unlock()
	return c.terminate()
}

// Restart stops the running process (if any) and starts it again with the current config.
func (c *Core) Restart(ctx context.Context) error {
	c.mu.Lock()
	c.wanted = true
	c.advanceGenerationLocked()
	c.mu.Unlock()
	if err := c.terminate(); err != nil {
		return err
	}
	c.mu.Lock()
	if c.command != nil {
		c.mu.Unlock()
		return errors.New("sing-box 没有停下来")
	}
	err := c.spawnLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.waitReadyOrStop(ctx)
}

func (c *Core) terminate() error {
	c.mu.Lock()
	command, done, client := c.command, c.done, c.httpClient
	c.mu.Unlock()
	if client != nil {
		defer client.CloseIdleConnections()
	}
	if command == nil {
		return nil
	}
	_ = command.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
		return nil
	case <-time.After(coreStopTimeout):
	}
	_ = command.Process.Kill()
	select {
	case <-done:
		return nil
	case <-time.After(coreStopTimeout):
		return errors.New("无法停止 sing-box")
	}
}

func (c *Core) spawnLocked() error {
	if _, err := os.Stat(c.configPath); err != nil {
		return fmt.Errorf("找不到配置文件: %w", err)
	}
	binary := c.binary()
	if binary == "" {
		return errors.New("找不到 sing-box 可执行文件")
	}
	// Refresh before starting the child so even its earliest log lines are scrubbed.
	c.refreshLogSecrets()
	command := exec.Command(binary, "--disable-color", "run", "-c", c.configPath, "-D", c.workDir)
	command.Dir = c.workDir
	command.Stdout = c.logs
	command.Stderr = c.logs
	// Own process group: a Ctrl+C in the terminal reaches only sbpanel, which then stops
	// sing-box itself. Under systemd the whole cgroup is cleaned up if sbpanel dies.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("启动 sing-box 失败: %w", err)
	}
	c.logs.Write([]byte(fmt.Sprintf("[sbpanel] sing-box 已启动 (pid %d)\n", command.Process.Pid)))
	done := make(chan struct{})
	c.command = command
	c.done = done
	c.startedAt = time.Now()
	c.lastExit = ""
	generation := c.restartGen
	go c.wait(command, done, generation)
	return nil
}

func (c *Core) wait(command *exec.Cmd, done chan struct{}, generation int) {
	err := command.Wait()
	exit := "正常退出"
	if err != nil {
		exit = err.Error()
	}
	c.logs.Write([]byte(fmt.Sprintf("[sbpanel] sing-box 已退出: %s\n", exit)))

	c.mu.Lock()
	ranFor := time.Since(c.startedAt)
	if ranFor >= c.healthyWindow() {
		c.restartDelay = 0
	}
	c.command = nil
	c.done = nil
	c.lastExit = exit
	client := c.httpClient
	shouldRestart := c.wanted && c.restartGen == generation
	var stopCh chan struct{}
	if shouldRestart {
		stopCh = c.stopChannelLocked()
	}
	c.mu.Unlock()
	if client != nil {
		client.CloseIdleConnections()
	}
	close(done)

	if shouldRestart {
		go c.restartAfterCrash(generation, ranFor, stopCh)
	}
}

// restartAfterCrash restarts an unexpectedly exited core, backing off while it keeps crashing.
func (c *Core) restartAfterCrash(generation int, ranFor time.Duration, stopCh <-chan struct{}) {
	for {
		c.mu.Lock()
		if !c.wanted || c.restartGen != generation || c.command != nil {
			c.mu.Unlock()
			return
		}
		delay := c.nextRestartDelayLocked(ranFor)
		c.mu.Unlock()
		ranFor = 0

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-stopCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		}

		c.mu.Lock()
		if !c.wanted || c.restartGen != generation || c.command != nil {
			c.mu.Unlock()
			return
		}
		c.logs.Write([]byte("[sbpanel] sing-box 意外退出，自动重启\n"))
		err := c.spawnLocked()
		c.mu.Unlock()
		if err == nil {
			return
		}
		c.logs.Write([]byte(fmt.Sprintf("[sbpanel] %s\n", err)))
	}
}

// waitReadyOrStop leaves the core stopped (and not auto-restarting) if it fails to come up,
// so the caller can roll back to the previous config instead of fighting a restart loop.
func (c *Core) waitReadyOrStop(ctx context.Context) error {
	err := c.waitReady(ctx)
	if err != nil {
		_ = c.Stop()
	}
	return err
}

func (c *Core) waitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, coreStartTimeout)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !c.Running() {
			return fmt.Errorf("sing-box 启动后立即退出了，请看日志: %s", c.lastLogLine())
		}
		var version map[string]any
		if err := c.clashRequest(ctx, http.MethodGet, "/version", nil, &version); err == nil {
			return c.waitStayUp(ctx)
		}
		select {
		case <-ctx.Done():
			return startWaitError(ctx)
		case <-ticker.C:
		}
	}
}

// waitStayUp only reports success once the process has survived a short window, so a
// crash right after the API came up still counts as a failed start (and gets rolled back).
func (c *Core) waitStayUp(ctx context.Context) error {
	c.mu.Lock()
	remaining := coreStayUpTime - time.Since(c.startedAt)
	c.mu.Unlock()
	if remaining > 0 {
		select {
		case <-ctx.Done():
			return startWaitError(ctx)
		case <-time.After(remaining):
		}
	}
	if !c.Running() {
		return fmt.Errorf("sing-box 启动后立即退出了，请看日志: %s", c.lastLogLine())
	}
	return nil
}

func startWaitError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.New("sbpanel 正在退出，启动 sing-box 的过程被中断")
	}
	return errors.New("等待 sing-box 启动超时")
}

func (c *Core) lastLogLine() string {
	lines := c.logs.Lines()
	for i := len(lines) - 1; i >= 0; i-- {
		if !strings.HasPrefix(lines[i], "[sbpanel]") {
			return lines[i]
		}
	}
	return "(没有输出)"
}

var errCoreNotRunning = errors.New("sing-box 没有在运行")

func (c *Core) clashRequest(ctx context.Context, method, path string, body any, result any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return c.sanitizeError(err)
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://"+c.clashAddr+path, reader)
	if err != nil {
		return c.sanitizeError(err)
	}
	request.Header.Set("Authorization", "Bearer "+c.secret)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.clashHTTPClient().Do(request)
	if err != nil {
		return errCoreNotRunning
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if response.StatusCode >= 300 {
		var message struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &message)
		if message.Message == "" {
			message.Message = response.Status
		}
		return c.sanitizeError(&clashError{status: response.StatusCode, message: message.Message})
	}
	if result != nil && len(data) > 0 {
		return c.sanitizeError(json.Unmarshal(data, result))
	}
	return nil
}

type clashError struct {
	status  int
	message string
}

func (e *clashError) Error() string { return e.message }

func (c *Core) SelectNode(ctx context.Context, tag string) error {
	return c.clashRequest(ctx, http.MethodPut, "/proxies/"+url.PathEscape(tagProxy), map[string]string{"name": tag}, nil)
}

// Delay measures one node through sing-box. A negative value means the test failed.
func (c *Core) Delay(ctx context.Context, tag, testURL string, timeout time.Duration) (int, error) {
	query := url.Values{}
	query.Set("url", testURL)
	query.Set("timeout", fmt.Sprint(timeout.Milliseconds()))
	var result struct {
		Delay int `json:"delay"`
	}
	err := c.clashRequest(ctx, http.MethodGet, "/proxies/"+url.PathEscape(tag)+"/delay?"+query.Encode(), nil, &result)
	var apiErr *clashError
	if errors.As(err, &apiErr) && apiErr.status != http.StatusNotFound && apiErr.status != http.StatusUnauthorized {
		return -1, nil
	}
	if err != nil {
		return -1, err
	}
	return result.Delay, nil
}

type ProxyGroup struct {
	Now string   `json:"now"`
	All []string `json:"all"`
}

func (c *Core) Group(ctx context.Context, tag string) (*ProxyGroup, error) {
	group := &ProxyGroup{}
	if err := c.clashRequest(ctx, http.MethodGet, "/proxies/"+url.PathEscape(tag), nil, group); err != nil {
		return nil, err
	}
	return group, nil
}

func (c *Core) Logs() []string { return c.logs.Lines() }

func (c *Core) LogsSince(since uint64) ([]string, uint64) {
	if c.logs == nil {
		return []string{}, 0
	}
	return c.logs.LinesSince(since)
}

// lineBuffer is an io.Writer that keeps the last N complete lines.
type lineBuffer struct {
	mu      sync.Mutex
	limit   int
	lines   []string
	partial []byte
	nextSeq uint64
	secrets []string
}

func newLineBuffer(limit int) *lineBuffer { return &lineBuffer{limit: limit} }

func (b *lineBuffer) SetSecrets(secrets []string) {
	normalized := normalizeSecrets(secrets)
	b.mu.Lock()
	b.secrets = normalized
	b.mu.Unlock()
}

func (b *lineBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.partial = append(b.partial, data...)
	for {
		index := bytes.IndexByte(b.partial, '\n')
		if index < 0 {
			break
		}
		line := strings.TrimRight(stripANSI(string(b.partial[:index])), "\r")
		line = redactLogLineNormalized(line, b.secrets)
		b.partial = b.partial[index+1:]
		b.lines = append(b.lines, line)
		b.nextSeq++
		if b.limit <= 0 {
			b.lines = b.lines[:0]
		} else if len(b.lines) > b.limit {
			b.lines = b.lines[len(b.lines)-b.limit:]
		}
	}
	if len(b.partial) > 64<<10 {
		b.partial = b.partial[:0]
	}
	return len(data), nil
}

func (b *lineBuffer) Lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.lines...)
}

func (b *lineBuffer) LinesSince(since uint64) ([]string, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if since >= b.nextSeq || len(b.lines) == 0 {
		return []string{}, b.nextSeq
	}
	oldest := b.nextSeq - uint64(len(b.lines))
	start := 0
	if since > oldest {
		start = int(since - oldest)
	}
	out := make([]string, len(b.lines)-start)
	copy(out, b.lines[start:])
	return out, b.nextSeq
}
