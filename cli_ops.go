package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	cliEnvProbeTimeout  = 3 * time.Second
	cliSwitchTimeout    = 15 * time.Second
	cliDelayTestTimeout = actionTimeout
	envUnsetCommand     = "unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY\n"
)

// ---- sbpanel env ----

func runEnv(args []string) error {
	return runEnvWith(args, os.Stdout, envOr("SBPANEL_DATA", defaultDataDir()), resolveCLILocalListen)
}

func runEnvWith(args []string, stdout io.Writer, defaultData string, lookupListen func(dataDir, dataFlag, listenFlag string) string) error {
	flags := flag.NewFlagSet("env", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	unset := flags.Bool("unset", false, "输出取消代理环境变量的命令")
	dataFlag := flags.String("data", "", "数据目录（覆盖 SBPANEL_DATA）")
	listenFlag := flags.String("listen", "", "网页面板监听地址（覆盖 SBPANEL_LISTEN）")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("参数错误: %w", err)
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("不认识的参数: %s（用法: sbpanel env [--unset] [--data DIR] [--listen ADDR]）", strings.Join(flags.Args(), " "))
	}
	if *unset {
		_, err := io.WriteString(stdout, envUnsetCommand)
		return err
	}

	trimmedData := strings.TrimSpace(*dataFlag)
	dataDir := trimmedData
	if dataDir == "" {
		dataDir = defaultData
	}

	explicitListen := strings.TrimSpace(*listenFlag)
	listen := lookupListen(dataDir, trimmedData, explicitListen)
	if explicitListen != "" && listen == "" {
		listen = explicitListen
	}
	if listen != "" {
		baseURL, err := panelBaseURL(listen)
		if err != nil {
			if explicitListen != "" {
				return err
			}
		} else {
			client := newPanelAPIClient(baseURL, cliEnvProbeTimeout)
			view, err := client.getState(context.Background())
			client.close()
			if err == nil {
				_, writeErr := io.WriteString(stdout, formatEnvExport(view.Settings))
				return writeErr
			}
			if explicitListen != "" {
				return err
			}
		}
	}

	settings, err := readSettingsOrDefault(dataDir)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, formatEnvExport(settings))
	return err
}

func readSettingsOrDefault(dataDir string) (Settings, error) {
	path := filepath.Join(dataDir, "state.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultSettings(), nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("读取状态文件失败: %w", err)
	}
	state := &State{Settings: defaultSettings()}
	if err := json.Unmarshal(data, state); err != nil {
		return Settings{}, fmt.Errorf("解析状态文件失败: %w", err)
	}
	return state.Settings, nil
}

func buildProxyURLs(settings Settings) (httpProxy, socksProxy string) {
	host := loopbackForListen(settings.ListenAddr)
	port := settings.ListenPort
	if port <= 0 {
		port = defaultProxyPort
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	var userInfo *url.Userinfo
	if settings.ProxyUser != "" || settings.ProxyPass != "" {
		userInfo = url.UserPassword(settings.ProxyUser, settings.ProxyPass)
	}
	httpURL := &url.URL{Scheme: "http", User: userInfo, Host: hostPort}
	socksURL := &url.URL{Scheme: "socks5h", User: userInfo, Host: hostPort}
	return httpURL.String(), socksURL.String()
}

// shellSingleQuote wraps s in POSIX single quotes; url.UserPassword leaves '\” unescaped
// because it is an RFC 3986 sub-delim, so shell escaping is required to block injection.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatEnvExport(settings Settings) string {
	httpProxy, socksProxy := buildProxyURLs(settings)
	quotedHTTP := shellSingleQuote(httpProxy)
	quotedSocks := shellSingleQuote(socksProxy)
	return fmt.Sprintf(
		"export http_proxy=%s https_proxy=%s all_proxy=%s HTTP_PROXY=%s HTTPS_PROXY=%s ALL_PROXY=%s\n",
		quotedHTTP, quotedHTTP, quotedSocks, quotedHTTP, quotedHTTP, quotedSocks,
	)
}

// ---- sbpanel switch ----

func runSwitch(args []string) error {
	return runSwitchWith(args, os.Stdin, os.Stdout, os.Stderr, stdinIsTerminal(), envOr("SBPANEL_DATA", defaultDataDir()), resolveCLILocalListen)
}

func runSwitchWith(
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	isTTY bool,
	defaultData string,
	lookupListen func(dataDir, dataFlag, listenFlag string) string,
) error {
	flags := flag.NewFlagSet("switch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listFlag := flags.Bool("list", false, "列出全部可选节点")
	autoFlag := flags.Bool("auto", false, "切换为自动选择")
	fastestFlag := flags.Bool("fastest", false, "测速后自动切换到延迟最低的节点")
	dataFlag := flags.String("data", "", "数据目录（覆盖 SBPANEL_DATA）")
	listenFlag := flags.String("listen", "", "网页面板监听地址（覆盖 SBPANEL_LISTEN）")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("参数错误: %w", err)
	}

	keyword := strings.TrimSpace(strings.Join(flags.Args(), " "))
	modeCount := 0
	for _, enabled := range []bool{*listFlag, *autoFlag, *fastestFlag, keyword != ""} {
		if enabled {
			modeCount++
		}
	}
	if modeCount > 1 {
		return errors.New("--list、--auto、--fastest 与节点关键词不能同时使用")
	}

	trimmedData := strings.TrimSpace(*dataFlag)
	dataDir := trimmedData
	if dataDir == "" {
		dataDir = defaultData
	}
	listen := lookupListen(dataDir, trimmedData, strings.TrimSpace(*listenFlag))
	if listen == "" {
		return errors.New("未找到运行中的 sbpanel 面板，请先运行 sbpanel start，或通过 --listen 指定面板地址")
	}
	baseURL, err := panelBaseURL(listen)
	if err != nil {
		return err
	}

	switch {
	case *autoFlag:
		client := newPanelAPIClient(baseURL, cliSwitchTimeout)
		defer client.close()
		if err := client.selectNode(context.Background(), nil); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "已切换为自动选择")
		return nil

	case *fastestFlag:
		client := newPanelAPIClient(baseURL, cliDelayTestTimeout)
		defer client.close()
		if err := client.delayTest(context.Background()); err != nil {
			return err
		}
		view, err := client.getState(context.Background())
		if err != nil {
			return err
		}
		best, ok := pickFastestCandidate(collectSwitchCandidates(view))
		if !ok {
			return errors.New("测速完成，但没有可用节点（全部超时或不可用），未切换节点")
		}
		if err := client.selectNode(context.Background(), &NodeRef{SubID: best.SubID, Tag: best.Node.Tag}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "已切换到最快节点: %s (%d ms)\n", sanitizeTerminalText(best.FullName), *best.Node.Delay)
		return nil

	case *listFlag || (keyword == "" && !isTTY):
		client := newPanelAPIClient(baseURL, cliSwitchTimeout)
		defer client.close()
		view, err := client.getState(context.Background())
		if err != nil {
			return err
		}
		writeSwitchList(stdout, view, collectSwitchCandidates(view), false)
		return nil

	case keyword != "":
		client := newPanelAPIClient(baseURL, cliSwitchTimeout)
		defer client.close()
		view, err := client.getState(context.Background())
		if err != nil {
			return err
		}
		candidates := collectSwitchCandidates(view)
		matches := matchSwitchCandidates(candidates, keyword)
		if len(matches) == 0 {
			return fmt.Errorf("找不到匹配“%s”的节点（可运行 sbpanel switch --list 查看全部节点）", sanitizeTerminalText(keyword))
		}
		if len(matches) > 1 {
			fmt.Fprintf(stderr, "关键词“%s”匹配到多个节点：\n", sanitizeTerminalText(keyword))
			writeSwitchTable(stderr, view, matches, false)
			return fmt.Errorf("匹配到 %d 个节点，请提供更精确的关键词（可使用“订阅名 · 节点名”）", len(matches))
		}
		chosen := matches[0]
		if chosen.Node.Disabled != "" {
			return fmt.Errorf("节点“%s”当前不可用: %s", sanitizeTerminalText(chosen.FullName), sanitizeTerminalText(chosen.Node.Disabled))
		}
		if err := client.selectNode(context.Background(), &NodeRef{SubID: chosen.SubID, Tag: chosen.Node.Tag}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "已切换到节点: %s\n", sanitizeTerminalText(chosen.FullName))
		return nil

	default:
		client := newPanelAPIClient(baseURL, cliSwitchTimeout)
		defer client.close()
		view, err := client.getState(context.Background())
		if err != nil {
			return err
		}
		candidates := collectSwitchCandidates(view)
		if len(candidates) == 0 {
			fmt.Fprintln(stdout, "还没有可选节点，请先在面板中添加订阅或节点链接")
			return nil
		}
		writeSwitchList(stdout, view, candidates, true)
		fmt.Fprint(stdout, "\n请输入编号（直接回车取消）: ")
		reader := bufio.NewReader(stdin)
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		choice := strings.TrimSpace(line)
		if choice == "" {
			fmt.Fprintln(stdout, "未输入编号，已取消切换")
			return nil
		}
		index, convErr := strconv.Atoi(choice)
		if convErr != nil || index < 0 || index > len(candidates) {
			return fmt.Errorf("无效的编号“%s”（请输入 0 到 %d）", sanitizeTerminalText(choice), len(candidates))
		}
		if index == 0 {
			if err := client.selectNode(context.Background(), nil); err != nil {
				return err
			}
			fmt.Fprintln(stdout, "已切换为自动选择")
			return nil
		}
		chosen := candidates[index-1]
		if chosen.Node.Disabled != "" {
			return fmt.Errorf("节点“%s”当前不可用: %s", sanitizeTerminalText(chosen.FullName), sanitizeTerminalText(chosen.Node.Disabled))
		}
		if err := client.selectNode(context.Background(), &NodeRef{SubID: chosen.SubID, Tag: chosen.Node.Tag}); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "已切换到节点: %s\n", sanitizeTerminalText(chosen.FullName))
		return nil
	}
}

// ---- panel endpoint resolution & local API client ----

type cliListenDeps struct {
	currentLayout func() layout
	systemLayout  func() layout
	panelTarget   func(layout) (panelTarget, error)
	runningPanels func() []runningPanel
	fileReadable  func(string) bool
	getenv        func(string) string
}

func defaultCLIListenDeps() cliListenDeps {
	return cliListenDeps{
		currentLayout: currentLayout,
		systemLayout:  systemLayout,
		panelTarget:   currentPanelTarget,
		runningPanels: runningPanels,
		fileReadable:  fileReadable,
		getenv:        os.Getenv,
	}
}

func fileReadable(path string) bool {
	if path == "" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	info, statErr := f.Stat()
	_ = f.Close()
	return statErr == nil && info.Mode().IsRegular()
}

func resolveCLILocalListen(dataDir, dataFlag, listenFlag string) string {
	return resolveCLILocalListenWith(dataDir, dataFlag, listenFlag, defaultCLIListenDeps())
}

func resolveCLILocalListenWith(dataDir, dataFlag, listenFlag string, deps cliListenDeps) string {
	if listenFlag != "" {
		return listenFlag
	}
	if envListen := strings.TrimSpace(deps.getenv("SBPANEL_LISTEN")); envListen != "" {
		return envListen
	}
	l := deps.currentLayout()
	customData := dataFlag != "" || strings.TrimSpace(deps.getenv("SBPANEL_DATA")) != "" || strings.TrimSpace(deps.getenv("STATE_DIRECTORY")) != ""
	if !customData {
		if target, err := deps.panelTarget(l); err == nil {
			return target.Listen
		}
		panels := deps.runningPanels()
		if panel := findManualPanel(dataDir, panels); panel != nil {
			return panel.listenAddress()
		}
		if !l.System && !l.installed() {
			return resolveSystemPanelListen(deps.systemLayout(), panels, true, deps.fileReadable)
		}
		return ""
	}
	// When the user explicitly points at another data directory, avoid probing an unrelated system panel.
	panels := deps.runningPanels()
	var fallbackPanel *runningPanel
	for i := range panels {
		if panels[i].uses(dataDir) {
			if panels[i].Listen != "" {
				return panels[i].Listen
			}
			if fallbackPanel == nil {
				fallbackPanel = &panels[i]
			}
		}
	}
	if resolvedFile(dataDir) == resolvedFile(l.DataDir) {
		if target, err := deps.panelTarget(l); err == nil {
			return target.Listen
		}
	}
	if !l.System && !l.installed() {
		sys := deps.systemLayout()
		if resolvedFile(dataDir) == resolvedFile(sys.DataDir) {
			if listen := resolveSystemPanelListen(sys, panels, false, deps.fileReadable); listen != "" {
				return listen
			}
		}
	}
	if fallbackPanel != nil {
		return fallbackPanel.listenAddress()
	}
	return ""
}

func resolveSystemPanelListen(sys layout, panels []runningPanel, allowSoleOther bool, readable func(string) bool) string {
	for i := range panels {
		if panels[i].uses(sys.DataDir) {
			if panels[i].Listen != "" {
				return panels[i].Listen
			}
			if sys.installed() || readable(sys.EnvFile) {
				return sys.panelListen()
			}
			return panels[i].listenAddress()
		}
	}
	if sys.installed() || readable(sys.EnvFile) {
		return sys.panelListen()
	}
	if allowSoleOther {
		var otherUsers []*runningPanel
		for i := range panels {
			if panels[i].OtherUser {
				otherUsers = append(otherUsers, &panels[i])
			}
		}
		if len(otherUsers) == 1 {
			return otherUsers[0].listenAddress()
		}
	}
	return ""
}

func panelBaseURL(listen string) (string, error) {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return "", errors.New("面板地址不能为空")
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		parsed, err := url.Parse(listen)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("无效的面板地址: %s", listen)
		}
		return strings.TrimRight(parsed.String(), "/"), nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("无效的面板监听地址: %s", listen)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("无效的面板监听地址: %s", listen)
	}
	if host == "" || net.ParseIP(host) != nil {
		host = loopbackForListen(host)
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

type panelAPIClient struct {
	baseURL string
	http    *http.Client
}

func newPanelAPIClient(baseURL string, timeout time.Duration) *panelAPIClient {
	return &panelAPIClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    newPanelProbeClient(timeout),
	}
}

func (c *panelAPIClient) close() {
	c.http.CloseIdleConnections()
}

func (c *panelAPIClient) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set(csrfHeader, "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接本机面板（%s）：请确认 sbpanel 正在运行（可运行 sbpanel status 查看或 sbpanel start 启动）", c.baseURL)
	}
	defer resp.Body.Close()

	// Read one extra byte so oversized responses fail explicitly instead of truncating JSON.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBackupBytes+1))
	if err != nil {
		return fmt.Errorf("读取面板响应失败: %w", err)
	}
	if len(data) > maxBackupBytes {
		return fmt.Errorf("面板响应体超过上限（%d MiB），无法完整解析", maxBackupBytes>>20)
	}
	if resp.StatusCode == http.StatusForbidden {
		msg := extractAPIErrorMessage(data, resp.Status)
		if strings.Contains(msg, allowedCIDRsEnv) || strings.Contains(msg, "来源 IP") || strings.Contains(msg, "网段") {
			return fmt.Errorf("本机面板拒绝访问（HTTP 403：%s）。请确认 %s 允许本机回环地址（如 127.0.0.1/32,::1/128）后重启面板", msg, allowedCIDRsEnv)
		}
		return fmt.Errorf("本机面板拒绝访问（HTTP 403）：%s", msg)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := extractAPIErrorMessage(data, resp.Status)
		return fmt.Errorf("面板返回错误（HTTP %d）：%s", resp.StatusCode, msg)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("解析面板响应失败: %w", err)
		}
	}
	return nil
}

func extractAPIErrorMessage(data []byte, fallback string) string {
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
		return sanitizeTerminalText(strings.TrimSpace(payload.Error))
	}
	if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
		return sanitizeTerminalText(trimmed)
	}
	return sanitizeTerminalText(fallback)
}

func (c *panelAPIClient) getState(ctx context.Context) (StateView, error) {
	var view StateView
	if err := c.doJSON(ctx, http.MethodGet, "/api/state", nil, &view); err != nil {
		return StateView{}, err
	}
	return view, nil
}

func (c *panelAPIClient) selectNode(ctx context.Context, ref *NodeRef) error {
	var body any = map[string]string{}
	if ref != nil {
		body = ref
	}
	return c.doJSON(ctx, http.MethodPost, "/api/select", body, nil)
}

func (c *panelAPIClient) delayTest(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/delay-test", map[string]string{}, nil)
}

// ---- node matching & rendering helpers ----

type switchCandidate struct {
	Index    int
	SubID    string
	SubName  string
	Node     NodeView
	FullName string
}

func collectSwitchCandidates(view StateView) []switchCandidate {
	var list []switchCandidate
	for _, sub := range view.Subscriptions {
		for _, node := range sub.Nodes {
			if node.Helper {
				continue
			}
			list = append(list, switchCandidate{
				Index:    len(list) + 1,
				SubID:    sub.ID,
				SubName:  sub.Name,
				Node:     node,
				FullName: sub.Name + " · " + node.Tag,
			})
		}
	}
	return list
}

func matchSwitchCandidates(candidates []switchCandidate, keyword string) []switchCandidate {
	query := strings.TrimSpace(keyword)
	if query == "" {
		return nil
	}
	var exact []switchCandidate
	for _, c := range candidates {
		tag := strings.TrimSpace(c.Node.Tag)
		fullName := strings.TrimSpace(c.FullName)
		trimmedFull := ""
		if c.SubName != "" {
			trimmedFull = strings.TrimSpace(c.SubName) + " · " + tag
		}
		if strings.EqualFold(tag, query) || strings.EqualFold(fullName, query) || (trimmedFull != "" && strings.EqualFold(trimmedFull, query)) {
			exact = append(exact, c)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	lower := strings.ToLower(query)
	var partial []switchCandidate
	for _, c := range candidates {
		tag := strings.TrimSpace(c.Node.Tag)
		fullName := strings.TrimSpace(c.FullName)
		trimmedFull := ""
		if c.SubName != "" {
			trimmedFull = strings.TrimSpace(c.SubName) + " · " + tag
		}
		if strings.Contains(strings.ToLower(tag), lower) || strings.Contains(strings.ToLower(fullName), lower) || (trimmedFull != "" && strings.Contains(strings.ToLower(trimmedFull), lower)) {
			partial = append(partial, c)
		}
	}
	return partial
}

func pickFastestCandidate(candidates []switchCandidate) (switchCandidate, bool) {
	bestIndex := -1
	for i, c := range candidates {
		if c.Node.Disabled != "" || c.Node.Delay == nil || *c.Node.Delay <= 0 {
			continue
		}
		if bestIndex < 0 || *c.Node.Delay < *candidates[bestIndex].Node.Delay {
			bestIndex = i
		}
	}
	if bestIndex < 0 {
		return switchCandidate{}, false
	}
	return candidates[bestIndex], true
}

func sameNodeRef(ref *NodeRef, subID, tag string) bool {
	return ref != nil && ref.SubID == subID && ref.Tag == tag
}

func formatSwitchDelay(delay *int) string {
	if delay == nil {
		return "-"
	}
	if *delay <= 0 {
		return "超时"
	}
	return fmt.Sprintf("%d ms", *delay)
}

var (
	// Order matters: strip multi-byte string terminators (OSC/DCS/SOS/PM/APC) and CSI
	// before generic ESC sequences so payloads inside them do not leak as plain text.
	terminalOSCPattern = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)|\x{009d}[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c}|$)`)
	terminalStrPattern = regexp.MustCompile(`\x1b[PX^_][^\x07\x1b]*(?:\x07|\x1b\\|$)|[\x{0090}\x{0098}\x{009e}\x{009f}][^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c}|$)`)
	terminalCSIPattern = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x{009b}[0-?]*[ -/]*[@-~]`)
	terminalESCPattern = regexp.MustCompile(`\x1b[ -/]*[0-~]`)
)

func hasTerminalControl(text string) bool {
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
		// C1 controls (U+0080..U+009F) encode in UTF-8 as 0xC2 followed by 0x80..0x9F.
		if b == 0xC2 && i+1 < len(text) && text[i+1] >= 0x80 && text[i+1] <= 0x9f {
			return true
		}
	}
	return false
}

func sanitizeTerminalText(text string) string {
	if !hasTerminalControl(text) {
		return text
	}
	cleaned := terminalOSCPattern.ReplaceAllString(text, "")
	cleaned = terminalStrPattern.ReplaceAllString(cleaned, "")
	cleaned = terminalCSIPattern.ReplaceAllString(cleaned, "")
	cleaned = terminalESCPattern.ReplaceAllString(cleaned, "")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return -1
		}
		return r
	}, cleaned)
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

func isZeroWidthRune(r rune) bool {
	return unicode.Is(unicode.Mn, r) ||
		unicode.Is(unicode.Me, r) ||
		unicode.Is(unicode.Cf, r) ||
		(r >= 0xFE00 && r <= 0xFE0F) ||
		(r >= 0xE0100 && r <= 0xE01EF) ||
		(r >= 0x1F3FB && r <= 0x1F3FF)
}

func isWideRune(r rune) bool {
	switch {
	case r >= 0x1100 && r <= 0x115F:
		return true
	case r == 0x231A || r == 0x231B || r == 0x2329 || r == 0x232A || (r >= 0x23E9 && r <= 0x23F3) || (r >= 0x23F8 && r <= 0x23FA):
		return true
	case r == 0x25FD || r == 0x25FE || r == 0x2614 || r == 0x2615 || (r >= 0x2648 && r <= 0x2653) ||
		r == 0x267F || r == 0x2693 || r == 0x26A1 || r == 0x26AA || r == 0x26AB || r == 0x26BD || r == 0x26BE ||
		r == 0x26C4 || r == 0x26C5 || r == 0x26CE || r == 0x26D4 || r == 0x26EA || r == 0x26F2 || r == 0x26F3 ||
		r == 0x26F5 || r == 0x26FA || r == 0x26FD || r == 0x2705 || r == 0x270A || r == 0x270B || r == 0x2728 ||
		r == 0x274C || r == 0x274E || (r >= 0x2753 && r <= 0x2755) || r == 0x2757 || (r >= 0x2795 && r <= 0x2797) ||
		r == 0x27B0 || r == 0x27BF || r == 0x2B1B || r == 0x2B1C || r == 0x2B50 || r == 0x2B55:
		return true
	case (r >= 0x2E80 && r <= 0x303E) || (r >= 0x3040 && r <= 0x3247) || (r >= 0x3250 && r <= 0x4DBF) ||
		(r >= 0x4E00 && r <= 0xA4CF) || (r >= 0xA960 && r <= 0xA97C) || (r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0xFE10 && r <= 0xFE19) || (r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6):
		return true
	case r == 0x1F004 || r == 0x1F0CF || r == 0x1F18E || (r >= 0x1F191 && r <= 0x1F19A) ||
		(r >= 0x1F200 && r <= 0x1F202) || (r >= 0x1F210 && r <= 0x1F23B) || (r >= 0x1F240 && r <= 0x1F248) ||
		(r >= 0x1F250 && r <= 0x1F251) || (r >= 0x1F260 && r <= 0x1F265) ||
		(r >= 0x1F300 && r <= 0x1F64F) || (r >= 0x1F680 && r <= 0x1F6FF) ||
		(r >= 0x1F7E0 && r <= 0x1F7EB) || (r >= 0x1F900 && r <= 0x1F9FF) ||
		(r >= 0x1FA70 && r <= 0x1FAFF) || (r >= 0x20000 && r <= 0x2FFFD) || (r >= 0x30000 && r <= 0x3FFFD):
		return true
	default:
		return false
	}
}

func displayWidth(text string) int {
	runes := []rune(sanitizeTerminalText(text))
	columns := 0
	prevWidth := 0
	var prevRune rune
	afterZWJ := false

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if isZeroWidthRune(r) {
			if r == 0x200D {
				afterZWJ = true
			} else if r == 0xFE0F && prevWidth == 1 && prevRune >= 0x203C {
				columns++
				prevWidth = 2
			} else if r == 0xFE0E && prevWidth == 2 && prevRune >= 0x2300 && prevRune < 0x2E80 {
				columns--
				prevWidth = 1
			}
			continue
		}
		if afterZWJ {
			afterZWJ = false
			// Only collapse symbols/emoji across ZWJ so a stray U+200D cannot hide plain text width.
			if r >= 0x2000 {
				prevWidth = 0
				prevRune = r
				continue
			}
		}
		if isRegionalIndicator(r) {
			if i+1 < len(runes) && isRegionalIndicator(runes[i+1]) {
				columns += 2
				prevWidth = 2
				prevRune = runes[i+1]
				i++
			} else {
				columns++
				prevWidth = 1
				prevRune = r
			}
			continue
		}
		if isWideRune(r) {
			columns += 2
			prevWidth = 2
		} else {
			columns++
			prevWidth = 1
		}
		prevRune = r
	}
	return columns
}

func padSwitchDisplay(text string, width int) string {
	clean := sanitizeTerminalText(text)
	columns := displayWidth(clean)
	if columns >= width {
		return clean
	}
	return clean + strings.Repeat(" ", width-columns)
}

func hasCandidateRef(candidates []switchCandidate, ref *NodeRef) bool {
	if ref == nil {
		return false
	}
	for _, c := range candidates {
		if sameNodeRef(ref, c.SubID, c.Node.Tag) {
			return true
		}
	}
	return false
}

func writeSwitchList(w io.Writer, view StateView, candidates []switchCandidate, numbered bool) {
	if len(candidates) == 0 {
		fmt.Fprintln(w, "还没有可选节点，请先在面板中添加订阅或节点链接")
		return
	}
	selectedValid := hasCandidateRef(candidates, view.Selected)
	if numbered {
		autoStatus := ""
		if !selectedValid {
			if view.AutoPick != nil {
				autoStatus = fmt.Sprintf("  [当前: %s]", sanitizeTerminalText(view.AutoPick.Tag))
			} else {
				autoStatus = "  [当前]"
			}
		}
		fmt.Fprintf(w, "  %2d. 自动选择%s\n", 0, autoStatus)
	} else {
		if !selectedValid {
			if view.AutoPick != nil {
				fmt.Fprintf(w, "当前模式: 自动选择（当前节点: %s）\n", sanitizeTerminalText(view.AutoPick.Tag))
			} else {
				fmt.Fprintln(w, "当前模式: 自动选择")
			}
		} else {
			fmt.Fprintf(w, "当前模式: 手动选择（%s）\n", sanitizeTerminalText(view.Selected.Tag))
		}
	}
	writeSwitchTable(w, view, candidates, numbered)
}

func writeSwitchTable(w io.Writer, view StateView, candidates []switchCandidate, numbered bool) {
	type displayRow struct {
		candidate switchCandidate
		fullName  string
		nodeType  string
		disabled  string
	}
	selectedValid := hasCandidateRef(candidates, view.Selected)
	rows := make([]displayRow, len(candidates))
	nameWidth := 16
	typeWidth := 6
	for i, c := range candidates {
		row := displayRow{
			candidate: c,
			fullName:  sanitizeTerminalText(c.FullName),
			nodeType:  sanitizeTerminalText(c.Node.Type),
			disabled:  sanitizeTerminalText(c.Node.Disabled),
		}
		rows[i] = row
		if width := displayWidth(row.fullName); width > nameWidth {
			nameWidth = width
		}
		if width := displayWidth(row.nodeType); width > typeWidth {
			typeWidth = width
		}
	}
	for _, row := range rows {
		c := row.candidate
		star := " "
		if c.Node.Favorite {
			star = "★"
		}
		delay := formatSwitchDelay(c.Node.Delay)
		isSelected := selectedValid && sameNodeRef(view.Selected, c.SubID, c.Node.Tag)
		isAutoPick := !selectedValid && sameNodeRef(view.AutoPick, c.SubID, c.Node.Tag)
		var tags []string
		if isSelected {
			tags = append(tags, "当前/手动")
		} else if isAutoPick {
			tags = append(tags, "当前/自动")
		}
		if row.disabled != "" {
			tags = append(tags, "不可用: "+row.disabled)
		}
		status := strings.Join(tags, " · ")
		if numbered {
			fmt.Fprintf(w, "  %2d. %s %s  %s  %s",
				c.Index,
				star,
				padSwitchDisplay(row.fullName, nameWidth),
				padSwitchDisplay(row.nodeType, typeWidth),
				padSwitchDisplay(delay, 7),
			)
		} else {
			mark := " "
			if isSelected || isAutoPick {
				mark = "*"
			}
			fmt.Fprintf(w, "  %s %s %s  %s  %s",
				mark,
				star,
				padSwitchDisplay(row.fullName, nameWidth),
				padSwitchDisplay(row.nodeType, typeWidth),
				padSwitchDisplay(delay, 7),
			)
		}
		if status != "" {
			fmt.Fprintf(w, "  %s", status)
		}
		fmt.Fprintln(w)
	}
}
