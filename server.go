package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFiles embed.FS

const (
	csrfHeader      = "X-SBPanel"
	allowedCIDRsEnv = "SBPANEL_ALLOWED_CIDRS"
	maxRequestBytes = 1 << 20
	actionTimeout   = 2 * time.Minute
)

type Server struct {
	app *App
	// Host names the panel answers to besides IP addresses and localhost
	// (SBPANEL_ALLOWED_HOSTS). "*" turns the check off.
	allowedHosts []string
	// Client IP prefixes allowed to reach the panel (SBPANEL_ALLOWED_CIDRS).
	// When nil, Handler reads SBPANEL_ALLOWED_CIDRS from the environment; when
	// empty, every client IP is allowed for backward compatibility.
	allowedCIDRs []netip.Prefix
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	static, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", noCache(http.FileServer(http.FS(static))))

	routes := map[string]http.HandlerFunc{
		"GET /api/health":                     s.handleHealth,
		"GET /api/state":                      s.handleState,
		"POST /api/subscriptions":             s.handleAddSubscription,
		"PUT /api/subscriptions/{id}":         s.handleEditSubscription,
		"DELETE /api/subscriptions/{id}":      s.handleDeleteSubscription,
		"POST /api/subscriptions/{id}/update": s.handleUpdateSubscription,
		"POST /api/subscriptions/update-all":  s.handleUpdateAll,
		"POST /api/nodes/import":              s.handleImportNodes,
		"POST /api/nodes/delete":              s.handleDeleteNode,
		"POST /api/favorites":                 s.handleFavorite,
		"POST /api/select":                    s.handleSelect,
		"POST /api/core/{action}":             s.handleCore,
		"POST /api/delay-test":                s.handleDelayTest,
		"PUT /api/settings":                   s.handleSettings,
		"GET /api/logs":                       s.handleLogs,
		"GET /api/connections":                s.handleConnections,
		"DELETE /api/connections":             s.handleCloseAllConnections,
		"DELETE /api/connections/{id}":        s.handleCloseConnection,
		"POST /api/rulesets/update":           s.handleUpdateRuleSets,
		"GET /api/kernel":                     s.handleKernel,
		"POST /api/kernel/check":              s.handleKernelCheck,
		"POST /api/kernel/install":            s.handleKernelInstall,
		"POST /api/kernel/rollback":           s.handleKernelRollback,
		"POST /api/kernel/use-system":         s.handleKernelUseSystem,
		"GET /api/panel":                      s.handlePanel,
		"POST /api/panel/check":               s.handlePanelCheck,
		"POST /api/panel/install":             s.handlePanelInstall,
		"POST /api/panel/rollback":            s.handlePanelRollback,
		"GET /api/config":                     s.handleConfig,
		"GET /api/backup":                     s.handleBackupExport,
		"POST /api/backup/import":             s.handleBackupImport,
	}
	for pattern, handler := range routes {
		mux.Handle(pattern, protectRequest(handler))
	}

	allowedCIDRs := s.allowedCIDRs
	cidrInvalid := false
	if allowedCIDRs == nil {
		if raw := strings.TrimSpace(os.Getenv(allowedCIDRsEnv)); raw != "" {
			parsed, err := parseAllowedCIDRs(raw)
			if err != nil {
				// Fail closed when an operator configured an IP allowlist with invalid syntax.
				log.Printf("%s 配置无效，已拒绝访问: %v", allowedCIDRsEnv, err)
				cidrInvalid = true
			} else {
				allowedCIDRs = parsed
			}
		}
	}

	var handler http.Handler = s.checkHost(mux)
	if cidrInvalid {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "SBPANEL_ALLOWED_CIDRS 配置无效，面板已拒绝访问。", http.StatusForbidden)
		})
	} else {
		handler = allowCIDRs(allowedCIDRs, handler)
	}
	return securityHeaders(handler)
}

// parseAllowedCIDRs parses a comma-separated list of CIDRs or single IP addresses.
// IPv4-mapped IPv6 addresses are unmapped so dual-stack sockets match IPv4 rules.
func parseAllowedCIDRs(value string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, part := range strings.Split(trimmed, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, err
			}
			addr := prefix.Addr().WithZone("")
			bits := prefix.Bits()
			if addr.Is4In6() && bits >= 96 {
				addr = addr.Unmap()
				bits -= 96
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, err
		}
		addr = addr.WithZone("").Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if len(prefixes) == 0 {
		return nil, errors.New("CIDR 列表不能为空")
	}
	return prefixes, nil
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	host := remoteAddr
	if parsedHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = parsedHost
	} else {
		host = strings.Trim(strings.TrimSpace(remoteAddr), "[]")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

func clientIPAllowed(remoteAddr string, allowed []netip.Prefix) bool {
	if len(allowed) == 0 {
		return true
	}
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return false
	}
	for _, prefix := range allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isLoopbackHealthCheck(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.URL.Path != "/api/health" {
		return false
	}
	addr, ok := parseRemoteAddr(r.RemoteAddr)
	return ok && addr.IsLoopback()
}

// allowCIDRs restricts access to clients whose direct RemoteAddr matches allowed.
// Forwarding headers such as X-Forwarded-For are intentionally ignored because any
// client can spoof them. Local loopback probes to GET/HEAD /api/health remain
// permitted so CLI health checks keep working when operators omit loopback CIDRs.
func allowCIDRs(allowed []netip.Prefix, next http.Handler) http.Handler {
	if len(allowed) == 0 {
		return next
	}
	prefixes := append([]netip.Prefix(nil), allowed...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !clientIPAllowed(r.RemoteAddr, prefixes) && !isLoopbackHealthCheck(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "来源 IP 不在允许访问的网段内。", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkHost defends against DNS rebinding. The panel has no password, so without it
// any web page could point its own domain at this server and use the panel as a
// same-origin site. Browsers put the name they connected to in Host, so only IP
// addresses, localhost and explicitly allowed names are served.
func (s *Server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host, s.allowedHosts) {
			host, ok := parseRequestHost(r.Host)
			if !ok {
				http.Error(w, "sbpanel 拒绝缺少或非法的 Host 请求头。", http.StatusForbidden)
				return
			}
			http.Error(w, "sbpanel 不接受用 "+host+" 访问（防止 DNS 重绑定攻击）。\n"+
				"请用 IP 地址打开面板，或者在 sbpanel.env 里加一行 SBPANEL_ALLOWED_HOSTS="+host+" 后运行 sbpanel restart。",
				http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requestHostname(hostport string) string {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

func validHostPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseRequestHost(hostport string) (string, bool) {
	if hostport == "" {
		return "", false
	}
	for i := 0; i < len(hostport); i++ {
		if hostport[i] <= 0x20 || hostport[i] == 0x7f {
			return "", false
		}
	}
	var host string
	switch {
	case strings.HasPrefix(hostport, "["):
		if strings.HasSuffix(hostport, "]") {
			host = hostport[1 : len(hostport)-1]
		} else {
			h, port, err := net.SplitHostPort(hostport)
			if err != nil || !validHostPort(port) {
				return "", false
			}
			host = h
		}
		if !strings.Contains(host, ":") || net.ParseIP(host) == nil {
			return "", false
		}
		return strings.ToLower(host), true
	case strings.Count(hostport, ":") == 1:
		h, port, err := net.SplitHostPort(hostport)
		if err != nil || h == "" || !validHostPort(port) {
			return "", false
		}
		host = h
	case strings.Count(hostport, ":") > 1:
		if net.ParseIP(hostport) == nil {
			return "", false
		}
		return strings.ToLower(hostport), true
	default:
		host = hostport
	}
	if net.ParseIP(host) != nil {
		return strings.ToLower(host), true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validHostname(host) {
		return "", false
	}
	return host, true
}

func hostAllowed(hostport string, allowed []string) bool {
	host, ok := parseRequestHost(hostport)
	if !ok {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	for _, name := range allowed {
		if name == "*" || name == host {
			return true
		}
	}
	return false
}

// parseAllowedHosts reads a comma- or space-separated list of host names.
func parseAllowedHosts(value string) []string {
	var hosts []string
	for _, field := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if host := requestHostname(field); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func protectRequest(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeError(w, http.StatusForbidden, "不允许跨站请求")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			parsed, err := url.Parse(origin)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || !strings.EqualFold(parsed.Host, r.Host) {
				writeError(w, http.StatusForbidden, "不允许跨站请求")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) != "1" {
			writeError(w, http.StatusForbidden, "请求缺少校验头")
			return
		}
		next(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": version})
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.View(r.Context()))
}

func (s *Server) handleAddSubscription(w http.ResponseWriter, r *http.Request) {
	var input SubscriptionInput
	if !readJSON(w, r, &input) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	id, err := s.app.AddSubscription(ctx, input)
	if err != nil && id != "" {
		writeError(w, http.StatusBadGateway, "订阅已添加，但更新失败: "+err.Error())
		return
	}
	respond(w, err)
}

func (s *Server) handleEditSubscription(w http.ResponseWriter, r *http.Request) {
	var input SubscriptionInput
	if !readJSON(w, r, &input) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.EditSubscription(ctx, r.PathValue("id"), input))
}

func (s *Server) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.DeleteSubscription(ctx, r.PathValue("id")))
}

func (s *Server) handleUpdateSubscription(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.UpdateSubscription(ctx, r.PathValue("id")))
}

func (s *Server) handleUpdateAll(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	failures := s.app.UpdateAll(ctx)
	if len(failures) == 0 {
		respond(w, nil)
		return
	}
	var lines []string
	for name, message := range failures {
		lines = append(lines, name+": "+message)
	}
	writeError(w, http.StatusBadGateway, strings.Join(lines, "\n"))
}

func (s *Server) handleImportNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Links string `json:"links"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	result, err := s.app.ImportLinks(ctx, body.Links)
	if err != nil {
		respond(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SubID string `json:"subId"`
		Tag   string `json:"tag"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.DeleteNode(ctx, body.SubID, body.Tag))
}

func (s *Server) handleSelect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SubID string `json:"subId"`
		Tag   string `json:"tag"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	var ref *NodeRef
	if body.Tag != "" {
		ref = &NodeRef{SubID: body.SubID, Tag: body.Tag}
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.Select(ctx, ref))
}

func (s *Server) handleFavorite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SubID    string `json:"subId"`
		Tag      string `json:"tag"`
		Favorite bool   `json:"favorite"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	if err := s.app.SetFavorite(ctx, NodeRef{SubID: body.SubID, Tag: body.Tag}, body.Favorite); err != nil {
		if errors.Is(err, errNodeNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.app.View(ctx))
}

func (s *Server) handleCore(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	switch r.PathValue("action") {
	case "start":
		respond(w, s.app.StartCore(ctx))
	case "stop":
		respond(w, s.app.StopCore(ctx))
	case "restart":
		respond(w, s.app.RestartCore(ctx))
	default:
		writeError(w, http.StatusNotFound, "unknown action")
	}
}

func (s *Server) handleDelayTest(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.TestDelays(ctx))
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var settings Settings
	if !readJSON(w, r, &settings) {
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.UpdateSettings(ctx, settings))
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	values, hasSince := r.URL.Query()["since"]
	if !hasSince {
		writeJSON(w, http.StatusOK, map[string][]string{"lines": s.app.core.Logs()})
		return
	}
	if len(values) != 1 {
		writeError(w, http.StatusBadRequest, "since 参数必须是非负整数")
		return
	}
	since, err := strconv.ParseUint(values[0], 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "since 参数必须是非负整数")
		return
	}
	lines, nextSeq := s.app.core.LogsSince(since)
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		NextSeq uint64   `json:"nextSeq"`
		Lines   []string `json:"lines"`
	}{
		NextSeq: nextSeq,
		Lines:   lines,
	})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	view, err := s.app.Connections(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleCloseAllConnections(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	if err := s.app.CloseAllConnections(ctx); err != nil {
		writeConnectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if invalidConnectionID(id) {
		writeError(w, http.StatusBadRequest, errInvalidConnectionID.Error())
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	if err := s.app.CloseConnection(ctx, id); err != nil {
		writeConnectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeConnectionError(w http.ResponseWriter, err error) {
	var apiErr *clashError
	switch {
	case errors.Is(err, errInvalidConnectionID):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errCoreNotRunning):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.As(err, &apiErr):
		if apiErr.status == http.StatusNotFound {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		if apiErr.status >= 500 || apiErr.status == http.StatusUnauthorized {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

func (s *Server) handleUpdateRuleSets(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.UpdateRuleSets(ctx))
}

func (s *Server) handleKernel(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.kernel.View())
}

func (s *Server) handleKernelCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	if err := s.app.CheckKernelReleases(ctx); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.app.kernel.View())
}

func (s *Server) handleKernelInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tag string `json:"tag"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	respond(w, s.app.StartKernelInstall(body.Tag))
}

func (s *Server) handleKernelRollback(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.RollbackKernel(ctx))
}

func (s *Server) handleKernelUseSystem(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	respond(w, s.app.UseSystemKernel(ctx))
}

func (s *Server) handlePanel(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.panel.View())
}

func (s *Server) handlePanelCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := actionContext(r)
	defer cancel()
	if err := s.app.CheckPanelRelease(ctx); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.app.panel.View())
}

func (s *Server) handlePanelInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tag string `json:"tag"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	respond(w, s.app.StartPanelInstall(body.Tag))
}

func (s *Server) handlePanelRollback(w http.ResponseWriter, r *http.Request) {
	respond(w, s.app.RollbackPanel())
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	data, err := s.app.GeneratedConfig()
	if err != nil {
		writeError(w, http.StatusNotFound, "还没有生成配置")
		return
	}
	redacted, err := redactConfigJSON(data)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "配置文件格式不对")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(redacted); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		log.Printf("write config response: %v", err)
	}
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	payload := s.app.ExportBackup()
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "导出配置备份失败")
		return
	}
	data = append(data, '\n')
	filename := "sbpanel-backup-" + payload.ExportedAt.UTC().Format("20060102-150405") + ".json"
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(data); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		log.Printf("write backup response: %v", err)
	}
}

func (s *Server) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	payload, status, err := readBackupPayload(r.Body)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	ctx, cancel := actionContext(r)
	defer cancel()
	summary, err := s.app.ImportBackup(ctx, payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK            bool      `json:"ok"`
		Subscriptions int       `json:"subscriptions"`
		Nodes         int       `json:"nodes"`
		View          StateView `json:"view"`
	}{
		OK:            true,
		Subscriptions: summary.Subscriptions,
		Nodes:         summary.Nodes,
		View:          s.app.View(ctx),
	})
}

// actionContext outlives a closed browser tab: half-applied changes are worse than slow ones.
func actionContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), actionTimeout)
}

func respond(w http.ResponseWriter, err error) {
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func readJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
	if err == nil {
		err = json.Unmarshal(data, target)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求格式不对")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		log.Printf("write response: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
