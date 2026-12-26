package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	routeNameProxy  = "代理"
	routeNameDirect = "直连"
	maxRedirects    = 10
)

var (
	// Cloud provider metadata endpoints outside standard link-local ranges.
	awsMetadataIPv6     = netip.MustParseAddr("fd00:ec2::254")
	alibabaMetadataIPv4 = netip.MustParseAddr("100.100.100.200")
)

// transferRoute is one way out to the internet: through the local proxy, or direct.
type transferRoute struct {
	name  string
	proxy *url.URL
}

// transferRoutes lists the ways to fetch something from outside: through the running
// proxy first (encrypted, and GitHub is often unreachable directly), then direct.
func (a *App) transferRoutes() []transferRoute {
	var routes []transferRoute
	if a.core.Running() {
		routes = append(routes, transferRoute{name: routeNameProxy, proxy: localProxyURL(a.store.Snapshot().Settings)})
	}
	return append(routes, transferRoute{name: routeNameDirect})
}

func newHTTPClient(proxy *url.URL, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if proxy != nil {
		transport.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: checkRedirect,
	}
}

// checkRedirect guards against redirect loops, protocol downgrades, and SSRF jumps
// into loopback or link-local/metadata endpoints while allowing same-origin redirects
// when the caller intentionally targeted a loopback address (e.g. httptest servers).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("重定向次数过多")
	}
	if req == nil || req.URL == nil {
		return errors.New("重定向目标地址无效")
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("不允许重定向到非 HTTP/HTTPS 地址")
	}
	if len(via) > 0 {
		prev := via[len(via)-1]
		if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") && scheme != "https" {
			return errors.New("禁止从 HTTPS 降级重定向到 HTTP")
		}
	}
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	if host == "" {
		return errors.New("重定向目标地址无效")
	}
	if isForbiddenRedirectTarget(host) {
		return errors.New("禁止重定向到内网或元数据地址")
	}
	if isLoopbackHost(host) && !sameLoopbackOrigin(req.URL, via) {
		return errors.New("禁止重定向到回环地址")
	}
	return nil
}

func isForbiddenRedirectTarget(host string) bool {
	switch host {
	case "metadata.google.internal", "metadata.goog", "instance-data":
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		return addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
			addr.IsUnspecified() || addr == awsMetadataIPv6 || addr == alibabaMetadataIPv4
	}
	// Reject non-canonical numeric IPv4 encodings (octal, hex, short forms like 127.1)
	// that libc resolvers may silently translate into loopback or metadata addresses.
	return isNumericIPv4Like(host)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func sameLoopbackOrigin(target *url.URL, via []*http.Request) bool {
	if len(via) == 0 {
		return false
	}
	want := canonicalHostPort(target)
	for _, prev := range via {
		if prev == nil || prev.URL == nil || canonicalHostPort(prev.URL) != want {
			return false
		}
	}
	return true
}

func canonicalHostPort(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func isNumericIPv4Like(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.ParseUint(part, 0, 64); err != nil {
			return false
		}
	}
	return true
}

// fetchWithFallback GETs rawURL over each route in turn until one succeeds. consume
// reads the response body; it is called again from scratch for every attempt.
func (a *App) fetchWithFallback(ctx context.Context, rawURL string, header http.Header, timeout time.Duration,
	consume func(*http.Response) error) (string, error) {
	var failures []error
	for _, route := range a.transferRoutes() {
		err := func() error {
			client := newHTTPClient(route.proxy, timeout)
			defer client.CloseIdleConnections()
			return fetchRetry(ctx, client, rawURL, header, consume)
		}()
		if err == nil {
			return route.name, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		failures = append(failures, fmt.Errorf("%s: %w", route.name, err))
	}
	return "", errors.Join(failures...)
}

func fetchOnce(ctx context.Context, client *http.Client, rawURL string, header http.Header, consume func(*http.Response) error) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return stripURL(err)
	}
	for key, values := range header {
		request.Header[key] = values
	}
	response, err := client.Do(request)
	if err != nil {
		return stripURL(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return &httpStatusError{code: response.StatusCode}
	}
	return consume(response)
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return fmt.Sprintf("服务器返回 HTTP %d", e.code) }

const fetchAttempts = 3

// retryDelay is the pause before the given retry (1s, then 4s).
var retryDelay = func(attempt int) time.Duration { return time.Duration(attempt*attempt) * time.Second }

// fetchRetry repeats fetchOnce when the failure looks like a flaky network (a dropped
// connection, a timeout, a 5xx), which is common on the routes this tool is used on.
func fetchRetry(ctx context.Context, client *http.Client, rawURL string, header http.Header, consume func(*http.Response) error) error {
	var err error
	for attempt := 1; attempt <= fetchAttempts; attempt++ {
		err = fetchOnce(ctx, client, rawURL, header, consume)
		if err == nil || !transientError(err) || attempt == fetchAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(retryDelay(attempt)):
		}
	}
	return err
}

func transientError(err error) bool {
	var status *httpStatusError
	if errors.As(err, &status) {
		return status.code >= 500 || status.code == http.StatusTooManyRequests || status.code == http.StatusRequestTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return false // nothing listens there; trying again will not help
	}
	var netErr net.Error
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.As(err, &netErr)
}

// stripURL drops the request URL from net/http errors. Subscription URLs carry the
// account secret, and these messages end up in the UI, state.json and the journal.
func stripURL(err error) error {
	var urlErr *url.Error
	for errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return err
}

// readLimited reads at most limit bytes and fails instead of truncating.
func readLimited(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, stripURL(err)
	}
	if int64(len(data)) > limit {
		return nil, errors.New("内容太大")
	}
	return data, nil
}
