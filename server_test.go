package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRedactMaskSecretBoundaries(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "len1", input: "x", want: "***"},
		{name: "len2", input: "pw", want: "***"},
		{name: "len4", input: "abcd", want: "***"},
		{name: "len8", input: "12345678", want: "***"},
		{name: "len9", input: "123456789", want: "12***89"},
		{name: "len12", input: "abcdefghijkl", want: "ab***kl"},
		{name: "len16", input: "0123456789abcdef", want: "01***ef"},
		{name: "len17", input: "0123456789abcdef0", want: "0123***def0"},
		{name: "uuid36", input: "00000000-0000-4000-8000-000000000001", want: "0000***0001"},
		{name: "utf8_short", input: "秘密口令", want: "***"},
		{name: "utf8_medium", input: "密码很长需要保护的字符串", want: "密码***符串"},
		{name: "utf8_long", input: "这是一个超过十七个字符的中文密钥测试值", want: "这是一个***钥测试值"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := maskSecret(tc.input)
			if got != tc.want {
				t.Fatalf("maskSecret(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("maskSecret(%q) produced invalid UTF-8: %q", tc.input, got)
			}
			if tc.input != "" && got == tc.input {
				t.Fatalf("maskSecret(%q) leaked original secret", tc.input)
			}
		})
	}
}

func TestRedactConfigJSONRecursive(t *testing.T) {
	raw := `{
  "log": {"level": "info", "timestamp": true},
  "inbounds": [
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 10826,
      "users": [{"username": "alice", "password": "inbound-secret-password"}]
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "node-reality",
      "server": "203.0.113.10",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000001",
      "flow": "xtls-rprx-vision",
      "big_number": 12345678901234567890,
      "nullable": null,
      "tls": {
        "enabled": true,
        "server_name": "example.com",
        "reality": {
          "enabled": true,
          "public_key": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
          "short_id": "a1b2c3d4e5f6"
        }
      }
    },
    {
      "type": "hysteria2",
      "tag": "node-hy2",
      "password": "pw",
      "obfs": {"type": "salamander", "password": "obfs-long-secret-value"},
      "tls": {"enabled": true, "short_id": ""}
    },
    {
      "type": "wireguard",
      "tag": "node-wg",
      "private_key": "WGPrivateKeySecretValue1234567890=",
      "peer_public_key": "WGPeerPublicKeyValue1234567890====",
      "pre_shared_key": "WGPreSharedKeySecret1234567890===="
    },
    {
      "type": "snell",
      "tag": "node-snell",
      "psk": "shortpsk",
      "security": "auto",
      "nested": [
        {"privateKey": "CamelCasePrivateKeySecret", "public-key": "KebabPublicKeySecretValue", "shortId": ["ab12cd34ef56", "tiny"]},
        {"key": ["-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEF"], "token": "tok_live_secret_value_123"}
      ]
    }
  ],
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:19090",
      "secret": "clash-api-super-secret-token"
    }
  }
}`

	redacted, err := redactConfigJSON([]byte(raw))
	if err != nil {
		t.Fatalf("redactConfigJSON failed: %v", err)
	}
	text := string(redacted)

	// Indented multi-line JSON must be preserved.
	if !strings.Contains(text, "\n  \"outbounds\": [") {
		t.Fatalf("expected readable indentation, got:\n%s", text)
	}

	// Plaintext secrets must never appear in the redacted document.
	forbidden := []string{
		"inbound-secret-password",
		"00000000-0000-4000-8000-000000000001",
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
		"a1b2c3d4e5f6",
		"\"pw\"",
		"obfs-long-secret-value",
		"WGPrivateKeySecretValue1234567890=",
		"WGPeerPublicKeyValue1234567890====",
		"WGPreSharedKeySecret1234567890====",
		"shortpsk",
		"CamelCasePrivateKeySecret",
		"KebabPublicKeySecretValue",
		"ab12cd34ef56",
		"\"tiny\"",
		"MIIEvQIBADANBgkqhkiG9w0BAQEF",
		"tok_live_secret_value_123",
		"clash-api-super-secret-token",
	}
	for _, secret := range forbidden {
		if strings.Contains(text, secret) {
			t.Errorf("redacted output leaked secret %q:\n%s", secret, text)
		}
	}

	// Non-sensitive fields, booleans, large integers and nulls must stay intact.
	if !strings.Contains(text, "12345678901234567890") {
		t.Fatalf("large integer precision lost:\n%s", text)
	}
	if !strings.Contains(text, `"nullable": null`) {
		t.Fatalf("null field changed:\n%s", text)
	}

	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(redacted))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("redacted output is not valid JSON: %v", err)
	}

	inbounds := parsed["inbounds"].([]any)
	users := inbounds[0].(map[string]any)["users"].([]any)
	user := users[0].(map[string]any)
	if user["username"] != "alice" {
		t.Errorf("non-sensitive username altered: %v", user["username"])
	}
	if user["password"] != "inbo***word" {
		t.Errorf("inbound password = %v, want inbo***word", user["password"])
	}

	outbounds := parsed["outbounds"].([]any)
	vless := outbounds[0].(map[string]any)
	if vless["uuid"] != "0000***0001" || vless["flow"] != "xtls-rprx-vision" || vless["server"] != "203.0.113.10" {
		t.Errorf("vless fields wrong: %+v", vless)
	}
	reality := vless["tls"].(map[string]any)["reality"].(map[string]any)
	if reality["public_key"] != "jNXH***LJS0" || reality["short_id"] != "a1***f6" || reality["enabled"] != true {
		t.Errorf("reality fields wrong: %+v", reality)
	}

	hy2 := outbounds[1].(map[string]any)
	if hy2["password"] != "***" {
		t.Errorf("short password = %v, want ***", hy2["password"])
	}
	if hy2["tls"].(map[string]any)["short_id"] != "" {
		t.Errorf("empty short_id should remain empty, got %v", hy2["tls"].(map[string]any)["short_id"])
	}

	snell := outbounds[3].(map[string]any)
	if snell["psk"] != "***" || snell["security"] != "auto" {
		t.Errorf("snell fields wrong: %+v", snell)
	}
	nested0 := snell["nested"].([]any)[0].(map[string]any)
	shortIDs := nested0["shortId"].([]any)
	if shortIDs[0] != "ab***56" || shortIDs[1] != "***" {
		t.Errorf("sensitive array elements wrong: %+v", shortIDs)
	}

	clashAPI := parsed["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if clashAPI["external_controller"] != "127.0.0.1:19090" || clashAPI["secret"] != "clas***oken" {
		t.Errorf("clash_api wrong: %+v", clashAPI)
	}
}

func TestRedactConfigJSONInvalidInput(t *testing.T) {
	for _, input := range []string{"", "{invalid", `{"a":1} {"b":2}`} {
		if _, err := redactConfigJSON([]byte(input)); err == nil {
			t.Errorf("redactConfigJSON(%q) unexpectedly succeeded", input)
		}
	}
}

func TestCIDRParseAllowedCIDRs(t *testing.T) {
	if got, err := parseAllowedCIDRs("   "); err != nil || len(got) != 0 {
		t.Fatalf("empty input = %v, %v; want nil, nil", got, err)
	}

	got, err := parseAllowedCIDRs("127.0.0.1/32, 192.168.1.99/24, 10.0.0.5, ::1, ::ffff:172.16.0.0/120, ::ffff:10.1.2.3,")
	if err != nil {
		t.Fatalf("parseAllowedCIDRs valid list: %v", err)
	}
	want := []string{
		"127.0.0.1/32",
		"192.168.1.0/24",
		"10.0.0.5/32",
		"::1/128",
		"172.16.0.0/24",
		"10.1.2.3/32",
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("prefix[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	for _, bad := range []string{"not-an-ip", "192.168.1.0/33", "2001:db8::/129", "127.0.0.1/abc", ",,,"} {
		if _, err := parseAllowedCIDRs(bad); err == nil {
			t.Errorf("parseAllowedCIDRs(%q) accepted invalid input", bad)
		}
	}
}

func TestCIDRClientIPAllowed(t *testing.T) {
	prefixes, err := parseAllowedCIDRs("127.0.0.1/32,192.168.1.0/24,::1/128,fe80::/10")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"127.0.0.1:54321":           true,
		"192.168.1.42:8091":         true,
		"192.168.1.42":              true,
		"[::1]:54321":               true,
		"::1":                       true,
		"[::ffff:192.168.1.5]:4321": true,
		"[fe80::1%eth0]:54321":      true,
		"192.168.2.42:54321":        false,
		"10.0.0.1:1234":             false,
		"[2001:db8::1]:1234":        false,
		"":                          false,
		"invalid-addr":              false,
	}
	for addr, want := range cases {
		if got := clientIPAllowed(addr, prefixes); got != want {
			t.Errorf("clientIPAllowed(%q) = %v, want %v", addr, got, want)
		}
	}
	if !clientIPAllowed("10.0.0.1:1234", nil) {
		t.Error("empty allowlist must allow every IP")
	}
}

func TestCIDRMiddlewareEnforcement(t *testing.T) {
	do := func(h http.Handler, path, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091"+path, nil)
		req.RemoteAddr = remoteAddr
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("unset env allows all", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "")
		h := (&Server{}).Handler()
		if rec := do(h, "/api/health", "203.0.113.99:55555", nil); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("env enforces remote addr and ignores forwarding headers", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "127.0.0.1/32, 192.168.1.0/24, ::1/128")
		h := (&Server{}).Handler()

		for _, allowedAddr := range []string{
			"127.0.0.1:40000",
			"192.168.1.88:40000",
			"[::1]:40000",
			"[::ffff:192.168.1.88]:40000",
		} {
			if rec := do(h, "/api/health", allowedAddr, nil); rec.Code != http.StatusOK {
				t.Errorf("remote %s: status = %d, want 200", allowedAddr, rec.Code)
			}
		}

		spoofed := map[string]string{
			"X-Forwarded-For": "127.0.0.1",
			"X-Real-IP":       "127.0.0.1",
		}
		for _, path := range []string{"/api/health", "/"} {
			rec := do(h, path, "10.0.0.5:40000", spoofed)
			if rec.Code != http.StatusForbidden {
				t.Errorf("disallowed remote on %s: status = %d, want 403", path, rec.Code)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("403 Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
			}
			if rec.Header().Get("X-Frame-Options") != "DENY" {
				t.Errorf("security headers missing on 403 response")
			}
		}
	})

	t.Run("invalid env fails closed", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "not-a-valid-cidr")
		h := (&Server{}).Handler()
		for _, remote := range []string{"127.0.0.1:40000", "[::1]:40000"} {
			rec := do(h, "/api/health", remote, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("invalid CIDR config for %s should fail closed with 403, got %d", remote, rec.Code)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("403 Cache-Control for %s = %q, want no-store", remote, rec.Header().Get("Cache-Control"))
			}
		}
	})

	t.Run("loopback read-only health bypasses valid allowlist without widening other endpoints", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "192.168.1.0/24")
		srv, _, _ := newTestServer(t, nil, nil)
		h := srv.Handler()

		doMethod := func(method, path, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, "http://127.0.0.1:8091"+path, nil)
			req.RemoteAddr = remoteAddr
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		for _, remote := range []string{"127.0.0.1:40000", "[::1]:40000", "[::ffff:127.0.0.1]:40000"} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				if rec := doMethod(method, "/api/health", remote, nil); rec.Code != http.StatusOK {
					t.Errorf("%s /api/health from %s: status = %d, want 200", method, remote, rec.Code)
				}
			}
			if rec := doMethod(http.MethodPost, "/api/health", remote, map[string]string{csrfHeader: "1"}); rec.Code != http.StatusForbidden {
				t.Errorf("POST /api/health from %s: status = %d, want 403", remote, rec.Code)
			}
		}

		for _, remote := range []string{"127.0.0.1:40000", "[::1]:40000"} {
			for _, path := range []string{"/api/state", "/"} {
				rec := doMethod(http.MethodGet, path, remote, nil)
				if rec.Code != http.StatusForbidden {
					t.Errorf("GET %s from %s: status = %d, want 403", path, remote, rec.Code)
				}
				if rec.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("GET %s from %s Cache-Control = %q, want no-store", path, remote, rec.Header().Get("Cache-Control"))
				}
			}
		}

		spoofed := map[string]string{
			"X-Forwarded-For": "127.0.0.1",
			"X-Real-IP":       "127.0.0.1",
		}
		if rec := doMethod(http.MethodGet, "/api/health", "10.0.0.5:40000", spoofed); rec.Code != http.StatusForbidden {
			t.Errorf("spoofed GET /api/health from 10.0.0.5: status = %d, want 403", rec.Code)
		}
	})

	t.Run("injected prefixes override env and copy defensively", func(t *testing.T) {
		t.Setenv(allowedCIDRsEnv, "10.0.0.0/8")
		prefixes, err := parseAllowedCIDRs("192.168.50.0/24")
		if err != nil {
			t.Fatal(err)
		}
		h := (&Server{allowedCIDRs: prefixes}).Handler()
		// Mutating the caller slice after Handler() must not alter the active allowlist.
		prefixes[0] = netip.MustParsePrefix("0.0.0.0/0")

		if rec := do(h, "/api/health", "192.168.50.10:1234", nil); rec.Code != http.StatusOK {
			t.Fatalf("injected allowed IP = %d, want 200", rec.Code)
		}
		if rec := do(h, "/api/health", "10.0.0.1:1234", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("non-injected IP = %d, want 403", rec.Code)
		}
	})
}

func TestHostAllowedEdgeCases(t *testing.T) {
	allowed := parseAllowedHosts("panel.example.com")
	wildcard := parseAllowedHosts("*")

	invalidHosts := []string{
		"",
		"   ",
		":8091",
		".",
		"[]",
		"[]:8091",
		".localhost",
		"a..b.localhost",
		"localhost:0",
		"localhost:99999",
		"localhost:abc",
		"[::1",
		"[127.0.0.1]:8091",
		"127.0.0.1:8091:extra",
		"evil.test/path",
		"bad host.localhost",
		"panel.example.com\r\n",
	}
	for _, host := range invalidHosts {
		if hostAllowed(host, allowed) {
			t.Errorf("hostAllowed(%q, allowed) = true, want false", host)
		}
		if hostAllowed(host, wildcard) {
			t.Errorf("hostAllowed(%q, *) = true, want false", host)
		}
	}

	validHosts := []string{
		"127.0.0.1",
		"127.0.0.1:8091",
		"192.168.1.10:8091",
		"10.0.0.2",
		"[::1]",
		"[::1]:8091",
		"::1",
		"localhost",
		"LOCALHOST:8091",
		"sub.localhost:8091",
		"panel.example.com",
		"panel.example.com.:443",
	}
	for _, host := range validHosts {
		if !hostAllowed(host, allowed) {
			t.Errorf("hostAllowed(%q, allowed) = false, want true", host)
		}
	}
}

func TestHandlerSecurityAndCSRF(t *testing.T) {
	t.Setenv(allowedCIDRsEnv, "")
	srv, _, _ := newTestServer(t, nil, nil)
	h := srv.Handler()

	// Empty Host header must be rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
	req.Host = ""
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty Host status = %d, want 403", rec.Code)
	}

	// Write endpoint without X-SBPanel header must be rejected.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/select", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF header status = %d, want 403", rec.Code)
	}

	// Non-HTTP Origin scheme must be rejected.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/health", nil)
	req.Header.Set("Origin", "javascript://127.0.0.1:8091")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("invalid Origin scheme status = %d, want 403", rec.Code)
	}

	// Same-origin Origin + X-SBPanel: 1 succeeds.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/select", strings.NewReader(`{}`))
	req.Header.Set("Origin", "http://127.0.0.1:8091")
	req.Header.Set(csrfHeader, "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin write status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Static root carries security headers and no-cache.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("GET / Cache-Control = %q, want no-cache", rec.Header().Get("Cache-Control"))
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("CSP missing: %q", rec.Header().Get("Content-Security-Policy"))
	}
}

func TestServerConfigEndpoint(t *testing.T) {
	t.Setenv(allowedCIDRsEnv, "")
	srv, app, _ := newTestServer(t, nil, nil)
	h := srv.Handler()

	// Before config.json exists: 404 with Cache-Control: no-store.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/config", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing config status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("404 Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}

	// Populate state with a subscription and proxy password, then generate config.json.
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		state.Settings.ProxyUser = "proxyuser"
		state.Settings.ProxyPass = "my-local-proxy-secret-pass"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.Startup(context.Background())

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/config", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/config status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	body := rec.Body.String()
	for _, secret := range []string{
		"00000000-0000-4000-8000-000000000001",
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
		"8JCsPssfgS8tiRwiMlhARg==",
		"my-local-proxy-secret-pass",
		"super-secret-clash-token-12345",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("/api/config leaked plaintext secret %q", secret)
		}
	}
	if !strings.Contains(body, `"0000***0001"`) || !strings.Contains(body, `"jNXH***LJS0"`) {
		t.Errorf("expected masked values in /api/config:\n%s", body)
	}
	if !strings.Contains(body, `"username": "proxyuser"`) || !strings.Contains(body, `"203.0.113.10"`) {
		t.Errorf("non-sensitive config fields missing:\n%s", body)
	}

	// Corrupted config.json on disk must fail closed rather than leaking raw text.
	if err := os.WriteFile(app.configPath, []byte("not-json-raw-secret-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/config", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("corrupted config status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "raw-secret-value") {
		t.Fatal("corrupted config error leaked raw file content")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("500 Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
}

func TestServerAPIRoutes(t *testing.T) {
	t.Setenv(allowedCIDRsEnv, "")
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fscarmenStyleSubscription))
	}))
	defer subServer.Close()

	srv, _, _ := newTestServer(t, nil, nil)
	h := srv.Handler()

	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body != "" {
			reader = strings.NewReader(body)
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:8091"+path, reader)
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set(csrfHeader, "1")
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// GET /api/health
	rec := call(http.MethodGet, "/api/health", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("GET /api/health = %d %s", rec.Code, rec.Body.String())
	}

	// GET /api/state (initial empty state)
	rec = call(http.MethodGet, "/api/state", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/state = %d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var initialState StateView
	if err := json.Unmarshal(rec.Body.Bytes(), &initialState); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(initialState.Subscriptions) != 0 {
		t.Fatalf("initial subscriptions = %d, want 0", len(initialState.Subscriptions))
	}

	// POST /api/subscriptions
	addPayload, _ := json.Marshal(SubscriptionInput{Name: "TestSub", URL: subServer.URL + "/sub"})
	rec = call(http.MethodPost, "/api/subscriptions", string(addPayload))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/subscriptions = %d %s", rec.Code, rec.Body.String())
	}

	// Read back subscription ID via /api/state.
	rec = call(http.MethodGet, "/api/state", "")
	var afterAdd StateView
	if err := json.Unmarshal(rec.Body.Bytes(), &afterAdd); err != nil {
		t.Fatal(err)
	}
	if len(afterAdd.Subscriptions) != 1 || len(afterAdd.Subscriptions[0].Nodes) == 0 {
		t.Fatalf("unexpected subscriptions after add: %+v", afterAdd.Subscriptions)
	}
	subID := afterAdd.Subscriptions[0].ID

	// PUT /api/subscriptions/{id}
	editPayload, _ := json.Marshal(SubscriptionInput{Name: "RenamedSub", URL: subServer.URL + "/sub"})
	rec = call(http.MethodPut, "/api/subscriptions/"+subID, string(editPayload))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/subscriptions/%s = %d %s", subID, rec.Code, rec.Body.String())
	}

	// POST /api/subscriptions/{id}/update & /api/subscriptions/update-all
	if rec := call(http.MethodPost, "/api/subscriptions/"+subID+"/update", ""); rec.Code != http.StatusOK {
		t.Fatalf("update sub = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/subscriptions/update-all", ""); rec.Code != http.StatusOK {
		t.Fatalf("update-all = %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/select (select a node, then reset to auto)
	selectPayload, _ := json.Marshal(map[string]string{"subId": subID, "tag": "hy2"})
	if rec := call(http.MethodPost, "/api/select", string(selectPayload)); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/select node = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/select", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/select auto = %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/nodes/import and POST /api/nodes/delete
	importLink := "vless://00000000-0000-4000-8000-000000000099@example.com:443?security=tls&sni=example.com#manual-node"
	importPayload, _ := json.Marshal(map[string]string{"links": importLink})
	rec = call(http.MethodPost, "/api/nodes/import", string(importPayload))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"added":1`) {
		t.Fatalf("POST /api/nodes/import = %d %s", rec.Code, rec.Body.String())
	}
	rec = call(http.MethodGet, "/api/state", "")
	var afterImport StateView
	if err := json.Unmarshal(rec.Body.Bytes(), &afterImport); err != nil {
		t.Fatal(err)
	}
	var manualID string
	for _, s := range afterImport.Subscriptions {
		if s.Kind == subKindManual {
			manualID = s.ID
		}
	}
	if manualID == "" {
		t.Fatal("manual group not found after import")
	}
	delNodePayload, _ := json.Marshal(map[string]string{"subId": manualID, "tag": "manual-node"})
	if rec := call(http.MethodPost, "/api/nodes/delete", string(delNodePayload)); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/nodes/delete = %d %s", rec.Code, rec.Body.String())
	}

	// PUT /api/settings (valid, invalid port, malformed JSON)
	settings := defaultSettings()
	settings.LogLevel = "warn"
	settingsPayload, _ := json.Marshal(settings)
	if rec := call(http.MethodPut, "/api/settings", string(settingsPayload)); rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings valid = %d %s", rec.Code, rec.Body.String())
	}
	settings.ListenPort = 99999
	badSettingsPayload, _ := json.Marshal(settings)
	if rec := call(http.MethodPut, "/api/settings", string(badSettingsPayload)); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/settings bad port = %d, want 400", rec.Code)
	}
	if rec := call(http.MethodPut, "/api/settings", "{not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/settings malformed JSON = %d, want 400", rec.Code)
	}

	// GET /api/logs, /api/kernel, /api/panel
	for _, path := range []string{"/api/logs", "/api/kernel", "/api/panel"} {
		if rec := call(http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// POST /api/core/{action}
	if rec := call(http.MethodPost, "/api/core/stop", ""); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/core/stop = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/core/invalid", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("POST /api/core/invalid = %d, want 404", rec.Code)
	}

	// DELETE /api/subscriptions/{id}
	if rec := call(http.MethodDelete, "/api/subscriptions/"+subID, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/subscriptions/%s = %d %s", subID, rec.Code, rec.Body.String())
	}
}

func newTestServer(t *testing.T, allowedHosts []string, allowedCIDRs []netip.Prefix) (*Server, *App, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(state *State) error {
		state.ClashPort = 19090
		state.ClashSecret = "super-secret-clash-token-12345"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	core := NewCore(fixedBinary("true"), configPath, dir, "127.0.0.1:19090", "super-secret-clash-token-12345")
	kernel := NewKernel("", filepath.Join(dir, "kernel"))
	app := NewApp(store, core, &fakeChecker{}, kernel, AppPaths{
		Config:  configPath,
		RuleSet: filepath.Join(dir, "rules"),
		Temp:    dir,
	})
	app.panel = newPanelUpdater(context.Background(), filepath.Join(dir, "panel"), false, func() {})
	srv := &Server{
		app:          app,
		allowedHosts: allowedHosts,
		allowedCIDRs: allowedCIDRs,
	}
	return srv, app, dir
}

func TestFavoritePersistenceAndCloneState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	sub := testSubscription(t, "s1", "home", fscarmenStyleSubscription)
	if err := store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		state.Favorites = []NodeRef{{SubID: "s1", Tag: sub.Nodes[0].Tag}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mutating a snapshot must not affect stored favorites.
	snap := store.Snapshot()
	snap.Favorites[0].Tag = "mutated"
	if store.Snapshot().Favorites[0].Tag != sub.Nodes[0].Tag {
		t.Fatal("cloneState did not deep-copy Favorites")
	}

	// Reload from disk and verify Favorites persisted.
	reloaded, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got := reloaded.Snapshot().Favorites
	if len(got) != 1 || got[0] != (NodeRef{SubID: "s1", Tag: sub.Nodes[0].Tag}) {
		t.Fatalf("reloaded Favorites = %+v", got)
	}
}

func TestFavoriteAPIAndProtection(t *testing.T) {
	srv, app, dir := newTestServer(t, nil, []netip.Prefix{})
	checker := &countingChecker{}
	app.checker = checker

	sub := &Subscription{
		ID:        "s1",
		Name:      "Sub1",
		UpdateVia: updateViaAuto,
		Nodes: []Node{
			{Tag: "node-a", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"node-a","server":"1.1.1.1","server_port":443}`)},
			{Tag: "helper-1", Type: "vless", Helper: true, Raw: json.RawMessage(`{"type":"vless","tag":"helper-1","server":"2.2.2.2","server_port":443}`)},
		},
	}
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{sub}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	handler := srv.Handler()
	postFav := func(body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8091/api/favorites", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		if withCSRF {
			req.Header.Set(csrfHeader, "1")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Empty state view must serialize Favorites as [] rather than null.
	initialView := app.View(context.Background())
	if initialView.Favorites == nil || len(initialView.Favorites) != 0 {
		t.Fatalf("initial view.Favorites = %#v, want non-nil empty slice", initialView.Favorites)
	}

	// Missing X-SBPanel header must be rejected with 403.
	if rec := postFav(`{"subId":"s1","tag":"node-a","favorite":true}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("without CSRF header status = %d, want 403", rec.Code)
	}

	// Missing fields -> 400.
	if rec := postFav(`{"subId":"","tag":"node-a","favorite":true}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty subId status = %d, want 400", rec.Code)
	}

	// Non-existent node -> 404.
	if rec := postFav(`{"subId":"s1","tag":"missing","favorite":true}`, true); rec.Code != http.StatusNotFound {
		t.Fatalf("missing node status = %d, want 404", rec.Code)
	}

	// Helper node -> 400.
	if rec := postFav(`{"subId":"s1","tag":"helper-1","favorite":true}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("helper node status = %d, want 400", rec.Code)
	}

	// Add favorite twice -> idempotent, returns latest StateView, never calls sing-box check.
	for i := range 2 {
		rec := postFav(`{"subId":"s1","tag":"node-a","favorite":true}`, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("add favorite attempt %d status = %d %s", i+1, rec.Code, rec.Body.String())
		}
		var view StateView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatalf("decode StateView failed: %v", err)
		}
		if len(view.Favorites) != 1 || view.Favorites[0] != (NodeRef{SubID: "s1", Tag: "node-a"}) {
			t.Fatalf("view.Favorites = %+v", view.Favorites)
		}
		if !view.Subscriptions[0].Nodes[0].Favorite || view.Subscriptions[0].Nodes[1].Favorite {
			t.Fatalf("node favorite flags wrong: %+v", view.Subscriptions[0].Nodes)
		}
	}
	if checker.count() != 0 {
		t.Fatalf("SetFavorite must not invoke sing-box checker, calls = %d", checker.count())
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Fatalf("SetFavorite must not write config.json, stat err = %v", err)
	}

	// Remove favorite idempotently (including non-existent node).
	for _, payload := range []string{
		`{"subId":"s1","tag":"node-a","favorite":false}`,
		`{"subId":"s1","tag":"node-a","favorite":false}`,
		`{"subId":"no-such","tag":"ghost","favorite":false}`,
	} {
		rec := postFav(payload, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("unfavorite %s status = %d %s", payload, rec.Code, rec.Body.String())
		}
		var view StateView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		if len(view.Favorites) != 0 {
			t.Fatalf("expected empty favorites after removal, got %+v", view.Favorites)
		}
		if view.Subscriptions[0].Nodes[0].Favorite {
			t.Fatal("node-a should no longer be marked favorite")
		}
	}
}

func TestFavoritePrunedOnDeleteAndUpdate(t *testing.T) {
	ctx := context.Background()

	// Subscription update removes node-old while keeping node-keep.
	body := `{"outbounds":[{"type":"vless","tag":"node-keep","server":"1.1.1.1","server_port":443,"uuid":"00000000-0000-0000-0000-000000000001"}]}`
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer subServer.Close()

	_, app, _ := newTestServer(t, nil, []netip.Prefix{})
	if err := app.store.Update(func(state *State) error {
		state.Subscriptions = []*Subscription{
			{
				ID:        "sub-a",
				Name:      "SubA",
				URL:       subServer.URL + "/sub",
				UpdateVia: updateViaDirect,
				Nodes: []Node{
					{Tag: "node-keep", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"node-keep","server":"1.1.1.1","server_port":443}`)},
					{Tag: "node-old", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"node-old","server":"1.1.1.2","server_port":443}`)},
				},
			},
			{
				ID:        "sub-b",
				Name:      "SubB",
				URL:       "http://127.0.0.1:1/unused",
				UpdateVia: updateViaDirect,
				Nodes: []Node{
					{Tag: "node-b", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"node-b","server":"1.1.1.3","server_port":443}`)},
				},
			},
			{
				ID:        "sub-manual",
				Name:      manualGroupName,
				Kind:      subKindManual,
				UpdateVia: updateViaAuto,
				Nodes: []Node{
					{Tag: "m1", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"m1","server":"1.1.1.4","server_port":443}`)},
					{Tag: "m2", Type: "vless", Raw: json.RawMessage(`{"type":"vless","tag":"m2","server":"1.1.1.5","server_port":443}`)},
				},
			},
		}
		state.Favorites = []NodeRef{
			{SubID: "sub-a", Tag: "node-keep"},
			{SubID: "sub-a", Tag: "node-old"},
			{SubID: "sub-b", Tag: "node-b"},
			{SubID: "sub-manual", Tag: "m1"},
			{SubID: "sub-manual", Tag: "m2"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1) UpdateSubscription removes node-old.
	if err := app.UpdateSubscription(ctx, "sub-a"); err != nil {
		t.Fatalf("UpdateSubscription failed: %v", err)
	}
	got := app.store.Snapshot().Favorites
	want := []NodeRef{
		{SubID: "sub-a", Tag: "node-keep"},
		{SubID: "sub-b", Tag: "node-b"},
		{SubID: "sub-manual", Tag: "m1"},
		{SubID: "sub-manual", Tag: "m2"},
	}
	if len(got) != len(want) {
		t.Fatalf("after update Favorites = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("after update Favorites[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// 2) DeleteNode removes m1 while preserving m2.
	if err := app.DeleteNode(ctx, "sub-manual", "m1"); err != nil {
		t.Fatalf("DeleteNode failed: %v", err)
	}
	got = app.store.Snapshot().Favorites
	want = []NodeRef{
		{SubID: "sub-a", Tag: "node-keep"},
		{SubID: "sub-b", Tag: "node-b"},
		{SubID: "sub-manual", Tag: "m2"},
	}
	if len(got) != len(want) {
		t.Fatalf("after DeleteNode Favorites = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("after DeleteNode Favorites[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// 3) DeleteSubscription removes sub-b.
	if err := app.DeleteSubscription(ctx, "sub-b"); err != nil {
		t.Fatalf("DeleteSubscription failed: %v", err)
	}
	got = app.store.Snapshot().Favorites
	want = []NodeRef{
		{SubID: "sub-a", Tag: "node-keep"},
		{SubID: "sub-manual", Tag: "m2"},
	}
	if len(got) != len(want) {
		t.Fatalf("after DeleteSubscription Favorites = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("after DeleteSubscription Favorites[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestServerOpsHandlersFullCoverage(t *testing.T) {
	savedRules := chinaRuleSets
	savedReleasesAPI := singBoxReleasesAPI
	savedPanelURL := sbpanelWebURL
	savedKernelOS, savedKernelArch := kernelGOOS, kernelGOARCH
	savedPanelOS, savedPanelArch := panelGOOS, panelGOARCH
	savedDelay, savedVer := panelRestartDelay, version
	savedRetry := retryDelay
	t.Cleanup(func() {
		chinaRuleSets = savedRules
		singBoxReleasesAPI = savedReleasesAPI
		sbpanelWebURL = savedPanelURL
		kernelGOOS, kernelGOARCH = savedKernelOS, savedKernelArch
		panelGOOS, panelGOARCH = savedPanelOS, savedPanelArch
		panelRestartDelay, version = savedDelay, savedVer
		retryDelay = savedRetry
	})
	kernelGOOS, kernelGOARCH = "linux", "amd64"
	panelGOOS, panelGOARCH = "linux", "amd64"
	panelRestartDelay = time.Millisecond
	retryDelay = func(int) time.Duration { return time.Millisecond }
	version = "v1.0.0"

	t.Setenv(allowedCIDRsEnv, "")

	var failRules, failKernelCheck, failPanelCheck bool
	kArchive := makeTarball(t, map[string]string{
		"sing-box-1.14.4-linux-amd64-musl/sing-box": "#!/bin/sh\necho 'sing-box version 1.14.4'\n",
	})
	kSum := sha256.Sum256(kArchive)
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules/geosite-cn.srs", "/rules/geoip-cn.srs":
			if failRules {
				http.Error(w, "rules down", http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte("SRS\x00rules"))
		case "/releases":
			if failKernelCheck {
				http.Error(w, "api down", http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode([]githubRelease{{
				TagName:     "v1.14.4",
				PublishedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
				Assets: []githubAsset{{
					Name:               "sing-box-1.14.4-linux-amd64-musl.tar.gz",
					Size:               int64(len(kArchive)),
					BrowserDownloadURL: upstream.URL + "/kernel.tar.gz",
					Digest:             "sha256:" + hex.EncodeToString(kSum[:]),
				}},
			}})
		case "/kernel.tar.gz":
			_, _ = w.Write(kArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	chinaRuleSets = []ruleSetSpec{
		{Tag: ruleSetGeositeCN, URL: upstream.URL + "/rules/geosite-cn.srs"},
		{Tag: ruleSetGeoIPCN, URL: upstream.URL + "/rules/geoip-cn.srs"},
	}
	singBoxReleasesAPI = upstream.URL + "/releases"

	pArchive := tarGz(t, "sbpanel", "#!/bin/sh\necho 'sbpanel v2.0.0'\n")
	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			if failPanelCheck {
				http.Error(w, "github down", http.StatusBadGateway)
				return
			}
			http.Redirect(w, r, "/releases/tag/v2.0.0", http.StatusFound)
		case "/releases/tag/v2.0.0":
			_, _ = w.Write([]byte("<html>ok</html>"))
		case "/releases/download/v2.0.0/sha256sums.txt":
			_, _ = w.Write([]byte(sha256Hex(pArchive) + "  sbpanel-linux-amd64.tar.gz\n"))
		case "/releases/download/v2.0.0/sbpanel-linux-amd64.tar.gz":
			_, _ = w.Write(pArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(panelSrv.Close)
	sbpanelWebURL = panelSrv.URL

	srv, app, dir := newTestServer(t, nil, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	restarted := make(chan struct{}, 2)
	app.panel = &PanelUpdater{
		dir:         filepath.Join(dir, "panel"),
		ctx:         context.Background(),
		supervised:  true,
		baseVersion: "v1.0.0",
		restart:     func() { restarted <- struct{}{} },
	}
	sysBin := filepath.Join(dir, "sys-sing-box")
	writeFakeSingBoxScript(t, sysBin, "1.0.0", "ok")
	app.kernel = NewKernel(sysBin, filepath.Join(dir, "kernel"))
	h := srv.Handler()

	doReq := func(method, path, body, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://127.0.0.1:8091"+path, strings.NewReader(body))
		req.RemoteAddr = remoteAddr
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s %s (status %d): Cache-Control = %q, want no-store", method, path, rec.Code, cc)
		}
		return rec
	}
	okHeaders := func(method string) map[string]string {
		if method == http.MethodGet {
			return map[string]string{}
		}
		return map[string]string{csrfHeader: "1", "Content-Type": "application/json"}
	}

	endpoints := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/rulesets/update"},
		{http.MethodGet, "/api/kernel"},
		{http.MethodPost, "/api/kernel/check"},
		{http.MethodPost, "/api/kernel/install"},
		{http.MethodPost, "/api/kernel/rollback"},
		{http.MethodPost, "/api/kernel/use-system"},
		{http.MethodGet, "/api/panel"},
		{http.MethodPost, "/api/panel/check"},
		{http.MethodPost, "/api/panel/install"},
		{http.MethodPost, "/api/panel/rollback"},
	}

	// Security boundaries apply uniformly across all 10 endpoints.
	for _, ep := range endpoints {
		if ep.method == http.MethodPost {
			if rec := doReq(ep.method, ep.path, `{}`, "192.0.2.10:1234", nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s without CSRF = %d, want 403", ep.method, ep.path, rec.Code)
			}
		}
		crossHeaders := okHeaders(ep.method)
		crossHeaders["Origin"] = "http://evil.test"
		if rec := doReq(ep.method, ep.path, `{}`, "192.0.2.10:1234", crossHeaders); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s cross-origin = %d, want 403", ep.method, ep.path, rec.Code)
		}
		siteHeaders := okHeaders(ep.method)
		siteHeaders["Sec-Fetch-Site"] = "cross-site"
		if rec := doReq(ep.method, ep.path, `{}`, "192.0.2.10:1234", siteHeaders); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s cross-site = %d, want 403", ep.method, ep.path, rec.Code)
		}
		if rec := doReq(ep.method, ep.path, `{}`, "198.51.100.5:1234", okHeaders(ep.method)); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s disallowed CIDR = %d, want 403", ep.method, ep.path, rec.Code)
		}
	}

	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		return doReq(method, path, body, "192.0.2.10:1234", okHeaders(method))
	}

	// 1. POST /api/rulesets/update (success & failure)
	failRules = false
	if rec := call(http.MethodPost, "/api/rulesets/update", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("rulesets update ok = %d %s", rec.Code, rec.Body.String())
	}
	failRules = true
	if rec := call(http.MethodPost, "/api/rulesets/update", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("rulesets update fail = %d %s", rec.Code, rec.Body.String())
	}

	// 2. GET /api/kernel
	rec := call(http.MethodGet, "/api/kernel", "")
	var kView KernelView
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &kView) != nil || kView.Source != kernelSourceSystem {
		t.Fatalf("GET /api/kernel = %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/kernel/check (failure & success)
	failKernelCheck = true
	if rec := call(http.MethodPost, "/api/kernel/check", ""); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("kernel check fail = %d %s", rec.Code, rec.Body.String())
	}
	failKernelCheck = false
	rec = call(http.MethodPost, "/api/kernel/check", "")
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &kView) != nil || kView.Releases == nil || kView.Releases.Stable.Tag != "v1.14.4" {
		t.Fatalf("kernel check ok = %d %s", rec.Code, rec.Body.String())
	}

	// 4. POST /api/kernel/install (bad JSON, bad tag, valid cached tag)
	if rec := call(http.MethodPost, "/api/kernel/install", "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("kernel install bad json = %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/kernel/install", `{"tag":"../bad"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("kernel install bad tag = %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/kernel/install", `{"tag":"v1.14.4"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("kernel install ok = %d %s", rec.Code, rec.Body.String())
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	if err := app.kernel.Wait(waitCtx); err != nil {
		t.Fatalf("kernel install did not finish: %v", err)
	}

	// 5. POST /api/kernel/rollback (no previous -> 400, with previous -> 200)
	if rec := call(http.MethodPost, "/api/kernel/rollback", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("kernel rollback no previous = %d", rec.Code)
	}
	writeFakeSingBoxScript(t, app.kernel.managedPath(), "1.2.0", "ok")
	writeFakeSingBoxScript(t, app.kernel.previousPath(), "1.1.0", "ok")
	if rec := call(http.MethodPost, "/api/kernel/rollback", ""); rec.Code != http.StatusOK {
		t.Fatalf("kernel rollback ok = %d %s", rec.Code, rec.Body.String())
	}

	// 6. POST /api/kernel/use-system (valid -> 200, already system -> 400)
	if rec := call(http.MethodPost, "/api/kernel/use-system", ""); rec.Code != http.StatusOK {
		t.Fatalf("kernel use-system ok = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/kernel/use-system", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("kernel use-system twice = %d", rec.Code)
	}

	// 7. GET /api/panel
	rec = call(http.MethodGet, "/api/panel", "")
	var pView PanelView
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &pView) != nil || !pView.Supported {
		t.Fatalf("GET /api/panel = %d %s", rec.Code, rec.Body.String())
	}

	// 8. POST /api/panel/check (failure & success)
	failPanelCheck = true
	if rec := call(http.MethodPost, "/api/panel/check", ""); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("panel check fail = %d %s", rec.Code, rec.Body.String())
	}
	failPanelCheck = false
	rec = call(http.MethodPost, "/api/panel/check", "")
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &pView) != nil || pView.Release == nil || pView.Release.Tag != "v2.0.0" {
		t.Fatalf("panel check ok = %d %s", rec.Code, rec.Body.String())
	}

	// 9. POST /api/panel/install (bad JSON, bad tag, valid tag)
	if rec := call(http.MethodPost, "/api/panel/install", "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("panel install bad json = %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/panel/install", `{"tag":"latest"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("panel install bad tag = %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/panel/install", `{"tag":"v2.0.0"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("panel install ok = %d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatalf("panel install did not trigger restart; job = %+v", app.panel.View().Job)
	}

	// 10. POST /api/panel/rollback (not managed -> 400, managed -> 200)
	app.panel.updateJob(func(job *PanelJob) { *job = PanelJob{} })
	if rec := call(http.MethodPost, "/api/panel/rollback", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("panel rollback unmanaged = %d", rec.Code)
	}
	app.panel.running = true
	if rec := call(http.MethodPost, "/api/panel/rollback", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("panel rollback ok = %d %s", rec.Code, rec.Body.String())
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("panel rollback did not trigger restart")
	}
}

func TestServerHandlerErrorEdges(t *testing.T) {
	savedRetry := retryDelay
	retryDelay = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { retryDelay = savedRetry })
	t.Setenv(allowedCIDRsEnv, "")

	// writeConnectionError status mapping across all error categories.
	connCases := []struct {
		name string
		err  error
		want int
	}{
		{"invalid id", errInvalidConnectionID, http.StatusBadRequest},
		{"core stopped", errCoreNotRunning, http.StatusBadRequest},
		{"clash 404", &clashError{status: http.StatusNotFound, message: "missing"}, http.StatusNotFound},
		{"clash 500", &clashError{status: http.StatusInternalServerError, message: "boom"}, http.StatusBadGateway},
		{"clash 401", &clashError{status: http.StatusUnauthorized, message: "auth"}, http.StatusBadGateway},
		{"clash 400", &clashError{status: http.StatusBadRequest, message: "bad"}, http.StatusBadRequest},
		{"generic", errors.New("network"), http.StatusBadGateway},
	}
	for _, tc := range connCases {
		rec := httptest.NewRecorder()
		writeConnectionError(rec, tc.err)
		if rec.Code != tc.want {
			t.Errorf("writeConnectionError(%s) = %d, want %d", tc.name, rec.Code, tc.want)
		}
	}

	// handleUpdateAll returns 502 with failure details when a subscription fails.
	srv, app, _ := newTestServer(t, nil, []netip.Prefix{})
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(failSrv.Close)
	h := srv.Handler()
	post := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:8091"+path, strings.NewReader(body))
		req.Header.Set(csrfHeader, "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	addBody, _ := json.Marshal(SubscriptionInput{Name: "BadSub", URL: failSrv.URL + "/sub", UpdateVia: updateViaDirect})
	if rec := post(http.MethodPost, "/api/subscriptions", string(addBody)); rec.Code != http.StatusBadGateway {
		t.Fatalf("POST /api/subscriptions fetch fail = %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(http.MethodPost, "/api/subscriptions/update-all", ""); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "BadSub") {
		t.Fatalf("POST /api/subscriptions/update-all fail = %d %s", rec.Code, rec.Body.String())
	}

	// handleCore start/restart branches & invalid JSON on mutation endpoints.
	if rec := post(http.MethodPost, "/api/core/start", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/core/start no nodes = %d", rec.Code)
	}
	if rec := post(http.MethodPost, "/api/core/restart", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/core/restart disabled = %d", rec.Code)
	}
	for _, ep := range []struct{ method, path string }{
		{http.MethodPost, "/api/subscriptions"},
		{http.MethodPut, "/api/subscriptions/x"},
		{http.MethodPost, "/api/nodes/import"},
		{http.MethodPost, "/api/nodes/delete"},
		{http.MethodPost, "/api/select"},
		{http.MethodPost, "/api/favorites"},
	} {
		if rec := post(ep.method, ep.path, "{bad"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s bad json = %d, want 400", ep.method, ep.path, rec.Code)
		}
	}

	// handleBackupExport and handleBackupImport through HTTP.
	expRec := httptest.NewRecorder()
	expReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8091/api/backup", nil)
	h.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Header().Get("Content-Disposition"), "sbpanel-backup-") {
		t.Fatalf("GET /api/backup = %d cd=%q", expRec.Code, expRec.Header().Get("Content-Disposition"))
	}
	impRec := post(http.MethodPost, "/api/backup/import", expRec.Body.String())
	if impRec.Code != http.StatusOK || !strings.Contains(impRec.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/backup/import valid = %d %s", impRec.Code, impRec.Body.String())
	}
	if rec := post(http.MethodPost, "/api/backup/import", "{not-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/backup/import bad json = %d", rec.Code)
	}
	_ = app
	if requestHostname("panel.example.com:8091") != "panel.example.com" || validHostPort("0") || validHostname("-bad") {
		t.Fatal("host helper check failed")
	}
}
