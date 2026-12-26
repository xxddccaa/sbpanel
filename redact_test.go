package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRedactSensitiveKeysAndObfs(t *testing.T) {
	raw := `{
  "headers": {
    "Proxy-Authorization": "Basic cHJveHktc2VjcmV0LXZhbHVl",
    "proxy_authorization": "Bearer proxy-bearer-secret-val",
    "Cookie": "session=super-secret-cookie",
    "cookie": "sid=another-secret-cookie",
    "User-Agent": "sing-box/1.12"
  },
  "outbounds": [
    {
      "type": "hysteria",
      "tag": "hy1-node",
      "obfs": "hy1-string-obfs-secret"
    },
    {
      "type": "hysteria2",
      "tag": "hy2-node",
      "obfs": {
        "type": "salamander",
        "password": "hy2-object-obfs-password"
      }
    }
  ]
}`

	redacted, err := redactConfigJSON([]byte(raw))
	if err != nil {
		t.Fatalf("redactConfigJSON failed: %v", err)
	}
	text := string(redacted)

	forbidden := []string{
		"Basic cHJveHktc2VjcmV0LXZhbHVl",
		"Bearer proxy-bearer-secret-val",
		"session=super-secret-cookie",
		"sid=another-secret-cookie",
		"hy1-string-obfs-secret",
		"hy2-object-obfs-password",
	}
	for _, secret := range forbidden {
		if strings.Contains(text, secret) {
			t.Errorf("redacted output leaked secret %q:\n%s", secret, text)
		}
	}

	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(redacted))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("redacted output is invalid JSON: %v", err)
	}

	headers := parsed["headers"].(map[string]any)
	if headers["User-Agent"] != "sing-box/1.12" {
		t.Errorf("User-Agent altered: %v", headers["User-Agent"])
	}
	if headers["Proxy-Authorization"] != maskSecret("Basic cHJveHktc2VjcmV0LXZhbHVl") {
		t.Errorf("Proxy-Authorization = %v", headers["Proxy-Authorization"])
	}
	if headers["proxy_authorization"] != maskSecret("Bearer proxy-bearer-secret-val") {
		t.Errorf("proxy_authorization = %v", headers["proxy_authorization"])
	}
	if headers["Cookie"] != maskSecret("session=super-secret-cookie") {
		t.Errorf("Cookie = %v", headers["Cookie"])
	}
	if headers["cookie"] != maskSecret("sid=another-secret-cookie") {
		t.Errorf("cookie = %v", headers["cookie"])
	}

	outbounds := parsed["outbounds"].([]any)
	hy1 := outbounds[0].(map[string]any)
	if hy1["obfs"] != maskSecret("hy1-string-obfs-secret") {
		t.Errorf("hysteria v1 obfs = %v, want %v", hy1["obfs"], maskSecret("hy1-string-obfs-secret"))
	}
	hy2Obfs := outbounds[1].(map[string]any)["obfs"].(map[string]any)
	if hy2Obfs["type"] != "salamander" {
		t.Errorf("hysteria v2 obfs.type = %v, want salamander", hy2Obfs["type"])
	}
	if hy2Obfs["password"] != maskSecret("hy2-object-obfs-password") {
		t.Errorf("hysteria v2 obfs.password = %v", hy2Obfs["password"])
	}
}

func TestRedactExtractConfigSecrets(t *testing.T) {
	raw := `{
  "inbounds": [
    {
      "type": "mixed",
      "users": [{"username": "alice", "password": "inbound-proxy-pass-secret"}]
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "uuid": "00000000-0000-4000-8000-000000000001",
      "tls": {
        "reality": {
          "public_key": "reality-public-key-value",
          "short_id": ["ab12cd34", "xy", ""]
        }
      }
    },
    {
      "type": "wireguard",
      "private_key": "wg-private-key-secret-value"
    },
    {
      "type": "hysteria",
      "obfs": "hy1-obfs-secret"
    },
    {
      "type": "hysteria2",
      "password": "pw",
      "obfs": {"type": "salamander", "password": "hy2-obfs-password-value"}
    },
    {
      "type": "http",
      "headers": {
        "Authorization": "auth-header-secret",
        "Proxy-Authorization": "proxy-auth-secret",
        "Cookie": "cookie-secret-value",
        "token": "api-token-secret"
      }
    },
    {
      "type": "shadowsocks",
      "password": "inbound-proxy-pass-secret"
    },
    {
      "type": "snell",
      "psk": "中文"
    }
  ],
  "experimental": {
    "clash_api": {
      "secret": "clash-api-secret-value"
    }
  }
}`

	got := extractConfigSecrets([]byte(raw))
	want := []string{
		"00000000-0000-4000-8000-000000000001",
		"wg-private-key-secret-value",
		"inbound-proxy-pass-secret",
		"reality-public-key-value",
		"hy2-obfs-password-value",
		"clash-api-secret-value",
		"cookie-secret-value",
		"auth-header-secret",
		"proxy-auth-secret",
		"api-token-secret",
		"hy1-obfs-secret",
		"ab12cd34",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("extractConfigSecrets() =\n%#v\nwant\n%#v", got, want)
	}

	for _, bad := range []string{"", "{invalid", `{"a":1} {"b":2}`} {
		if got := extractConfigSecrets([]byte(bad)); got != nil {
			t.Errorf("extractConfigSecrets(%q) = %#v, want nil", bad, got)
		}
	}
}

func TestRedactLogLine(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		secrets []string
		want    string
	}{
		{
			name:    "normal line untouched",
			line:    "INFO outbound/vless[node-1]: outbound connection to example.com:443",
			secrets: []string{"super-secret-value"},
			want:    "INFO outbound/vless[node-1]: outbound connection to example.com:443",
		},
		{
			name:    "short secret ignored",
			line:    "INFO inbound/mixed: abc ok 中文",
			secrets: []string{"", "ab", "abc", "中文"},
			want:    "INFO inbound/mixed: abc ok 中文",
		},
		{
			name:    "longest secret wins without corrupting mask",
			line:    "ERROR dial alpha-beta-gamma-omega using alph",
			secrets: []string{"alph", "alpha-beta-gamma-omega", "alpha-beta-gamma-omega"},
			want:    "ERROR dial " + maskSecret("alpha-beta-gamma-omega") + " using " + maskSecret("alph"),
		},
		{
			name:    "bearer token generic",
			line:    "DEBUG auth failed: Bearer tok_live_1234567890",
			secrets: nil,
			want:    "DEBUG auth failed: Bearer " + maskSecret("tok_live_1234567890"),
		},
		{
			name:    "authorization header case insensitive",
			line:    "DEBUG header authorization: Basic dXNlcjpwYXNz",
			secrets: nil,
			want:    "DEBUG header authorization: Basic " + maskSecret("dXNlcjpwYXNz"),
		},
		{
			name:    "proxy-authorization header case insensitive",
			line:    "WARN Proxy-Authorization: Bearer proxy-secret-token",
			secrets: nil,
			want:    "WARN Proxy-Authorization: Bearer " + maskSecret("proxy-secret-token"),
		},
		{
			name:    "raw authorization value without scheme",
			line:    "WARN Authorization: raw-secret-token-value",
			secrets: nil,
			want:    "WARN Authorization: " + maskSecret("raw-secret-token-value"),
		},
		{
			name:    "json quoted authorization header",
			line:    `{"Authorization": "Bearer json-bearer-secret-1234"}`,
			secrets: nil,
			want:    `{"Authorization": "Bearer ` + maskSecret("json-bearer-secret-1234") + `"}`,
		},
		{
			name:    "known secret in bearer header not double masked",
			line:    "INFO Authorization: Bearer clash-api-super-secret-token",
			secrets: []string{"clash-api-super-secret-token"},
			want:    "INFO Authorization: Bearer " + maskSecret("clash-api-super-secret-token"),
		},
		{
			name:    "known secret with spaces in authorization header",
			line:    "INFO Authorization: Bearer my secret with spaces 1234",
			secrets: []string{"my secret with spaces 1234"},
			want:    "INFO Authorization: Bearer " + maskSecret("my secret with spaces 1234"),
		},
		{
			name:    "empty headers and scheme-only words untouched",
			line:    "INFO Authorization:  Proxy-Authorization: Bearer  Bearer ",
			secrets: nil,
			want:    "INFO Authorization:  Proxy-Authorization: Bearer  Bearer ",
		},
		{
			name:    "empty authorization does not swallow following proxy-authorization value",
			line:    "INFO Authorization:  Proxy-Authorization: raw-secret-1234",
			secrets: nil,
			want:    "INFO Authorization:  Proxy-Authorization: " + maskSecret("raw-secret-1234"),
		},
		{
			name:    "empty bearer does not swallow following proxy-authorization value",
			line:    "INFO Authorization: Bearer  Proxy-Authorization: raw-secret-1234",
			secrets: nil,
			want:    "INFO Authorization: Bearer  Proxy-Authorization: " + maskSecret("raw-secret-1234"),
		},
		{
			name:    "empty quoted authorization untouched",
			line:    `{"Authorization": "", "Proxy-Authorization": ""}`,
			secrets: nil,
			want:    `{"Authorization": "", "Proxy-Authorization": ""}`,
		},
		{
			name:    "multiple headers in one line",
			line:    "Authorization: Bearer first-secret-token Proxy-Authorization: Basic second-secret-value",
			secrets: nil,
			want:    "Authorization: Bearer " + maskSecret("first-secret-token") + " Proxy-Authorization: Basic " + maskSecret("second-secret-value"),
		},
		{
			name:    "substring secret inside longer header token masks whole token",
			line:    "Authorization: Bearer prefix-secretpart-suffix",
			secrets: []string{"secretpart"},
			want:    "Authorization: Bearer " + maskSecret("prefix-***-suffix"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactLogLine(tc.line, tc.secrets)
			if got != tc.want {
				t.Fatalf("redactLogLine(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

func TestRedactSingBoxCheckerError(t *testing.T) {
	dir := t.TempDir()
	const (
		badUUID      = "bad-uuid-secret-123456"
		badSSPass    = "bad-ss2022-password-987654"
		badPubKey    = "bad-reality-pubkey-abcdef"
		headerBearer = "header-bearer-secret-xyz"
		clashSecret  = "clash-api-secret-check-1234"
	)

	config := []byte(`{
  "outbounds": [
    {
      "type": "vless",
      "tag": "node-0",
      "uuid": "` + badUUID + `",
      "tls": {"reality": {"public_key": "` + badPubKey + `"}}
    },
    {
      "type": "shadowsocks",
      "tag": "node-1",
      "password": "` + badSSPass + `"
    }
  ],
  "experimental": {
    "clash_api": {"secret": "` + clashSecret + `"}
  }
}`)

	scriptPath := filepath.Join(dir, "fake-sing-box")
	script := `#!/bin/sh
cfg=""
for arg in "$@"; do
  cfg="$arg"
done
echo "FATAL[0000] decode config at $cfg: outbounds[0]: invalid uuid ` + badUUID + ` password=` + badSSPass + ` public_key=` + badPubKey + ` clash=` + clashSecret + ` Authorization: Bearer ` + headerBearer + `"
exit 1
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	checker := &singBoxChecker{binary: fixedBinary(scriptPath), tempDir: dir}
	err := checker.Check(context.Background(), config)
	var checkErr *checkError
	if !errors.As(err, &checkErr) {
		t.Fatalf("Check() err = %#v, want *checkError", err)
	}

	msg := checkErr.Error()
	if strings.Contains(msg, dir) {
		t.Fatalf("checkError leaked temp directory path: %q", msg)
	}
	for _, secret := range []string{badUUID, badSSPass, badPubKey, headerBearer, clashSecret} {
		if strings.Contains(msg, secret) {
			t.Fatalf("checkError leaked secret %q: %q", secret, msg)
		}
		if !strings.Contains(msg, maskSecret(secret)) {
			t.Fatalf("checkError missing masked secret for %q: %q", secret, msg)
		}
	}
	if idx, ok := outboundIndexFromError(msg); !ok || idx != 0 {
		t.Fatalf("outboundIndexFromError(%q) = (%d, %v), want (0, true)", msg, idx, ok)
	}
	friendly := friendlyCheckError(msg)
	for _, secret := range []string{badUUID, badSSPass, badPubKey, headerBearer, clashSecret} {
		if strings.Contains(friendly, secret) {
			t.Fatalf("friendlyCheckError leaked secret %q: %q", secret, friendly)
		}
	}
}
