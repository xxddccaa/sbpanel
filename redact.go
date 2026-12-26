package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const minTrackedSecretRunes = 4

// sensitiveKeyNames uses normalized lowercase keys without underscores or hyphens so
// snake_case, kebab-case and camelCase variants from sing-box configs all match.
var sensitiveKeyNames = map[string]bool{
	"password":             true,
	"uuid":                 true,
	"secret":               true,
	"privatekey":           true,
	"publickey":            true,
	"peerpublickey":        true,
	"presharedkey":         true,
	"psk":                  true,
	"shortid":              true,
	"auth":                 true,
	"authstr":              true,
	"authorization":        true,
	"proxyauthorization":   true,
	"cookie":               true,
	"privatekeypassphrase": true,
	"obfspassword":         true,
	"key":                  true,
	"token":                true,
	"apikey":               true,
	"accesstoken":          true,
	"clientsecret":         true,
}

// Single alternation avoids double-masking Bearer tokens inside Authorization or
// Proxy-Authorization headers while matching optional JSON quotes around keys/values.
var logAuthPattern = regexp.MustCompile(
	`(?i)(["']?\b(?:proxy-)?authorization\b["']?\s*:\s*["']?)(?:(bearer|basic|digest|token)\s+)?([^\s"',;}\]]+)|(\bbearer\s+)([^\s"',;}\]]+)`,
)

func normalizeKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || c == '-' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isSensitiveKey(key string) bool {
	if key == "" {
		return false
	}
	return sensitiveKeyNames[normalizeKey(key)]
}

func isAuthSchemeOnly(value string) bool {
	switch strings.ToLower(value) {
	case "bearer", "basic", "digest", "token":
		return true
	default:
		return false
	}
}

// maskSecret keeps only a small prefix and suffix for long secrets so users can still
// distinguish entries when debugging, while hiding short values completely so no
// significant fraction of a short credential leaks.
func maskSecret(value string) string {
	runes := []rune(value)
	n := len(runes)
	switch {
	case n == 0:
		return ""
	case n <= 8:
		return "***"
	case n <= 16:
		return string(runes[:2]) + "***" + string(runes[n-2:])
	default:
		return string(runes[:4]) + "***" + string(runes[n-4:])
	}
}

func redactJSONValue(value any, sensitive bool) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			normalized := normalizeKey(k)
			childSensitive := sensitive || sensitiveKeyNames[normalized]
			// Hysteria v1 encodes "obfs" as a raw secret string, whereas v2 uses an
			// object whose "type" (e.g. "salamander") must stay readable.
			if !childSensitive && normalized == "obfs" {
				if s, ok := v.(string); ok {
					out[k] = maskSecret(s)
					continue
				}
			}
			out[k] = redactJSONValue(v, childSensitive)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = redactJSONValue(elem, sensitive)
		}
		return out
	case string:
		if sensitive {
			return maskSecret(typed)
		}
		return typed
	default:
		return value
	}
}

func decodeConfigJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON content")
	}
	return root, nil
}

// redactConfigJSON decodes a sing-box JSON document while preserving exact numeric
// literals via UseNumber, masks sensitive string fields recursively, and re-encodes
// with readable two-space indentation.
func redactConfigJSON(data []byte) ([]byte, error) {
	root, err := decodeConfigJSON(data)
	if err != nil {
		return nil, err
	}
	redacted := redactJSONValue(root, false)
	return json.MarshalIndent(redacted, "", "  ")
}

func normalizeSecrets(secrets []string) []string {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets))
	out := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		if utf8.RuneCountInString(secret) < minTrackedSecretRunes {
			continue
		}
		if _, exists := seen[secret]; exists {
			continue
		}
		seen[secret] = struct{}{}
		out = append(out, secret)
	}
	if len(out) == 0 {
		return nil
	}
	// Replace longer secrets first so a shorter substring cannot corrupt a longer match.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func collectJSONSecrets(value any, sensitive bool, out *[]string) {
	switch typed := value.(type) {
	case map[string]any:
		for k, v := range typed {
			normalized := normalizeKey(k)
			childSensitive := sensitive || sensitiveKeyNames[normalized]
			if !childSensitive && normalized == "obfs" {
				if s, ok := v.(string); ok {
					*out = append(*out, s)
					continue
				}
			}
			collectJSONSecrets(v, childSensitive, out)
		}
	case []any:
		for _, elem := range typed {
			collectJSONSecrets(elem, sensitive, out)
		}
	case string:
		if sensitive {
			*out = append(*out, typed)
		}
	}
}

// extractConfigSecrets collects sensitive string values from a sing-box config JSON
// document for log scrubbing. Invalid JSON yields nil so callers stay fail-safe.
func extractConfigSecrets(configJSON []byte) []string {
	root, err := decodeConfigJSON(configJSON)
	if err != nil {
		return nil
	}
	var collected []string
	collectJSONSecrets(root, false, &collected)
	return normalizeSecrets(collected)
}

type byteSpan struct {
	start int
	end   int
}

type logSegment struct {
	text   string
	masked bool
}

func replaceKnownSecrets(line string, secrets []string) (string, []byteSpan) {
	matchedAny := false
	for _, secret := range secrets {
		if strings.Contains(line, secret) {
			matchedAny = true
			break
		}
	}
	if !matchedAny {
		return line, nil
	}

	// Track masked segments separately so shorter secrets never rewrite the prefix or
	// suffix emitted by maskSecret for an already-masked longer secret.
	segments := []logSegment{{text: line}}
	for _, secret := range secrets {
		hit := false
		for _, seg := range segments {
			if !seg.masked && strings.Contains(seg.text, secret) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		masked := maskSecret(secret)
		next := make([]logSegment, 0, len(segments)+2)
		for _, seg := range segments {
			if seg.masked || !strings.Contains(seg.text, secret) {
				next = append(next, seg)
				continue
			}
			parts := strings.Split(seg.text, secret)
			for i, part := range parts {
				if part != "" {
					next = append(next, logSegment{text: part})
				}
				if i < len(parts)-1 {
					next = append(next, logSegment{text: masked, masked: true})
				}
			}
		}
		segments = next
	}

	var b strings.Builder
	b.Grow(len(line))
	var spans []byteSpan
	for _, seg := range segments {
		start := b.Len()
		b.WriteString(seg.text)
		if seg.masked {
			spans = append(spans, byteSpan{start: start, end: b.Len()})
		}
	}
	return b.String(), spans
}

func isAuthHeaderKey(value string) bool {
	lower := strings.ToLower(value)
	return lower == "authorization:" || lower == "proxy-authorization:"
}

func isCoveredBySpan(spans []byteSpan, start, end int) bool {
	for _, span := range spans {
		if span.start <= start && end <= span.end {
			return true
		}
	}
	return false
}

func redactLogLineNormalized(line string, secrets []string) string {
	redacted, maskedSpans := replaceKnownSecrets(line, secrets)

	var b strings.Builder
	cursor := 0
	pos := 0
	changed := false
	for pos < len(redacted) {
		sub := logAuthPattern.FindStringSubmatchIndex(redacted[pos:])
		if sub == nil {
			break
		}
		var tokStart, tokEnd int
		if sub[2] >= 0 {
			tokStart, tokEnd = pos+sub[6], pos+sub[7]
		} else {
			tokStart, tokEnd = pos+sub[10], pos+sub[11]
		}
		tok := redacted[tokStart:tokEnd]
		if isAuthHeaderKey(tok) || isAuthSchemeOnly(tok) {
			// Resume at tokStart so a following header or Bearer token is still inspected.
			pos = tokStart
			continue
		}
		// Skip tokens inside a span already replaced by a known secret, including
		// secrets that contain spaces and are only partially matched by the regex.
		if isCoveredBySpan(maskedSpans, tokStart, tokEnd) {
			pos = tokEnd
			continue
		}
		if !changed {
			b.Grow(len(redacted))
			changed = true
		}
		b.WriteString(redacted[cursor:tokStart])
		b.WriteString(maskSecret(redacted[tokStart:tokEnd]))
		cursor = tokEnd
		pos = tokEnd
	}
	if !changed {
		return redacted
	}
	b.WriteString(redacted[cursor:])
	return b.String()
}

func redactLogLine(line string, secrets []string) string {
	return redactLogLineNormalized(line, normalizeSecrets(secrets))
}
