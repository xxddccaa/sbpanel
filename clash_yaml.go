package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxClashProxies           = maxSubscriptionShareLinks
	maxClashYAMLDepth         = 16
	maxClashYAMLNodes         = 200000
	maxClashYAMLExpandedBytes = maxSubscriptionBytes * 2
	clashTooComplexMsg        = "Clash YAML 结构过于复杂，已拒绝解析"
)

var (
	errClashLimitExceeded = errors.New("clash proxy limit exceeded")
	errClashDepthExceeded = errors.New("clash yaml nesting too deep")
	errClashNodesExceeded = errors.New("clash yaml complexity exceeded")
)

// yamlScalar preserves raw text and quoting so numeric-looking secrets (e.g. short-id
// with leading zeros) or YAML 1.1 keywords like "NO" are never silently mangled.
type yamlScalar struct {
	raw    string
	quoted bool
}

func (s yamlScalar) isNull() bool {
	if s.quoted {
		return false
	}
	return s.raw == "" || strings.EqualFold(s.raw, "null") || s.raw == "~"
}

func (s yamlScalar) String() string {
	if s.isNull() {
		return ""
	}
	return s.raw
}

// looksLikeClashYAML reports whether text appears to be a Clash/Mihomo YAML config
// containing a top-level proxies: section.
func looksLikeClashYAML(text []byte) bool {
	text = bytes.TrimPrefix(text, []byte("\xef\xbb\xbf"))
	prefix := strings.ToLower(string(text[:min(len(text), 4096)]))
	if strings.Contains(prefix, "<html") || strings.Contains(prefix, "<!doctype") {
		return false
	}
	rest := text
	for len(rest) > 0 {
		line := rest
		if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
		} else {
			rest = nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue
		}
		if _, ok := matchTopLevelProxiesLine(string(line)); ok {
			return true
		}
	}
	return false
}

// matchTopLevelProxiesLine matches a column-0 "proxies:" key (unquoted or quoted)
// and returns the remaining text on that line after ':'.
func matchTopLevelProxiesLine(line string) (string, bool) {
	var rest string
	switch {
	case strings.HasPrefix(line, "proxies:"):
		rest = line[len("proxies:"):]
	case strings.HasPrefix(line, `"proxies":`):
		rest = line[len(`"proxies":`):]
	case strings.HasPrefix(line, `'proxies':`):
		rest = line[len(`'proxies':`):]
	default:
		return "", false
	}
	if rest == "" {
		return "", true
	}
	switch rest[0] {
	case ' ', '\t', '#', '[':
		return rest, true
	default:
		return "", false
	}
}

func parseClashYAMLSubscription(data []byte) (subscriptionParseResult, error) {
	if len(data) > maxSubscriptionBytes {
		msg := "Clash 订阅内容过大"
		return subscriptionParseResult{Warnings: []string{msg}}, errors.New(msg)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	rawItems, itemErrors, fatalErr := parseClashYAMLProxies(string(data))
	if fatalErr != nil {
		var msg string
		switch {
		case errors.Is(fatalErr, errClashLimitExceeded):
			msg = fmt.Sprintf("订阅里的节点数量超过上限（最多 %d 条）", maxClashProxies)
		case errors.Is(fatalErr, errClashDepthExceeded):
			msg = "Clash YAML 嵌套层级过深，已拒绝解析"
		case errors.Is(fatalErr, errClashNodesExceeded):
			msg = clashTooComplexMsg
		default:
			msg = fmt.Sprintf("Clash YAML 订阅格式不对: %v", fatalErr)
		}
		return subscriptionParseResult{Warnings: []string{msg}}, errors.New(msg)
	}

	type candidate struct {
		origIdx  int
		origName string
		node     Node
		outbound map[string]any
		dialer   string
	}
	type candidateIdentity struct {
		tag      string
		dialer   string
		identity string
	}
	warningsByIdx := map[int]string{}
	candidates := make([]candidate, 0, len(rawItems))
	seenExact := map[candidateIdentity]bool{}
	expandedRawBytes := 0
	addExpandedRawBytes := func(n int) error {
		if n <= 0 {
			return nil
		}
		if n > maxClashYAMLExpandedBytes-expandedRawBytes {
			return errClashNodesExceeded
		}
		expandedRawBytes += n
		return nil
	}

	for i, item := range rawItems {
		if itemErr := itemErrors[i]; itemErr != nil {
			warningsByIdx[i] = fmt.Sprintf("第 %d 条: %v", i+1, itemErr)
			continue
		}
		node, dialer, err := convertClashProxy(item)
		if err != nil {
			warningsByIdx[i] = fmt.Sprintf("第 %d 条: %v", i+1, err)
			continue
		}
		// Bound serialized node payloads so alias/JSON-escape expansion cannot balloon memory.
		if err := addExpandedRawBytes(len(node.Raw)); err != nil {
			return subscriptionParseResult{Warnings: []string{clashTooComplexMsg}}, errors.New(clashTooComplexMsg)
		}
		outbound, err := decodeObject(node.Raw)
		if err != nil || nonProxyOutboundTypes[node.Type] || validateOutboundSafety(node.Type, outbound) != nil {
			warningsByIdx[i] = fmt.Sprintf("第 %d 条: 已拦截不安全的节点配置", i+1)
			continue
		}
		// Match share-link dedup: drop only literal duplicates (including dialer-proxy)
		// before graph resolution so identical target nodes never look ambiguous.
		key := candidateIdentity{tag: node.Tag, dialer: dialer, identity: string(outboundIdentity(node.Raw))}
		if seenExact[key] {
			continue
		}
		seenExact[key] = true
		candidates = append(candidates, candidate{
			origIdx:  i,
			origName: node.Tag,
			node:     node,
			outbound: outbound,
			dialer:   dialer,
		})
	}

	// Phase 2: resolve dialer-proxy -> detour references iteratively so forward refs,
	// cycles, missing/skipped/external targets, and cascading failures are all handled.
	byName := make(map[string][]int, len(candidates))
	for i, cand := range candidates {
		byName[cand.origName] = append(byName[cand.origName], i)
	}
	const (
		dialerUnvisited = iota
		dialerVisiting
		dialerValid
		dialerInvalid
	)
	states := make([]int, len(candidates))
	failReasons := make([]string, len(candidates))
	for start := range candidates {
		if states[start] != dialerUnvisited {
			continue
		}
		var path []int
		pathPos := map[int]int{}
		cur := start
		for {
			if states[cur] == dialerValid {
				for _, idx := range path {
					states[idx] = dialerValid
				}
				break
			}
			if states[cur] == dialerInvalid {
				for _, idx := range path {
					states[idx] = dialerInvalid
					failReasons[idx] = "dialer-proxy 上游节点不可用，已级联跳过"
				}
				break
			}
			if pos, inPath := pathPos[cur]; inPath {
				for i := pos; i < len(path); i++ {
					states[path[i]] = dialerInvalid
					failReasons[path[i]] = "dialer-proxy 存在循环依赖"
				}
				for i := 0; i < pos; i++ {
					states[path[i]] = dialerInvalid
					failReasons[path[i]] = "dialer-proxy 上游节点不可用，已级联跳过"
				}
				break
			}
			pathPos[cur] = len(path)
			path = append(path, cur)
			states[cur] = dialerVisiting
			target := candidates[cur].dialer
			if target == "" {
				for _, idx := range path {
					states[idx] = dialerValid
				}
				break
			}
			matches := byName[target]
			if len(matches) == 0 {
				states[cur] = dialerInvalid
				failReasons[cur] = "dialer-proxy 目标节点不存在、已跳过或属于外部策略组"
				for i := 0; i < len(path)-1; i++ {
					states[path[i]] = dialerInvalid
					failReasons[path[i]] = "dialer-proxy 上游节点不可用，已级联跳过"
				}
				break
			}
			if len(matches) > 1 {
				states[cur] = dialerInvalid
				failReasons[cur] = "dialer-proxy 目标节点名称不唯一"
				for i := 0; i < len(path)-1; i++ {
					states[path[i]] = dialerInvalid
					failReasons[path[i]] = "dialer-proxy 上游节点不可用，已级联跳过"
				}
				break
			}
			cur = matches[0]
		}
	}

	usedTags := map[string]bool{}
	finalTags := make([]string, len(candidates))
	for i := range candidates {
		if states[i] != dialerValid {
			warningsByIdx[candidates[i].origIdx] = fmt.Sprintf("第 %d 条: %s", candidates[i].origIdx+1, failReasons[i])
			continue
		}
		base := candidates[i].node.Tag
		tag := base
		for n := 2; usedTags[tag]; n++ {
			tag = fmt.Sprintf("%s %d", base, n)
		}
		usedTags[tag] = true
		finalTags[i] = tag
	}

	nodes := make([]Node, 0, len(candidates))
	for i := range candidates {
		if states[i] != dialerValid {
			continue
		}
		node := candidates[i].node
		outbound := candidates[i].outbound
		changed := false
		if finalTags[i] != node.Tag {
			node.Tag = finalTags[i]
			outbound["tag"] = node.Tag
			changed = true
		}
		if dialer := candidates[i].dialer; dialer != "" {
			// Leave the referenced node selectable (Helper remains false) per SBP-04.
			outbound["detour"] = finalTags[byName[dialer][0]]
			changed = true
		}
		if changed {
			if updated, err := json.Marshal(outbound); err == nil {
				if extra := len(updated) - len(node.Raw); extra > 0 {
					if err := addExpandedRawBytes(extra); err != nil {
						return subscriptionParseResult{Warnings: []string{clashTooComplexMsg}}, errors.New(clashTooComplexMsg)
					}
				}
				node.Raw = updated
			}
		}
		nodes = append(nodes, node)
	}

	warnings := make([]string, 0, len(warningsByIdx))
	for i := 0; i < len(rawItems); i++ {
		if msg, ok := warningsByIdx[i]; ok {
			warnings = append(warnings, msg)
		}
	}
	skipped := len(warnings)

	result := subscriptionParseResult{
		Nodes:    nodes,
		Skipped:  skipped,
		Warnings: warnings,
	}
	if len(nodes) == 0 {
		if skipped > 0 {
			return result, errors.New(summarizeClashFailures(skipped, warnings))
		}
		return result, errors.New("Clash 订阅里没有找到可用的节点")
	}
	return result, nil
}

func summarizeClashFailures(skipped int, warnings []string) string {
	const maxShown = 3
	shown := warnings
	extra := 0
	if len(shown) > maxShown {
		extra = len(shown) - maxShown
		shown = shown[:maxShown]
	}
	summary := strings.Join(shown, "；")
	if extra > 0 {
		summary += fmt.Sprintf("；其余 %d 条省略", extra)
	}
	return fmt.Sprintf("Clash 订阅里没有找到可用的节点（共跳过 %d 条：%s）", skipped, summary)
}

// ---- Lightweight zero-dependency YAML parser for proxies: ----

type clashYAMLParser struct {
	lines         []string
	pos           int
	nodeCount     int
	expandedBytes int
	anchors       map[string]any
	activeAlias   map[string]bool
}

func newClashYAMLParser(text string) *clashYAMLParser {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	return &clashYAMLParser{
		lines:       strings.Split(normalized, "\n"),
		anchors:     map[string]any{},
		activeAlias: map[string]bool{},
	}
}

func (p *clashYAMLParser) countNode() error {
	p.nodeCount++
	if p.nodeCount > maxClashYAMLNodes {
		return errClashNodesExceeded
	}
	return nil
}

func (p *clashYAMLParser) addExpandedBytes(n int) error {
	if n <= 0 {
		return nil
	}
	if n > maxClashYAMLExpandedBytes-p.expandedBytes {
		return errClashNodesExceeded
	}
	p.expandedBytes += n
	return nil
}

func (p *clashYAMLParser) resolveAlias(name string, depth int) (any, error) {
	if p.activeAlias[name] {
		return nil, errors.New("YAML 别名存在循环引用")
	}
	target, ok := p.anchors[name]
	if !ok {
		return nil, errors.New("未定义的 YAML 锚点")
	}
	return p.cloneYAMLValue(target, depth)
}

func (p *clashYAMLParser) cloneYAMLValue(v any, depth int) (any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	if err := p.countNode(); err != nil {
		return nil, err
	}
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			if err := p.addExpandedBytes(len(k)); err != nil {
				return nil, err
			}
			cloned, err := p.cloneYAMLValue(val, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = cloned
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			cloned, err := p.cloneYAMLValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = cloned
		}
		return out, nil
	case yamlScalar:
		if err := p.addExpandedBytes(len(typed.raw)); err != nil {
			return nil, err
		}
		return typed, nil
	case string:
		if err := p.addExpandedBytes(len(typed)); err != nil {
			return nil, err
		}
		return typed, nil
	default:
		return typed, nil
	}
}

func parseYAMLAnchorOrAliasToken(trimmed string) (kind byte, name string, rest string, ok bool, err error) {
	if trimmed == "" || (trimmed[0] != '&' && trimmed[0] != '*') {
		return 0, "", "", false, nil
	}
	kind = trimmed[0]
	end := 1
	for end < len(trimmed) {
		switch trimmed[end] {
		case ' ', '\t', ',', '}', ']', '{', '[':
			goto done
		}
		end++
	}
done:
	name = trimmed[1:end]
	if name == "" {
		if kind == '&' {
			return 0, "", "", true, errors.New("YAML 锚点名称为空")
		}
		return 0, "", "", true, errors.New("YAML 别名名称为空")
	}
	return kind, name, strings.TrimLeft(trimmed[end:], " \t"), true, nil
}

func mergeYAMLMap(dst map[string]any, explicitKeys, mergedKeys map[string]bool, val any) error {
	switch typed := val.(type) {
	case map[string]any:
		for k, v := range typed {
			if !explicitKeys[k] && !mergedKeys[k] {
				dst[k] = v
				mergedKeys[k] = true
			}
		}
		return nil
	case []any:
		for _, elem := range typed {
			m, ok := elem.(map[string]any)
			if !ok {
				return errors.New("YAML 合并键 << 只能引用对象或对象列表")
			}
			for k, v := range m {
				if !explicitKeys[k] && !mergedKeys[k] {
					dst[k] = v
					mergedKeys[k] = true
				}
			}
		}
		return nil
	default:
		return errors.New("YAML 合并键 << 只能引用对象或对象列表")
	}
}

func parseClashYAMLProxies(text string) ([]map[string]any, map[int]error, error) {
	p := newClashYAMLParser(text)
	var inlineRest string
	found := false
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if isYAMLDocBoundary(line) || line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			p.pos++
			continue
		}
		if rest, ok := matchTopLevelProxiesLine(line); ok {
			p.pos++
			inlineRest = rest
			found = true
			break
		}
		// Parse top-level sections before proxies: so anchors defined there (e.g. x-base:) are collected.
		if _, _, valPart, ok := splitBlockMappingLine(line); ok {
			startPos := p.pos
			p.pos++
			if _, err := p.parseBlockMapValue(0, 1, valPart); err != nil {
				if isFatalYAMLError(err) {
					return nil, nil, err
				}
				if p.pos <= startPos {
					p.pos = startPos + 1
				}
				p.skipIndentedBlock(0)
			}
			continue
		}
		p.pos++
	}
	if !found {
		return nil, nil, errors.New("缺少 proxies 配置段")
	}

	inlineTrimmed := strings.TrimLeft(inlineRest, " \t")
	if inlineTrimmed != "" && inlineTrimmed[0] == '[' {
		// Rewind to the proxies: line so the flow reader can parse single- or multi-line flow lists.
		p.pos--
		col := len(p.lines[p.pos]) - len(inlineTrimmed)
		seq, err := p.parseFlowSeqAt(p.pos, col, 1, true)
		if err != nil {
			return nil, nil, err
		}
		return coerceProxyItems(seq), coerceProxyItemErrors(seq), nil
	}
	restTrimmed := strings.TrimSpace(stripUnquotedComment(inlineRest))
	if restTrimmed != "" {
		if strings.EqualFold(restTrimmed, "null") || restTrimmed == "~" {
			return nil, nil, nil
		}
		return nil, nil, errors.New("proxies 字段格式不对")
	}

	p.skipBlankAndComments()
	if p.pos >= len(p.lines) {
		return nil, nil, nil
	}
	firstLine := p.lines[p.pos]
	if isYAMLDocBoundary(firstLine) {
		return nil, nil, nil
	}
	firstIndent, hasTab := lineIndent(firstLine)
	if hasTab {
		return nil, nil, errors.New("YAML 缩进不能使用制表符")
	}
	trimmedFirst := firstLine[firstIndent:]
	if trimmedFirst != "" && trimmedFirst[0] == '[' {
		seq, err := p.parseFlowSeqAt(p.pos, firstIndent, 1, true)
		if err != nil {
			return nil, nil, err
		}
		return coerceProxyItems(seq), coerceProxyItemErrors(seq), nil
	}
	if firstIndent == 0 && !isBlockSeqMarker(trimmedFirst) {
		// Another top-level key starts immediately; proxies: was empty.
		return nil, nil, nil
	}
	if !isBlockSeqMarker(trimmedFirst) {
		return nil, nil, errors.New("proxies 段必须是节点列表")
	}

	return p.parseTopLevelProxySeq(firstIndent)
}

func coerceProxyItems(seq []any) []map[string]any {
	items := make([]map[string]any, len(seq))
	for i, elem := range seq {
		if m, ok := elem.(map[string]any); ok {
			items[i] = m
		}
	}
	return items
}

func coerceProxyItemErrors(seq []any) map[int]error {
	errs := map[int]error{}
	for i, elem := range seq {
		if _, ok := elem.(map[string]any); !ok {
			errs[i] = errors.New("节点条目不是有效的对象")
		}
	}
	return errs
}

func (p *clashYAMLParser) parseTopLevelProxySeq(seqIndent int) ([]map[string]any, map[int]error, error) {
	var items []map[string]any
	itemErrors := map[int]error{}
	for {
		p.skipBlankAndComments()
		if p.pos >= len(p.lines) {
			break
		}
		line := p.lines[p.pos]
		if isYAMLDocBoundary(line) {
			break
		}
		indent, hasTab := lineIndent(line)
		if hasTab {
			if indent < seqIndent {
				break
			}
			idx := len(items)
			items = append(items, nil)
			itemErrors[idx] = errors.New("节点 YAML 缩进格式不对")
			p.pos++
			p.skipIndentedBlock(seqIndent)
			continue
		}
		if indent < seqIndent {
			break
		}
		trimmed := line[indent:]
		if indent == seqIndent && !isBlockSeqMarker(trimmed) {
			// A sibling key at the same indent (including column-0 proxy-groups:) ends proxies:.
			break
		}
		if indent > seqIndent {
			// Unexpected extra-indented orphan line; advance past it to guarantee progress.
			p.pos++
			continue
		}
		if len(items) >= maxClashProxies {
			return nil, nil, errClashLimitExceeded
		}
		startPos := p.pos
		val, err := p.parseBlockSeqItem(seqIndent, 1)
		if err != nil {
			if isFatalYAMLError(err) {
				return nil, nil, err
			}
			idx := len(items)
			items = append(items, nil)
			itemErrors[idx] = err
			if p.pos <= startPos {
				p.pos = startPos + 1
			}
			p.skipIndentedBlock(seqIndent)
			continue
		}
		m, ok := val.(map[string]any)
		if !ok || m == nil {
			idx := len(items)
			items = append(items, nil)
			itemErrors[idx] = errors.New("节点条目不是有效的对象")
			continue
		}
		items = append(items, m)
	}
	return items, itemErrors, nil
}

func isFatalYAMLError(err error) bool {
	return errors.Is(err, errClashLimitExceeded) ||
		errors.Is(err, errClashDepthExceeded) ||
		errors.Is(err, errClashNodesExceeded)
}

func (p *clashYAMLParser) skipIndentedBlock(seqIndent int) {
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if isBlankOrComment(line) {
			p.pos++
			continue
		}
		if isYAMLDocBoundary(line) {
			return
		}
		indent, _ := lineIndent(line)
		if indent <= seqIndent {
			return
		}
		p.pos++
	}
}

func (p *clashYAMLParser) skipBlankAndComments() {
	for p.pos < len(p.lines) && isBlankOrComment(p.lines[p.pos]) {
		p.pos++
	}
}

func isBlankOrComment(line string) bool {
	trimmed := strings.TrimLeft(line, " \t")
	return trimmed == "" || trimmed[0] == '#'
}

func isYAMLDocBoundary(line string) bool {
	if line == "---" || line == "..." {
		return true
	}
	if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t") {
		return true
	}
	if strings.HasPrefix(line, "... ") || strings.HasPrefix(line, "...\t") {
		return true
	}
	return false
}

func lineIndent(line string) (int, bool) {
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			continue
		}
		if line[i] == '\t' {
			return i, true
		}
		return i, false
	}
	return len(line), false
}

func isBlockSeqMarker(trimmed string) bool {
	if trimmed == "-" {
		return true
	}
	return len(trimmed) >= 2 && trimmed[0] == '-' && (trimmed[1] == ' ' || trimmed[1] == '\t')
}

func (p *clashYAMLParser) parseBlockSeq(seqIndent, depth int) ([]any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	var seq []any
	for {
		p.skipBlankAndComments()
		if p.pos >= len(p.lines) {
			break
		}
		line := p.lines[p.pos]
		if isYAMLDocBoundary(line) {
			break
		}
		indent, hasTab := lineIndent(line)
		if hasTab {
			return nil, errors.New("YAML 缩进不能使用制表符")
		}
		if indent != seqIndent {
			break
		}
		if !isBlockSeqMarker(line[indent:]) {
			break
		}
		val, err := p.parseBlockSeqItem(seqIndent, depth+1)
		if err != nil {
			return nil, err
		}
		if err := p.countNode(); err != nil {
			return nil, err
		}
		seq = append(seq, val)
	}
	return seq, nil
}

func (p *clashYAMLParser) parseBlockSeqItem(seqIndent, depth int) (any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	line := p.lines[p.pos]
	afterDashCol := seqIndent + 1
	// Advance past spaces after '-' to find the column where inline content begins.
	for afterDashCol < len(line) && line[afterDashCol] == ' ' {
		afterDashCol++
	}
	if afterDashCol < len(line) && line[afterDashCol] == '\t' {
		return nil, errors.New("YAML 缩进不能使用制表符")
	}
	rest := ""
	if afterDashCol < len(line) {
		rest = line[afterDashCol:]
	}
	var anchorName string
	if kind, name, after, ok, err := parseYAMLAnchorOrAliasToken(rest); ok {
		if err != nil {
			p.pos++
			return nil, err
		}
		if kind == '*' {
			if after != "" && after[0] != '#' {
				p.pos++
				return nil, errors.New("YAML 别名后有多余内容")
			}
			p.pos++
			return p.resolveAlias(name, depth)
		}
		if p.activeAlias[name] {
			p.pos++
			return nil, errors.New("YAML 别名存在循环引用")
		}
		anchorName = name
		p.activeAlias[anchorName] = true
		defer delete(p.activeAlias, anchorName)
		afterDashCol += len(rest) - len(after)
		rest = after
	}

	var val any
	var err error
	switch {
	case rest == "" || rest[0] == '#':
		p.pos++
		val, err = p.parseBlockNestedValue(seqIndent, depth, false)
	case rest[0] == '*':
		_, aliasName, after, _, aerr := parseYAMLAnchorOrAliasToken(rest)
		if aerr != nil {
			p.pos++
			return nil, aerr
		}
		if after != "" && after[0] != '#' {
			p.pos++
			return nil, errors.New("YAML 别名后有多余内容")
		}
		p.pos++
		val, err = p.resolveAlias(aliasName, depth)
	case rest[0] == '{' || rest[0] == '[':
		val, err = p.parseFlowValueAt(p.pos, afterDashCol, depth)
	default:
		if style, chomp, explicitIndent, ok := parseBlockScalarHeader(rest); ok {
			p.pos++
			val, err = p.parseBlockScalar(seqIndent, style, chomp, explicitIndent)
		} else if key, keyQuoted, valPart, ok := splitBlockMappingLine(rest); ok {
			val, err = p.parseBlockMapStartingWith(afterDashCol, depth, key, keyQuoted, valPart)
		} else {
			p.pos++
			val, err = parseInlineScalar(rest)
		}
	}
	if err != nil {
		return nil, err
	}
	if anchorName != "" {
		p.anchors[anchorName] = val
	}
	return val, nil
}

func (p *clashYAMLParser) parseBlockNestedValue(parentIndent, depth int, allowSameIndentSeq bool) (any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	p.skipBlankAndComments()
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	line := p.lines[p.pos]
	if isYAMLDocBoundary(line) {
		return nil, nil
	}
	indent, hasTab := lineIndent(line)
	if hasTab {
		return nil, errors.New("YAML 缩进不能使用制表符")
	}
	if indent < parentIndent {
		return nil, nil
	}
	trimmed := line[indent:]
	if indent == parentIndent {
		if allowSameIndentSeq && isBlockSeqMarker(trimmed) {
			return p.parseBlockSeq(indent, depth)
		}
		return nil, nil
	}
	if isBlockSeqMarker(trimmed) {
		return p.parseBlockSeq(indent, depth)
	}
	if kind, name, after, ok, err := parseYAMLAnchorOrAliasToken(trimmed); ok {
		if err != nil {
			p.pos++
			return nil, err
		}
		p.pos++
		if kind == '*' {
			if after != "" && after[0] != '#' {
				return nil, errors.New("YAML 别名后有多余内容")
			}
			return p.resolveAlias(name, depth)
		}
		if p.activeAlias[name] {
			return nil, errors.New("YAML 别名存在循环引用")
		}
		if err := p.countNode(); err != nil {
			return nil, err
		}
		p.activeAlias[name] = true
		defer delete(p.activeAlias, name)
		var val any
		if after == "" || after[0] == '#' {
			val, err = p.parseBlockNestedValue(parentIndent, depth+1, allowSameIndentSeq)
		} else if after[0] == '{' || after[0] == '[' {
			lineIdx := p.pos - 1
			col := len(p.lines[lineIdx]) - len(after)
			val, err = p.parseFlowValueAt(lineIdx, col, depth+1)
		} else if after[0] == '*' {
			_, aliasName, aliasAfter, _, aerr := parseYAMLAnchorOrAliasToken(after)
			if aerr != nil {
				return nil, aerr
			}
			if aliasAfter != "" && aliasAfter[0] != '#' {
				return nil, errors.New("YAML 别名后有多余内容")
			}
			val, err = p.resolveAlias(aliasName, depth+1)
		} else if style, chomp, explicitIndent, ok := parseBlockScalarHeader(after); ok {
			val, err = p.parseBlockScalar(parentIndent, style, chomp, explicitIndent)
		} else if _, _, _, ok := splitBlockMappingLine(after); ok {
			p.pos--
			return nil, errors.New("YAML 锚点后不支持直接跟映射")
		} else {
			val, err = parseInlineScalar(after)
		}
		if err != nil {
			return nil, err
		}
		p.anchors[name] = val
		return val, nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return p.parseFlowValueAt(p.pos, indent, depth)
	}
	if style, chomp, explicitIndent, ok := parseBlockScalarHeader(trimmed); ok {
		p.pos++
		return p.parseBlockScalar(parentIndent, style, chomp, explicitIndent)
	}
	if _, _, _, ok := splitBlockMappingLine(trimmed); ok {
		return p.parseBlockMap(indent, depth)
	}
	p.pos++
	return parseInlineScalar(trimmed)
}

func (p *clashYAMLParser) parseBlockMap(mapIndent, depth int) (map[string]any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	result := map[string]any{}
	explicitKeys := map[string]bool{}
	mergedKeys := map[string]bool{}
	if err := p.parseBlockMapEntries(result, explicitKeys, mergedKeys, mapIndent, depth); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *clashYAMLParser) parseBlockMapStartingWith(mapIndent, depth int, firstKey string, firstKeyQuoted bool, firstValPart string) (map[string]any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	result := map[string]any{}
	explicitKeys := map[string]bool{}
	mergedKeys := map[string]bool{}
	p.pos++
	val, err := p.parseBlockMapValue(mapIndent, depth, firstValPart)
	if err != nil {
		return nil, err
	}
	if err := p.countNode(); err != nil {
		return nil, err
	}
	if firstKey == "<<" && !firstKeyQuoted {
		if err := mergeYAMLMap(result, explicitKeys, mergedKeys, val); err != nil {
			return nil, err
		}
	} else {
		result[firstKey] = val
		explicitKeys[firstKey] = true
	}
	if err := p.parseBlockMapEntries(result, explicitKeys, mergedKeys, mapIndent, depth); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *clashYAMLParser) parseBlockMapEntries(dst map[string]any, explicitKeys, mergedKeys map[string]bool, mapIndent, depth int) error {
	for {
		p.skipBlankAndComments()
		if p.pos >= len(p.lines) {
			break
		}
		line := p.lines[p.pos]
		if isYAMLDocBoundary(line) {
			break
		}
		indent, hasTab := lineIndent(line)
		if hasTab {
			return errors.New("YAML 缩进不能使用制表符")
		}
		if indent < mapIndent {
			break
		}
		if indent > mapIndent {
			return errors.New("YAML 映射缩进不一致")
		}
		trimmed := line[indent:]
		if isBlockSeqMarker(trimmed) {
			break
		}
		key, keyQuoted, valPart, ok := splitBlockMappingLine(trimmed)
		if !ok {
			return errors.New("YAML 映射行缺少冒号")
		}
		p.pos++
		val, err := p.parseBlockMapValue(mapIndent, depth, valPart)
		if err != nil {
			return err
		}
		if err := p.countNode(); err != nil {
			return err
		}
		if key == "<<" && !keyQuoted {
			if err := mergeYAMLMap(dst, explicitKeys, mergedKeys, val); err != nil {
				return err
			}
			continue
		}
		dst[key] = val
		explicitKeys[key] = true
	}
	return nil
}

func (p *clashYAMLParser) parseBlockMapValue(keyIndent, depth int, valPart string) (any, error) {
	trimmed := strings.TrimLeft(valPart, " \t")
	var anchorName string
	if kind, name, after, ok, err := parseYAMLAnchorOrAliasToken(trimmed); ok {
		if err != nil {
			return nil, err
		}
		if kind == '*' {
			if after != "" && after[0] != '#' {
				return nil, errors.New("YAML 别名后有多余内容")
			}
			return p.resolveAlias(name, depth+1)
		}
		if p.activeAlias[name] {
			return nil, errors.New("YAML 别名存在循环引用")
		}
		anchorName = name
		p.activeAlias[anchorName] = true
		defer delete(p.activeAlias, anchorName)
		trimmed = after
	}

	var val any
	var err error
	switch {
	case trimmed == "" || trimmed[0] == '#':
		val, err = p.parseBlockNestedValue(keyIndent, depth+1, true)
	case trimmed[0] == '*':
		_, aliasName, after, _, aerr := parseYAMLAnchorOrAliasToken(trimmed)
		if aerr != nil {
			return nil, aerr
		}
		if after != "" && after[0] != '#' {
			return nil, errors.New("YAML 别名后有多余内容")
		}
		val, err = p.resolveAlias(aliasName, depth+1)
	case trimmed[0] == '{' || trimmed[0] == '[':
		// Rewind to the mapping line so flowReader starts at the exact bracket column.
		lineIdx := p.pos - 1
		col := len(p.lines[lineIdx]) - len(trimmed)
		val, err = p.parseFlowValueAt(lineIdx, col, depth+1)
	case trimmed[0] == '"' || trimmed[0] == '\'':
		val, err = parseInlineScalar(trimmed)
	default:
		if style, chomp, explicitIndent, ok := parseBlockScalarHeader(trimmed); ok {
			val, err = p.parseBlockScalar(keyIndent, style, chomp, explicitIndent)
		} else {
			val, err = p.parseFoldedPlainScalar(keyIndent, trimmed)
		}
	}
	if err != nil {
		return nil, err
	}
	if anchorName != "" {
		p.anchors[anchorName] = val
	}
	return val, nil
}

// parseFoldedPlainScalar folds YAML plain scalar continuation lines (e.g. Go yaml.v3
// 80-column wrapping) using a single space while stopping at blank lines or comments.
func (p *clashYAMLParser) parseFoldedPlainScalar(keyIndent int, first string) (any, error) {
	cleanFirst, hadComment := splitUnquotedComment(first)
	cleanFirst = strings.TrimSpace(cleanFirst)
	if hadComment {
		s := yamlScalar{raw: cleanFirst, quoted: false}
		if s.isNull() {
			return nil, nil
		}
		return s, nil
	}
	var b strings.Builder
	b.WriteString(cleanFirst)
	continued := false
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if isYAMLDocBoundary(line) || isBlankOrComment(line) {
			break
		}
		indent, hasTab := lineIndent(line)
		if hasTab || indent <= keyIndent {
			break
		}
		cont := line[indent:]
		if isBlockSeqMarker(cont) {
			break
		}
		// YAML 1.2 forbids mapping entries inside plain scalar continuations; bail out so
		// misaligned keys (e.g. tls: true or certificate_path:) fail instead of getting swallowed.
		if _, _, _, isMap := splitBlockMappingLine(cont); isMap {
			break
		}
		clean, comment := splitUnquotedComment(cont)
		clean = strings.TrimSpace(clean)
		if clean == "" {
			break
		}
		b.WriteByte(' ')
		b.WriteString(clean)
		continued = true
		p.pos++
		if comment {
			break
		}
	}
	s := yamlScalar{raw: b.String(), quoted: false}
	if !continued && s.isNull() {
		return nil, nil
	}
	return s, nil
}

func parseBlockScalarHeader(trimmed string) (style byte, chomp byte, explicitIndent int, ok bool) {
	if trimmed == "" || (trimmed[0] != '|' && trimmed[0] != '>') {
		return 0, 0, 0, false
	}
	style = trimmed[0]
	rest := trimmed[1:]
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '-' || c == '+':
			if chomp != 0 {
				return 0, 0, 0, false
			}
			chomp = c
		case c >= '1' && c <= '9':
			if explicitIndent != 0 {
				return 0, 0, 0, false
			}
			explicitIndent = int(c - '0')
		case c == ' ' || c == '\t':
			after := strings.TrimLeft(rest[i:], " \t")
			if after == "" || after[0] == '#' {
				return style, chomp, explicitIndent, true
			}
			return 0, 0, 0, false
		default:
			return 0, 0, 0, false
		}
	}
	return style, chomp, explicitIndent, true
}

func (p *clashYAMLParser) parseBlockScalar(parentIndent int, style, chomp byte, explicitIndent int) (yamlScalar, error) {
	var collected []string
	blockIndent := -1
	if explicitIndent > 0 {
		blockIndent = parentIndent + explicitIndent
	}
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if strings.TrimLeft(line, " \t") == "" {
			collected = append(collected, "")
			p.pos++
			continue
		}
		indent, _ := lineIndent(line)
		if indent <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = indent
		}
		if indent < blockIndent {
			break
		}
		collected = append(collected, line[blockIndent:])
		p.pos++
	}
	// Trim trailing empty lines before applying chomping mode.
	trailing := 0
	for len(collected) > 0 && collected[len(collected)-1] == "" {
		collected = collected[:len(collected)-1]
		trailing++
	}
	sep := "\n"
	if style == '>' {
		sep = " "
	}
	out := strings.Join(collected, sep)
	if len(collected) > 0 {
		switch chomp {
		case '-':
		case '+':
			out += strings.Repeat("\n", trailing+1)
		default:
			out += "\n"
		}
	}
	return yamlScalar{raw: out, quoted: true}, nil
}

// splitBlockMappingLine splits "key: value" into (key, keyQuoted, valuePart, true).
func splitBlockMappingLine(trimmed string) (string, bool, string, bool) {
	if trimmed == "" {
		return "", false, "", false
	}
	if trimmed[0] == '"' || trimmed[0] == '\'' {
		var key string
		var next int
		var err error
		if trimmed[0] == '"' {
			key, next, err = scanDoubleQuoted(trimmed, 0)
		} else {
			key, next, err = scanSingleQuoted(trimmed, 0)
		}
		if err != nil {
			return "", false, "", false
		}
		for next < len(trimmed) && (trimmed[next] == ' ' || trimmed[next] == '\t') {
			next++
		}
		if next >= len(trimmed) || trimmed[next] != ':' {
			return "", false, "", false
		}
		return key, true, trimmed[next+1:], true
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '#' && i > 0 && (trimmed[i-1] == ' ' || trimmed[i-1] == '\t') {
			return "", false, "", false
		}
		if trimmed[i] == ':' {
			if i+1 == len(trimmed) || trimmed[i+1] == ' ' || trimmed[i+1] == '\t' {
				key := strings.TrimSpace(trimmed[:i])
				if key == "" {
					return "", false, "", false
				}
				return key, false, trimmed[i+1:], true
			}
		}
	}
	return "", false, "", false
}

func parseInlineScalar(trimmed string) (any, error) {
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return nil, nil
	}
	if trimmed[0] == '"' {
		val, next, err := scanDoubleQuoted(trimmed, 0)
		if err != nil {
			return nil, err
		}
		rest := strings.TrimLeft(trimmed[next:], " \t")
		if rest != "" && rest[0] != '#' {
			return nil, errors.New("双引号字符串后有多余内容")
		}
		return yamlScalar{raw: val, quoted: true}, nil
	}
	if trimmed[0] == '\'' {
		val, next, err := scanSingleQuoted(trimmed, 0)
		if err != nil {
			return nil, err
		}
		rest := strings.TrimLeft(trimmed[next:], " \t")
		if rest != "" && rest[0] != '#' {
			return nil, errors.New("单引号字符串后有多余内容")
		}
		return yamlScalar{raw: val, quoted: true}, nil
	}
	clean := strings.TrimSpace(stripUnquotedComment(trimmed))
	s := yamlScalar{raw: clean, quoted: false}
	if s.isNull() {
		return nil, nil
	}
	return s, nil
}

// stripUnquotedComment removes a YAML inline comment (" #..." or "\t#...") from an
// unquoted scalar without treating apostrophes or quotes inside plain text as delimiters.
func stripUnquotedComment(text string) string {
	clean, _ := splitUnquotedComment(text)
	return clean
}

func splitUnquotedComment(text string) (string, bool) {
	for i := 0; i < len(text); i++ {
		if text[i] == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t') {
			return text[:i], true
		}
	}
	return text, false
}

func scanSingleQuoted(s string, start int) (string, int, error) {
	var b strings.Builder
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\'' {
			if i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return b.String(), i + 1, nil
		}
		b.WriteByte(s[i])
	}
	return "", 0, errors.New("未闭合的单引号字符串")
}

func scanDoubleQuoted(s string, start int) (string, int, error) {
	var b strings.Builder
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			return b.String(), i + 1, nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", 0, errors.New("双引号字符串转义不完整")
		}
		switch s[i] {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case '/':
			b.WriteByte('/')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'a':
			b.WriteByte('\a')
		case 'v':
			b.WriteByte('\v')
		case 'e':
			b.WriteByte(0x1b)
		case '0':
			b.WriteByte(0)
		case ' ':
			b.WriteByte(' ')
		case 'x':
			if i+2 >= len(s) {
				return "", 0, errors.New("双引号十六进制转义不完整")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", 0, errors.New("双引号十六进制转义不对")
			}
			b.WriteRune(rune(v))
			i += 2
		case 'u':
			if i+4 >= len(s) {
				return "", 0, errors.New("双引号 Unicode 转义不完整")
			}
			v, err := strconv.ParseUint(s[i+1:i+5], 16, 16)
			if err != nil {
				return "", 0, errors.New("双引号 Unicode 转义不对")
			}
			r := rune(v)
			i += 4
			if utf16.IsSurrogate(r) && i+6 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
				if low, err := strconv.ParseUint(s[i+3:i+7], 16, 16); err == nil {
					r = utf16.DecodeRune(r, rune(low))
					i += 6
				}
			}
			b.WriteRune(r)
		case 'U':
			if i+8 >= len(s) {
				return "", 0, errors.New("双引号 Unicode 转义不完整")
			}
			v, err := strconv.ParseUint(s[i+1:i+9], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", 0, errors.New("双引号 Unicode 转义不对")
			}
			b.WriteRune(rune(v))
			i += 8
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, errors.New("未闭合的双引号字符串")
}

// ---- Flow collection reader ({...} and [...], single- or multi-line) ----

type flowReader struct {
	p    *clashYAMLParser
	line int
	col  int
}

func (p *clashYAMLParser) parseFlowValueAt(line, col, depth int) (any, error) {
	fr := &flowReader{p: p, line: line, col: col}
	val, err := fr.parseValue(depth, false)
	if err != nil {
		// Keep p.pos at fr.line when the error was discovered on a later line so the
		// caller does not swallow the next sibling proxy item.
		if fr.line > line {
			p.pos = fr.line
		} else {
			p.pos = line + 1
		}
		return nil, err
	}
	if err := fr.expectTrailingOnly(); err != nil {
		p.pos = fr.line + 1
		return nil, err
	}
	p.pos = fr.line + 1
	return val, nil
}

func (p *clashYAMLParser) parseFlowSeqAt(line, col, depth int, topLevel bool) ([]any, error) {
	fr := &flowReader{p: p, line: line, col: col}
	seq, err := fr.parseSeq(depth, topLevel)
	if err != nil {
		p.pos = fr.line + 1
		return nil, err
	}
	if err := fr.expectTrailingOnly(); err != nil {
		p.pos = fr.line + 1
		return nil, err
	}
	p.pos = fr.line + 1
	return seq, nil
}

func (fr *flowReader) expectTrailingOnly() error {
	if fr.line >= len(fr.p.lines) {
		return nil
	}
	rest := strings.TrimLeft(fr.p.lines[fr.line][fr.col:], " \t")
	if rest != "" && rest[0] != '#' {
		return errors.New("行内 YAML 结构后有多余内容")
	}
	return nil
}

func (fr *flowReader) skipWS() {
	for fr.line < len(fr.p.lines) {
		line := fr.p.lines[fr.line]
		if fr.col >= len(line) {
			fr.line++
			fr.col = 0
			continue
		}
		c := line[fr.col]
		if c == ' ' || c == '\t' {
			fr.col++
			continue
		}
		if c == '#' && (fr.col == 0 || line[fr.col-1] == ' ' || line[fr.col-1] == '\t') {
			fr.line++
			fr.col = 0
			continue
		}
		return
	}
}

func (fr *flowReader) peek() (byte, bool) {
	if fr.line >= len(fr.p.lines) {
		return 0, false
	}
	line := fr.p.lines[fr.line]
	if fr.col >= len(line) {
		return '\n', true
	}
	return line[fr.col], true
}

func (fr *flowReader) readAnchorOrAliasName() (byte, string, error) {
	line := fr.p.lines[fr.line]
	kind := line[fr.col]
	start := fr.col + 1
	end := start
	for end < len(line) {
		switch line[end] {
		case ' ', '\t', ',', '}', ']', '{', '[':
			goto done
		}
		end++
	}
done:
	fr.col = end
	name := line[start:end]
	if name == "" {
		if kind == '&' {
			return 0, "", errors.New("YAML 锚点名称为空")
		}
		return 0, "", errors.New("YAML 别名名称为空")
	}
	return kind, name, nil
}

func (fr *flowReader) parseValue(depth int, allowRightBracket bool) (any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	fr.skipWS()
	c, ok := fr.peek()
	if !ok {
		return nil, errors.New("行内 YAML 提前结束")
	}
	var anchorName string
	if c == '&' {
		_, name, err := fr.readAnchorOrAliasName()
		if err != nil {
			return nil, err
		}
		if fr.p.activeAlias[name] {
			return nil, errors.New("YAML 别名存在循环引用")
		}
		anchorName = name
		fr.p.activeAlias[anchorName] = true
		defer delete(fr.p.activeAlias, anchorName)
		fr.skipWS()
		c, ok = fr.peek()
		if !ok || c == ',' || c == '}' || c == ']' {
			fr.p.anchors[anchorName] = nil
			return nil, nil
		}
	}

	var val any
	var err error
	switch c {
	case '*':
		_, aliasName, aerr := fr.readAnchorOrAliasName()
		if aerr != nil {
			return nil, aerr
		}
		val, err = fr.p.resolveAlias(aliasName, depth)
	case '{':
		val, err = fr.parseMap(depth + 1)
	case '[':
		savedLine, savedCol, savedNodes := fr.line, fr.col, fr.p.nodeCount
		val, err = fr.parseSeq(depth+1, false)
		// In a flow-map value, treat unquoted "[VIP] Node [A]" as plain text when a
		// single-line bracketed prefix with no comma is followed by trailing text on the same line.
		if err == nil && allowRightBracket && fr.line == savedLine {
			line := fr.p.lines[fr.line]
			afterSeq := fr.col
			peekCol := afterSeq
			for peekCol < len(line) && (line[peekCol] == ' ' || line[peekCol] == '\t') {
				peekCol++
			}
			if peekCol < len(line) && !strings.ContainsRune(line[savedCol:afterSeq], ',') {
				ch := line[peekCol]
				isComment := ch == '#' && (peekCol == 0 || line[peekCol-1] == ' ' || line[peekCol-1] == '\t')
				if ch != ',' && ch != '}' && !isComment {
					fr.line, fr.col, fr.p.nodeCount = savedLine, savedCol, savedNodes
					val, err = fr.parsePlainValue(true)
				}
			}
		}
	case '"':
		var raw string
		var next int
		raw, next, err = scanDoubleQuoted(fr.p.lines[fr.line], fr.col)
		if err == nil {
			fr.col = next
			val = yamlScalar{raw: raw, quoted: true}
		}
	case '\'':
		var raw string
		var next int
		raw, next, err = scanSingleQuoted(fr.p.lines[fr.line], fr.col)
		if err == nil {
			fr.col = next
			val = yamlScalar{raw: raw, quoted: true}
		}
	default:
		val, err = fr.parsePlainValue(allowRightBracket)
	}
	if err != nil {
		return nil, err
	}
	if anchorName != "" {
		fr.p.anchors[anchorName] = val
	}
	return val, nil
}

func (fr *flowReader) parseMap(depth int) (map[string]any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	fr.col++ // consume '{'
	result := map[string]any{}
	explicitKeys := map[string]bool{}
	mergedKeys := map[string]bool{}
	for {
		fr.skipWS()
		c, ok := fr.peek()
		if !ok {
			return nil, errors.New("未闭合的行内 YAML 对象")
		}
		if c == '}' {
			fr.col++
			return result, nil
		}
		key, keyQuoted, err := fr.parseMapKey()
		if err != nil {
			return nil, err
		}
		fr.skipWS()
		c, ok = fr.peek()
		if !ok || c != ':' {
			return nil, errors.New("行内 YAML 对象缺少冒号")
		}
		fr.col++ // consume ':'
		fr.skipWS()
		c, ok = fr.peek()
		if !ok {
			return nil, errors.New("未闭合的行内 YAML 对象")
		}
		var val any
		if c != ',' && c != '}' {
			val, err = fr.parseValue(depth, true)
			if err != nil {
				return nil, err
			}
		}
		if err := fr.p.countNode(); err != nil {
			return nil, err
		}
		if key == "<<" && !keyQuoted {
			if err := mergeYAMLMap(result, explicitKeys, mergedKeys, val); err != nil {
				return nil, err
			}
		} else {
			result[key] = val
			explicitKeys[key] = true
		}
		fr.skipWS()
		c, ok = fr.peek()
		if !ok {
			return nil, errors.New("未闭合的行内 YAML 对象")
		}
		if c == ',' {
			fr.col++
			continue
		}
		if c == '}' {
			fr.col++
			return result, nil
		}
		return nil, errors.New("行内 YAML 对象缺少逗号或右括号")
	}
}

func (fr *flowReader) parseMapKey() (string, bool, error) {
	line := fr.p.lines[fr.line]
	c := line[fr.col]
	if c == '"' {
		val, next, err := scanDoubleQuoted(line, fr.col)
		if err != nil {
			return "", false, err
		}
		fr.col = next
		return val, true, nil
	}
	if c == '\'' {
		val, next, err := scanSingleQuoted(line, fr.col)
		if err != nil {
			return "", false, err
		}
		fr.col = next
		return val, true, nil
	}
	start := fr.col
	for fr.col < len(line) {
		ch := line[fr.col]
		if ch == ',' || ch == '}' || ch == ']' || ch == '{' || ch == '[' {
			break
		}
		if ch == '#' && fr.col > start && (line[fr.col-1] == ' ' || line[fr.col-1] == '\t') {
			break
		}
		if ch == ':' {
			if fr.col+1 == len(line) || isFlowColonFollower(line[fr.col+1]) {
				break
			}
		}
		fr.col++
	}
	key := strings.TrimSpace(line[start:fr.col])
	if key == "" {
		return "", false, errors.New("行内 YAML 键名为空")
	}
	return key, false, nil
}

func isFlowColonFollower(b byte) bool {
	return b == ' ' || b == '\t' || b == ',' || b == '}' || b == ']' || b == '{' || b == '['
}

func (fr *flowReader) parseSeq(depth int, topLevel bool) ([]any, error) {
	if depth > maxClashYAMLDepth {
		return nil, errClashDepthExceeded
	}
	fr.col++ // consume '['
	var seq []any
	for {
		fr.skipWS()
		c, ok := fr.peek()
		if !ok {
			return nil, errors.New("未闭合的行内 YAML 列表")
		}
		if c == ']' {
			fr.col++
			return seq, nil
		}
		if topLevel && len(seq) >= maxClashProxies {
			return nil, errClashLimitExceeded
		}
		val, err := fr.parseValue(depth, false)
		if err != nil {
			return nil, err
		}
		if err := fr.p.countNode(); err != nil {
			return nil, err
		}
		seq = append(seq, val)
		fr.skipWS()
		c, ok = fr.peek()
		if !ok {
			return nil, errors.New("未闭合的行内 YAML 列表")
		}
		if c == ',' {
			fr.col++
			continue
		}
		if c == ']' {
			fr.col++
			return seq, nil
		}
		return nil, errors.New("行内 YAML 列表缺少逗号或右括号")
	}
}

func (fr *flowReader) parsePlainValue(allowRightBracket bool) (any, error) {
	line := fr.p.lines[fr.line]
	start := fr.col
	for fr.col < len(line) {
		ch := line[fr.col]
		if ch == ',' || ch == '}' || (!allowRightBracket && ch == ']') {
			break
		}
		if ch == '#' && fr.col > start && (line[fr.col-1] == ' ' || line[fr.col-1] == '\t') {
			break
		}
		fr.col++
	}
	raw := strings.TrimSpace(line[start:fr.col])
	s := yamlScalar{raw: raw, quoted: false}
	if s.isNull() {
		return nil, nil
	}
	return s, nil
}

// ---- Clash proxy field accessors & safety checks ----

func clashLookup(m map[string]any, keys ...string) (any, bool) {
	if m == nil {
		return nil, false
	}
	for _, key := range keys {
		if v, ok := m[key]; ok {
			return v, true
		}
	}
	for _, want := range keys {
		for k, v := range m {
			if strings.EqualFold(k, want) {
				return v, true
			}
		}
	}
	return nil, false
}

func clashString(m map[string]any, keys ...string) string {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(anyToString(v))
}

func clashStringExact(m map[string]any, keys ...string) string {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return ""
	}
	return anyToString(v)
}

func anyToString(v any) string {
	switch typed := v.(type) {
	case yamlScalar:
		return typed.String()
	case string:
		return typed
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	default:
		return ""
	}
}

func clashInt(m map[string]any, keys ...string) (int, bool, error) {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return 0, false, nil
	}
	if s, isScalar := v.(yamlScalar); isScalar {
		if s.isNull() {
			return 0, false, nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(s.raw))
		if err != nil {
			return 0, true, errors.New("数值格式不对")
		}
		return n, true, nil
	}
	switch typed := v.(type) {
	case int:
		return typed, true, nil
	case int64:
		return int(typed), true, nil
	case string:
		if strings.TrimSpace(typed) == "" {
			return 0, false, nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(typed))
		if err != nil {
			return 0, true, errors.New("数值格式不对")
		}
		return n, true, nil
	default:
		return 0, true, errors.New("数值格式不对")
	}
}

func clashBool(m map[string]any, keys ...string) (bool, bool) {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return false, false
	}
	switch typed := v.(type) {
	case bool:
		return typed, true
	case yamlScalar:
		if typed.isNull() {
			return false, false
		}
		switch strings.ToLower(strings.TrimSpace(typed.raw)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0":
			return false, true
		}
		return false, false
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0":
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}

func clashMap(m map[string]any, keys ...string) map[string]any {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return nil
	}
	nested, _ := v.(map[string]any)
	return nested
}

func clashStringList(m map[string]any, keys ...string) []string {
	v, ok := clashLookup(m, keys...)
	if !ok || v == nil {
		return nil
	}
	switch typed := v.(type) {
	case []any:
		var out []string
		for _, item := range typed {
			if s := strings.TrimSpace(anyToString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case yamlScalar:
		return splitList(typed.String())
	case string:
		return splitList(typed)
	default:
		return nil
	}
}

// checkRawClashSafety rejects host-filesystem fields anywhere in the raw Clash proxy
// object so unsafe configs are refused even when a field is not copied into sing-box.
func checkRawClashSafety(value any, depth int) error {
	if depth > maxClashYAMLDepth {
		return errClashDepthExceeded
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
			if normalized == "tcp_multi_path" {
				if _, isBool := scalarAsBool(nested); !isBool {
					return errors.New("包含不允许的宿主机路径字段")
				}
			} else if depth == 0 && strings.EqualFold(strings.TrimSpace(key), "ws-path") {
				// Top-level Clash ws-path is a WebSocket HTTP request path, not a host filesystem path.
			} else if isForbiddenOutboundKey(normalized, nested) || (normalized == "ca" && strings.TrimSpace(anyToString(nested)) != "") {
				return errors.New("包含不允许的宿主机路径字段")
			}
			if err := checkRawClashSafety(nested, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range typed {
			if err := checkRawClashSafety(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func scalarAsBool(v any) (bool, bool) {
	switch typed := v.(type) {
	case bool:
		return typed, true
	case yamlScalar:
		switch strings.ToLower(strings.TrimSpace(typed.raw)) {
		case "true", "false":
			return strings.EqualFold(strings.TrimSpace(typed.raw), "true"), true
		}
	}
	return false, false
}

// ---- Clash proxy to sing-box outbound conversion ----

func convertClashProxy(proxy map[string]any) (Node, string, error) {
	if err := checkRawClashSafety(proxy, 0); err != nil {
		return Node{}, "", err
	}
	proxyType := strings.ToLower(clashString(proxy, "type"))
	if proxyType == "" {
		return Node{}, "", errors.New("缺少节点类型")
	}
	if unsafeOutboundTypes[proxyType] {
		return Node{}, "", errors.New("已拦截不安全的节点类型")
	}
	dialer, err := clashDialerProxy(proxy)
	if err != nil {
		return Node{}, "", err
	}

	name := clashString(proxy, "name")
	var outbound map[string]any
	switch proxyType {
	case "ss", "shadowsocks":
		outbound, err = convertClashShadowsocks(proxy)
	case "vmess":
		outbound, err = convertClashVMess(proxy)
	case "vless":
		outbound, err = convertClashVLESS(proxy)
	case "trojan":
		outbound, err = convertClashTrojan(proxy)
	case "anytls":
		outbound, err = convertClashAnyTLS(proxy)
	case "hysteria2", "hy2":
		outbound, err = convertClashHysteria2(proxy)
	case "tuic":
		outbound, err = convertClashTUIC(proxy)
	case "socks5", "socks":
		outbound, err = convertClashSOCKS(proxy)
	case "http":
		outbound, err = convertClashHTTP(proxy)
	default:
		return Node{}, "", errors.New("暂不支持这种节点类型")
	}
	if err != nil {
		return Node{}, "", err
	}
	node, err := nodeFromOutbound(outbound, name)
	if err != nil {
		return Node{}, "", err
	}
	return node, dialer, nil
}

func clashDialerProxy(proxy map[string]any) (string, error) {
	v, ok := clashLookup(proxy, "dialer-proxy", "dialer_proxy")
	if !ok || v == nil {
		return "", nil
	}
	switch typed := v.(type) {
	case yamlScalar:
		if typed.isNull() {
			return "", nil
		}
		return strings.TrimSpace(typed.raw), nil
	case string:
		return strings.TrimSpace(typed), nil
	default:
		return "", errors.New("dialer-proxy 格式不对")
	}
}

func requireServerAndPort(proxy map[string]any) (string, int, error) {
	server := clashString(proxy, "server")
	if server == "" {
		return "", 0, errors.New("缺少服务器地址")
	}
	port, hasPort, err := clashInt(proxy, "port")
	if err != nil || !hasPort {
		if !hasPort {
			return "", 0, errors.New("缺少端口")
		}
		return "", 0, errors.New("端口不对")
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("端口不对")
	}
	return server, port, nil
}

func applyClashUDP(outbound map[string]any, proxy map[string]any) {
	if udp, ok := clashBool(proxy, "udp"); ok && !udp {
		outbound["network"] = "tcp"
	}
}

// clashClientFingerprint normalizes Mihomo's explicit "none" uTLS disable value
// to "" so sing-box never receives an invalid fingerprint and REALITY can still
// fall back to its required default uTLS profile.
func clashClientFingerprint(proxy map[string]any) string {
	fp := clashString(proxy, "client-fingerprint")
	if strings.EqualFold(fp, "none") {
		return ""
	}
	return fp
}

func rejectUnsupportedCertPins(proxy map[string]any) error {
	if clashString(proxy, "pinSHA256", "pin-sha256", "fingerprint") != "" {
		// Clash's "fingerprint" is a TLS certificate SHA-256 pin (distinct from
		// "client-fingerprint" which is uTLS); sing-box does not have matching pin semantics.
		return errors.New("暂不支持 pinSHA256 / fingerprint 证书指纹校验")
	}
	if clashString(proxy, "ech") != "" || clashMap(proxy, "ech-opts") != nil {
		return errors.New("暂不支持 ECH")
	}
	return nil
}

func convertClashShadowsocks(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	cipher := clashString(proxy, "cipher")
	if cipher == "" {
		return nil, errors.New("ss 节点缺少加密方式")
	}
	password := clashStringExact(proxy, "password")
	if password == "" && !strings.EqualFold(cipher, "none") {
		return nil, errors.New("ss 节点缺少密码")
	}
	outbound := map[string]any{
		"type":        "shadowsocks",
		"server":      server,
		"server_port": port,
		"method":      cipher,
		"password":    password,
	}
	applyClashUDP(outbound, proxy)

	if plugin := strings.ToLower(clashString(proxy, "plugin")); plugin != "" {
		if plugin != "obfs" && plugin != "obfs-local" && plugin != "simple-obfs" {
			return nil, errors.New("暂不支持这个 ss 插件，目前只支持 obfs-local")
		}
		optsStr, err := buildClashObfsOptions(proxy)
		if err != nil {
			return nil, err
		}
		outbound["plugin"] = "obfs-local"
		if optsStr != "" {
			outbound["plugin_opts"] = optsStr
		}
	}
	return outbound, nil
}

func buildClashObfsOptions(proxy map[string]any) (string, error) {
	rawVal, ok := clashLookup(proxy, "plugin-opts")
	if !ok || rawVal == nil {
		return "", nil
	}
	switch typed := rawVal.(type) {
	case map[string]any:
		var mode, host string
		for k, v := range typed {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "mode", "obfs":
				mode = strings.TrimSpace(anyToString(v))
			case "host", "obfs-host":
				host = strings.TrimSpace(anyToString(v))
			default:
				return "", errors.New("ss 插件选项不对，obfs-local 只支持 obfs=http|tls 和 obfs-host=域名")
			}
		}
		var parts []string
		if mode != "" {
			parts = append(parts, "obfs="+mode)
		}
		if host != "" {
			parts = append(parts, "obfs-host="+host)
		}
		options := strings.Join(parts, ";")
		if !obfsOptionsPattern.MatchString(options) {
			return "", errors.New("ss 插件选项不对，obfs-local 只支持 obfs=http|tls 和 obfs-host=域名")
		}
		return options, nil
	case yamlScalar, string:
		rawOptions := strings.TrimSpace(anyToString(typed))
		options := strings.TrimSuffix(rawOptions, ";")
		if !obfsOptionsPattern.MatchString(options) || (options == "" && strings.HasSuffix(rawOptions, ";")) {
			return "", errors.New("ss 插件选项不对，obfs-local 只支持 obfs=http|tls 和 obfs-host=域名")
		}
		return options, nil
	default:
		return "", errors.New("ss 插件选项格式不对")
	}
}

func convertClashVMess(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	uuid := clashString(proxy, "uuid")
	if uuid == "" {
		return nil, errors.New("vmess 节点缺少 UUID")
	}
	alterID, hasAlterID, err := clashInt(proxy, "alterId", "alter-id", "alter_id")
	if err != nil || (hasAlterID && alterID < 0) {
		return nil, errors.New("vmess alterId 格式不对")
	}
	security := firstNonEmpty(clashString(proxy, "cipher"), clashString(proxy, "security"), "auto")
	outbound := map[string]any{
		"type":        "vmess",
		"server":      server,
		"server_port": port,
		"uuid":        uuid,
		"security":    security,
	}
	if hasAlterID && alterID > 0 {
		outbound["alter_id"] = alterID
	}
	applyClashUDP(outbound, proxy)

	transport, hostHint, err := buildClashTransport(proxy, true)
	if err != nil {
		return nil, err
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	if tlsEnabled, _ := clashBool(proxy, "tls"); tlsEnabled {
		serverName := firstNonEmpty(clashString(proxy, "servername"), clashString(proxy, "sni"))
		if serverName == "" && net.ParseIP(hostHint) == nil {
			serverName = hostHint
		}
		alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
		clientFP := clashClientFingerprint(proxy)
		insecure, _ := clashBool(proxy, "skip-cert-verify")
		outbound["tls"] = tlsOptions(serverName, alpn, clientFP, insecure)
	}
	return outbound, nil
}

func convertClashVLESS(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	uuid := clashString(proxy, "uuid")
	if uuid == "" {
		return nil, errors.New("vless 节点缺少 UUID")
	}
	if enc := clashString(proxy, "encryption"); enc != "" && !strings.EqualFold(enc, "none") {
		return nil, errors.New("暂不支持 VLESS encryption")
	}
	outbound := map[string]any{
		"type":        "vless",
		"server":      server,
		"server_port": port,
		"uuid":        uuid,
	}
	if flow := clashString(proxy, "flow"); flow != "" {
		outbound["flow"] = flow
	}
	if enc := clashString(proxy, "packet-encoding"); enc == "xudp" || enc == "packetaddr" {
		outbound["packet_encoding"] = enc
	}
	applyClashUDP(outbound, proxy)

	transport, hostHint, err := buildClashTransport(proxy, true)
	if err != nil {
		return nil, err
	}
	if transport != nil {
		outbound["transport"] = transport
	}

	rawReality, hasReality := clashLookup(proxy, "reality-opts")
	var realityOpts map[string]any
	if hasReality && rawReality != nil {
		var ok bool
		realityOpts, ok = rawReality.(map[string]any)
		if !ok {
			return nil, errors.New("REALITY 配置格式不对")
		}
		hasReality = len(realityOpts) > 0
	} else {
		hasReality = false
	}
	tlsEnabled, _ := clashBool(proxy, "tls")
	if hasReality || tlsEnabled {
		serverName := firstNonEmpty(clashString(proxy, "servername"), clashString(proxy, "sni"))
		if serverName == "" && net.ParseIP(hostHint) == nil {
			serverName = hostHint
		}
		alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
		clientFP := clashClientFingerprint(proxy)
		insecure, _ := clashBool(proxy, "skip-cert-verify")
		tlsCfg := tlsOptions(serverName, alpn, clientFP, insecure)
		if hasReality {
			publicKey := clashString(realityOpts, "public-key")
			if publicKey == "" {
				return nil, errors.New("REALITY 节点缺少 public-key（公钥）")
			}
			shortID := clashStringExact(realityOpts, "short-id")
			tlsCfg["reality"] = map[string]any{
				"enabled":    true,
				"public_key": publicKey,
				"short_id":   shortID,
			}
			if _, hasUTLS := tlsCfg["utls"]; !hasUTLS {
				// sing-box refuses REALITY without uTLS.
				tlsCfg["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			}
		}
		outbound["tls"] = tlsCfg
	}
	return outbound, nil
}

func convertClashTrojan(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	password := clashStringExact(proxy, "password")
	if password == "" {
		return nil, errors.New("trojan 节点缺少密码")
	}
	outbound := map[string]any{
		"type":        "trojan",
		"server":      server,
		"server_port": port,
		"password":    password,
	}
	applyClashUDP(outbound, proxy)

	transport, hostHint, err := buildClashTransport(proxy, true)
	if err != nil {
		return nil, err
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	// Trojan always runs over TLS.
	serverName := firstNonEmpty(clashString(proxy, "sni"), clashString(proxy, "servername"))
	if serverName == "" && net.ParseIP(hostHint) == nil {
		serverName = hostHint
	}
	alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
	clientFP := clashClientFingerprint(proxy)
	insecure, _ := clashBool(proxy, "skip-cert-verify")
	outbound["tls"] = tlsOptions(serverName, alpn, clientFP, insecure)
	return outbound, nil
}

func convertClashAnyTLS(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	password := clashStringExact(proxy, "password")
	if password == "" {
		return nil, errors.New("anytls 节点缺少密码")
	}
	// Omit network and server-side padding-scheme; sing-box anytls client rejects them.
	outbound := map[string]any{
		"type":        "anytls",
		"server":      server,
		"server_port": port,
		"password":    password,
	}
	if d, ok, err := parseClashDurationSeconds(proxy, "idle-session-check-interval", "idle_session_check_interval"); err != nil {
		return nil, errors.New("anytls idle-session-check-interval 格式不对")
	} else if ok {
		outbound["idle_session_check_interval"] = d
	}
	if d, ok, err := parseClashDurationSeconds(proxy, "idle-session-timeout", "idle_session_timeout"); err != nil {
		return nil, errors.New("anytls idle-session-timeout 格式不对")
	} else if ok {
		outbound["idle_session_timeout"] = d
	}
	if minIdle, hasMinIdle, err := clashInt(proxy, "min-idle-session", "min_idle_session"); err != nil || (hasMinIdle && minIdle < 0) {
		return nil, errors.New("anytls min-idle-session 格式不对")
	} else if hasMinIdle {
		outbound["min_idle_session"] = minIdle
	}
	serverName := firstNonEmpty(clashString(proxy, "sni"), clashString(proxy, "servername"))
	alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
	clientFP := clashClientFingerprint(proxy)
	insecure, _ := clashBool(proxy, "skip-cert-verify")
	outbound["tls"] = tlsOptions(serverName, alpn, clientFP, insecure)
	return outbound, nil
}

func parseClashDurationSeconds(proxy map[string]any, keys ...string) (string, bool, error) {
	v, ok := clashLookup(proxy, keys...)
	if !ok || v == nil {
		return "", false, nil
	}
	switch typed := v.(type) {
	case int:
		if typed < 0 {
			return "", true, errors.New("时间格式不对")
		}
		return strconv.Itoa(typed) + "s", true, nil
	case int64:
		if typed < 0 {
			return "", true, errors.New("时间格式不对")
		}
		return strconv.FormatInt(typed, 10) + "s", true, nil
	case yamlScalar:
		if typed.isNull() {
			return "", false, nil
		}
		return normalizeClashDuration(typed.raw)
	case string:
		return normalizeClashDuration(typed)
	default:
		return "", true, errors.New("时间格式不对")
	}
}

func normalizeClashDuration(raw string) (string, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 0 {
			return "", true, errors.New("时间格式不对")
		}
		return strconv.Itoa(n) + "s", true, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return "", true, errors.New("时间格式不对")
	}
	return s, true, nil
}

func convertClashHysteria2(proxy map[string]any) (map[string]any, error) {
	server := clashString(proxy, "server")
	if server == "" {
		return nil, errors.New("缺少服务器地址")
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	password := clashStringExact(proxy, "password")
	if password == "" {
		return nil, errors.New("hysteria2 节点缺少密码")
	}

	port, hasPort, err := clashInt(proxy, "port")
	if err != nil {
		return nil, errors.New("端口不对")
	}
	if hasPort && (port < 1 || port > 65535) {
		return nil, errors.New("端口不对")
	}

	portSpec := firstNonEmpty(clashString(proxy, "ports"), clashString(proxy, "mport"))
	var serverPorts []string
	if portSpec != "" {
		// Mihomo allows '/' or ',' between hopping port ranges; normalize for parsePortSpec.
		normalized := strings.ReplaceAll(portSpec, "/", ",")
		parsedPorts, first, err := parsePortSpec(normalized)
		if err != nil {
			return nil, err
		}
		serverPorts = parsedPorts
		port = first
		hasPort = true
	}
	if !hasPort {
		return nil, errors.New("缺少端口")
	}

	outbound := map[string]any{
		"type":        "hysteria2",
		"server":      server,
		"server_port": port,
		"password":    password,
	}
	if len(serverPorts) > 0 {
		outbound["server_ports"] = serverPorts
	}
	if obfs := strings.ToLower(clashString(proxy, "obfs")); obfs != "" && obfs != "none" {
		if obfs != "salamander" {
			return nil, errors.New("暂不支持这种混淆方式，目前只支持 salamander")
		}
		obfsPassword := clashStringExact(proxy, "obfs-password")
		if obfsPassword == "" {
			return nil, errors.New("缺少 obfs-password")
		}
		outbound["obfs"] = map[string]any{"type": "salamander", "password": obfsPassword}
	}
	if upRaw := clashString(proxy, "up"); upRaw != "" {
		upMbps, err := parseClashMbps(upRaw)
		if err != nil {
			return nil, err
		}
		if upMbps > 0 {
			outbound["up_mbps"] = upMbps
		}
	}
	if downRaw := clashString(proxy, "down"); downRaw != "" {
		downMbps, err := parseClashMbps(downRaw)
		if err != nil {
			return nil, err
		}
		if downMbps > 0 {
			outbound["down_mbps"] = downMbps
		}
	}
	serverName := firstNonEmpty(clashString(proxy, "sni"), clashString(proxy, "servername"))
	alpn := firstNonEmpty(strings.Join(clashStringList(proxy, "alpn"), ","), "h3")
	insecure, _ := clashBool(proxy, "skip-cert-verify")
	outbound["tls"] = tlsOptions(serverName, alpn, "", insecure)
	return outbound, nil
}

// parseClashMbps parses Clash Hysteria2 bandwidth strings (e.g. "100 Mbps", "1 Gbps", "50")
// into integer Mbps for sing-box up_mbps / down_mbps.
func parseClashMbps(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0, errors.New("带宽配置格式不对")
	}
	num, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || math.IsNaN(num) || math.IsInf(num, 0) || num < 0 {
		return 0, errors.New("带宽配置格式不对")
	}
	unit := strings.ToLower(strings.TrimSpace(s[i:]))
	var mbps float64
	switch unit {
	case "", "m", "mb", "mbps":
		mbps = num
	case "g", "gb", "gbps":
		mbps = num * 1000
	case "k", "kb", "kbps":
		mbps = num / 1000
	case "bps", "b":
		mbps = num / 1_000_000
	default:
		return 0, errors.New("带宽配置单位不对")
	}
	if mbps == 0 {
		return 0, nil
	}
	rounded := int(math.Round(mbps))
	if rounded < 1 {
		rounded = 1
	}
	if rounded > 1_000_000 {
		return 0, errors.New("带宽配置超出上限")
	}
	return rounded, nil
}

func convertClashTUIC(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	uuid := clashString(proxy, "uuid")
	password := clashStringExact(proxy, "password")
	if uuid == "" || password == "" {
		return nil, errors.New("tuic 节点需要 UUID 和密码")
	}
	outbound := map[string]any{
		"type":        "tuic",
		"server":      server,
		"server_port": port,
		"uuid":        uuid,
		"password":    password,
	}
	if cc := clashString(proxy, "congestion-controller", "congestion_control"); cc != "" {
		outbound["congestion_control"] = cc
	}
	if mode := clashString(proxy, "udp-relay-mode", "udp_relay_mode"); mode != "" {
		outbound["udp_relay_mode"] = mode
	}
	if zeroRTT, ok := clashBool(proxy, "zero-rtt-handshake"); ok && zeroRTT {
		outbound["zero_rtt_handshake"] = true
	}
	serverName := firstNonEmpty(clashString(proxy, "sni"), clashString(proxy, "servername"))
	alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
	insecure, _ := clashBool(proxy, "skip-cert-verify")
	outbound["tls"] = tlsOptions(serverName, alpn, "", insecure)
	return outbound, nil
}

func convertClashSOCKS(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if tlsEnabled, _ := clashBool(proxy, "tls"); tlsEnabled {
		// sing-box's socks outbound has no TLS option; dropping tls: true would downgrade to plaintext.
		return nil, errors.New("暂不支持带 TLS 的 socks5 节点")
	}
	outbound := map[string]any{
		"type":        "socks",
		"server":      server,
		"server_port": port,
	}
	if username := clashStringExact(proxy, "username"); username != "" {
		outbound["username"] = username
	}
	if password := clashStringExact(proxy, "password"); password != "" {
		outbound["password"] = password
	}
	applyClashUDP(outbound, proxy)
	return outbound, nil
}

func convertClashHTTP(proxy map[string]any) (map[string]any, error) {
	server, port, err := requireServerAndPort(proxy)
	if err != nil {
		return nil, err
	}
	if err := rejectUnsupportedCertPins(proxy); err != nil {
		return nil, err
	}
	outbound := map[string]any{
		"type":        "http",
		"server":      server,
		"server_port": port,
	}
	if username := clashStringExact(proxy, "username"); username != "" {
		outbound["username"] = username
	}
	if password := clashStringExact(proxy, "password"); password != "" {
		outbound["password"] = password
	}
	if tlsEnabled, _ := clashBool(proxy, "tls"); tlsEnabled {
		serverName := firstNonEmpty(clashString(proxy, "sni"), clashString(proxy, "servername"))
		alpn := strings.Join(clashStringList(proxy, "alpn"), ",")
		clientFP := clashClientFingerprint(proxy)
		insecure, _ := clashBool(proxy, "skip-cert-verify")
		outbound["tls"] = tlsOptions(serverName, alpn, clientFP, insecure)
	}
	return outbound, nil
}

// buildClashTransport translates Clash network + *-opts into a sing-box transport
// object and returns an optional Host header hint for TLS SNI fallback.
func buildClashTransport(proxy map[string]any, allowHTTPUpgrade bool) (map[string]any, string, error) {
	network := strings.ToLower(clashString(proxy, "network"))
	switch network {
	case "", "tcp":
		return nil, "", nil
	case "ws":
		opts := clashMap(proxy, "ws-opts")
		path := firstNonEmpty(clashString(opts, "path"), clashString(proxy, "ws-path"))
		headersMap := mergeWSHeaders(clashMap(proxy, "ws-headers"), clashMap(opts, "headers"))
		host := clashString(headersMap, "Host", "host")

		if isUpgrade, _ := clashBool(opts, "v2ray-http-upgrade"); isUpgrade && allowHTTPUpgrade {
			transport, err := transportOptions("httpupgrade", host, path, "", "")
			if err != nil {
				return nil, "", err
			}
			applyExtraHeaders(transport, headersMap, true)
			return transport, host, nil
		}

		transport, err := transportOptions("ws", host, path, "", "")
		if err != nil {
			return nil, "", err
		}
		if ed, hasED, err := clashInt(opts, "max-early-data"); err != nil {
			return nil, "", errors.New("ws max-early-data 格式不对")
		} else if hasED && ed > 0 {
			transport["max_early_data"] = ed
			headerName := firstNonEmpty(clashString(opts, "early-data-header-name"), "Sec-WebSocket-Protocol")
			transport["early_data_header_name"] = headerName
		} else if headerName := clashString(opts, "early-data-header-name"); headerName != "" {
			if _, hasPathED := transport["max_early_data"]; hasPathED {
				transport["early_data_header_name"] = headerName
			}
		}
		applyExtraHeaders(transport, headersMap, false)
		return transport, host, nil
	case "grpc":
		opts := clashMap(proxy, "grpc-opts")
		serviceName := clashString(opts, "grpc-service-name", "service-name")
		transport, err := transportOptions("grpc", "", "", serviceName, "")
		if err != nil {
			return nil, "", err
		}
		return transport, "", nil
	case "h2":
		opts := clashMap(proxy, "h2-opts")
		hosts := clashStringList(opts, "host")
		path := clashString(opts, "path")
		transport, err := transportOptions("h2", strings.Join(hosts, ","), path, "", "")
		if err != nil {
			return nil, "", err
		}
		hostHint := ""
		if len(hosts) > 0 {
			hostHint = hosts[0]
		}
		return transport, hostHint, nil
	case "http":
		opts := clashMap(proxy, "http-opts")
		paths := clashStringList(opts, "path")
		path := ""
		if len(paths) > 0 {
			path = paths[0]
		}
		headersMap := clashMap(opts, "headers")
		hosts := clashStringList(headersMap, "Host", "host")
		if len(hosts) == 0 {
			hosts = clashStringList(opts, "host")
		}
		transport, err := transportOptions("http", strings.Join(hosts, ","), path, "", "")
		if err != nil {
			return nil, "", err
		}
		if method := clashString(opts, "method"); method != "" {
			transport["method"] = method
		}
		applyExtraHeaders(transport, headersMap, true)
		hostHint := ""
		if len(hosts) > 0 {
			hostHint = hosts[0]
		}
		return transport, hostHint, nil
	case "httpupgrade":
		if !allowHTTPUpgrade {
			return nil, "", errors.New("暂不支持这种传输方式")
		}
		opts := clashMap(proxy, "httpupgrade-opts")
		if opts == nil {
			opts = clashMap(proxy, "ws-opts")
		}
		headersMap := clashMap(opts, "headers")
		host := firstNonEmpty(clashString(opts, "host"), clashString(headersMap, "Host", "host"))
		path := clashString(opts, "path")
		transport, err := transportOptions("httpupgrade", host, path, "", "")
		if err != nil {
			return nil, "", err
		}
		applyExtraHeaders(transport, headersMap, true)
		return transport, host, nil
	default:
		return nil, "", errors.New("暂不支持这种传输方式，目前支持 tcp、ws、grpc、h2、http、httpupgrade")
	}
}

func applyExtraHeaders(transport map[string]any, headersMap map[string]any, skipHost bool) {
	if len(headersMap) == 0 {
		return
	}
	existing, _ := transport["headers"].(map[string]any)
	for k, v := range headersMap {
		if skipHost && strings.EqualFold(k, "Host") {
			continue
		}
		var val string
		if list, ok := v.([]any); ok && len(list) > 0 {
			val = strings.TrimSpace(anyToString(list[0]))
		} else {
			val = strings.TrimSpace(anyToString(v))
		}
		if val == "" {
			continue
		}
		if existing == nil {
			existing = map[string]any{}
		}
		if strings.EqualFold(k, "Host") {
			existing["Host"] = val
		} else {
			existing[k] = val
		}
	}
	if len(existing) > 0 {
		transport["headers"] = existing
	}
}

func mergeWSHeaders(legacy, opts map[string]any) map[string]any {
	if len(legacy) == 0 {
		return opts
	}
	if len(opts) == 0 {
		return legacy
	}
	merged := make(map[string]any, len(legacy)+len(opts))
	for k, v := range legacy {
		merged[k] = v
	}
	for k, v := range opts {
		if !wsHeaderHasValue(v) {
			continue
		}
		for ek := range merged {
			if strings.EqualFold(ek, k) && ek != k {
				delete(merged, ek)
			}
		}
		merged[k] = v
	}
	return merged
}

func wsHeaderHasValue(v any) bool {
	if list, ok := v.([]any); ok {
		return len(list) > 0 && strings.TrimSpace(anyToString(list[0])) != ""
	}
	return strings.TrimSpace(anyToString(v)) != ""
}
