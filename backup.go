package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	backupVersion          = 1
	maxBackupBytes         = 16 << 20
	maxBackupSubscriptions = 200
	maxBackupNodes         = 20000
)

// BackupPayload is the portable, versioned snapshot exported for backup and server migration.
// Host-local runtime fields (ClashPort, ClashSecret, RuleSetsUpdatedAt) are intentionally omitted.
type BackupPayload struct {
	Version       int             `json:"version"`
	ExportedAt    time.Time       `json:"exportedAt"`
	PanelVersion  string          `json:"panelVersion"`
	Settings      Settings        `json:"settings"`
	Subscriptions []*Subscription `json:"subscriptions"`
	Selected      *NodeRef        `json:"selected,omitempty"`
	Favorites     []NodeRef       `json:"favorites,omitempty"`
	CoreEnabled   bool            `json:"coreEnabled"`
}

// BackupImportSummary reports the counts applied by a successful backup import.
type BackupImportSummary struct {
	Subscriptions int `json:"subscriptions"`
	Nodes         int `json:"nodes"`
}

type validatedBackup struct {
	Settings      Settings
	Subscriptions []*Subscription
	Selected      *NodeRef
	Favorites     []NodeRef
	CoreEnabled   bool
	Summary       BackupImportSummary
}

func buildBackupPayload(state *State) BackupPayload {
	copied := cloneState(state)
	if copied == nil {
		copied = &State{Settings: defaultSettings()}
	}
	subs := copied.Subscriptions
	if subs == nil {
		subs = []*Subscription{}
	}
	for _, sub := range subs {
		if sub != nil && sub.Nodes == nil {
			sub.Nodes = []Node{}
		}
	}
	if copied.Selected != nil && !copied.hasSelectableNode(*copied.Selected) {
		copied.Selected = nil
	}
	return BackupPayload{
		Version:       backupVersion,
		ExportedAt:    time.Now().UTC(),
		PanelVersion:  version,
		Settings:      copied.Settings,
		Subscriptions: subs,
		Selected:      copied.Selected,
		Favorites:     copied.Favorites,
		CoreEnabled:   copied.CoreEnabled,
	}
}

func readBackupPayload(body io.Reader) (BackupPayload, int, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBackupBytes+1))
	if err != nil {
		return BackupPayload{}, http.StatusBadRequest, errors.New("读取备份文件失败")
	}
	if len(data) > maxBackupBytes {
		return BackupPayload{}, http.StatusRequestEntityTooLarge, errors.New("备份文件过大，最大支持 16 MiB")
	}
	payload, err := decodeBackupJSON(data)
	if err != nil {
		return BackupPayload{}, http.StatusBadRequest, err
	}
	return payload, http.StatusOK, nil
}

func decodeBackupJSON(data []byte) (BackupPayload, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return BackupPayload{}, errors.New("备份文件内容为空")
	}
	if trimmed[0] != '{' {
		return BackupPayload{}, errors.New("备份文件必须是合法的 JSON 对象")
	}
	var payload BackupPayload
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&payload); err != nil {
		return BackupPayload{}, errors.New("备份文件不是合法的 JSON 格式")
	}
	// Reject trailing tokens so concatenated or corrupted uploads are never silently accepted.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return BackupPayload{}, errors.New("备份文件包含多余内容，不是合法的单个 JSON 对象")
	}
	return payload, nil
}

func validateBackupPayload(payload BackupPayload) (*validatedBackup, error) {
	if payload.Version != backupVersion {
		return nil, fmt.Errorf("不支持的备份版本：%d（当前仅支持版本 %d）", payload.Version, backupVersion)
	}
	settings, err := validateSettings(payload.Settings)
	if err != nil {
		return nil, err
	}
	if len(payload.Subscriptions) > maxBackupSubscriptions {
		return nil, fmt.Errorf("订阅数量超过上限（最多 %d 个）", maxBackupSubscriptions)
	}

	seenSubIDs := make(map[string]bool, len(payload.Subscriptions))
	seenSubURLs := make(map[string]bool, len(payload.Subscriptions))
	subs := make([]*Subscription, 0, len(payload.Subscriptions))
	importedAt := time.Now().UTC()
	hasManual := false
	totalNodes := 0

	for i, sub := range payload.Subscriptions {
		if sub == nil {
			return nil, fmt.Errorf("第 %d 个订阅数据为空", i+1)
		}
		id := strings.TrimSpace(sub.ID)
		if id == "" {
			return nil, fmt.Errorf("第 %d 个订阅缺少有效的 ID", i+1)
		}
		if seenSubIDs[id] {
			return nil, fmt.Errorf("备份中存在重复的订阅 ID：%s", id)
		}
		seenSubIDs[id] = true

		name := strings.TrimSpace(sub.Name)
		if name == "" {
			return nil, fmt.Errorf("订阅 %s 的名称不能为空", id)
		}

		kind := strings.TrimSpace(sub.Kind)
		if kind != "" && kind != subKindManual {
			return nil, fmt.Errorf("订阅 %s 的类型不支持：%s", name, kind)
		}
		if kind == subKindManual {
			if hasManual {
				return nil, errors.New("备份中最多只能包含一个手动节点组")
			}
			hasManual = true
		}

		subURL := strings.TrimSpace(sub.URL)
		if kind == subKindManual {
			subURL = ""
		} else {
			parsed, err := url.Parse(subURL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				// Never echo subURL in errors because subscription URLs contain account secrets.
				return nil, fmt.Errorf("订阅 %s 的地址必须以 http:// 或 https:// 开头", name)
			}
			if seenSubURLs[subURL] {
				// Omit subURL so duplicate-address errors never leak account secrets.
				return nil, fmt.Errorf("备份中存在重复的订阅地址（%s）", name)
			}
			seenSubURLs[subURL] = true
		}

		if sub.IntervalHours < 0 || sub.IntervalHours > 24*30 {
			return nil, fmt.Errorf("订阅 %s 的自动更新间隔要在 0 到 720 小时之间", name)
		}

		updateVia := strings.TrimSpace(sub.UpdateVia)
		if updateVia == "" {
			if sub.ViaProxy {
				updateVia = updateViaProxy
			} else {
				updateVia = updateViaAuto
			}
		}
		switch updateVia {
		case updateViaAuto, updateViaProxy, updateViaDirect:
		default:
			return nil, fmt.Errorf("订阅 %s 的更新方式不对：%s", name, updateVia)
		}

		seenTags := make(map[string]bool, len(sub.Nodes))
		nodes := make([]Node, 0, len(sub.Nodes))
		for j, node := range sub.Nodes {
			totalNodes++
			if totalNodes > maxBackupNodes {
				return nil, fmt.Errorf("节点总数超过上限（最多 %d 个）", maxBackupNodes)
			}
			if strings.TrimSpace(node.Tag) == "" {
				return nil, fmt.Errorf("订阅 %s 中第 %d 个节点缺少名称", name, j+1)
			}
			if seenTags[node.Tag] {
				return nil, fmt.Errorf("订阅 %s 中存在重复的节点名称：%s", name, node.Tag)
			}
			seenTags[node.Tag] = true

			nodeType := strings.TrimSpace(node.Type)
			if nodeType == "" || nonProxyOutboundTypes[strings.ToLower(nodeType)] {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 类型不合法", name, node.Tag)
			}
			if node.Port < 0 || node.Port > 65535 {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 端口不合法", name, node.Tag)
			}
			if len(bytes.TrimSpace(node.Raw)) == 0 {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 缺少原始配置", name, node.Tag)
			}
			outbound, err := decodeObject(node.Raw)
			if err != nil {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 配置不是合法的 JSON 对象", name, node.Tag)
			}
			compact := &bytes.Buffer{}
			if err := json.Compact(compact, node.Raw); err != nil {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 配置格式不合法", name, node.Tag)
			}
			outboundType, _ := outbound["type"].(string)
			outboundType = strings.TrimSpace(outboundType)
			if outboundType == "" || nonProxyOutboundTypes[strings.ToLower(outboundType)] {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 出站类型不合法", name, node.Tag)
			}
			if !strings.EqualFold(nodeType, outboundType) {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 类型与配置不一致", name, node.Tag)
			}
			if err := validateOutboundSafety(outboundType, outbound); err != nil {
				return nil, fmt.Errorf("订阅 %s 中的节点 %s 包含不安全配置：%w", name, node.Tag, err)
			}
			nodes = append(nodes, Node{
				Tag:    node.Tag,
				Type:   outboundType,
				Server: node.Server,
				Port:   node.Port,
				Helper: node.Helper,
				Raw:    compact.Bytes(),
			})
		}

		var userInfo *SubscriptionUserInfo
		if sub.UserInfo != nil {
			if sub.UserInfo.Upload < 0 || sub.UserInfo.Download < 0 || sub.UserInfo.Total < 0 || sub.UserInfo.Expire < 0 {
				return nil, fmt.Errorf("订阅 %s 的流量或到期信息不能为负数", name)
			}
			info := *sub.UserInfo
			userInfo = &info
		}
		subs = append(subs, &Subscription{
			ID:            id,
			Name:          name,
			Kind:          kind,
			URL:           subURL,
			UserAgent:     strings.TrimSpace(sub.UserAgent),
			IntervalHours: sub.IntervalHours,
			UpdateVia:     updateVia,
			ViaProxy:      false,
			UpdatedVia:    sub.UpdatedVia,
			UpdatedAt:     sub.UpdatedAt,
			// Reset scheduling fields on import so stale snapshots cannot trigger an immediate
			// update storm or carry old error messages onto the target host.
			AttemptedAt:     importedAt,
			LastError:       "",
			UserInfo:        userInfo,
			ExcludeKeywords: normalizeKeywords(sub.ExcludeKeywords),
			Nodes:           nodes,
		})
	}

	var selected *NodeRef
	if payload.Selected != nil {
		ref := NodeRef{
			SubID: strings.TrimSpace(payload.Selected.SubID),
			Tag:   payload.Selected.Tag,
		}
		if ref.SubID == "" || strings.TrimSpace(ref.Tag) == "" {
			return nil, errors.New("选中的节点引用不完整")
		}
		found := false
		for _, sub := range subs {
			if sub.ID != ref.SubID {
				continue
			}
			for _, node := range sub.Nodes {
				if node.Tag != ref.Tag {
					continue
				}
				if node.Helper {
					return nil, fmt.Errorf("选中的节点 %s 是前置节点，不能单独选择", ref.Tag)
				}
				found = true
				break
			}
			break
		}
		if !found {
			return nil, fmt.Errorf("选中的节点不存在：%s", ref.Tag)
		}
		selected = &ref
	}

	// Prune stale, duplicate, incomplete, or helper favorite references instead of rejecting
	// the whole backup so older or hand-edited snapshots still migrate cleanly.
	var favorites []NodeRef
	if len(payload.Favorites) > 0 {
		selectable := make(map[nodeKey]bool, totalNodes)
		for _, sub := range subs {
			for _, node := range sub.Nodes {
				if !node.Helper {
					selectable[nodeKey{SubID: sub.ID, Tag: node.Tag}] = true
				}
			}
		}
		seenFavs := make(map[nodeKey]bool, min(len(payload.Favorites), len(selectable)))
		for _, rawRef := range payload.Favorites {
			ref := NodeRef{
				SubID: strings.TrimSpace(rawRef.SubID),
				Tag:   rawRef.Tag,
			}
			if ref.SubID == "" || strings.TrimSpace(ref.Tag) == "" {
				continue
			}
			key := ref.key()
			if seenFavs[key] || !selectable[key] {
				continue
			}
			seenFavs[key] = true
			favorites = append(favorites, ref)
		}
	}

	return &validatedBackup{
		Settings:      settings,
		Subscriptions: subs,
		Selected:      selected,
		Favorites:     favorites,
		CoreEnabled:   payload.CoreEnabled,
		Summary: BackupImportSummary{
			Subscriptions: len(subs),
			Nodes:         totalNodes,
		},
	}, nil
}
