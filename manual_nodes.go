package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const manualGroupName = "手动添加"

// ImportResult reports what happened to pasted share links; Failed lines carry the
// link number, never the link itself.
type ImportResult struct {
	Added   int      `json:"added"`
	Skipped int      `json:"skipped"` // identical node already present
	Failed  []string `json:"failed,omitempty"`
}

// ImportLinks adds the nodes described by pasted share links to the manual group.
func (a *App) ImportLinks(ctx context.Context, text string) (ImportResult, error) {
	nodes, failures := parseShareLinks(text)
	if len(nodes) == 0 {
		if len(failures) == 0 {
			return ImportResult{}, errors.New("没有找到分享链接，请粘贴形如 vless://… 或 hy2://… 的内容")
		}
		return ImportResult{}, errors.New(strings.Join(failures, "\n"))
	}
	result := ImportResult{Failed: failures}
	err := a.mutate(ctx, true, func(state *State) error {
		result.Added, result.Skipped = 0, 0
		group := state.manualGroup()
		if group == nil {
			group = &Subscription{
				ID:        strings.ToLower(randomPassword(10)),
				Name:      uniqueSubscriptionName(state, manualGroupName, ""),
				Kind:      subKindManual,
				UpdateVia: updateViaAuto,
				Nodes:     []Node{},
			}
			state.Subscriptions = append(state.Subscriptions, group)
		}
		for _, node := range nodes {
			if group.addNode(node) {
				result.Added++
			} else {
				result.Skipped++
			}
		}
		return nil
	})
	if err != nil {
		return ImportResult{}, err
	}
	return result, nil
}

// addNode appends node unless the group already has the same outbound. The tag is
// not part of the comparison (the same server pasted under another name is still a
// duplicate), and a tag that is taken by a different node gets a number suffix.
func (s *Subscription) addNode(node Node) bool {
	identity := outboundIdentity(node.Raw)
	taken := map[string]bool{}
	for _, current := range s.Nodes {
		if bytes.Equal(outboundIdentity(current.Raw), identity) {
			return false
		}
		taken[current.Tag] = true
	}
	base := node.Tag
	for n := 2; taken[node.Tag]; n++ {
		node.Tag = fmt.Sprintf("%s %d", base, n)
	}
	s.Nodes = append(s.Nodes, node)
	return true
}

// outboundIdentity is the outbound JSON without its tag, with keys in a stable order.
func outboundIdentity(raw json.RawMessage) []byte {
	outbound, err := decodeObject(raw)
	if err != nil {
		return raw
	}
	delete(outbound, "tag")
	data, err := json.Marshal(outbound)
	if err != nil {
		return raw
	}
	return data
}

// DeleteNode removes one node from the manual group; the group goes away with its last node.
func (a *App) DeleteNode(ctx context.Context, subID, tag string) error {
	err := a.mutate(ctx, true, func(state *State) error {
		sub := state.findSubscription(subID)
		if sub == nil {
			return errNotFound
		}
		if !sub.isManual() {
			return errors.New("只有手动添加的节点可以单独删除")
		}
		index := -1
		for i, node := range sub.Nodes {
			if node.Tag == tag {
				index = i
			}
		}
		if index < 0 {
			return errors.New("找不到这个节点")
		}
		sub.Nodes = append(sub.Nodes[:index], sub.Nodes[index+1:]...)
		if len(sub.Nodes) == 0 {
			for i, candidate := range state.Subscriptions {
				if candidate.ID == subID {
					state.Subscriptions = append(state.Subscriptions[:i], state.Subscriptions[i+1:]...)
					break
				}
			}
		}
		if state.Selected != nil && state.Selected.SubID == subID && state.Selected.Tag == tag {
			state.Selected = nil
		}
		state.pruneFavorites()
		return nil
	})
	if err == nil {
		a.mu.Lock()
		delete(a.delays, nodeKey{SubID: subID, Tag: tag})
		a.mu.Unlock()
	}
	return err
}
