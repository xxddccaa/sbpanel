package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const connectionsQueryTimeout = 5 * time.Second

var errInvalidConnectionID = errors.New("连接 ID 不能为空")

type ClashConnections struct {
	DownloadTotal int64             `json:"downloadTotal"`
	UploadTotal   int64             `json:"uploadTotal"`
	Connections   []ClashConnection `json:"connections"`
}

type ClashConnection struct {
	ID          string              `json:"id"`
	Metadata    ClashConnectionMeta `json:"metadata"`
	Upload      int64               `json:"upload"`
	Download    int64               `json:"download"`
	Start       string              `json:"start"`
	Chains      []string            `json:"chains"`
	Rule        string              `json:"rule"`
	RulePayload string              `json:"rulePayload"`
}

type ClashConnectionMeta struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	ProcessPath     string `json:"processPath"`
}

type ConnectionsView struct {
	Running       bool              `json:"running"`
	DownloadTotal int64             `json:"downloadTotal"`
	UploadTotal   int64             `json:"uploadTotal"`
	Connections   []ClashConnection `json:"connections"`
}

func invalidConnectionID(id string) bool {
	if strings.TrimSpace(id) == "" {
		return true
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// sanitizeError scrubs the internal Clash API secret in case an upstream error echoes request headers.
func (c *Core) sanitizeError(err error) error {
	if err == nil || c.secret == "" {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, c.secret) {
		return err
	}
	redacted := strings.ReplaceAll(msg, c.secret, "[REDACTED]")
	var apiErr *clashError
	if errors.As(err, &apiErr) {
		return &clashError{status: apiErr.status, message: redacted}
	}
	return errors.New(redacted)
}

func (c *Core) Connections(ctx context.Context) (*ClashConnections, error) {
	result := &ClashConnections{}
	if err := c.clashRequest(ctx, http.MethodGet, "/connections", nil, result); err != nil {
		return nil, c.sanitizeError(err)
	}
	// Guarantee JSON arrays instead of null for the web UI and API callers.
	if result.Connections == nil {
		result.Connections = []ClashConnection{}
	}
	for i := range result.Connections {
		if result.Connections[i].Chains == nil {
			result.Connections[i].Chains = []string{}
		}
	}
	return result, nil
}

func (c *Core) CloseConnection(ctx context.Context, id string) error {
	if invalidConnectionID(id) {
		return errInvalidConnectionID
	}
	return c.sanitizeError(c.clashRequest(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), nil, nil))
}

func (c *Core) CloseAllConnections(ctx context.Context) error {
	return c.sanitizeError(c.clashRequest(ctx, http.MethodDelete, "/connections", nil, nil))
}

func (a *App) Connections(ctx context.Context) (*ConnectionsView, error) {
	if a.core == nil || !a.core.Running() {
		return &ConnectionsView{
			Running:     false,
			Connections: []ClashConnection{},
		}, nil
	}
	requestCtx, cancel := context.WithTimeout(ctx, connectionsQueryTimeout)
	defer cancel()
	snapshot, err := a.core.Connections(requestCtx)
	if errors.Is(err, errCoreNotRunning) {
		return &ConnectionsView{
			Running:     false,
			Connections: []ClashConnection{},
		}, nil
	}
	if err != nil {
		return nil, err
	}
	return &ConnectionsView{
		Running:       true,
		DownloadTotal: snapshot.DownloadTotal,
		UploadTotal:   snapshot.UploadTotal,
		Connections:   snapshot.Connections,
	}, nil
}

func (a *App) CloseConnection(ctx context.Context, id string) error {
	if invalidConnectionID(id) {
		return errInvalidConnectionID
	}
	if a.core == nil || !a.core.Running() {
		return errCoreNotRunning
	}
	return a.core.CloseConnection(ctx, id)
}

func (a *App) CloseAllConnections(ctx context.Context) error {
	if a.core == nil || !a.core.Running() {
		return errCoreNotRunning
	}
	return a.core.CloseAllConnections(ctx)
}
