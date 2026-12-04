package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/ssf"
)

// SaviyntConnector — Phase 2: API-first REST polling + optional unverified CAEP receiver hook.
type SaviyntConnector struct {
	ssfRecv *ssf.Receiver
	client  *http.Client
}

func NewSaviyntConnector(ssfRecv *ssf.Receiver, client *http.Client) *SaviyntConnector {
	return &SaviyntConnector{ssfRecv: ssfRecv, client: client}
}

func (c *SaviyntConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "saviynt",
		DisplayName:        "Works with Saviynt",
		Phase:              2,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryPartial,
		AgentInventoryLabel: "Partial inventory (service accounts / workloads)",
		SupportsPush:        true,
		SupportsPoll:        true,
		CapabilityNotes:     "REST API polling (interval-bound), optional SSF/CAEP receiver, and partial service-account/workload inventory sync.",
	}
}

func (c *SaviyntConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("saviynt: api_base_url required for inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/ECM/api/v5/getAccounts?accountType=service"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			Accounts []struct {
				AccountKey string `json:"accountKey"`
				Name       string `json:"name"`
				Owner      string `json:"owner"`
			} `json:"accounts"`
			NextURL string `json:"nextUrl"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.Accounts {
			out = append(out, DiscoveredAgent{
				AgentID:        it.AccountKey,
				DisplayName:    it.Name,
				InventoryClass: "account_or_workload",
				SponsorHint:    it.Owner,
			})
		}
		return PageResult{Agents: out, NextURL: env.NextURL}, nil
	}, onProgress)
}

func (c *SaviyntConnector) HandlePush(ctx context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	return c.ssfRecv.ParseAndVerifySET(
		ctx, string(body), cfg.JWKSURL, cfg.InlineJWKS,
		cfg.IssuerURL, cfg.Audience, cfg.SourceID, "saviynt",
		registry.SignalClassIdPPresence, 5000,
	)
}

func (c *SaviyntConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("saviynt: api_base_url is required")
	}
	u := fmt.Sprintf("%s/ECM/api/v5/getAuditLogs?since=%s", strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("saviynt poll returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Events []struct {
			ID        string `json:"id"`
			Username  string `json:"username"`
			Action    string `json:"action"`
			Timestamp string `json:"timestamp"`
		} `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, ev := range payload.Events {
		if ev.Username == "" {
			continue
		}
		kind := heartbeat.EventPresenceFresh
		switch strings.ToLower(ev.Action) {
		case "session_revoked", "logout":
			kind = heartbeat.EventSessionRevoked
		case "user_suspended", "disable":
			kind = heartbeat.EventHumanSuspended
		case "user_terminated", "offboard":
			kind = heartbeat.EventHumanOffboarded
		}
		ts, _ := time.Parse(time.RFC3339, ev.Timestamp)
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "saviynt",
			HumanID:            ev.Username,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         ev.ID,
			Reason:             ev.Action,
		})
	}
	return out, nil
}

func (c *SaviyntConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("saviynt: revocation enforcement not implemented")
}
