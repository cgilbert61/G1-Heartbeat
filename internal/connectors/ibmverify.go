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

// IBMVerifyConnector — Phase 2: IBM Verify Events API (pull, non-real-time) + SSF/CAEP private preview.
type IBMVerifyConnector struct {
	ssfRecv *ssf.Receiver
	client  *http.Client
}

func NewIBMVerifyConnector(ssfRecv *ssf.Receiver, client *http.Client) *IBMVerifyConnector {
	return &IBMVerifyConnector{ssfRecv: ssfRecv, client: client}
}

func (c *IBMVerifyConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "ibm_verify",
		DisplayName:        "Works with IBM Verify",
		Phase:              2,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryPartial,
		AgentInventoryLabel: "Partial inventory (API clients / workloads)",
		SupportsPush:        true,
		SupportsPoll:        true,
		CapabilityNotes:     "Events API polling (interval-bound), SSF/CAEP receiver, and partial API-client/workload inventory sync.",
	}
}

func (c *IBMVerifyConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("ibm_verify: api_base_url required for inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/v1.0/apiclients"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			APIClients []struct {
				ID          string `json:"id"`
				ClientName  string `json:"clientName"`
				OwnerEmail  string `json:"ownerEmail"`
			} `json:"apiClients"`
			NextURL string `json:"nextUrl"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.APIClients {
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    it.ClientName,
				InventoryClass: "account_or_workload",
				SponsorHint:    it.OwnerEmail,
			})
		}
		return PageResult{Agents: out, NextURL: env.NextURL}, nil
	}, onProgress)
}

func (c *IBMVerifyConnector) HandlePush(ctx context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	return c.ssfRecv.ParseAndVerifySET(
		ctx, string(body), cfg.JWKSURL, cfg.InlineJWKS,
		cfg.IssuerURL, cfg.Audience, cfg.SourceID, "ibm_verify",
		registry.SignalClassIdPPresence, 5000,
	)
}

func (c *IBMVerifyConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("ibm_verify: api_base_url is required")
	}
	u := fmt.Sprintf("%s/v1.0/events?from=%d", strings.TrimRight(cfg.APIBaseURL, "/"), since.UnixMilli())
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
		return nil, fmt.Errorf("ibm_verify events poll returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Response struct {
			Events []struct {
				ID        string `json:"id"`
				EventType string `json:"event_type"`
				Time      int64  `json:"time"`
				Data      struct {
					Username string `json:"username"`
				} `json:"data"`
			} `json:"events"`
		} `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, ev := range payload.Response.Events {
		if ev.Data.Username == "" {
			continue
		}
		kind := heartbeat.EventPresenceFresh
		switch strings.ToLower(ev.EventType) {
		case "logout", "session_revoked":
			kind = heartbeat.EventSessionRevoked
		case "user_disabled":
			kind = heartbeat.EventHumanSuspended
		case "user_deleted":
			kind = heartbeat.EventHumanOffboarded
		}
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "ibm_verify",
			HumanID:            ev.Data.Username,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         time.UnixMilli(ev.Time).UTC(),
			RawEventID:         ev.ID,
			Reason:             ev.EventType,
		})
	}
	return out, nil
}

func (c *IBMVerifyConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("ibm_verify: revocation enforcement not implemented")
}
