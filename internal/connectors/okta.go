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

// OktaConnector — Phase 0: Shared Signals/CAEP transmitter + System Log API fallback + Universal Logout.
type OktaConnector struct {
	ssfRecv *ssf.Receiver
	client  *http.Client
}

func NewOktaConnector(ssfRecv *ssf.Receiver, client *http.Client) *OktaConnector {
	return &OktaConnector{ssfRecv: ssfRecv, client: client}
}

func (c *OktaConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "okta",
		DisplayName:        "Works with Okta",
		Phase:              0,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           false,
		PublishedLatencyMs:  2000,
		LatencyBasis:        "design_target",
		AgentInventory:      AgentInventoryFull,
		AgentInventoryLabel: "Full AI agent inventory",
		SupportsPush:        true,
		SupportsPoll:        true,
		SupportsEnforce:     true,
		CapabilityNotes:     "SSF/CAEP & RISC push stream (2000ms design target), System Log API fallback, Universal Logout, and paged agent inventory sync.",
	}
}

func (c *OktaConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("okta: api_base_url required for agent inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "SSWS " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/api/v1/agents?limit=200"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(resp *http.Response, body []byte) (PageResult, error) {
		var items []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
			Sponsor     string `json:"sponsor"`
			OwnerEmail  string `json:"ownerEmail"`
		}
		if err := json.Unmarshal(body, &items); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range items {
			name := it.DisplayName
			if name == "" {
				name = it.Name
			}
			sponsor := it.Sponsor
			if sponsor == "" {
				sponsor = it.OwnerEmail
			}
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    name,
				InventoryClass: "agent",
				SponsorHint:    sponsor,
			})
		}
		return PageResult{Agents: out, NextURL: ParseLinkNext(resp.Header.Get("Link"))}, nil
	}, onProgress)
}

func (c *OktaConnector) HandlePush(ctx context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	return c.ssfRecv.ParseAndVerifySET(
		ctx, string(body), cfg.JWKSURL, cfg.InlineJWKS,
		cfg.IssuerURL, cfg.Audience, cfg.SourceID, "okta",
		registry.SignalClassIdPPresence, 2000,
	)
}

func (c *OktaConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("okta: api_base_url not configured for System Log polling")
	}
	u := fmt.Sprintf("%s/api/v1/logs?since=%s&limit=100", strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "SSWS "+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("okta system log poll returned HTTP %d", resp.StatusCode)
	}
	var entries []struct {
		UUID      string `json:"uuid"`
		EventType string `json:"eventType"`
		Published string `json:"published"`
		Actor     struct {
			AlternateID string `json:"alternateId"`
		} `json:"actor"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, e := range entries {
		if e.Actor.AlternateID == "" {
			continue
		}
		kind := heartbeat.EventPresenceFresh
		switch e.EventType {
		case "user.session.end", "user.session.clear":
			kind = heartbeat.EventSessionRevoked
		case "user.lifecycle.suspend":
			kind = heartbeat.EventHumanSuspended
		case "user.lifecycle.deactivate", "user.lifecycle.delete":
			kind = heartbeat.EventHumanOffboarded
		}
		ts, _ := time.Parse(time.RFC3339, e.Published)
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "okta",
			HumanID:            e.Actor.AlternateID,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         e.UUID,
			Reason:             e.EventType,
		})
	}
	return out, nil
}

func (c *OktaConnector) EnforceRevocation(ctx context.Context, cfg Config, humanID string) error {
	if cfg.APIBaseURL == "" {
		return errors.New("okta: api_base_url required for Universal Logout")
	}
	u := fmt.Sprintf("%s/api/v1/users/%s/sessions", strings.TrimRight(cfg.APIBaseURL, "/"), humanID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "SSWS "+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("okta universal logout returned HTTP %d", resp.StatusCode)
	}
	return nil
}
