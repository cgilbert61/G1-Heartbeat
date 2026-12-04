package connectors

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
)

// PingConnector — Phase 2: Ping Identity (PingOne, PingFederate, PingAM) audit-activity webhooks.
type PingConnector struct {
	client *http.Client
}

func NewPingConnector(client *http.Client) *PingConnector {
	return &PingConnector{client: client}
}

func (c *PingConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "ping",
		DisplayName:        "Works with Ping Identity",
		Phase:              2,
		TransportMode:      heartbeat.TransportWebhookPush,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           false,
		PublishedLatencyMs:  5000,
		LatencyBasis:        "design_target",
		AgentInventory:      AgentInventoryPartial,
		AgentInventoryLabel: "Partial inventory (service accounts / workloads)",
		SupportsPush:        true,
		SupportsPoll:        true,
		CapabilityNotes:     "Audit-activity webhooks (5000ms design target), Audit API fallback, and partial service-account/workload inventory sync.",
	}
}

func (c *PingConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("ping: api_base_url required for inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/applications?limit=200"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			Embedded struct {
				Applications []struct {
					ID    string `json:"id"`
					Name  string `json:"name"`
					Owner string `json:"owner"`
				} `json:"applications"`
			} `json:"_embedded"`
			Links struct {
				Next struct {
					Href string `json:"href"`
				} `json:"next"`
			} `json:"_links"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.Embedded.Applications {
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    it.Name,
				InventoryClass: "account_or_workload",
				SponsorHint:    it.Owner,
			})
		}
		return PageResult{Agents: out, NextURL: env.Links.Next.Href}, nil
	}, onProgress)
}

func (c *PingConnector) HandlePush(_ context.Context, cfg Config, headers http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	if secret := ResolveSecretRef(cfg.WebhookSecretRef); secret != "" {
		sig := strings.TrimSpace(headers.Get("X-Ping-Signature"))
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expected := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(sig), []byte(expected)) {
			return nil, errors.New("ping: invalid webhook HMAC signature")
		}
	}
	var payload struct {
		ID         string `json:"id"`
		RecordedAt string `json:"recordedAt"`
		Action     struct {
			Type string `json:"type"`
		} `json:"action"`
		Actors struct {
			User struct {
				Name string `json:"name"`
			} `json:"user"`
		} `json:"actors"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("ping: parse webhook payload: %w", err)
	}
	if payload.Actors.User.Name == "" {
		return nil, errors.New("ping: webhook missing actors.user.name")
	}
	kind := heartbeat.EventPresenceFresh
	switch strings.ToUpper(payload.Action.Type) {
	case "SESSION.REVOKED", "SESSION.DELETED", "USER.LOGOFF":
		kind = heartbeat.EventSessionRevoked
	case "USER.DISABLED", "USER.LOCKED":
		kind = heartbeat.EventHumanSuspended
	case "USER.DELETED":
		kind = heartbeat.EventHumanOffboarded
	}
	ts, _ := time.Parse(time.RFC3339, payload.RecordedAt)
	return []heartbeat.SignalEvent{{
		SourceID:           cfg.SourceID,
		VendorID:           "ping",
		HumanID:            payload.Actors.User.Name,
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportWebhookPush,
		IsPolling:          false,
		PublishedLatencyMs: 5000,
		EventKind:          kind,
		TTLSeconds:         cfg.HeartbeatTTLSeconds,
		OccurredAt:         ts,
		RawEventID:         payload.ID,
		Reason:             payload.Action.Type,
	}}, nil
}

func (c *PingConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("ping: api_base_url not configured")
	}
	u := fmt.Sprintf("%s/activities?filter=recordedAt%%20gt%%20%%22%s%%22", strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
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
		return nil, fmt.Errorf("ping audit poll returned HTTP %d", resp.StatusCode)
	}
	var env struct {
		Embedded struct {
			Activities []json.RawMessage `json:"activities"`
		} `json:"_embedded"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, raw := range env.Embedded.Activities {
		evs, err := c.HandlePush(ctx, cfg, http.Header{}, raw)
		if err == nil {
			for i := range evs {
				evs[i].TransportMode = heartbeat.TransportPollAPI
				evs[i].IsPolling = true
				evs[i].PublishedLatencyMs = cfg.PollIntervalSeconds * 1000
			}
			out = append(out, evs...)
		}
	}
	return out, nil
}

func (c *PingConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("ping: revocation enforcement not implemented on webhook connector")
}
