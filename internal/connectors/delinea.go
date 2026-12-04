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

// DelineaConnector — Phase 3: Platform audit webhooks + syslog/CEF.
// FENCE #1: Emits SignalClass = privileged_vault_session, NEVER idp_presence.
type DelineaConnector struct {
	ssfRecv *ssf.Receiver
	client  *http.Client
}

func NewDelineaConnector(ssfRecv *ssf.Receiver, client *http.Client) *DelineaConnector {
	return &DelineaConnector{ssfRecv: ssfRecv, client: client}
}

func (c *DelineaConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "delinea",
		DisplayName:        "Works with Delinea",
		Phase:              3,
		TransportMode:      heartbeat.TransportWebhookPush,
		SignalClass:        registry.SignalClassPrivilegedVault,
		IsPolling:           false,
		PublishedLatencyMs:  5000,
		LatencyBasis:        "design_target",
		AgentInventory:      AgentInventoryPartial,
		AgentInventoryLabel: "Partial inventory (vault accounts / workloads)",
		SupportsPush:        true,
		SupportsSyslog:      true,
		CapabilityNotes:     "Platform audit webhooks (5000ms design target) & syslog/CEF ingest, plus partial vault-account/workload inventory sync. Never substituted for idp_presence.",
	}
}

func (c *DelineaConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("delinea: api_base_url required for inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/api/v1/workloads"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			Records []struct {
				ID    string `json:"id"`
				Name  string `json:"name"`
				Owner string `json:"owner"`
			} `json:"records"`
			NextURL string `json:"nextUrl"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.Records {
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    it.Name,
				InventoryClass: "account_or_workload",
				SponsorHint:    it.Owner,
			})
		}
		return PageResult{Agents: out, NextURL: env.NextURL}, nil
	}, onProgress)
}

func (c *DelineaConnector) HandlePush(_ context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	trimmed := strings.TrimSpace(string(body))
	if strings.Contains(trimmed, "CEF:") {
		if ev, ok := CEFToVaultSignal(trimmed, cfg.SourceID, "delinea", 5000, cfg.HeartbeatTTLSeconds); ok {
			return []heartbeat.SignalEvent{ev}, nil
		}
		return nil, errors.New("delinea: invalid CEF line")
	}

	var payload struct {
		EventID   string `json:"eventId"`
		EventType string `json:"eventType"`
		UserName  string `json:"userName"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("delinea: parse webhook: %w", err)
	}
	if payload.UserName == "" {
		return nil, errors.New("delinea: webhook missing userName")
	}
	kind := heartbeat.EventVaultSessionStarted
	lower := strings.ToLower(payload.EventType)
	if strings.Contains(lower, "end") || strings.Contains(lower, "close") || strings.Contains(lower, "revoke") || strings.Contains(lower, "terminate") {
		kind = heartbeat.EventVaultSessionEnded
	}
	ts, _ := time.Parse(time.RFC3339, payload.Timestamp)
	return []heartbeat.SignalEvent{{
		SourceID:           cfg.SourceID,
		VendorID:           "delinea",
		HumanID:            payload.UserName,
		SignalClass:        registry.SignalClassPrivilegedVault, // STRICT FENCE #1
		TransportMode:      heartbeat.TransportWebhookPush,
		IsPolling:          false,
		PublishedLatencyMs: 5000,
		EventKind:          kind,
		TTLSeconds:         cfg.HeartbeatTTLSeconds,
		OccurredAt:         ts,
		RawEventID:         payload.EventID,
		Reason:             payload.EventType,
	}}, nil
}

func (c *DelineaConnector) Poll(context.Context, Config, time.Time) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("delinea: uses platform webhooks / syslog push")
}

func (c *DelineaConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("delinea: revocation enforcement not implemented")
}
