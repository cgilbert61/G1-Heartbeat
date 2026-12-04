package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/ssf"
)

// SailPointConnector — Phase 1: Standards-based SSF/CAEP transmitter on identity lifecycle changes.
type SailPointConnector struct {
	ssfRecv *ssf.Receiver
	client  *http.Client
}

func NewSailPointConnector(ssfRecv *ssf.Receiver, client *http.Client) *SailPointConnector {
	return &SailPointConnector{ssfRecv: ssfRecv, client: client}
}

func (c *SailPointConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "sailpoint",
		DisplayName:        "Works with SailPoint",
		Phase:              1,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           false,
		PublishedLatencyMs:  2000,
		LatencyBasis:        "design_target",
		AgentInventory:      AgentInventoryFull,
		AgentInventoryLabel: "Full AI agent inventory",
		SupportsPush:        true,
		CapabilityNotes:     "SSF/CAEP session-revoked push stream (2000ms design target) and paged ISC agent inventory sync.",
	}
}

func (c *SailPointConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("sailpoint: api_base_url required for agent inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/v2025/agents?limit=250"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(resp *http.Response, body []byte) (PageResult, error) {
		var items []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			SponsorHint string `json:"ownerEmail"`
		}
		if err := json.Unmarshal(body, &items); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range items {
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    it.Name,
				InventoryClass: "agent",
				SponsorHint:    it.SponsorHint,
			})
		}
		return PageResult{Agents: out, NextURL: ParseLinkNext(resp.Header.Get("Link"))}, nil
	}, onProgress)
}

func (c *SailPointConnector) HandlePush(ctx context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	return c.ssfRecv.ParseAndVerifySET(
		ctx, string(body), cfg.JWKSURL, cfg.InlineJWKS,
		cfg.IssuerURL, cfg.Audience, cfg.SourceID, "sailpoint",
		registry.SignalClassIdPPresence, 2000,
	)
}

func (c *SailPointConnector) Poll(context.Context, Config, time.Time) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("sailpoint: uses SSF/CAEP push stream; polling not enabled")
}

func (c *SailPointConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("sailpoint: enforcement handled via ISC lifecycle workflows")
}
