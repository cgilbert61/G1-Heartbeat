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
)

// IdiraConnector — Phase 3: Idira (formerly CyberArk) audit pull API + syslog/CEF.
// Palo Alto Networks closed the CyberArk acquisition in Feb 2026; portfolio relaunched as Idira in May 2026.
// FENCE #1: Emits SignalClass = privileged_vault_session, NEVER idp_presence.
type IdiraConnector struct {
	client *http.Client
}

func NewIdiraConnector(client *http.Client) *IdiraConnector {
	return &IdiraConnector{client: client}
}

func (c *IdiraConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "idira",
		DisplayName:        "Works with Idira (formerly CyberArk)",
		Phase:              3,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassPrivilegedVault,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryPartial,
		AgentInventoryLabel: "Partial inventory (vault accounts / workloads)",
		SupportsPush:        true, // syslog/CEF ingest
		SupportsPoll:        true,
		SupportsSyslog:      true,
		CapabilityNotes:     "Privileged vault session polling (interval-bound) & syslog/CEF ingest, plus partial vault-account/workload inventory sync. Never substituted for idp_presence.",
	}
}

func (c *IdiraConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("idira: api_base_url required for inventory sync")
	}
	authHdr := ResolveSecretRef(cfg.SecretRef)
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/PasswordVault/API/Accounts?limit=200"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			Value []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				UserName string `json:"userName"`
				Owner    string `json:"owner"`
			} `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.Value {
			name := it.Name
			if name == "" {
				name = it.UserName
			}
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    name,
				InventoryClass: "account_or_workload",
				SponsorHint:    it.Owner,
			})
		}
		return PageResult{Agents: out, NextURL: env.NextLink}, nil
	}, onProgress)
}

func (c *IdiraConnector) HandlePush(_ context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	var out []heartbeat.SignalEvent
	for _, line := range lines {
		if ev, ok := CEFToVaultSignal(line, cfg.SourceID, "idira", 5000, cfg.HeartbeatTTLSeconds); ok {
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("idira: no valid CEF vault session records found")
	}
	return out, nil
}

func (c *IdiraConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("idira: api_base_url is required")
	}
	u := fmt.Sprintf("%s/PasswordVault/API/LiveSessions?fromTime=%d", strings.TrimRight(cfg.APIBaseURL, "/"), since.Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("idira poll returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		LiveSessions []struct {
			SessionID string `json:"SessionID"`
			User      string `json:"User"`
			Status    string `json:"Status"`
			Start     int64  `json:"Start"`
		} `json:"LiveSessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, s := range payload.LiveSessions {
		if s.User == "" {
			continue
		}
		kind := heartbeat.EventVaultSessionStarted
		if strings.EqualFold(s.Status, "ended") || strings.EqualFold(s.Status, "terminated") {
			kind = heartbeat.EventVaultSessionEnded
		}
		ts := time.Now().UTC()
		if s.Start > 0 {
			ts = time.Unix(s.Start, 0).UTC()
		}
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "idira",
			HumanID:            s.User,
			SignalClass:        registry.SignalClassPrivilegedVault, // STRICT FENCE #1
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         s.SessionID,
			Reason:             "idira_vault_session:" + s.Status,
		})
	}
	return out, nil
}

func (c *IdiraConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("idira: revocation enforcement not implemented")
}
