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

// BeyondTrustConnector — Phase 3: Password Safe / PRA session & audit polling + syslog/CEF.
// FENCE #1: Emits SignalClass = privileged_vault_session, NEVER idp_presence.
type BeyondTrustConnector struct {
	client *http.Client
}

func NewBeyondTrustConnector(client *http.Client) *BeyondTrustConnector {
	return &BeyondTrustConnector{client: client}
}

func (c *BeyondTrustConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "beyondtrust",
		DisplayName:        "Works with BeyondTrust",
		Phase:              3,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassPrivilegedVault,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "No vendor agent inventory (manual catalog)",
		SupportsPush:        true, // syslog/CEF ingest
		SupportsPoll:        true,
		SupportsSyslog:      true,
		CapabilityNotes:     "Password Safe / PRA polling (interval-bound) & syslog/CEF ingest. No vendor agent inventory exposed; catalog maintained manually. Never substituted for idp_presence.",
	}
}

func (c *BeyondTrustConnector) HandlePush(_ context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	var out []heartbeat.SignalEvent
	for _, line := range lines {
		if ev, ok := CEFToVaultSignal(line, cfg.SourceID, "beyondtrust", 5000, cfg.HeartbeatTTLSeconds); ok {
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("beyondtrust: no valid CEF vault session records found")
	}
	return out, nil
}

func (c *BeyondTrustConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("beyondtrust: api_base_url is required")
	}
	u := fmt.Sprintf("%s/BeyondTrust/api/public/v3/Sessions?since=%s", strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "PS-Auth key="+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("beyondtrust poll returned HTTP %d", resp.StatusCode)
	}
	var sessions []struct {
		SessionID string `json:"SessionID"`
		UserName  string `json:"UserName"`
		State     string `json:"State"`
		StartDate string `json:"StartDate"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sessions); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, s := range sessions {
		if s.UserName == "" {
			continue
		}
		kind := heartbeat.EventVaultSessionStarted
		if strings.EqualFold(s.State, "closed") || strings.EqualFold(s.State, "terminated") {
			kind = heartbeat.EventVaultSessionEnded
		}
		ts, _ := time.Parse(time.RFC3339, s.StartDate)
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "beyondtrust",
			HumanID:            s.UserName,
			SignalClass:        registry.SignalClassPrivilegedVault, // STRICT FENCE #1
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         s.SessionID,
			Reason:             "beyondtrust_vault_session:" + s.State,
		})
	}
	return out, nil
}

func (c *BeyondTrustConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("beyondtrust: no revocation push available")
}
