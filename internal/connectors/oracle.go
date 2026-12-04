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

// OracleConnector — Phase 3: Oracle Identity / OCI IAM (Audit Events API, polling only).
type OracleConnector struct {
	client *http.Client
}

func NewOracleConnector(client *http.Client) *OracleConnector {
	return &OracleConnector{client: client}
}

func (c *OracleConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "oracle",
		DisplayName:        "Works with Oracle Identity / OCI IAM",
		Phase:              3,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "No vendor agent inventory (manual catalog)",
		SupportsPoll:        true,
		CapabilityNotes:     "OCI IAM Audit Events API polling (interval-bound). No vendor agent inventory exposed; catalog maintained manually.",
	}
}

func (c *OracleConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("oracle: OCI IAM Audit Events API is polling only")
}

func (c *OracleConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("oracle: api_base_url is required")
	}
	u := fmt.Sprintf("%s/admin/v1/AuditEvents?filter=timestamp%%20gt%%20%%22%s%%22", strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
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
		return nil, fmt.Errorf("oracle audit poll returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Resources []struct {
			ID        string `json:"id"`
			EventID   string `json:"eventId"`
			ActorName string `json:"actorName"`
			Timestamp string `json:"timestamp"`
		} `json:"Resources"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, r := range payload.Resources {
		if r.ActorName == "" {
			continue
		}
		kind := heartbeat.EventPresenceFresh
		switch strings.ToLower(r.EventID) {
		case "sso.session.delete", "sso.logout":
			kind = heartbeat.EventSessionRevoked
		case "admin.user.deactivate":
			kind = heartbeat.EventHumanSuspended
		case "admin.user.delete":
			kind = heartbeat.EventHumanOffboarded
		}
		ts, _ := time.Parse(time.RFC3339, r.Timestamp)
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "oracle",
			HumanID:            r.ActorName,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         r.ID,
			Reason:             r.EventID,
		})
	}
	return out, nil
}

func (c *OracleConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("oracle: revocation enforcement not implemented")
}
