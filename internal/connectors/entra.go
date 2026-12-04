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

// EntraConnector — Phase 1: Microsoft Entra ID / Entra Agent ID.
// Explicitly labelled polling (no external CAEP transmitter); enforces via revokeSignInSessions.
type EntraConnector struct {
	client *http.Client
}

func NewEntraConnector(client *http.Client) *EntraConnector {
	return &EntraConnector{client: client}
}

func (c *EntraConnector) Metadata() Metadata {
	return Metadata{
		VendorID:           "entra",
		DisplayName:        "Works with Microsoft Entra ID",
		Phase:              1,
		TransportMode:      heartbeat.TransportPollAPI,
		SignalClass:        registry.SignalClassIdPPresence,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryFull,
		AgentInventoryLabel: "Full Entra Agent ID inventory",
		SupportsPoll:        true,
		SupportsEnforce:     true,
		CapabilityNotes:     "Microsoft Graph sign-in & audit log polling (interval-bound), revokeSignInSessions enforcement, and paged Entra Agent ID inventory sync.",
	}
}

func (c *EntraConnector) SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("entra: api_base_url required for agent inventory sync")
	}
	authHdr := ""
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		authHdr = "Bearer " + tok
	}
	firstURL := strings.TrimRight(cfg.APIBaseURL, "/") + "/v1.0/servicePrincipals?$filter=servicePrincipalType%20eq%20'AgentIdentity'"
	return FetchPagedInventory(ctx, c.client, firstURL, authHdr, func(_ *http.Response, body []byte) (PageResult, error) {
		var env struct {
			Value []struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
				Sponsor     string `json:"sponsor"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return PageResult{}, err
		}
		var out []DiscoveredAgent
		for _, it := range env.Value {
			out = append(out, DiscoveredAgent{
				AgentID:        it.ID,
				DisplayName:    it.DisplayName,
				InventoryClass: "agent",
				SponsorHint:    it.Sponsor,
			})
		}
		return PageResult{Agents: out, NextURL: env.NextLink}, nil
	}, onProgress)
}

func (c *EntraConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("entra: Microsoft Entra ID exposes no external CAEP push transmitter; use Graph API polling")
}

func (c *EntraConnector) Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("entra: api_base_url (Graph endpoint) is required")
	}
	u := fmt.Sprintf("%s/v1.0/auditLogs/signIns?$filter=createdDateTime%%20ge%%20%s",
		strings.TrimRight(cfg.APIBaseURL, "/"), since.UTC().Format(time.RFC3339))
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
		return nil, fmt.Errorf("entra graph signIns poll returned HTTP %d", resp.StatusCode)
	}
	var body struct {
		Value []struct {
			ID                string `json:"id"`
			UserPrincipalName string `json:"userPrincipalName"`
			CreatedDateTime   string `json:"createdDateTime"`
			Status            struct {
				ErrorCode int    `json:"errorCode"`
				Reason    string `json:"failureReason"`
			} `json:"status"`
			EventType string `json:"eventType,omitempty"`
		} `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}

	latencyMs := cfg.PollIntervalSeconds * 1000
	if latencyMs <= 0 {
		latencyMs = 60000
	}
	var out []heartbeat.SignalEvent
	for _, item := range body.Value {
		if item.UserPrincipalName == "" {
			continue
		}
		kind := heartbeat.EventPresenceFresh
		if item.Status.ErrorCode != 0 || item.EventType == "session_revoked" {
			kind = heartbeat.EventSessionRevoked
		} else if item.EventType == "account_disabled" {
			kind = heartbeat.EventHumanSuspended
		}
		ts, _ := time.Parse(time.RFC3339, item.CreatedDateTime)
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "entra",
			HumanID:            item.UserPrincipalName,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: latencyMs,
			EventKind:          kind,
			TTLSeconds:         cfg.HeartbeatTTLSeconds,
			OccurredAt:         ts,
			RawEventID:         item.ID,
			Reason:             item.Status.Reason,
		})
	}
	return out, nil
}

func (c *EntraConnector) EnforceRevocation(ctx context.Context, cfg Config, humanID string) error {
	if cfg.APIBaseURL == "" {
		return errors.New("entra: api_base_url required for revokeSignInSessions")
	}
	u := fmt.Sprintf("%s/v1.0/users/%s/revokeSignInSessions", strings.TrimRight(cfg.APIBaseURL, "/"), humanID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("entra revokeSignInSessions returned HTTP %d", resp.StatusCode)
	}
	return nil
}
