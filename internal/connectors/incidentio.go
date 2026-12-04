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
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
)

// IncidentIOConnector — incident.io public API on-call schedules, rotations, and current on-call.
type IncidentIOConnector struct {
	client *http.Client
}

func NewIncidentIOConnector(client *http.Client) *IncidentIOConnector {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &IncidentIOConnector{client: client}
}

func (c *IncidentIOConnector) Metadata() Metadata {
	return Metadata{
		VendorID:            "incident_io",
		DisplayName:         "Works with incident.io",
		Phase:               4,
		TransportMode:       heartbeat.TransportPollAPI,
		SignalClass:         registry.SignalClassOnCallRoster,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "On-call schedules & shifts (roster catalog)",
		SupportsPoll:        true,
		CapabilityNotes:     "On-call roster connector (incident.io public API: schedules, rotations, current on-call). Stages schedules with zero authority until bound.",
	}
}

func (c *IncidentIOConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("incident_io: uses polling for schedule resolution")
}

func (c *IncidentIOConnector) Poll(ctx context.Context, cfg Config, _ time.Time) ([]heartbeat.SignalEvent, error) {
	return pollRosterAdapter(ctx, c, cfg, "incident_io")
}

func (c *IncidentIOConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("incident_io: revocation enforcement not applicable to roster source")
}

func (c *IncidentIOConnector) ListSchedules(ctx context.Context, cfg roster.AdapterConfig) ([]roster.ScheduleSummary, error) {
	var resp struct {
		Schedules []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Timezone string `json:"timezone"`
		} `json:"schedules"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v2/schedules", &resp); err != nil {
		return nil, err
	}
	out := make([]roster.ScheduleSummary, 0, len(resp.Schedules))
	for _, s := range resp.Schedules {
		tz := s.Timezone
		if tz == "" {
			tz = "UTC"
		}
		out = append(out, roster.ScheduleSummary{
			SourceID:         cfg.SourceID,
			VendorID:         "incident_io",
			ScheduleID:       s.ID,
			ScheduleName:     s.Name,
			ScheduleTimezone: tz,
			NativeScheduleID: s.ID,
			Status:           "staged",
		})
	}
	return out, nil
}

func (c *IncidentIOConnector) ResolveCurrent(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) (*roster.RosterRecord, error) {
	shifts, err := c.ListShifts(ctx, cfg, scheduleID, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(shifts) == 0 {
		return nil, fmt.Errorf("incident_io: no active shift for schedule %q", scheduleID)
	}
	cur := shifts[0]
	if chain, err := c.EscalationOrder(ctx, cfg, scheduleID); err == nil && len(chain) > 0 {
		cur.EscalationOrder = chain
	}
	return &cur, nil
}

func (c *IncidentIOConnector) ListShifts(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, horizon time.Duration) ([]roster.RosterRecord, error) {
	if horizon <= 0 {
		horizon = 24 * time.Hour
	}
	now := time.Now().UTC()
	var resp struct {
		ScheduleName string `json:"schedule_name"`
		Timezone     string `json:"timezone"`
		Entries      []struct {
			StartAt string `json:"start_at"`
			EndAt   string `json:"end_at"`
			Layer   int    `json:"layer"`
			User    struct {
				ID    string `json:"id"`
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"user"`
		} `json:"schedule_entries"`
	}
	path := fmt.Sprintf("/v2/schedule_entries?schedule_id=%s&entry_window_start=%s&entry_window_end=%s",
		scheduleID, now.Format(time.RFC3339), now.Add(horizon).Format(time.RFC3339))
	if err := doBearerJSON(ctx, c.client, cfg, path, &resp); err != nil {
		return nil, err
	}
	tz := resp.Timezone
	if tz == "" {
		tz = "UTC"
	}
	name := resp.ScheduleName
	if name == "" {
		name = scheduleID
	}
	var out []roster.RosterRecord
	for i, e := range resp.Entries {
		startT, _ := time.Parse(time.RFC3339, e.StartAt)
		endT, _ := time.Parse(time.RFC3339, e.EndAt)
		email := strings.ToLower(strings.TrimSpace(e.User.Email))
		lvl := e.Layer
		if lvl == 0 {
			lvl = i + 1
		}
		out = append(out, roster.RosterRecord{
			ScheduleID:       scheduleID,
			ScheduleName:     name,
			ScheduleTimezone: tz,
			Position:         levelToPosition(lvl),
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  e.User.Name,
				NativeUserID: e.User.ID,
			},
			WindowStart:   startT.UTC(),
			WindowEnd:     endT.UTC(),
			NextHandoffAt: endT.UTC(),
			Source: roster.RosterSource{
				VendorID:         "incident_io",
				SourceID:         cfg.SourceID,
				NativeScheduleID: scheduleID,
			},
		})
	}
	return out, nil
}

func (c *IncidentIOConnector) EscalationOrder(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) ([]roster.EscalationTarget, error) {
	var resp struct {
		Targets []struct {
			Level        int    `json:"level"`
			DelayMinutes int    `json:"delay_minutes"`
			ID           string `json:"id"`
			Name         string `json:"name"`
			Email        string `json:"email"`
		} `json:"escalation_targets"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v2/escalation_paths?schedule_id="+scheduleID, &resp); err != nil {
		return nil, err
	}
	out := make([]roster.EscalationTarget, 0, len(resp.Targets))
	for i, t := range resp.Targets {
		lvl := t.Level
		if lvl == 0 {
			lvl = i + 1
		}
		email := strings.ToLower(strings.TrimSpace(t.Email))
		out = append(out, roster.EscalationTarget{
			Level:        lvl,
			Position:     levelToPosition(lvl),
			DelayMinutes: t.DelayMinutes,
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  t.Name,
				NativeUserID: t.ID,
			},
		})
	}
	return out, nil
}

func (c *IncidentIOConnector) WatchChanges(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Time) ([]roster.RosterChange, error) {
	cur, err := c.ResolveCurrent(ctx, cfg, scheduleID)
	if err != nil {
		return nil, err
	}
	return []roster.RosterChange{{
		ScheduleID: scheduleID, Position: cur.Position, Kind: "handoff",
		Current: &cur.Person, OccurredAt: time.Now().UTC(), Record: cur,
	}}, nil
}

func doBearerJSON(ctx context.Context, client *http.Client, cfg roster.AdapterConfig, path string, out any) error {
	if cfg.APIBaseURL == "" {
		return fmt.Errorf("%s: api_base_url is required", cfg.VendorID)
	}
	u := strings.TrimRight(cfg.APIBaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s returned HTTP %d", cfg.VendorID, path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func pollRosterAdapter(ctx context.Context, adapter roster.RosterAdapter, cfg Config, vendorID string) ([]heartbeat.SignalEvent, error) {
	acfg := toAdapterConfig(cfg)
	scheds, err := adapter.ListSchedules(ctx, acfg)
	if err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, sc := range scheds {
		rec, err := adapter.ResolveCurrent(ctx, acfg, sc.ScheduleID)
		if err != nil || rec == nil || rec.Person.HumanID == "" {
			continue
		}
		ttl := int(time.Until(rec.WindowEnd).Seconds())
		if ttl < 1 {
			ttl = 1
		}
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           vendorID,
			HumanID:            rec.Person.HumanID,
			SignalClass:        registry.SignalClassOnCallRoster,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          heartbeat.EventPresenceFresh,
			TTLSeconds:         ttl,
			OccurredAt:         time.Now().UTC(),
			Reason:             vendorID + "_oncall:" + sc.ScheduleID,
		})
	}
	return out, nil
}
