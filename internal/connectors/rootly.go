package connectors

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
)

// RootlyConnector — Rootly public API on-call schedules, rotations, and current on-call.
type RootlyConnector struct {
	client *http.Client
}

func NewRootlyConnector(client *http.Client) *RootlyConnector {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &RootlyConnector{client: client}
}

func (c *RootlyConnector) Metadata() Metadata {
	return Metadata{
		VendorID:            "rootly",
		DisplayName:         "Works with Rootly",
		Phase:               4,
		TransportMode:       heartbeat.TransportPollAPI,
		SignalClass:         registry.SignalClassOnCallRoster,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "On-call schedules & shifts (roster catalog)",
		SupportsPoll:        true,
		CapabilityNotes:     "On-call roster connector (Rootly public API: schedules, rotations, current on-call). Stages schedules with zero authority until bound.",
	}
}

func (c *RootlyConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("rootly: uses polling for schedule resolution")
}

func (c *RootlyConnector) Poll(ctx context.Context, cfg Config, _ time.Time) ([]heartbeat.SignalEvent, error) {
	return pollRosterAdapter(ctx, c, cfg, "rootly")
}

func (c *RootlyConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("rootly: revocation enforcement not applicable to roster source")
}

func (c *RootlyConnector) ListSchedules(ctx context.Context, cfg roster.AdapterConfig) ([]roster.ScheduleSummary, error) {
	var resp struct {
		Data []struct {
			ID         string `json:"id"`
			Attributes struct {
				Name     string `json:"name"`
				TimeZone string `json:"time_zone"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v1/schedules", &resp); err != nil {
		return nil, err
	}
	out := make([]roster.ScheduleSummary, 0, len(resp.Data))
	for _, s := range resp.Data {
		tz := s.Attributes.TimeZone
		if tz == "" {
			tz = "UTC"
		}
		out = append(out, roster.ScheduleSummary{
			SourceID:         cfg.SourceID,
			VendorID:         "rootly",
			ScheduleID:       s.ID,
			ScheduleName:     s.Attributes.Name,
			ScheduleTimezone: tz,
			NativeScheduleID: s.ID,
			Status:           "staged",
		})
	}
	return out, nil
}

func (c *RootlyConnector) ResolveCurrent(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) (*roster.RosterRecord, error) {
	shifts, err := c.ListShifts(ctx, cfg, scheduleID, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(shifts) == 0 {
		return nil, fmt.Errorf("rootly: no active shift for schedule %q", scheduleID)
	}
	cur := shifts[0]
	if chain, err := c.EscalationOrder(ctx, cfg, scheduleID); err == nil && len(chain) > 0 {
		cur.EscalationOrder = chain
	}
	return &cur, nil
}

func (c *RootlyConnector) ListShifts(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, horizon time.Duration) ([]roster.RosterRecord, error) {
	if horizon <= 0 {
		horizon = 24 * time.Hour
	}
	now := time.Now().UTC()
	var resp struct {
		ScheduleName string `json:"schedule_name"`
		TimeZone     string `json:"time_zone"`
		Data         []struct {
			ID         string `json:"id"`
			Attributes struct {
				StartsAt  string `json:"starts_at"`
				EndsAt    string `json:"ends_at"`
				Position  int    `json:"position"`
				UserID    string `json:"user_id"`
				UserName  string `json:"user_name"`
				UserEmail string `json:"user_email"`
			} `json:"attributes"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/v1/schedules/%s/shifts?from=%s&to=%s",
		scheduleID, now.Format(time.RFC3339), now.Add(horizon).Format(time.RFC3339))
	if err := doBearerJSON(ctx, c.client, cfg, path, &resp); err != nil {
		return nil, err
	}
	tz := resp.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	name := resp.ScheduleName
	if name == "" {
		name = scheduleID
	}
	var out []roster.RosterRecord
	for i, s := range resp.Data {
		startT, _ := time.Parse(time.RFC3339, s.Attributes.StartsAt)
		endT, _ := time.Parse(time.RFC3339, s.Attributes.EndsAt)
		email := strings.ToLower(strings.TrimSpace(s.Attributes.UserEmail))
		lvl := s.Attributes.Position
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
				DisplayName:  s.Attributes.UserName,
				NativeUserID: s.Attributes.UserID,
			},
			WindowStart:   startT.UTC(),
			WindowEnd:     endT.UTC(),
			NextHandoffAt: endT.UTC(),
			Source: roster.RosterSource{
				VendorID:         "rootly",
				SourceID:         cfg.SourceID,
				NativeScheduleID: scheduleID,
			},
		})
	}
	return out, nil
}

func (c *RootlyConnector) EscalationOrder(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) ([]roster.EscalationTarget, error) {
	var resp struct {
		Data []struct {
			Attributes struct {
				Position     int    `json:"position"`
				DelayMinutes int    `json:"delay_minutes"`
				UserID       string `json:"user_id"`
				UserName     string `json:"user_name"`
				UserEmail    string `json:"user_email"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v1/escalation_policies?schedule_id="+scheduleID, &resp); err != nil {
		return nil, err
	}
	out := make([]roster.EscalationTarget, 0, len(resp.Data))
	for i, d := range resp.Data {
		lvl := d.Attributes.Position
		if lvl == 0 {
			lvl = i + 1
		}
		email := strings.ToLower(strings.TrimSpace(d.Attributes.UserEmail))
		out = append(out, roster.EscalationTarget{
			Level:        lvl,
			Position:     levelToPosition(lvl),
			DelayMinutes: d.Attributes.DelayMinutes,
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  d.Attributes.UserName,
				NativeUserID: d.Attributes.UserID,
			},
		})
	}
	return out, nil
}

func (c *RootlyConnector) WatchChanges(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Time) ([]roster.RosterChange, error) {
	cur, err := c.ResolveCurrent(ctx, cfg, scheduleID)
	if err != nil {
		return nil, err
	}
	return []roster.RosterChange{{
		ScheduleID: scheduleID, Position: cur.Position, Kind: "handoff",
		Current: &cur.Person, OccurredAt: time.Now().UTC(), Record: cur,
	}}, nil
}
