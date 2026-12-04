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

// FireHydrantConnector — FireHydrant Signals API on-call schedules and shifts.
type FireHydrantConnector struct {
	client *http.Client
}

func NewFireHydrantConnector(client *http.Client) *FireHydrantConnector {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &FireHydrantConnector{client: client}
}

func (c *FireHydrantConnector) Metadata() Metadata {
	return Metadata{
		VendorID:            "firehydrant",
		DisplayName:         "Works with FireHydrant",
		Phase:               4,
		TransportMode:       heartbeat.TransportPollAPI,
		SignalClass:         registry.SignalClassOnCallRoster,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "On-call schedules & shifts (roster catalog)",
		SupportsPoll:        true,
		CapabilityNotes:     "On-call roster connector (FireHydrant Signals API: schedules and shifts). Stages schedules with zero authority until bound.",
	}
}

func (c *FireHydrantConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("firehydrant: uses polling for Signals schedule resolution")
}

func (c *FireHydrantConnector) Poll(ctx context.Context, cfg Config, _ time.Time) ([]heartbeat.SignalEvent, error) {
	return pollRosterAdapter(ctx, c, cfg, "firehydrant")
}

func (c *FireHydrantConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("firehydrant: revocation enforcement not applicable to roster source")
}

func (c *FireHydrantConnector) ListSchedules(ctx context.Context, cfg roster.AdapterConfig) ([]roster.ScheduleSummary, error) {
	var resp struct {
		Data []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			TimeZone string `json:"time_zone"`
		} `json:"data"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v1/signals/schedules", &resp); err != nil {
		return nil, err
	}
	out := make([]roster.ScheduleSummary, 0, len(resp.Data))
	for _, s := range resp.Data {
		tz := s.TimeZone
		if tz == "" {
			tz = "UTC"
		}
		out = append(out, roster.ScheduleSummary{
			SourceID:         cfg.SourceID,
			VendorID:         "firehydrant",
			ScheduleID:       s.ID,
			ScheduleName:     s.Name,
			ScheduleTimezone: tz,
			NativeScheduleID: s.ID,
			Status:           "staged",
		})
	}
	return out, nil
}

func (c *FireHydrantConnector) ResolveCurrent(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) (*roster.RosterRecord, error) {
	shifts, err := c.ListShifts(ctx, cfg, scheduleID, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(shifts) == 0 {
		return nil, fmt.Errorf("firehydrant: no active shift for schedule %q", scheduleID)
	}
	cur := shifts[0]
	if chain, err := c.EscalationOrder(ctx, cfg, scheduleID); err == nil && len(chain) > 0 {
		cur.EscalationOrder = chain
	}
	return &cur, nil
}

func (c *FireHydrantConnector) ListShifts(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, horizon time.Duration) ([]roster.RosterRecord, error) {
	if horizon <= 0 {
		horizon = 24 * time.Hour
	}
	now := time.Now().UTC()
	var resp struct {
		Name     string `json:"name"`
		TimeZone string `json:"time_zone"`
		Shifts   []struct {
			StartTime string `json:"start_time"`
			EndTime   string `json:"end_time"`
			Position  int    `json:"position"`
			User      struct {
				ID    string `json:"id"`
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"user"`
		} `json:"shifts"`
	}
	path := fmt.Sprintf("/v1/signals/schedules/%s/shifts?start_time=%s&end_time=%s",
		scheduleID, now.Format(time.RFC3339), now.Add(horizon).Format(time.RFC3339))
	if err := doBearerJSON(ctx, c.client, cfg, path, &resp); err != nil {
		return nil, err
	}
	tz := resp.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	name := resp.Name
	if name == "" {
		name = scheduleID
	}
	var out []roster.RosterRecord
	for i, s := range resp.Shifts {
		startT, _ := time.Parse(time.RFC3339, s.StartTime)
		endT, _ := time.Parse(time.RFC3339, s.EndTime)
		email := strings.ToLower(strings.TrimSpace(s.User.Email))
		lvl := s.Position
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
				DisplayName:  s.User.Name,
				NativeUserID: s.User.ID,
			},
			WindowStart:   startT.UTC(),
			WindowEnd:     endT.UTC(),
			NextHandoffAt: endT.UTC(),
			Source: roster.RosterSource{
				VendorID:         "firehydrant",
				SourceID:         cfg.SourceID,
				NativeScheduleID: scheduleID,
			},
		})
	}
	return out, nil
}

func (c *FireHydrantConnector) EscalationOrder(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) ([]roster.EscalationTarget, error) {
	var resp struct {
		Steps []struct {
			Position     int    `json:"position"`
			DelayMinutes int    `json:"timeout_minutes"`
			UserID       string `json:"user_id"`
			UserName     string `json:"user_name"`
			UserEmail    string `json:"user_email"`
		} `json:"steps"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/v1/signals/escalation_policies?schedule_id="+scheduleID, &resp); err != nil {
		return nil, err
	}
	out := make([]roster.EscalationTarget, 0, len(resp.Steps))
	for i, st := range resp.Steps {
		lvl := st.Position
		if lvl == 0 {
			lvl = i + 1
		}
		email := strings.ToLower(strings.TrimSpace(st.UserEmail))
		out = append(out, roster.EscalationTarget{
			Level:        lvl,
			Position:     levelToPosition(lvl),
			DelayMinutes: st.DelayMinutes,
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  st.UserName,
				NativeUserID: st.UserID,
			},
		})
	}
	return out, nil
}

func (c *FireHydrantConnector) WatchChanges(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Time) ([]roster.RosterChange, error) {
	cur, err := c.ResolveCurrent(ctx, cfg, scheduleID)
	if err != nil {
		return nil, err
	}
	return []roster.RosterChange{{
		ScheduleID: scheduleID, Position: cur.Position, Kind: "handoff",
		Current: &cur.Person, OccurredAt: time.Now().UTC(), Record: cur,
	}}, nil
}
