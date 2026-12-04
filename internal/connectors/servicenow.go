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

// ServiceNowConnector — ServiceNow On-Call Scheduling via instance REST/Table API.
// All instance-specific table and field names (table_name, schedule_field, user_field,
// start_field, end_field, escalation_table) are read from cfg.ExtraConfig and never hard-coded.
type ServiceNowConnector struct {
	client *http.Client
}

func NewServiceNowConnector(client *http.Client) *ServiceNowConnector {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &ServiceNowConnector{client: client}
}

func (c *ServiceNowConnector) Metadata() Metadata {
	return Metadata{
		VendorID:            "servicenow",
		DisplayName:         "Works with ServiceNow",
		Phase:               4,
		TransportMode:       heartbeat.TransportPollAPI,
		SignalClass:         registry.SignalClassOnCallRoster,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "On-call schedules & shifts (configurable Table API)",
		SupportsPoll:        true,
		CapabilityNotes:     "On-call roster connector (ServiceNow Table API with customer-configured table_name, schedule_field, user_field, start_field, end_field, escalation_table). Stages schedules with zero authority until bound.",
	}
}

func (c *ServiceNowConnector) HandlePush(context.Context, Config, http.Header, []byte) ([]heartbeat.SignalEvent, error) {
	return nil, errors.New("servicenow: uses Table API polling for on-call resolution")
}

func (c *ServiceNowConnector) Poll(ctx context.Context, cfg Config, _ time.Time) ([]heartbeat.SignalEvent, error) {
	return pollRosterAdapter(ctx, c, cfg, "servicenow")
}

func (c *ServiceNowConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("servicenow: revocation enforcement not applicable to roster source")
}

func snowField(cfg roster.AdapterConfig, key string) (string, error) {
	if cfg.ExtraConfig == nil || strings.TrimSpace(cfg.ExtraConfig[key]) == "" {
		return "", fmt.Errorf("servicenow: required extra_config[%q] not configured (nothing about the customer's instance is hard-coded)", key)
	}
	return strings.TrimSpace(cfg.ExtraConfig[key]), nil
}

func (c *ServiceNowConnector) ListSchedules(ctx context.Context, cfg roster.AdapterConfig) ([]roster.ScheduleSummary, error) {
	tableName, err := snowField(cfg, "table_name")
	if err != nil {
		return nil, err
	}
	schedField, err := snowField(cfg, "schedule_field")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Result []map[string]any `json:"result"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, "/api/now/table/"+tableName, &resp); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []roster.ScheduleSummary
	for _, row := range resp.Result {
		id := snowString(row[schedField])
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		name := snowString(row["schedule_name"])
		if name == "" {
			name = id
		}
		tz := snowString(row["time_zone"])
		if tz == "" {
			tz = "UTC"
		}
		out = append(out, roster.ScheduleSummary{
			SourceID:         cfg.SourceID,
			VendorID:         "servicenow",
			ScheduleID:       id,
			ScheduleName:     name,
			ScheduleTimezone: tz,
			NativeScheduleID: id,
			Status:           "staged",
		})
	}
	return out, nil
}

func (c *ServiceNowConnector) ResolveCurrent(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) (*roster.RosterRecord, error) {
	shifts, err := c.ListShifts(ctx, cfg, scheduleID, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(shifts) == 0 {
		return nil, fmt.Errorf("servicenow: no active on-call record for schedule %q", scheduleID)
	}
	cur := shifts[0]
	if chain, err := c.EscalationOrder(ctx, cfg, scheduleID); err == nil && len(chain) > 0 {
		cur.EscalationOrder = chain
	}
	return &cur, nil
}

func (c *ServiceNowConnector) ListShifts(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Duration) ([]roster.RosterRecord, error) {
	tableName, err := snowField(cfg, "table_name")
	if err != nil {
		return nil, err
	}
	schedField, err := snowField(cfg, "schedule_field")
	if err != nil {
		return nil, err
	}
	userField, err := snowField(cfg, "user_field")
	if err != nil {
		return nil, err
	}
	startField, err := snowField(cfg, "start_field")
	if err != nil {
		return nil, err
	}
	endField, err := snowField(cfg, "end_field")
	if err != nil {
		return nil, err
	}

	path := fmt.Sprintf("/api/now/table/%s?sysparm_query=%s=%s", tableName, schedField, scheduleID)
	var resp struct {
		Result []map[string]any `json:"result"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, path, &resp); err != nil {
		return nil, err
	}
	var out []roster.RosterRecord
	for i, row := range resp.Result {
		email := strings.ToLower(strings.TrimSpace(snowString(row[userField])))
		startT, _ := time.Parse(time.RFC3339, snowString(row[startField]))
		endT, _ := time.Parse(time.RFC3339, snowString(row[endField]))
		tz := snowString(row["time_zone"])
		if tz == "" {
			tz = "UTC"
		}
		name := snowString(row["schedule_name"])
		if name == "" {
			name = scheduleID
		}
		out = append(out, roster.RosterRecord{
			ScheduleID:       scheduleID,
			ScheduleName:     name,
			ScheduleTimezone: tz,
			Position:         levelToPosition(i + 1),
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  snowString(row["user_name"]),
				NativeUserID: snowString(row["sys_id"]),
			},
			WindowStart:   startT.UTC(),
			WindowEnd:     endT.UTC(),
			NextHandoffAt: endT.UTC(),
			Source: roster.RosterSource{
				VendorID:         "servicenow",
				SourceID:         cfg.SourceID,
				NativeScheduleID: scheduleID,
			},
		})
	}
	return out, nil
}

func (c *ServiceNowConnector) EscalationOrder(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) ([]roster.EscalationTarget, error) {
	escTable, err := snowField(cfg, "escalation_table")
	if err != nil {
		return nil, err
	}
	schedField, err := snowField(cfg, "schedule_field")
	if err != nil {
		return nil, err
	}
	userField, err := snowField(cfg, "user_field")
	if err != nil {
		return nil, err
	}

	path := fmt.Sprintf("/api/now/table/%s?sysparm_query=%s=%s", escTable, schedField, scheduleID)
	var resp struct {
		Result []map[string]any `json:"result"`
	}
	if err := doBearerJSON(ctx, c.client, cfg, path, &resp); err != nil {
		return nil, err
	}
	out := make([]roster.EscalationTarget, 0, len(resp.Result))
	for i, row := range resp.Result {
		email := strings.ToLower(strings.TrimSpace(snowString(row[userField])))
		lvl := i + 1
		out = append(out, roster.EscalationTarget{
			Level:    lvl,
			Position: levelToPosition(lvl),
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  snowString(row["user_name"]),
				NativeUserID: snowString(row["sys_id"]),
			},
		})
	}
	return out, nil
}

func (c *ServiceNowConnector) WatchChanges(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Time) ([]roster.RosterChange, error) {
	cur, err := c.ResolveCurrent(ctx, cfg, scheduleID)
	if err != nil {
		return nil, err
	}
	return []roster.RosterChange{{
		ScheduleID: scheduleID, Position: cur.Position, Kind: "handoff",
		Current: &cur.Person, OccurredAt: time.Now().UTC(), Record: cur,
	}}, nil
}

func snowString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		if dv, ok := t["display_value"].(string); ok && dv != "" {
			return dv
		}
		if val, ok := t["value"].(string); ok {
			return val
		}
	}
	return ""
}
