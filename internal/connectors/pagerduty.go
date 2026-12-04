package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
)

// PagerDutyConnector — Reference RosterAdapter implementation proving the canonical
// on-call roster contract against PagerDuty REST API (/schedules, /oncalls, /escalation_policies, /users).
type PagerDutyConnector struct {
	client *http.Client
}

func NewPagerDutyConnector(client *http.Client) *PagerDutyConnector {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &PagerDutyConnector{client: client}
}

func (c *PagerDutyConnector) Metadata() Metadata {
	return Metadata{
		VendorID:            "pagerduty",
		DisplayName:         "Works with PagerDuty",
		Phase:               4,
		TransportMode:       heartbeat.TransportPollAPI,
		SignalClass:         registry.SignalClassOnCallRoster,
		IsPolling:           true,
		PublishedLatencyMs:  60000,
		LatencyBasis:        "poll_interval_bound",
		AgentInventory:      AgentInventoryNone,
		AgentInventoryLabel: "On-call schedules & shifts (roster catalog)",
		SupportsPush:        true, // webhook v3 on-call change support
		SupportsPoll:        true,
		CapabilityNotes:     "On-call roster connector (/schedules, /oncalls, /escalation_policies, /users). Stages schedules with zero authority until bound; pairs with idp_presence via AND conjunction.",
	}
}

func (c *PagerDutyConnector) HandlePush(_ context.Context, cfg Config, _ http.Header, body []byte) ([]heartbeat.SignalEvent, error) {
	var hook struct {
		Event struct {
			ID        string `json:"id"`
			EventType string `json:"event_type"`
			Data      struct {
				UserEmail string `json:"user_email"`
			} `json:"data"`
		} `json:"event"`
	}
	if err := json.Unmarshal(body, &hook); err != nil || hook.Event.Data.UserEmail == "" {
		return nil, errors.New("pagerduty: invalid webhook payload")
	}
	kind := heartbeat.EventPresenceFresh
	if strings.Contains(strings.ToLower(hook.Event.EventType), "end") || strings.Contains(strings.ToLower(hook.Event.EventType), "remove") {
		kind = heartbeat.EventSessionRevoked
	}
	return []heartbeat.SignalEvent{{
		SourceID:           cfg.SourceID,
		VendorID:           "pagerduty",
		HumanID:            strings.ToLower(strings.TrimSpace(hook.Event.Data.UserEmail)),
		SignalClass:        registry.SignalClassOnCallRoster,
		TransportMode:      heartbeat.TransportWebhookPush,
		IsPolling:          false,
		PublishedLatencyMs: 5000,
		EventKind:          kind,
		TTLSeconds:         cfg.HeartbeatTTLSeconds,
		OccurredAt:         time.Now().UTC(),
		RawEventID:         hook.Event.ID,
		Reason:             hook.Event.EventType,
	}}, nil
}

func (c *PagerDutyConnector) Poll(ctx context.Context, cfg Config, _ time.Time) ([]heartbeat.SignalEvent, error) {
	acfg := toAdapterConfig(cfg)
	scheds, err := c.ListSchedules(ctx, acfg)
	if err != nil {
		return nil, err
	}
	var out []heartbeat.SignalEvent
	for _, sc := range scheds {
		rec, err := c.ResolveCurrent(ctx, acfg, sc.ScheduleID)
		if err != nil || rec == nil || rec.Person.HumanID == "" {
			continue
		}
		ttl := int(time.Until(rec.WindowEnd).Seconds())
		if ttl < 1 {
			ttl = 1
		}
		out = append(out, heartbeat.SignalEvent{
			SourceID:           cfg.SourceID,
			VendorID:           "pagerduty",
			HumanID:            rec.Person.HumanID,
			SignalClass:        registry.SignalClassOnCallRoster,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: cfg.PollIntervalSeconds * 1000,
			EventKind:          heartbeat.EventPresenceFresh,
			TTLSeconds:         ttl,
			OccurredAt:         time.Now().UTC(),
			Reason:             "pagerduty_oncall:" + sc.ScheduleID,
		})
	}
	return out, nil
}

func (c *PagerDutyConnector) EnforceRevocation(context.Context, Config, string) error {
	return errors.New("pagerduty: revocation enforcement not applicable to roster source")
}

// --- RosterAdapter implementation ---

func (c *PagerDutyConnector) ListSchedules(ctx context.Context, cfg roster.AdapterConfig) ([]roster.ScheduleSummary, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("pagerduty: api_base_url is required")
	}
	var payload struct {
		Schedules []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			TimeZone string `json:"time_zone"`
		} `json:"schedules"`
	}
	if err := c.doJSON(ctx, cfg, "/schedules", &payload); err != nil {
		return nil, err
	}
	out := make([]roster.ScheduleSummary, 0, len(payload.Schedules))
	for _, s := range payload.Schedules {
		tz := s.TimeZone
		if tz == "" {
			tz = "UTC"
		}
		out = append(out, roster.ScheduleSummary{
			SourceID:         cfg.SourceID,
			VendorID:         "pagerduty",
			ScheduleID:       s.ID,
			ScheduleName:     s.Name,
			ScheduleTimezone: tz,
			NativeScheduleID: s.ID,
			Status:           "staged",
		})
	}
	return out, nil
}

func (c *PagerDutyConnector) ResolveCurrent(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) (*roster.RosterRecord, error) {
	shifts, err := c.ListShifts(ctx, cfg, scheduleID, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(shifts) == 0 {
		return nil, fmt.Errorf("pagerduty: no active on-call shift for schedule %q", scheduleID)
	}
	cur := shifts[0]
	if chain, err := c.EscalationOrder(ctx, cfg, scheduleID); err == nil && len(chain) > 0 {
		cur.EscalationOrder = chain
	}
	return &cur, nil
}

func (c *PagerDutyConnector) ListShifts(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, horizon time.Duration) ([]roster.RosterRecord, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("pagerduty: api_base_url is required")
	}
	if horizon <= 0 {
		horizon = 24 * time.Hour
	}
	now := time.Now().UTC()
	until := now.Add(horizon)

	// Fetch schedule metadata for name & IANA timezone
	var schedResp struct {
		Schedule struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			TimeZone string `json:"time_zone"`
		} `json:"schedule"`
	}
	_ = c.doJSON(ctx, cfg, "/schedules/"+scheduleID, &schedResp)
	tz := schedResp.Schedule.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	schedName := schedResp.Schedule.Name
	if schedName == "" {
		schedName = scheduleID
	}

	path := fmt.Sprintf("/oncalls?schedule_ids[]=%s&since=%s&until=%s&include[]=users",
		scheduleID, now.Format(time.RFC3339), until.Format(time.RFC3339))
	var ocResp struct {
		OnCalls []struct {
			EscalationLevel int    `json:"escalation_level"`
			Start           string `json:"start"`
			End             string `json:"end"`
			User            struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
				Name    string `json:"name"`
				Email   string `json:"email"`
			} `json:"user"`
		} `json:"oncalls"`
	}
	if err := c.doJSON(ctx, cfg, path, &ocResp); err != nil {
		return nil, err
	}

	sort.Slice(ocResp.OnCalls, func(i, j int) bool {
		if ocResp.OnCalls[i].EscalationLevel != ocResp.OnCalls[j].EscalationLevel {
			return ocResp.OnCalls[i].EscalationLevel < ocResp.OnCalls[j].EscalationLevel
		}
		return ocResp.OnCalls[i].Start < ocResp.OnCalls[j].Start
	})

	var out []roster.RosterRecord
	for _, oc := range ocResp.OnCalls {
		email := strings.ToLower(strings.TrimSpace(oc.User.Email))
		if email == "" && oc.User.ID != "" {
			email = c.lookupUserEmail(ctx, cfg, oc.User.ID)
		}
		startT, _ := time.Parse(time.RFC3339, oc.Start)
		endT, _ := time.Parse(time.RFC3339, oc.End)
		pos := levelToPosition(oc.EscalationLevel)
		disp := oc.User.Name
		if disp == "" {
			disp = oc.User.Summary
		}
		out = append(out, roster.RosterRecord{
			ScheduleID:       scheduleID,
			ScheduleName:     schedName,
			ScheduleTimezone: tz,
			Position:         pos,
			Person: roster.RosterPerson{
				HumanID:      email,
				Email:        email,
				DisplayName:  disp,
				NativeUserID: oc.User.ID,
			},
			WindowStart:   startT.UTC(),
			WindowEnd:     endT.UTC(),
			NextHandoffAt: endT.UTC(),
			Source: roster.RosterSource{
				VendorID:         "pagerduty",
				SourceID:         cfg.SourceID,
				NativeScheduleID: scheduleID,
			},
		})
	}
	return out, nil
}

func (c *PagerDutyConnector) EscalationOrder(ctx context.Context, cfg roster.AdapterConfig, scheduleID string) ([]roster.EscalationTarget, error) {
	if cfg.APIBaseURL == "" {
		return nil, errors.New("pagerduty: api_base_url is required")
	}
	var epResp struct {
		EscalationPolicies []struct {
			ID              string `json:"id"`
			EscalationRules []struct {
				DelayMinutes int `json:"escalation_delay_in_minutes"`
				Targets      []struct {
					ID      string `json:"id"`
					Type    string `json:"type"`
					Summary string `json:"summary"`
					Email   string `json:"email"`
				} `json:"targets"`
			} `json:"escalation_rules"`
		} `json:"escalation_policies"`
	}
	if err := c.doJSON(ctx, cfg, "/escalation_policies?schedule_id="+scheduleID, &epResp); err != nil {
		return nil, err
	}
	var out []roster.EscalationTarget
	level := 1
	for _, ep := range epResp.EscalationPolicies {
		for _, rule := range ep.EscalationRules {
			for _, t := range rule.Targets {
				email := strings.ToLower(strings.TrimSpace(t.Email))
				if email == "" && t.ID != "" {
					email = c.lookupUserEmail(ctx, cfg, t.ID)
				}
				out = append(out, roster.EscalationTarget{
					Level:        level,
					Position:     levelToPosition(level),
					DelayMinutes: rule.DelayMinutes,
					Person: roster.RosterPerson{
						HumanID:      email,
						Email:        email,
						DisplayName:  t.Summary,
						NativeUserID: t.ID,
					},
				})
				level++
			}
		}
	}
	return out, nil
}

func (c *PagerDutyConnector) WatchChanges(ctx context.Context, cfg roster.AdapterConfig, scheduleID string, _ time.Time) ([]roster.RosterChange, error) {
	cur, err := c.ResolveCurrent(ctx, cfg, scheduleID)
	if err != nil {
		return nil, err
	}
	return []roster.RosterChange{{
		ScheduleID: scheduleID,
		Position:   cur.Position,
		Kind:       "handoff",
		Current:    &cur.Person,
		OccurredAt: time.Now().UTC(),
		Record:     cur,
	}}, nil
}

func (c *PagerDutyConnector) lookupUserEmail(ctx context.Context, cfg roster.AdapterConfig, userID string) string {
	var uResp struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := c.doJSON(ctx, cfg, "/users/"+userID, &uResp); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(uResp.User.Email))
}

func (c *PagerDutyConnector) doJSON(ctx context.Context, cfg roster.AdapterConfig, path string, out any) error {
	u := strings.TrimRight(cfg.APIBaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.pagerduty+json;version=2")
	if tok := ResolveSecretRef(cfg.SecretRef); tok != "" {
		req.Header.Set("Authorization", "Token token="+tok)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pagerduty %s returned HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func levelToPosition(level int) string {
	switch level {
	case 0, 1:
		return "primary"
	case 2:
		return "secondary"
	default:
		return fmt.Sprintf("level_%d", level)
	}
}

func toAdapterConfig(cfg Config) roster.AdapterConfig {
	return roster.AdapterConfig{
		SourceID:            cfg.SourceID,
		VendorID:            cfg.VendorID,
		APIBaseURL:          cfg.APIBaseURL,
		SecretRef:           cfg.SecretRef,
		PollIntervalSeconds: cfg.PollIntervalSeconds,
		ExtraConfig:         cfg.ExtraConfig,
	}
}
