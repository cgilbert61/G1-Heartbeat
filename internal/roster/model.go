package roster

import (
	"context"
	"time"
)

const (
	ResolutionResolved        = "resolved"
	ResolutionUnattached      = "unattached"
	ResolutionStaleIdPRevoked = "stale_idp_revoked"

	// RFC 8417 SSF/CAEP-shaped G1 Heartbeat duty event URIs.
	EventTypeDutyAssumed      = "https://schemas.g1163rt.ai/secevent/heartbeat/event-type/duty-assumed"
	EventTypeDutyRelinquished = "https://schemas.g1163rt.ai/secevent/heartbeat/event-type/duty-relinquished"
)

// RosterSource identifies the upstream scheduling system for a RosterRecord.
type RosterSource struct {
	VendorID         string `json:"vendor_id"`
	SourceID         string `json:"source_id"`
	NativeScheduleID string `json:"native_schedule_id"`
}

// RosterPerson represents an on-call responder resolved against the customer's IdP.
type RosterPerson struct {
	HumanID          string `json:"human_id"` // Normalized join key (default lowercase email)
	Email            string `json:"email,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	NativeUserID     string `json:"native_user_id,omitempty"`
	ResolutionStatus string `json:"resolution_status"` // "resolved" | "unattached" | "stale_idp_revoked"
}

// EscalationTarget is a single ordered responder in a schedule's escalation chain.
type EscalationTarget struct {
	Level       int          `json:"level"`
	Position    string       `json:"position"` // "primary", "secondary", "level_3", ...
	Person      RosterPerson `json:"person"`
	DelayMinutes int         `json:"delay_minutes,omitempty"`
}

// ScheduleSummary is a staged schedule entry discovered from a roster connector.
// Schedules land staged with zero authority until a delegation explicitly names them.
type ScheduleSummary struct {
	SourceID         string `json:"source_id"`
	VendorID         string `json:"vendor_id"`
	ScheduleID       string `json:"schedule_id"`
	ScheduleName     string `json:"schedule_name"`
	ScheduleTimezone string `json:"schedule_timezone"` // IANA timezone (e.g. "America/New_York")
	NativeScheduleID string `json:"native_schedule_id"`
	Status           string `json:"status"` // "staged" | "bound"
	LastSyncedAt     string `json:"last_synced_at,omitempty"`
}

// RosterRecord is the canonical on-call duty state for a schedule and position.
// All wire timestamps are UTC (RFC 3339); the schedule's IANA timezone is carried in ScheduleTimezone.
type RosterRecord struct {
	ScheduleID       string             `json:"schedule_id"`
	ScheduleName     string             `json:"schedule_name"`
	ScheduleTimezone string             `json:"schedule_timezone"`
	Position         string             `json:"position"` // "primary", "secondary", "nth"
	Person           RosterPerson       `json:"person"`
	WindowStart      time.Time          `json:"window_start"`    // UTC RFC 3339
	WindowEnd        time.Time          `json:"window_end"`      // UTC RFC 3339
	NextHandoffAt    time.Time          `json:"next_handoff_at"` // UTC RFC 3339
	EscalationOrder  []EscalationTarget `json:"escalation_order"`
	Source           RosterSource       `json:"source"`
}

// RosterChange describes a detected handoff, override, or mid-shift removal.
type RosterChange struct {
	ScheduleID   string       `json:"schedule_id"`
	Position     string       `json:"position"`
	Kind         string       `json:"kind"` // "handoff" | "override" | "removed"
	Previous     *RosterPerson `json:"previous,omitempty"`
	Current      *RosterPerson `json:"current,omitempty"`
	OccurredAt   time.Time    `json:"occurred_at"`
	Record       *RosterRecord `json:"record,omitempty"`
}

// AdapterConfig carries non-secret connection parameters and runtime secret ref for RosterAdapter calls.
type AdapterConfig struct {
	SourceID            string
	VendorID            string
	APIBaseURL          string
	SecretRef           string
	PollIntervalSeconds int
	ExtraConfig         map[string]string
}

// RosterAdapter is implemented by all 5 on-call roster connectors:
// PagerDuty (reference), incident.io, Rootly, FireHydrant, and ServiceNow.
type RosterAdapter interface {
	ListSchedules(ctx context.Context, cfg AdapterConfig) ([]ScheduleSummary, error)
	ResolveCurrent(ctx context.Context, cfg AdapterConfig, scheduleID string) (*RosterRecord, error)
	ListShifts(ctx context.Context, cfg AdapterConfig, scheduleID string, horizon time.Duration) ([]RosterRecord, error)
	EscalationOrder(ctx context.Context, cfg AdapterConfig, scheduleID string) ([]EscalationTarget, error)
	WatchChanges(ctx context.Context, cfg AdapterConfig, scheduleID string, since time.Time) ([]RosterChange, error)
}
