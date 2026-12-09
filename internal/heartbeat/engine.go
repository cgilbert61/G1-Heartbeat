package heartbeat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

const (
	SignalClassIdPPresence     = registry.SignalClassIdPPresence
	SignalClassPrivilegedVault = registry.SignalClassPrivilegedVault
	SignalClassOnCallRoster    = registry.SignalClassOnCallRoster
)

// TransportMode explicitly labels how a signal arrived. Polling is always labelled polling.
type TransportMode string

const (
	TransportSSFCAEPPush TransportMode = "ssf_caep_push"
	TransportWebhookPush TransportMode = "webhook_push"
	TransportPollAPI     TransportMode = "poll_api"
	TransportSyslogCEF   TransportMode = "syslog_cef"
)

// EventKind classifies the normalized presence or standing event.
type EventKind string

const (
	EventPresenceFresh       EventKind = "presence_fresh"
	EventSessionRevoked      EventKind = "session_revoked"
	EventHumanSuspended      EventKind = "human_suspended"
	EventHumanOffboarded     EventKind = "human_offboarded"
	EventEntitlementsChanged EventKind = "entitlements_changed"
	EventVaultSessionStarted EventKind = "vault_session_started"
	EventVaultSessionEnded   EventKind = "vault_session_ended"
)

// SignalEvent is the vendor-neutral presence/standing event emitted by any connector.
type SignalEvent struct {
	SourceID           string        `json:"source_id"`
	VendorID           string        `json:"vendor_id"`
	HumanID            string        `json:"human_id"`
	SignalClass        string        `json:"signal_class"` // "idp_presence" | "privileged_vault_session"
	TransportMode      TransportMode `json:"transport_mode"`
	IsPolling          bool          `json:"is_polling"`
	PublishedLatencyMs int           `json:"published_latency_ms"`
	EventKind          EventKind     `json:"event_kind"`
	Entitlements       []string      `json:"entitlements,omitempty"`
	TTLSeconds         int           `json:"ttl_seconds,omitempty"`
	OccurredAt         time.Time     `json:"occurred_at"`
	RawEventID         string        `json:"raw_event_id,omitempty"`
	Reason             string        `json:"reason,omitempty"`
}

// State represents the stored freshness record for a human from a specific source.
type State struct {
	HumanID            string        `json:"human_id"`
	SourceID           string        `json:"source_id"`
	VendorID           string        `json:"vendor_id"`
	SignalClass        string        `json:"signal_class"`
	TransportMode      TransportMode `json:"transport_mode"`
	IsPolling          bool          `json:"is_polling"`
	PublishedLatencyMs int           `json:"published_latency_ms"`
	Status             string        `json:"status"` // "fresh" | "stale" | "revoked" | "suspended" | "offboarded"
	Entitlements       []string      `json:"entitlements"`
	LastSignalAt       time.Time     `json:"last_signal_at"`
	ExpiresAt          time.Time     `json:"expires_at"`
	LastEventKind      string        `json:"last_event_kind"`
	RemainingSeconds   int64         `json:"remaining_seconds"`
}

// LossHandler is invoked whenever a human's heartbeat is revoked, suspended, offboarded, or expires.
type LossHandler func(ctx context.Context, humanID, reason string)

// Engine tracks per-human presence freshness and enforces SignalClass isolation.
type Engine struct {
	store       storage.Backend
	log         *evidence.Logger
	defaultTTL  time.Duration
	mu          sync.RWMutex
	lossHandler LossHandler
}

// NewEngine creates a Heartbeat Engine.
func NewEngine(store storage.Backend, log *evidence.Logger, defaultTTL time.Duration) *Engine {
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	return &Engine{
		store:      store,
		log:        log,
		defaultTTL: defaultTTL,
	}
}

// SetLossHandler registers the callback (typically Grant Service's KillGrantsForHuman)
// triggered on heartbeat loss, revocation, or TTL expiration.
func (e *Engine) SetLossHandler(fn LossHandler) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lossHandler = fn
}

func hbKey(humanID, sourceID string) string { return humanID + "\x00" + sourceID }

// Ingest processes a normalized SignalEvent from any connector (SSF/CAEP, webhook, poll, syslog).
func (e *Engine) Ingest(ctx context.Context, ev SignalEvent) (*State, error) {
	if ev.HumanID == "" {
		return nil, errors.New("signal event missing human_id")
	}
	if ev.SourceID == "" {
		return nil, errors.New("signal event missing source_id")
	}
	if ev.VendorID == "" {
		ev.VendorID = "custom"
	}
	if ev.SignalClass != registry.SignalClassIdPPresence && ev.SignalClass != registry.SignalClassPrivilegedVault && ev.SignalClass != registry.SignalClassOnCallRoster {
		return nil, fmt.Errorf("invalid signal_class %q", ev.SignalClass)
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if ev.TransportMode == TransportPollAPI {
		ev.IsPolling = true
	}

	ttl := e.defaultTTL
	if ev.TTLSeconds > 0 {
		ttl = time.Duration(ev.TTLSeconds) * time.Second
	}

	var status string
	var expiresAt time.Time
	var isLoss bool
	var lossReason string

	switch ev.EventKind {
	case EventPresenceFresh, EventVaultSessionStarted, EventEntitlementsChanged:
		status = "fresh"
		expiresAt = ev.OccurredAt.Add(ttl)
	case EventSessionRevoked, EventVaultSessionEnded:
		status = "revoked"
		expiresAt = ev.OccurredAt
		isLoss = true
		lossReason = fmt.Sprintf("%s:%s", ev.VendorID, ev.EventKind)
	case EventHumanSuspended:
		status = "suspended"
		expiresAt = ev.OccurredAt
		isLoss = true
		lossReason = fmt.Sprintf("%s:human_suspended", ev.VendorID)
	case EventHumanOffboarded:
		status = "offboarded"
		expiresAt = ev.OccurredAt
		isLoss = true
		lossReason = fmt.Sprintf("%s:human_offboarded", ev.VendorID)
	default:
		return nil, fmt.Errorf("unsupported event_kind %q", ev.EventKind)
	}
	if ev.Reason != "" && isLoss {
		lossReason = ev.Reason
	}

	st := State{
		HumanID:            ev.HumanID,
		SourceID:           ev.SourceID,
		VendorID:           ev.VendorID,
		SignalClass:        ev.SignalClass,
		TransportMode:      ev.TransportMode,
		IsPolling:          ev.IsPolling,
		PublishedLatencyMs: ev.PublishedLatencyMs,
		Status:             status,
		Entitlements:       ev.Entitlements,
		LastSignalAt:       ev.OccurredAt.UTC(),
		ExpiresAt:          expiresAt.UTC(),
		LastEventKind:      string(ev.EventKind),
	}

	key := hbKey(ev.HumanID, ev.SourceID)
	err := e.store.Write(func(snap *storage.StateSnapshot) error {
		if len(st.Entitlements) == 0 {
			var prev State
			if err := storage.GetJSON(snap.Heartbeats, key, &prev); err == nil && len(prev.Entitlements) > 0 {
				st.Entitlements = prev.Entitlements
			}
		}
		if st.Entitlements == nil {
			st.Entitlements = []string{}
		}
		return storage.PutJSON(snap.Heartbeats, key, st)
	})
	if err != nil {
		return nil, fmt.Errorf("upsert heartbeat state: %w", err)
	}

	eventType := "heartbeat.received"
	if isLoss {
		eventType = "heartbeat.revoked"
	}
	_, _ = e.log.Append(ctx, evidence.Record{
		EventType:   eventType,
		HumanID:     ev.HumanID,
		ConnectorID: ev.SourceID,
		SignalClass: ev.SignalClass,
		Payload: map[string]any{
			"vendor_id":            ev.VendorID,
			"transport_mode":       ev.TransportMode,
			"is_polling":           ev.IsPolling,
			"published_latency_ms": ev.PublishedLatencyMs,
			"event_kind":           ev.EventKind,
			"status":               status,
			"entitlements":         st.Entitlements,
			"expires_at":           expiresAt.UTC().Format(time.RFC3339Nano),
			"raw_event_id":         ev.RawEventID,
			"reason":               lossReason,
		},
	})

	if isLoss {
		e.notifyLoss(ctx, ev.HumanID, lossReason)
	}

	rem := int64(time.Until(expiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	st.RemainingSeconds = rem
	return &st, nil
}

// CheckFreshness returns a fresh heartbeat for humanID whose SignalClass is explicitly
// permitted by allowedClasses. Enforces Fence #1: a privileged_vault_session is NEVER
// silently substituted for idp_presence.
func (e *Engine) CheckFreshness(_ context.Context, humanID string, allowedClasses []string) (*State, error) {
	if len(allowedClasses) == 0 {
		allowedClasses = []string{registry.SignalClassIdPPresence}
	}
	var candidates []State
	_ = e.store.Read(func(snap *storage.StateSnapshot) error {
		for _, raw := range snap.Heartbeats {
			var st State
			if err := json.Unmarshal(raw, &st); err == nil && st.HumanID == humanID {
				candidates = append(candidates, st)
			}
		}
		return nil
	})
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ExpiresAt.After(candidates[j].ExpiresAt) })

	now := time.Now().UTC()
	var sawWrongClass bool
	var sawRevokedOrStale string

	for i := range candidates {
		st := &candidates[i]
		if st.Status != "fresh" {
			sawRevokedOrStale = st.Status
			continue
		}
		if !now.Before(st.ExpiresAt) {
			sawRevokedOrStale = "expired"
			continue
		}
		if !slices.Contains(allowedClasses, st.SignalClass) {
			sawWrongClass = true
			continue
		}
		rem := int64(time.Until(st.ExpiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		st.RemainingSeconds = rem
		return st, nil
	}

	if sawWrongClass {
		return nil, fmt.Errorf("no fresh heartbeat in required signal classes %v (privileged vault session is never substituted for idp_presence)", allowedClasses)
	}
	if sawRevokedOrStale != "" {
		return nil, fmt.Errorf("human %q heartbeat is not fresh (status: %s)", humanID, sawRevokedOrStale)
	}
	return nil, fmt.Errorf("no heartbeat signal recorded for human %q", humanID)
}

// CheckStanding evaluates humanID against allowedClasses according to the standing class mode:
//   - requireActiveSession == true: strict live-session mode ("on the wire") — delegates to CheckFreshness.
//   - requireActiveSession == false (DEFAULT): good company standing — requires a known IdP standing record
//     in allowedClasses that is NOT suspended or offboarded (normal session logoff or idle TTL expiry does
//     NOT revoke company standing). Fence #1 is still strictly enforced.
func (e *Engine) CheckStanding(ctx context.Context, humanID string, allowedClasses []string, requireActiveSession bool) (*State, error) {
	if requireActiveSession {
		return e.CheckFreshness(ctx, humanID, allowedClasses)
	}
	if len(allowedClasses) == 0 {
		allowedClasses = []string{registry.SignalClassIdPPresence}
	}
	var candidates []State
	_ = e.store.Read(func(snap *storage.StateSnapshot) error {
		for _, raw := range snap.Heartbeats {
			var st State
			if err := json.Unmarshal(raw, &st); err == nil && st.HumanID == humanID {
				candidates = append(candidates, st)
			}
		}
		return nil
	})
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].LastSignalAt.After(candidates[j].LastSignalAt) })

	var sawWrongClass bool
	var bestGood *State
	for i := range candidates {
		st := &candidates[i]
		if !slices.Contains(allowedClasses, st.SignalClass) {
			sawWrongClass = true
			continue
		}
		// Any IdP suspension or offboarding immediately fails company good standing
		if st.Status == "suspended" || st.Status == "offboarded" {
			return nil, fmt.Errorf("human %q is not in good company standing (status: %s)", humanID, st.Status)
		}
		if bestGood == nil {
			cp := *st
			bestGood = &cp
		}
	}
	if bestGood != nil {
		// In good-standing mode, grant expiry is bounded by the standing class max grant TTL,
		// not by an elapsed interactive session clock.
		if !time.Now().UTC().Before(bestGood.ExpiresAt) {
			bestGood.ExpiresAt = time.Now().UTC().Add(e.defaultTTL)
		}
		bestGood.RemainingSeconds = int64(time.Until(bestGood.ExpiresAt).Seconds())
		if bestGood.RemainingSeconds < 0 {
			bestGood.RemainingSeconds = 0
		}
		return bestGood, nil
	}
	if sawWrongClass {
		return nil, fmt.Errorf("no company standing record in required signal classes %v (privileged vault session is never substituted for idp_presence)", allowedClasses)
	}
	return nil, fmt.Errorf("no company standing record found for human %q", humanID)
}

// CheckAllStanding enforces AND conjunction across every signal class in requiredClasses,
// applying requireActiveSession to idp_presence while always requiring fresh shift/vault signals.
func (e *Engine) CheckAllStanding(ctx context.Context, humanID string, requiredClasses []string, requireActiveSession bool) (*State, error) {
	if requireActiveSession {
		return e.CheckAllFresh(ctx, humanID, requiredClasses)
	}
	if len(requiredClasses) == 0 {
		return e.CheckStanding(ctx, humanID, []string{registry.SignalClassIdPPresence}, false)
	}
	var composite *State
	for _, cls := range requiredClasses {
		var st *State
		var err error
		if cls == registry.SignalClassIdPPresence {
			st, err = e.CheckStanding(ctx, humanID, []string{cls}, false)
		} else {
			st, err = e.CheckFreshness(ctx, humanID, []string{cls})
		}
		if err != nil {
			return nil, fmt.Errorf("required signal class %q not satisfied for human %q: %w", cls, humanID, err)
		}
		if composite == nil {
			cp := *st
			composite = &cp
		} else {
			if st.ExpiresAt.Before(composite.ExpiresAt) {
				composite.ExpiresAt = st.ExpiresAt
				composite.RemainingSeconds = st.RemainingSeconds
			}
			if cls == registry.SignalClassIdPPresence && len(st.Entitlements) > 0 {
				composite.Entitlements = st.Entitlements
			}
		}
	}
	return composite, nil
}

// CheckAllFresh enforces AND conjunction across every signal class in requiredClasses.
// Every required class must have a fresh, unexpired heartbeat for humanID.
// Returns a composite State carrying the tightest ExpiresAt across all required classes.
func (e *Engine) CheckAllFresh(ctx context.Context, humanID string, requiredClasses []string) (*State, error) {
	if len(requiredClasses) == 0 {
		return e.CheckFreshness(ctx, humanID, []string{registry.SignalClassIdPPresence})
	}
	var composite *State
	for _, cls := range requiredClasses {
		st, err := e.CheckFreshness(ctx, humanID, []string{cls})
		if err != nil {
			return nil, fmt.Errorf("required signal class %q not fresh for human %q: %w", cls, humanID, err)
		}
		if composite == nil {
			cp := *st
			composite = &cp
		} else {
			if st.ExpiresAt.Before(composite.ExpiresAt) {
				composite.ExpiresAt = st.ExpiresAt
				composite.RemainingSeconds = st.RemainingSeconds
			}
			// Prefer IdP entitlements if present on the IdP heartbeat
			if cls == registry.SignalClassIdPPresence && len(st.Entitlements) > 0 {
				composite.Entitlements = st.Entitlements
			}
		}
	}
	return composite, nil
}

// GetIdPStanding returns the highest-severity IdP presence/standing status recorded for humanID
// ("offboarded", "suspended", "revoked", "fresh", "stale", or "unknown").
// Used by the on-call roster resolver to enforce "IdP wins, always."
func (e *Engine) GetIdPStanding(_ context.Context, humanID string) string {
	var states []State
	_ = e.store.Read(func(snap *storage.StateSnapshot) error {
		for _, raw := range snap.Heartbeats {
			var st State
			if err := json.Unmarshal(raw, &st); err == nil &&
				st.SignalClass == registry.SignalClassIdPPresence &&
				strings.EqualFold(st.HumanID, humanID) {
				states = append(states, st)
			}
		}
		return nil
	})
	if len(states) == 0 {
		return "unknown"
	}
	now := time.Now().UTC()
	// Offboarded / suspended from IdP always takes precedence
	for _, st := range states {
		if st.Status == "offboarded" {
			return "offboarded"
		}
	}
	for _, st := range states {
		if st.Status == "suspended" {
			return "suspended"
		}
	}
	for _, st := range states {
		if st.Status == "fresh" && now.Before(st.ExpiresAt) {
			return "fresh"
		}
	}
	for _, st := range states {
		if st.Status == "revoked" {
			return "revoked"
		}
	}
	return "stale"
}

// List returns all heartbeat states with live remaining TTL calculations.
func (e *Engine) List(_ context.Context) ([]State, error) {
	var out []State
	now := time.Now().UTC()
	err := e.store.Read(func(snap *storage.StateSnapshot) error {
		for _, raw := range snap.Heartbeats {
			var st State
			if err := json.Unmarshal(raw, &st); err == nil {
				if st.Status == "fresh" && !now.Before(st.ExpiresAt) {
					st.Status = "stale"
					st.RemainingSeconds = 0
				} else if st.Status == "fresh" {
					rem := int64(time.Until(st.ExpiresAt).Seconds())
					if rem < 0 {
						rem = 0
					}
					st.RemainingSeconds = rem
				}
				out = append(out, st)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].LastSignalAt.After(out[j].LastSignalAt) })
	return out, err
}

// SweepExpired transitions any fresh heartbeats whose expires_at <= now to "stale",
// records heartbeat.expired in the Evidence Log, and fires the loss handler so in-flight
// grants die within one TTL.
func (e *Engine) SweepExpired(ctx context.Context) (int, error) {
	now := time.Now().UTC()
	var expired []State

	err := e.store.Write(func(snap *storage.StateSnapshot) error {
		for key, raw := range snap.Heartbeats {
			var st State
			if err := json.Unmarshal(raw, &st); err != nil {
				continue
			}
			if st.Status == "fresh" && !now.Before(st.ExpiresAt) {
				st.Status = "stale"
				expired = append(expired, st)
				_ = storage.PutJSON(snap.Heartbeats, key, st)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}

	for _, r := range expired {
		_, _ = e.log.Append(ctx, evidence.Record{
			EventType:   "heartbeat.expired",
			HumanID:     r.HumanID,
			ConnectorID: r.SourceID,
			SignalClass: r.SignalClass,
			Payload: map[string]any{
				"vendor_id": r.VendorID,
				"reason":    "heartbeat_ttl_expired",
			},
		})
		e.notifyLoss(ctx, r.HumanID, "heartbeat_ttl_expired")
	}
	return len(expired), nil
}

// StartSweeper runs SweepExpired on a ticker until ctx is cancelled.
func (e *Engine) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = e.SweepExpired(ctx)
			}
		}
	}()
}

func (e *Engine) notifyLoss(ctx context.Context, humanID, reason string) {
	e.mu.RLock()
	h := e.lossHandler
	e.mu.RUnlock()
	if h != nil {
		h(ctx, humanID, reason)
	}
}
