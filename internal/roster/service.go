package roster

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

// RelinquishHandler is called when a human relinquishes duty (scheduled handoff or
// unscheduled mid-shift removal) so active grants for that schedule die immediately.
type RelinquishHandler func(ctx context.Context, sourceID, scheduleID, humanID, reason string)

// Service manages staged on-call schedules, IdP-wins identity resolution,
// RFC 8417 SSF/CAEP duty event logging, and live schedule-to-human resolution.
type Service struct {
	store     storage.Backend
	keys      *crypto.KeyRing
	hb        *heartbeat.Engine
	ev        *evidence.Logger
	mu        sync.RWMutex
	onRelinq  RelinquishHandler
	// Optional known IdP directory emails/IDs (in addition to live IdP heartbeats)
	knownHumans map[string]bool
	joinKey     string // default "email" (lowercase email)
}

// NewService constructs a Roster Service.
func NewService(store storage.Backend, keys *crypto.KeyRing, hb *heartbeat.Engine, ev *evidence.Logger) *Service {
	return &Service{
		store:       store,
		keys:        keys,
		hb:          hb,
		ev:          ev,
		knownHumans: make(map[string]bool),
		joinKey:     "email",
	}
}

// SetRelinquishHandler wires the callback (e.g. Grant Service's KillGrantsForSchedule)
// invoked on duty relinquishment or mid-shift removal.
func (s *Service) SetRelinquishHandler(fn RelinquishHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onRelinq = fn
}

// RegisterKnownIdPHuman registers a known IdP human identifier (normalized lowercase)
// for identity resolution alongside live IdP heartbeats.
func (s *Service) RegisterKnownIdPHuman(humanID string) {
	id := strings.ToLower(strings.TrimSpace(humanID))
	if id == "" {
		return
	}
	s.mu.Lock()
	s.knownHumans[id] = true
	s.mu.Unlock()
}

// ResolvePerson resolves a roster responder against the IdP.
// IdP wins, always:
//   - If IdP standing is "offboarded" or "suspended" -> ResolutionStaleIdPRevoked
//   - If no IdP heartbeat record AND not in knownHumans -> ResolutionUnattached
//   - Otherwise -> ResolutionResolved
func (s *Service) ResolvePerson(ctx context.Context, p RosterPerson) RosterPerson {
	joinVal := strings.ToLower(strings.TrimSpace(p.Email))
	if joinVal == "" {
		joinVal = strings.ToLower(strings.TrimSpace(p.HumanID))
	}
	p.HumanID = joinVal
	if joinVal == "" {
		p.ResolutionStatus = ResolutionUnattached
		return p
	}

	standing := s.hb.GetIdPStanding(ctx, joinVal)
	switch standing {
	case "offboarded", "suspended":
		p.ResolutionStatus = ResolutionStaleIdPRevoked
		return p
	case "fresh", "stale", "revoked":
		p.ResolutionStatus = ResolutionResolved
		return p
	}

	s.mu.RLock()
	known := s.knownHumans[joinVal]
	s.mu.RUnlock()
	if known {
		p.ResolutionStatus = ResolutionResolved
		return p
	}
	p.ResolutionStatus = ResolutionUnattached
	return p
}

// ResolveRecord resolves both the primary Person and every target in EscalationOrder.
func (s *Service) ResolveRecord(ctx context.Context, rec *RosterRecord) *RosterRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.WindowStart = cp.WindowStart.UTC()
	cp.WindowEnd = cp.WindowEnd.UTC()
	cp.NextHandoffAt = cp.NextHandoffAt.UTC()
	if cp.Position == "" {
		cp.Position = "primary"
	}
	cp.Person = s.ResolvePerson(ctx, cp.Person)
	if len(cp.EscalationOrder) > 0 {
		chain := make([]EscalationTarget, len(cp.EscalationOrder))
		for i, t := range cp.EscalationOrder {
			t.Person = s.ResolvePerson(ctx, t.Person)
			chain[i] = t
		}
		cp.EscalationOrder = chain
	}
	return &cp
}

// StageSchedules persists discovered schedules in "staged" status (zero authority
// until a delegation explicitly names the schedule).
func (s *Service) StageSchedules(ctx context.Context, sourceID, vendorID string, schedules []ScheduleSummary) (int, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	added := 0
	for _, sc := range schedules {
		if strings.TrimSpace(sc.ScheduleID) == "" {
			continue
		}
		sc.SourceID = sourceID
		sc.VendorID = vendorID
		if sc.NativeScheduleID == "" {
			sc.NativeScheduleID = sc.ScheduleID
		}
		sc.LastSyncedAt = now
		key := schedKey(sourceID, sc.ScheduleID)

		var isNew bool
		err := s.store.Write(func(st *storage.StateSnapshot) error {
			var prev ScheduleSummary
			if err := storage.GetJSON(st.RosterSchedules, key, &prev); err == nil {
				sc.Status = prev.Status
			} else {
				sc.Status = "staged"
				isNew = true
			}
			return storage.PutJSON(st.RosterSchedules, key, sc)
		})
		if err != nil {
			return added, err
		}
		if isNew {
			added++
			_, _ = s.ev.Append(ctx, evidence.Record{
				EventType:   "roster.schedule_staged",
				ConnectorID: sourceID,
				SignalClass: registry.SignalClassOnCallRoster,
				Payload: map[string]any{
					"source_id":          sc.SourceID,
					"vendor_id":          sc.VendorID,
					"schedule_id":        sc.ScheduleID,
					"schedule_name":      sc.ScheduleName,
					"schedule_timezone":  sc.ScheduleTimezone,
					"native_schedule_id": sc.NativeScheduleID,
					"status":             sc.Status,
					"last_synced_at":     sc.LastSyncedAt,
				},
			})
		}
	}
	return added, nil
}

// ListSchedules returns all staged and bound schedules.
func (s *Service) ListSchedules(_ context.Context) ([]ScheduleSummary, error) {
	var out []ScheduleSummary
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.RosterSchedules {
			var sc ScheduleSummary
			if json.Unmarshal(raw, &sc) == nil {
				out = append(out, sc)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceID != out[j].SourceID {
			return out[i].SourceID < out[j].SourceID
		}
		return out[i].ScheduleID < out[j].ScheduleID
	})
	return out, err
}

// ListRosterStates returns all current persisted RosterRecords with live IdP re-resolution.
// IMPORTANT: Never call ResolveRecord inside s.store.Read — ResolveRecord calls
// s.hb.GetIdPStanding -> s.store.Read, and recursive sync.RWMutex.RLock deadlocks
// the moment any concurrent goroutine calls s.store.Write!
func (s *Service) ListRosterStates(ctx context.Context) ([]RosterRecord, error) {
	var rawRecords []RosterRecord
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.RosterStates {
			var rr RosterRecord
			if json.Unmarshal(raw, &rr) == nil {
				rawRecords = append(rawRecords, rr)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]RosterRecord, 0, len(rawRecords))
	for i := range rawRecords {
		out = append(out, *s.ResolveRecord(ctx, &rawRecords[i]))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ScheduleID < out[j].ScheduleID
	})
	return out, nil
}

// ApplyRosterRecord reconciles an updated RosterRecord, emitting RFC 8417 SSF/CAEP-shaped
// signed SET payloads for duty-assumed and duty-relinquished, updating oncall_roster
// heartbeats (clamped to window_end), and firing RelinquishHandler on handoff or removal.
func (s *Service) ApplyRosterRecord(ctx context.Context, raw *RosterRecord) (*RosterRecord, error) {
	if raw == nil {
		return nil, fmt.Errorf("roster record is nil")
	}
	rec := s.ResolveRecord(ctx, raw)
	key := stateKey(rec.Source.SourceID, rec.ScheduleID, rec.Position)

	var prev *RosterRecord
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		var p RosterRecord
		if err := storage.GetJSON(st.RosterStates, key, &p); err == nil {
			prev = &p
		}
		return nil
	})

	// Detect outgoing responder relinquishing duty (handoff or mid-shift removal)
	if prev != nil && prev.Person.HumanID != "" &&
		(!strings.EqualFold(prev.Person.HumanID, rec.Person.HumanID) || rec.Person.ResolutionStatus == ResolutionStaleIdPRevoked) {
		reason := "scheduled_handoff"
		if rec.Person.HumanID == "" {
			reason = "mid_shift_removal"
		} else if rec.Person.ResolutionStatus == ResolutionStaleIdPRevoked {
			reason = "idp_revoked_override"
		}
		s.emitDutyEvent(ctx, EventTypeDutyRelinquished, prev, reason)
		_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
			SourceID:           rec.Source.SourceID,
			VendorID:           rec.Source.VendorID,
			HumanID:            prev.Person.HumanID,
			SignalClass:        registry.SignalClassOnCallRoster,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: 60000,
			EventKind:          heartbeat.EventSessionRevoked,
			Reason:             "duty_relinquished:" + reason,
		})
		s.notifyRelinquish(ctx, rec.Source.SourceID, rec.ScheduleID, prev.Person.HumanID, "duty_relinquished:"+reason)
	}

	// Persist current canonical state
	if err := s.store.Write(func(st *storage.StateSnapshot) error {
		return storage.PutJSON(st.RosterStates, key, rec)
	}); err != nil {
		return nil, err
	}

	// Emit duty-assumed & fresh oncall_roster heartbeat when resolved and within shift window
	now := time.Now().UTC()
	if rec.Person.HumanID != "" && rec.Person.ResolutionStatus == ResolutionResolved && now.Before(rec.WindowEnd) {
		changed := prev == nil || !strings.EqualFold(prev.Person.HumanID, rec.Person.HumanID) || !prev.WindowStart.Equal(rec.WindowStart)
		if changed {
			s.emitDutyEvent(ctx, EventTypeDutyAssumed, rec, "duty_assumed")
		}
		ttlSec := int(time.Until(rec.WindowEnd).Seconds())
		if ttlSec < 1 {
			ttlSec = 1
		}
		_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
			SourceID:           rec.Source.SourceID,
			VendorID:           rec.Source.VendorID,
			HumanID:            rec.Person.HumanID,
			SignalClass:        registry.SignalClassOnCallRoster,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: 60000,
			EventKind:          heartbeat.EventPresenceFresh,
			TTLSeconds:         ttlSec,
			OccurredAt:         now,
			Reason:             "oncall_duty:" + rec.ScheduleID,
		})
	}
	return rec, nil
}

// RelinquishSchedule explicitly ends duty for a schedule/position (e.g., unscheduled mid-shift
// removal detected by WatchChanges), killing active grants for that schedule immediately.
func (s *Service) RelinquishSchedule(ctx context.Context, sourceID, scheduleID, position, reason string) error {
	if position == "" {
		position = "primary"
	}
	key := stateKey(sourceID, scheduleID, position)
	var prev *RosterRecord
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		var p RosterRecord
		if err := storage.GetJSON(st.RosterStates, key, &p); err == nil {
			prev = &p
		}
		return nil
	})
	if prev == nil {
		return nil
	}
	if reason == "" {
		reason = "mid_shift_removal"
	}
	s.emitDutyEvent(ctx, EventTypeDutyRelinquished, prev, reason)
	if prev.Person.HumanID != "" {
		_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
			SourceID:           sourceID,
			VendorID:           prev.Source.VendorID,
			HumanID:            prev.Person.HumanID,
			SignalClass:        registry.SignalClassOnCallRoster,
			TransportMode:      heartbeat.TransportPollAPI,
			IsPolling:          true,
			PublishedLatencyMs: 60000,
			EventKind:          heartbeat.EventSessionRevoked,
			Reason:             "duty_relinquished:" + reason,
		})
	}
	_ = s.store.Write(func(st *storage.StateSnapshot) error {
		delete(st.RosterStates, key)
		return nil
	})
	s.notifyRelinquish(ctx, sourceID, scheduleID, prev.Person.HumanID, "duty_relinquished:"+reason)
	return nil
}

// ResolveActiveForSchedule returns the current RosterRecord for (sourceID, scheduleID, position),
// re-validating IdP standing on every call so an offboarded/suspended IdP user is immediately
// flagged stale_idp_revoked and refused (IdP wins, always).
func (s *Service) ResolveActiveForSchedule(ctx context.Context, sourceID, scheduleID, position string) (*RosterRecord, error) {
	if position == "" {
		position = "primary"
	}
	key := stateKey(sourceID, scheduleID, position)
	var raw RosterRecord
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		return storage.GetJSON(st.RosterStates, key, &raw)
	})
	if err != nil {
		return nil, fmt.Errorf("no active on-call roster record for %s/%s (%s)", sourceID, scheduleID, position)
	}
	resolved := s.ResolveRecord(ctx, &raw)
	if resolved.Person.ResolutionStatus == ResolutionStaleIdPRevoked {
		return resolved, fmt.Errorf("roster responder %q flagged stale_idp_revoked (IdP offboarded/suspended wins)", resolved.Person.HumanID)
	}
	if resolved.Person.ResolutionStatus != ResolutionResolved || resolved.Person.HumanID == "" {
		return resolved, fmt.Errorf("roster responder %q is unattached to a known IdP identity", resolved.Person.HumanID)
	}
	if !time.Now().UTC().Before(resolved.WindowEnd) {
		return resolved, fmt.Errorf("on-call shift window for %q ended at %s", resolved.Person.HumanID, resolved.WindowEnd.Format(time.RFC3339))
	}
	return resolved, nil
}

// emitDutyEvent writes a signed RFC 8417 SSF/CAEP-shaped SET inside the WORM Evidence Log.
func (s *Service) emitDutyEvent(ctx context.Context, eventURI string, rec *RosterRecord, reason string) {
	now := time.Now().UTC()
	jti := "set_" + randHex(10)
	setClaims := map[string]any{
		"iss": "https://g1163rt.ai/g1-heartbeat",
		"jti": jti,
		"iat": now.Unix(),
		"sub_id": map[string]any{
			"format": "email",
			"email":  rec.Person.HumanID,
		},
		"events": map[string]any{
			eventURI: map[string]any{
				"event_timestamp":    now.Unix(),
				"reason":             reason,
				"schedule_id":        rec.ScheduleID,
				"schedule_name":      rec.ScheduleName,
				"schedule_timezone":  rec.ScheduleTimezone,
				"position":           rec.Position,
				"window_start":       rec.WindowStart.UTC().Format(time.RFC3339),
				"window_end":         rec.WindowEnd.UTC().Format(time.RFC3339),
				"next_handoff_at":    rec.NextHandoffAt.UTC().Format(time.RFC3339),
				"vendor_id":          rec.Source.VendorID,
				"source_id":          rec.Source.SourceID,
				"native_schedule_id": rec.Source.NativeScheduleID,
			},
		},
	}

	signedSET := s.signSET(setClaims)
	evType := "roster.duty_assumed"
	if eventURI == EventTypeDutyRelinquished {
		evType = "roster.duty_relinquished"
	}
	var recMap map[string]any
	if b, err := json.Marshal(rec); err == nil {
		_ = json.Unmarshal(b, &recMap)
	}
	_, _ = s.ev.Append(ctx, evidence.Record{
		EventType:   evType,
		HumanID:     rec.Person.HumanID,
		ConnectorID: rec.Source.SourceID,
		SignalClass: registry.SignalClassOnCallRoster,
		Payload: map[string]any{
			"set_event_uri": eventURI,
			"set_jti":       jti,
			"set_jwt":       signedSET,
			"set_claims":    setClaims,
			"reason":        reason,
			"roster_record": recMap,
		},
	})
}

func (s *Service) signSET(claims map[string]any) string {
	if s.keys == nil {
		return ""
	}
	active := s.keys.Active()
	hdrBytes, _ := json.Marshal(map[string]any{
		"alg": "EdDSA",
		"typ": "secevent+jwt",
		"kid": active.KeyID,
	})
	payBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := active.SignBytes([]byte(signingInput))
	return signingInput + "." + sig
}

func (s *Service) notifyRelinquish(ctx context.Context, sourceID, scheduleID, humanID, reason string) {
	s.mu.RLock()
	fn := s.onRelinq
	s.mu.RUnlock()
	if fn != nil {
		fn(ctx, sourceID, scheduleID, humanID, reason)
	}
}

func schedKey(sourceID, scheduleID string) string { return sourceID + "\x00" + scheduleID }
func stateKey(sourceID, scheduleID, pos string) string {
	return sourceID + "\x00" + scheduleID + "\x00" + pos
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
