package grants

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

const TokenPrefix = "g1hb"

// Claims is the signed payload inside a per-execution, single-use grant token.
type Claims struct {
	GrantID          string   `json:"jti"`
	DelegationID     string   `json:"delegation_id"`
	AgentID          string   `json:"agent_id"`
	HumanID          string   `json:"human_id"`
	AttenuatedScopes []string `json:"scopes"`
	SignalClass      string   `json:"signal_class"`
	SourceID         string   `json:"source_id"`
	SingleUse        bool     `json:"single_use"`
	IssuedAt         int64    `json:"iat"`
	ExpiresAt        int64    `json:"exp"`
	KeyID            string   `json:"kid"`
}

// Grant represents a persisted grant record in the ledger.
type Grant struct {
	GrantID          string   `json:"grant_id"`
	DelegationID     string   `json:"delegation_id"`
	AgentID          string   `json:"agent_id"`
	HumanID          string   `json:"human_id"`
	AttenuatedScopes []string `json:"attenuated_scopes"`
	SignalClass      string   `json:"signal_class"`
	SourceID         string   `json:"source_id"`
	IssuedAt         string   `json:"issued_at"`
	ExpiresAt        string   `json:"expires_at"`
	Status           string   `json:"status"`
	DeathReason      string   `json:"death_reason,omitempty"`
	DiedAt           string   `json:"died_at,omitempty"`
	Token            string   `json:"token,omitempty"`
}

// MintRequest requests a per-execution, scope-bound grant.
type MintRequest struct {
	DelegationID    string   `json:"delegation_id"`
	AgentID         string   `json:"agent_id"`
	RequestedScopes []string `json:"requested_scopes"`
	TTLSeconds      int      `json:"ttl_seconds,omitempty"`
}

// VerifyRequest is sent by pkg/verifier at the moment of the act.
type VerifyRequest struct {
	Token         string `json:"token"`
	RequiredScope string `json:"required_scope"`
	Consume       bool   `json:"consume"`
	Outcome       string `json:"outcome,omitempty"` // "success" | "failure"
}

// VerifyResponse is the fail-closed decision returned to pkg/verifier.
type VerifyResponse struct {
	Allowed          bool     `json:"allowed"`
	GrantID          string   `json:"grant_id,omitempty"`
	HumanID          string   `json:"human_id,omitempty"`
	AgentID          string   `json:"agent_id,omitempty"`
	AttenuatedScopes []string `json:"attenuated_scopes,omitempty"`
	Reason           string   `json:"reason,omitempty"`
}

// Service mints, verifies, consumes, and kills per-execution grants.
type Service struct {
	store     storage.Backend
	keys      *crypto.KeyRing
	reg       *registry.Service
	hb        *heartbeat.Engine
	rosterSvc *roster.Service
	log       *evidence.Logger
	mu        sync.Mutex
}

// NewService constructs a Grant Service and wires heartbeat-loss death callbacks.
func NewService(store storage.Backend, keys *crypto.KeyRing, reg *registry.Service, hb *heartbeat.Engine, log *evidence.Logger) *Service {
	s := &Service{
		store: store,
		keys:  keys,
		reg:   reg,
		hb:    hb,
		log:   log,
	}
	hb.SetLossHandler(func(ctx context.Context, humanID, reason string) {
		_, _ = s.KillGrantsForHuman(ctx, humanID, reason)
	})
	return s
}

// SetRosterService wires the roster.Service for dynamic schedule resolution,
// shift-clamped expiry, and immediate grant termination on duty relinquishment.
func (s *Service) SetRosterService(rs *roster.Service) {
	s.mu.Lock()
	s.rosterSvc = rs
	s.mu.Unlock()
	if rs != nil {
		rs.SetRelinquishHandler(func(ctx context.Context, sourceID, scheduleID, humanID, reason string) {
			_, _ = s.KillGrantsForSchedule(ctx, sourceID, scheduleID, humanID, reason)
		})
	}
}

// Mint issues a per-execution, single-use, scope-attenuated grant only while
// the bound human's heartbeat is fresh.
func (s *Service) Mint(ctx context.Context, actor string, req MintRequest) (*Grant, error) {
	refuse := func(humanID, reason string) (*Grant, error) {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType: "grant.refused",
			Actor:     actor,
			HumanID:   humanID,
			AgentID:   req.AgentID,
			Payload: map[string]any{
				"delegation_id":    req.DelegationID,
				"requested_scopes": req.RequestedScopes,
				"reason":           reason,
			},
		})
		return nil, errors.New(reason)
	}

	if req.DelegationID == "" || req.AgentID == "" {
		return refuse("", "delegation_id and agent_id are required")
	}
	if len(req.RequestedScopes) == 0 {
		return refuse("", "requested_scopes must be non-empty")
	}

	del, err := s.reg.GetDelegation(ctx, req.DelegationID)
	if err != nil {
		return refuse("", "delegation not found")
	}
	if del.Status != "active" {
		return refuse(del.HumanID, "delegation is revoked")
	}
	if del.AgentID != req.AgentID {
		return refuse(del.HumanID, "agent_id does not match delegation")
	}

	sc, err := s.reg.GetStandingClass(ctx, del.StandingClassID)
	if err != nil {
		return refuse(del.HumanID, "standing class not found")
	}

	// Resolve effective human: static human_id OR dynamic on-call roster schedule
	targetHumanID := del.HumanID
	var shiftWindowEnd time.Time
	if del.IsRosterBacked() {
		if s.rosterSvc == nil {
			return refuse("", "roster service not configured for roster-backed delegation")
		}
		rec, rErr := s.rosterSvc.ResolveActiveForSchedule(ctx, del.RosterSourceID, del.RosterScheduleID, del.RosterPosition)
		if rErr != nil {
			h := ""
			if rec != nil {
				h = rec.Person.HumanID
			}
			return refuse(h, rErr.Error())
		}
		targetHumanID = rec.Person.HumanID
		shiftWindowEnd = rec.WindowEnd.UTC()
		// Fence #4: resolved roster person still checked so an agent can never act for itself
		if strings.EqualFold(del.AgentID, targetHumanID) {
			return refuse(targetHumanID, "resolved roster person matches agent_id (self-authority forbidden)")
		}
		if _, err := s.reg.GetAgent(ctx, targetHumanID); err == nil {
			return refuse(targetHumanID, "resolved roster person matches a registered agent (agent-to-agent self-authority forbidden)")
		}
	}

	// Enforce standing class signal policy (combined with the global EnforceLiveSession switch):
	//   - Default (requireLive == false): human must be in good company standing in their IdP
	//   - Opt-in  (requireLive == true):  human must be actively logged in with a fresh live session
	requireLive := sc.RequireActiveSession || s.reg.GetEnforceLiveSession()
	var hbState *heartbeat.State
	if sc.RequireAllSignalClasses {
		hbState, err = s.hb.CheckAllStanding(ctx, targetHumanID, sc.RequiredSignalClasses, requireLive)
	} else {
		hbState, err = s.hb.CheckStanding(ctx, targetHumanID, sc.RequiredSignalClasses, requireLive)
	}
	if err != nil {
		return refuse(targetHumanID, err.Error())
	}

	// Entitlements at mint: intersect BOTH copies — the delegation's entitlements
	// (registration ceiling) AND the heartbeat record's entitlements (live set, when
	// populated by the identity platform) — plus standing class allowed scopes and
	// requested scopes. Neither copy silently overrides the other.
	var attenuated []string
	for _, r := range req.RequestedScopes {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !scopeCovered(del.Entitlements, r) {
			continue
		}
		if len(hbState.Entitlements) > 0 && !scopeCovered(hbState.Entitlements, r) {
			continue
		}
		if !scopeCovered(sc.AllowedScopes, r) {
			continue
		}
		if !slices.Contains(attenuated, r) {
			attenuated = append(attenuated, r)
		}
	}
	if len(attenuated) == 0 {
		return refuse(targetHumanID, "scope attenuation produced empty intersection")
	}

	now := time.Now().UTC()
	ttl := time.Duration(sc.MaxGrantTTLSeconds) * time.Second
	if req.TTLSeconds > 0 && time.Duration(req.TTLSeconds)*time.Second < ttl {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	expiresAt := now.Add(ttl)
	if requireLive && hbState.ExpiresAt.Before(expiresAt) {
		expiresAt = hbState.ExpiresAt
	}
	// Shift-clamped expiry: no grant outlives the on-call shift window that minted it
	if !shiftWindowEnd.IsZero() && shiftWindowEnd.Before(expiresAt) {
		expiresAt = shiftWindowEnd
	}
	if !expiresAt.After(now) {
		return refuse(targetHumanID, "heartbeat or shift remaining TTL is exhausted")
	}

	activeKey := s.keys.Active()
	grantID := "grt_" + randomHex(10)
	claims := Claims{
		GrantID:          grantID,
		DelegationID:     del.DelegationID,
		AgentID:          del.AgentID,
		HumanID:          targetHumanID,
		AttenuatedScopes: attenuated,
		SignalClass:      hbState.SignalClass,
		SourceID:         hbState.SourceID,
		SingleUse:        true,
		IssuedAt:         now.Unix(),
		ExpiresAt:        expiresAt.Unix(),
		KeyID:            activeKey.KeyID,
	}

	token, err := s.signClaims(activeKey, claims)
	if err != nil {
		return nil, fmt.Errorf("sign grant token: %w", err)
	}

	persisted := Grant{
		GrantID:          grantID,
		DelegationID:     del.DelegationID,
		AgentID:          del.AgentID,
		HumanID:          targetHumanID,
		AttenuatedScopes: attenuated,
		SignalClass:      hbState.SignalClass,
		SourceID:         hbState.SourceID,
		IssuedAt:         now.Format(time.RFC3339Nano),
		ExpiresAt:        expiresAt.Format(time.RFC3339Nano),
		Status:           "active",
	}

	err = s.store.Write(func(st *storage.StateSnapshot) error {
		return storage.PutJSON(st.Grants, grantID, persisted)
	})
	if err != nil {
		return nil, fmt.Errorf("persist grant: %w", err)
	}

	_, _ = s.log.Append(ctx, evidence.Record{
		EventType:   "grant.minted",
		Actor:       actor,
		HumanID:     persisted.HumanID,
		AgentID:     persisted.AgentID,
		GrantID:     persisted.GrantID,
		ConnectorID: persisted.SourceID,
		SignalClass: persisted.SignalClass,
		Payload: map[string]any{
			"delegation_id":        persisted.DelegationID,
			"attenuated_scopes":    persisted.AttenuatedScopes,
			"expires_at":           persisted.ExpiresAt,
			"single_use":           true,
			"connector_is_polling": hbState.IsPolling,
			"published_latency_ms": hbState.PublishedLatencyMs,
		},
	})
	persisted.Token = token
	return &persisted, nil
}

// VerifyAndConsume performs fail-closed verification of a grant token at the moment of the act,
// re-verifies human heartbeat freshness, and atomically consumes single-use grants.
func (s *Service) VerifyAndConsume(ctx context.Context, req VerifyRequest) (*VerifyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	deny := func(humanID, agentID, grantID, reason string) *VerifyResponse {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType: "grant.refused",
			HumanID:   humanID,
			AgentID:   agentID,
			GrantID:   grantID,
			Payload: map[string]any{
				"required_scope": req.RequiredScope,
				"reason":         reason,
			},
		})
		return &VerifyResponse{Allowed: false, GrantID: grantID, HumanID: humanID, AgentID: agentID, Reason: reason}
	}

	claims, err := VerifyTokenWithKeyRing(req.Token, s.keys)
	if err != nil {
		return deny("", "", "", "invalid grant token: "+err.Error()), nil
	}

	if req.RequiredScope != "" && !scopeCovered(claims.AttenuatedScopes, req.RequiredScope) {
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, fmt.Sprintf("scope %q not covered by grant", req.RequiredScope)), nil
	}

	var stored Grant
	err = s.store.Read(func(st *storage.StateSnapshot) error {
		return storage.GetJSON(st.Grants, claims.GrantID, &stored)
	})
	if err != nil {
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, "grant not found in ledger"), nil
	}
	if stored.Status != "active" {
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, fmt.Sprintf("grant is no longer active (status: %s)", stored.Status)), nil
	}

	expTime, _ := time.Parse(time.RFC3339Nano, stored.ExpiresAt)
	if !time.Now().UTC().Before(expTime) {
		stored.Status = "died_expired"
		stored.DeathReason = "clock_ttl_expired"
		stored.DiedAt = time.Now().UTC().Format(time.RFC3339Nano)
		_ = s.store.Write(func(st *storage.StateSnapshot) error {
			return storage.PutJSON(st.Grants, stored.GrantID, stored)
		})
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "grant.died",
			HumanID:     claims.HumanID,
			AgentID:     claims.AgentID,
			GrantID:     claims.GrantID,
			SignalClass: claims.SignalClass,
			Payload:     map[string]any{"reason": "clock_ttl_expired"},
		})
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, "grant expired"), nil
	}

	del, err := s.reg.GetDelegation(ctx, stored.DelegationID)
	if err != nil || del.Status != "active" {
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, "delegation revoked or missing"), nil
	}
	sc, err := s.reg.GetStandingClass(ctx, del.StandingClassID)
	if err != nil {
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, "standing class missing"), nil
	}
	if del.IsRosterBacked() && s.rosterSvc != nil {
		if rec, rErr := s.rosterSvc.ResolveActiveForSchedule(ctx, del.RosterSourceID, del.RosterScheduleID, del.RosterPosition); rErr != nil || !strings.EqualFold(rec.Person.HumanID, claims.HumanID) {
			_, _ = s.killSingleGrantLocked(ctx, claims.GrantID, "roster_duty_changed_at_act")
			return deny(claims.HumanID, claims.AgentID, claims.GrantID, "on-call responder changed or duty ended"), nil
		}
	}
	requireLive := sc.RequireActiveSession || s.reg.GetEnforceLiveSession()
	var checkErr error
	if sc.RequireAllSignalClasses {
		_, checkErr = s.hb.CheckAllStanding(ctx, claims.HumanID, sc.RequiredSignalClasses, requireLive)
	} else {
		_, checkErr = s.hb.CheckStanding(ctx, claims.HumanID, sc.RequiredSignalClasses, requireLive)
	}
	if checkErr != nil {
		_, _ = s.killSingleGrantLocked(ctx, claims.GrantID, "standing_or_heartbeat_lost_at_act")
		return deny(claims.HumanID, claims.AgentID, claims.GrantID, "standing check failed: "+checkErr.Error()), nil
	}

	if req.Consume {
		nextStatus := "consumed_success"
		if req.Outcome == "failure" {
			nextStatus = "consumed_failure"
		}
		var consumed bool
		_ = s.store.Write(func(st *storage.StateSnapshot) error {
			var cur Grant
			if err := storage.GetJSON(st.Grants, claims.GrantID, &cur); err != nil || cur.Status != "active" {
				return nil
			}
			cur.Status = nextStatus
			cur.DeathReason = "single_use_consumed"
			cur.DiedAt = time.Now().UTC().Format(time.RFC3339Nano)
			consumed = true
			return storage.PutJSON(st.Grants, claims.GrantID, cur)
		})
		if !consumed {
			return deny(claims.HumanID, claims.AgentID, claims.GrantID, "grant already consumed"), nil
		}
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "grant.consumed",
			HumanID:     claims.HumanID,
			AgentID:     claims.AgentID,
			GrantID:     claims.GrantID,
			SignalClass: claims.SignalClass,
			Payload: map[string]any{
				"required_scope": req.RequiredScope,
				"status":         nextStatus,
			},
		})
	}

	return &VerifyResponse{
		Allowed:          true,
		GrantID:          claims.GrantID,
		HumanID:          claims.HumanID,
		AgentID:          claims.AgentID,
		AttenuatedScopes: claims.AttenuatedScopes,
	}, nil
}

// Revoke explicitly revokes an active grant.
func (s *Service) Revoke(ctx context.Context, actor, grantID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var g Grant
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		if err := storage.GetJSON(st.Grants, grantID, &g); err != nil {
			return err
		}
		if g.Status != "active" {
			return nil
		}
		g.Status = "revoked"
		g.DeathReason = reason
		g.DiedAt = time.Now().UTC().Format(time.RFC3339Nano)
		return storage.PutJSON(st.Grants, grantID, g)
	})
	if err != nil {
		return err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType:   "grant.died",
		Actor:       actor,
		HumanID:     g.HumanID,
		AgentID:     g.AgentID,
		GrantID:     grantID,
		SignalClass: g.SignalClass,
		Payload:     map[string]any{"status": "revoked", "reason": reason},
	})
	return nil
}

// KillGrantsForSchedule immediately terminates all active grants tied to a roster
// schedule (or outgoing human on that schedule) on handoff or mid-shift removal.
func (s *Service) KillGrantsForSchedule(ctx context.Context, sourceID, scheduleID, humanID, reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Find all delegations bound to (sourceID, scheduleID)
	delIDs := map[string]bool{}
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		for id, raw := range st.Delegations {
			var d registry.Delegation
			if json.Unmarshal(raw, &d) == nil &&
				d.RosterSourceID == sourceID &&
				d.RosterScheduleID == scheduleID {
				delIDs[id] = true
			}
		}
		return nil
	})

	var killed []Grant
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		for id, raw := range st.Grants {
			var g Grant
			if err := json.Unmarshal(raw, &g); err != nil {
				continue
			}
			if g.Status == "active" && (delIDs[g.DelegationID] || (humanID != "" && strings.EqualFold(g.HumanID, humanID) && g.SourceID == sourceID)) {
				g.Status = "died_heartbeat_loss"
				g.DeathReason = reason
				g.DiedAt = nowStr
				killed = append(killed, g)
				_ = storage.PutJSON(st.Grants, id, g)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, g := range killed {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "grant.died",
			HumanID:     g.HumanID,
			AgentID:     g.AgentID,
			GrantID:     g.GrantID,
			ConnectorID: sourceID,
			SignalClass: g.SignalClass,
			Payload:     map[string]any{"status": "died_heartbeat_loss", "reason": reason, "schedule_id": scheduleID},
		})
	}
	return len(killed), nil
}

// isSessionOnlyLoss returns true when the reason represents an interactive session logoff
// or session TTL expiration (NOT a loss of company good standing such as suspension or offboarding).
func isSessionOnlyLoss(reason string) bool {
	r := strings.ToLower(reason)
	if strings.Contains(r, "suspend") || strings.Contains(r, "offboard") ||
		strings.Contains(r, "delegation") || strings.Contains(r, "missing") ||
		strings.Contains(r, "duty_relinquished") || strings.Contains(r, "operator") ||
		strings.Contains(r, "emergency") {
		return false
	}
	return strings.Contains(r, "session_revoked") ||
		strings.Contains(r, "session-revoked") ||
		strings.Contains(r, "ttl_expired") ||
		strings.Contains(r, "vault_session_ended")
}

// KillGrantsForHuman immediately terminates active grants for humanID when their standing
// or live session is lost, recording every authority death in the Evidence Log.
// Session-only losses (logoff / idle TTL expiry) only terminate grants whose standing class
// has RequireActiveSession == true; grants under good-standing (default) survive logoff and
// only die on loss of company standing (suspension, offboarding, revocation, etc.).
func (s *Service) KillGrantsForHuman(ctx context.Context, humanID, reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sessionOnly := isSessionOnlyLoss(reason)
	var killed []Grant
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		for id, raw := range st.Grants {
			var g Grant
			if err := json.Unmarshal(raw, &g); err != nil {
				continue
			}
			if g.HumanID == humanID && g.Status == "active" {
				if sessionOnly && !st.EnforceLiveSession {
					var del registry.Delegation
					if storage.GetJSON(st.Delegations, g.DelegationID, &del) == nil {
						var sc registry.StandingClass
						if storage.GetJSON(st.StandingClasses, del.StandingClassID, &sc) == nil && !sc.RequireActiveSession {
							continue
						}
					}
				}
				g.Status = "died_heartbeat_loss"
				g.DeathReason = reason
				g.DiedAt = nowStr
				killed = append(killed, g)
				_ = storage.PutJSON(st.Grants, id, g)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, g := range killed {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "grant.died",
			HumanID:     g.HumanID,
			AgentID:     g.AgentID,
			GrantID:     g.GrantID,
			SignalClass: g.SignalClass,
			Payload:     map[string]any{"status": "died_heartbeat_loss", "reason": reason},
		})
	}
	return len(killed), nil
}

// KillAllActiveGrants is the emergency freeze/kill-switch action for operators.
func (s *Service) KillAllActiveGrants(ctx context.Context, actor, reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var killed []Grant
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		for id, raw := range st.Grants {
			var g Grant
			if err := json.Unmarshal(raw, &g); err != nil {
				continue
			}
			if g.Status == "active" {
				g.Status = "revoked"
				g.DeathReason = reason
				g.DiedAt = nowStr
				killed = append(killed, g)
				_ = storage.PutJSON(st.Grants, id, g)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, g := range killed {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "grant.died",
			Actor:       actor,
			HumanID:     g.HumanID,
			AgentID:     g.AgentID,
			GrantID:     g.GrantID,
			SignalClass: g.SignalClass,
			Payload:     map[string]any{"status": "revoked", "reason": reason, "emergency_kill": true},
		})
	}
	return len(killed), nil
}

func (s *Service) killSingleGrantLocked(ctx context.Context, grantID, reason string) (bool, error) {
	var killed Grant
	var ok bool
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		var g Grant
		if err := storage.GetJSON(st.Grants, grantID, &g); err != nil || g.Status != "active" {
			return nil
		}
		g.Status = "died_heartbeat_loss"
		g.DeathReason = reason
		g.DiedAt = time.Now().UTC().Format(time.RFC3339Nano)
		killed = g
		ok = true
		return storage.PutJSON(st.Grants, grantID, g)
	})
	if err != nil || !ok {
		return false, err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType:   "grant.died",
		HumanID:     killed.HumanID,
		AgentID:     killed.AgentID,
		GrantID:     killed.GrantID,
		SignalClass: killed.SignalClass,
		Payload:     map[string]any{"status": "died_heartbeat_loss", "reason": reason},
	})
	return true, nil
}

// List returns recent grants (most recent first).
func (s *Service) List(_ context.Context, limit int) ([]Grant, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []Grant
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.Grants {
			var g Grant
			if err := json.Unmarshal(raw, &g); err == nil {
				out = append(out, g)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt > out[j].IssuedAt })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

func (s *Service) signClaims(kp *crypto.KeyPair, c Claims) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := TokenPrefix + "." + encPayload
	sig := kp.SignBytes([]byte(signingInput))
	return signingInput + "." + sig, nil
}

// VerifyTokenWithKeyRing verifies a grant token against any active or retired-overlapping
// key in the KeyRing matching claims.KeyID so in-flight grants survive key rotation.
func VerifyTokenWithKeyRing(token string, ring *crypto.KeyRing) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != TokenPrefix {
		return nil, errors.New("malformed g1hb grant token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}
	pub, ok := ring.PublicKeyByID(c.KeyID)
	if !ok {
		return nil, fmt.Errorf("unknown grant signing key_id %q", c.KeyID)
	}
	signingInput := parts[0] + "." + parts[1]
	if !crypto.VerifyBytes(pub, []byte(signingInput), parts[2]) {
		return nil, errors.New("ed25519 signature verification failed")
	}
	if time.Now().UTC().Unix() > c.ExpiresAt {
		return nil, errors.New("grant token expired")
	}
	return &c, nil
}

// VerifyTokenOffline parses and cryptographically verifies a G1 Heartbeat grant token
// using the server's Ed25519 public key without making a network call.
func VerifyTokenOffline(token string, pub []byte) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != TokenPrefix {
		return nil, errors.New("malformed g1hb grant token")
	}
	signingInput := parts[0] + "." + parts[1]
	if !crypto.VerifyBytes(pub, []byte(signingInput), parts[2]) {
		return nil, errors.New("ed25519 signature verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}
	if time.Now().UTC().Unix() > c.ExpiresAt {
		return nil, errors.New("grant token expired")
	}
	return &c, nil
}

func intersectScopes(allowed, requested []string) []string {
	var out []string
	for _, r := range requested {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if scopeCovered(allowed, r) && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func scopeCovered(allowed []string, target string) bool {
	for _, a := range allowed {
		if a == "*" || a == target {
			return true
		}
		if strings.HasSuffix(a, ":*") {
			prefix := strings.TrimSuffix(a, "*")
			if strings.HasPrefix(target, prefix) {
				return true
			}
		}
	}
	return false
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
