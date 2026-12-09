package registry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

const (
	SignalClassIdPPresence     = "idp_presence"
	SignalClassPrivilegedVault = "privileged_vault_session"
	SignalClassOnCallRoster    = "oncall_roster"
	// DefaultGrantTTLSeconds matches COMBINE defaults (120 seconds).
	DefaultGrantTTLSeconds = 120
	// MaxAllowedGrantTTLSeconds (15 minutes) is shift-change headroom — claimed
	// explicitly per standing class when justified, never by habit.
	MaxAllowedGrantTTLSeconds = 900
)

// Agent represents a registered or staged AI agent runtime/principal.
// Agents synced from vendor connectors land in "staged" status with zero authority
// until an operator confirms them by recording a delegation.
type Agent struct {
	AgentID        string               `json:"agent_id"`
	SigningProfile string               `json:"signing_profile,omitempty"`
	DisplayName    string               `json:"display_name"`
	PublicKeyPEM   string               `json:"public_key_pem,omitempty"`
	Status         string               `json:"status"` // "staged" | "active" | "missing_at_source" | "revoked"
	SourceID       string               `json:"source_id,omitempty"`
	VendorID       string               `json:"vendor_id,omitempty"`
	InventoryClass string               `json:"inventory_class,omitempty"` // "agent" | "account_or_workload" | "manual"
	SponsorHint    string               `json:"sponsor_hint,omitempty"`    // Pre-fills delegation form as a hint; never binds automatically
	LastSyncedAt   string               `json:"last_synced_at,omitempty"`
	CreatedAt      string               `json:"created_at"`
	SignedEnvelope *crypto.DSSEEnvelope `json:"signed_envelope,omitempty"`
}

// StandingClass defines TTLs, required signal classes, conjunction mode, session requirement, and allowed scopes.
// By default (RequireActiveSession == false), authority persists while the named human remains in
// good company standing in their IdP (not suspended/offboarded). Setting RequireActiveSession == true
// enables the optional strict mode where the human must be actively logged in ("on the wire").
type StandingClass struct {
	ClassID                 string               `json:"class_id"`
	SigningProfile          string               `json:"signing_profile,omitempty"`
	Name                    string               `json:"name"`
	Description             string               `json:"description,omitempty"`
	HeartbeatTTLSeconds     int                  `json:"heartbeat_ttl_seconds"`
	MaxGrantTTLSeconds      int                  `json:"max_grant_ttl_seconds"`
	RequiredSignalClasses   []string             `json:"required_signal_classes"`
	RequireAllSignalClasses bool                 `json:"require_all_signal_classes"` // true = AND conjunction across all RequiredSignalClasses
	RequireActiveSession    bool                 `json:"require_active_session"`     // false (default) = company good standing; true = opt-in live session required
	AllowedScopes           []string             `json:"allowed_scopes"`
	CreatedAt               string               `json:"created_at"`
	SignedEnvelope          *crypto.DSSEEnvelope `json:"signed_envelope,omitempty"`
}

// Delegation binds a registered AI agent to either a distinct named human OR an on-call
// roster schedule (mutually exclusive) under a standing class.
type Delegation struct {
	DelegationID     string               `json:"delegation_id"`
	SigningProfile   string               `json:"signing_profile,omitempty"`
	AgentID          string               `json:"agent_id"`
	HumanID          string               `json:"human_id,omitempty"`
	HumanDisplayName string               `json:"human_display_name,omitempty"`
	RosterSourceID   string               `json:"roster_source_id,omitempty"`
	RosterScheduleID string               `json:"roster_schedule_id,omitempty"`
	RosterPosition   string               `json:"roster_position,omitempty"` // defaults to "primary" when roster-backed
	StandingClassID  string               `json:"standing_class_id"`
	Entitlements     []string             `json:"entitlements"`
	Status           string               `json:"status"` // "active" | "revoked" | "suspended_source_missing"
	CreatedAt        string               `json:"created_at"`
	RevokedAt        string               `json:"revoked_at,omitempty"`
	SignedEnvelope   *crypto.DSSEEnvelope `json:"signed_envelope,omitempty"`
}

// IsRosterBacked returns true when this delegation resolves its human dynamically from an on-call schedule.
func (d Delegation) IsRosterBacked() bool {
	return d.RosterSourceID != "" && d.RosterScheduleID != ""
}

// Service manages agents, standing classes, and delegations.
type Service struct {
	store storage.Backend
	log   *evidence.Logger
}

// NewService creates a new Delegation Registry service.
func NewService(store storage.Backend, log *evidence.Logger) *Service {
	return &Service{store: store, log: log}
}

func (s *Service) signDurableRecord(payloadType string, payloadObj any) (*crypto.DSSEEnvelope, error) {
	if s.log == nil || s.log.KeyRing() == nil {
		return nil, nil
	}
	raw, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	env, err := s.log.KeyRing().SignDSSEDual(payloadType, raw)
	if err != nil {
		return nil, err
	}
	return &env, nil
}

// VerifyDurableRecord verifies a signed durable delegation or registry/catalog envelope.
func (s *Service) VerifyDurableRecord(env crypto.DSSEEnvelope, requireDual bool) (crypto.VerifyResult, error) {
	if s.log == nil || s.log.KeyRing() == nil {
		return crypto.VerifyResult{SignatureBasis: crypto.SignatureBasisSingleInvalid}, errors.New("keyring unavailable")
	}
	return s.log.KeyRing().VerifyDSSEWithPolicy(env, requireDual)
}

// EnsureDefaultStandingClass seeds the default standing classes if none exist.
// Note: preserves single-record startup evidence for standard-idp, and registers
// oncall-idp (AND conjunction) and oncall-only (explicit opt-in) directly when needed.
func (s *Service) EnsureDefaultStandingClass(ctx context.Context) error {
	hasStd := false
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		_, hasStd = st.StandingClasses["standard-idp"]
		return nil
	})
	if !hasStd {
		if _, err := s.CreateStandingClass(ctx, "system", StandingClass{
			ClassID:                 "standard-idp",
			Name:                    "Standard IdP Presence (Live Session)",
			Description:             "Opt-in live-session presence class: requires fresh active identity-platform session (idp_presence). Default 120s grant TTL.",
			HeartbeatTTLSeconds:     300,
			MaxGrantTTLSeconds:      DefaultGrantTTLSeconds,
			RequiredSignalClasses:   []string{SignalClassIdPPresence},
			RequireAllSignalClasses: false,
			RequireActiveSession:    true,
			AllowedScopes:           []string{"read:*", "write:tickets", "deploy:staging", "query:metrics"},
		}); err != nil {
			return err
		}
	}
	// Seed good-standing (DEFAULT: company good standing in IdP — does not require active live session),
	// live-session (OPT-IN: requires human actively logged in "on the wire"),
	// oncall-idp (AND conjunction: oncall_roster + idp_presence), and oncall-only (opt-in)
	// directly in state without adding extra startup evidence records (preserving existing 1-record reset tests).
	now := time.Now().UTC().Format(time.RFC3339)
	return s.store.Write(func(st *storage.StateSnapshot) error {
		if _, ok := st.StandingClasses["good-standing"]; !ok {
			_ = storage.PutJSON(st.StandingClasses, "good-standing", StandingClass{
				ClassID:                 "good-standing",
				Name:                    "Company Good Standing (Default)",
				Description:             "Default mode: authority persists while the named human remains in active good company standing in their IdP (does not require an active live session). Dies immediately on suspension, offboarding, or entitlement removal.",
				HeartbeatTTLSeconds:     300,
				MaxGrantTTLSeconds:      DefaultGrantTTLSeconds,
				RequiredSignalClasses:   []string{SignalClassIdPPresence},
				RequireAllSignalClasses: false,
				RequireActiveSession:    false,
				AllowedScopes:           []string{"read:*", "write:tickets", "deploy:staging", "query:metrics", "incident:*"},
				CreatedAt:               now,
			})
		}
		if _, ok := st.StandingClasses["live-session"]; !ok {
			_ = storage.PutJSON(st.StandingClasses, "live-session", StandingClass{
				ClassID:                 "live-session",
				Name:                    "Live Session Presence (Opt-In)",
				Description:             "Optional strict mode: requires the named human to be actively logged in with a fresh live IdP session ('on the wire'). Authority dies on logoff, session revocation, or heartbeat TTL expiry.",
				HeartbeatTTLSeconds:     300,
				MaxGrantTTLSeconds:      DefaultGrantTTLSeconds,
				RequiredSignalClasses:   []string{SignalClassIdPPresence},
				RequireAllSignalClasses: false,
				RequireActiveSession:    true,
				AllowedScopes:           []string{"read:*", "write:tickets", "deploy:staging", "query:metrics", "incident:*"},
				CreatedAt:               now,
			})
		}
		if _, ok := st.StandingClasses["oncall-idp"]; !ok {
			_ = storage.PutJSON(st.StandingClasses, "oncall-idp", StandingClass{
				ClassID:                 "oncall-idp",
				Name:                    "On-Call Roster + IdP Presence (AND)",
				Description:             "Default roster class: requires BOTH fresh oncall_roster AND fresh idp_presence (AND conjunction). Grant expiry clamped to shift window_end.",
				HeartbeatTTLSeconds:     300,
				MaxGrantTTLSeconds:      DefaultGrantTTLSeconds,
				RequiredSignalClasses:   []string{SignalClassOnCallRoster, SignalClassIdPPresence},
				RequireAllSignalClasses: true,
				RequireActiveSession:    true,
				AllowedScopes:           []string{"read:*", "write:tickets", "deploy:staging", "query:metrics", "incident:*"},
				CreatedAt:               now,
			})
		}
		if _, ok := st.StandingClasses["oncall-only"]; !ok {
			_ = storage.PutJSON(st.StandingClasses, "oncall-only", StandingClass{
				ClassID:                 "oncall-only",
				Name:                    "On-Call Roster Only (Opt-In)",
				Description:             "Explicit opt-in class: requires oncall_roster alone (IdP offboarded/suspended still blocks).",
				HeartbeatTTLSeconds:     300,
				MaxGrantTTLSeconds:      DefaultGrantTTLSeconds,
				RequiredSignalClasses:   []string{SignalClassOnCallRoster},
				RequireAllSignalClasses: false,
				RequireActiveSession:    true,
				AllowedScopes:           []string{"read:*", "write:tickets", "query:metrics", "incident:*"},
				CreatedAt:               now,
			})
		}
		return nil
	})
}

// RegisterAgent manually registers an AI agent in the registry.
func (s *Service) RegisterAgent(ctx context.Context, actor string, a Agent) (*Agent, error) {
	a.AgentID = strings.TrimSpace(a.AgentID)
	a.DisplayName = strings.TrimSpace(a.DisplayName)
	if a.AgentID == "" {
		return nil, errors.New("agent_id is required")
	}
	if a.DisplayName == "" {
		a.DisplayName = a.AgentID
	}
	a.Status = "active"
	if a.InventoryClass == "" {
		a.InventoryClass = "manual"
	}
	a.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	a.SigningProfile = crypto.SigningProfileDual
	a.SignedEnvelope = nil
	if env, err := s.signDurableRecord(crypto.PayloadTypeRegistryEntryV1, a); err == nil && env != nil {
		a.SignedEnvelope = env
	}

	err := s.store.Write(func(st *storage.StateSnapshot) error {
		if _, exists := st.Agents[a.AgentID]; exists {
			return fmt.Errorf("agent %q already registered", a.AgentID)
		}
		return storage.PutJSON(st.Agents, a.AgentID, a)
	})
	if err != nil {
		return nil, err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType: "agent.registered",
		Actor:     actor,
		AgentID:   a.AgentID,
		Payload:   map[string]any{"display_name": a.DisplayName, "inventory_class": a.InventoryClass},
	})
	return &a, nil
}

// StageOrUpdateSyncedAgent inserts a newly discovered vendor agent in "staged" status
// (unattached, zero authority, sponsor hint preserved) or refreshes an existing synced agent.
// Returns (addedNew, error).
func (s *Service) StageOrUpdateSyncedAgent(ctx context.Context, a Agent) (bool, error) {
	a.AgentID = strings.TrimSpace(a.AgentID)
	if a.AgentID == "" {
		return false, errors.New("synced agent missing agent_id")
	}
	if a.DisplayName == "" {
		a.DisplayName = a.AgentID
	}
	now := time.Now().UTC().Format(time.RFC3339)
	a.LastSyncedAt = now

	var addedNew bool
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		var existing Agent
		if err := storage.GetJSON(st.Agents, a.AgentID, &existing); err == nil {
			// Update metadata and sync timestamp; never auto-activate a staged agent
			existing.DisplayName = a.DisplayName
			existing.SourceID = a.SourceID
			existing.VendorID = a.VendorID
			existing.InventoryClass = a.InventoryClass
			if a.SponsorHint != "" {
				existing.SponsorHint = a.SponsorHint
			}
			existing.LastSyncedAt = now
			// If previously flagged missing_at_source and now reappeared, return to staged for review
			if existing.Status == "missing_at_source" {
				existing.Status = "staged"
			}
			return storage.PutJSON(st.Agents, existing.AgentID, existing)
		}
		addedNew = true
		a.Status = "staged"
		a.CreatedAt = now
		return storage.PutJSON(st.Agents, a.AgentID, a)
	})
	if err != nil {
		return false, err
	}
	if addedNew {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "agent.staged",
			AgentID:     a.AgentID,
			ConnectorID: a.SourceID,
			Payload: map[string]any{
				"display_name":    a.DisplayName,
				"vendor_id":       a.VendorID,
				"inventory_class": a.InventoryClass,
				"sponsor_hint":    a.SponsorHint,
			},
		})
	}
	return addedNew, nil
}

// ReconcileMissingForSource flags any agent previously synced from sourceID that is absent
// from seenIDs as "missing_at_source" (never silently deleted) and suspends its active
// delegations for operator review.
func (s *Service) ReconcileMissingForSource(ctx context.Context, sourceID string, seenIDs map[string]bool) (missingAgents int, suspendedDels int, affectedHumans []string, err error) {
	var missingList []Agent
	var suspendedList []Delegation
	now := time.Now().UTC().Format(time.RFC3339)

	err = s.store.Write(func(st *storage.StateSnapshot) error {
		missingSet := map[string]bool{}
		for id, raw := range st.Agents {
			var a Agent
			if json.Unmarshal(raw, &a) != nil {
				continue
			}
			if a.SourceID != sourceID {
				continue
			}
			if seenIDs[a.AgentID] {
				continue
			}
			if a.Status == "missing_at_source" || a.Status == "revoked" {
				continue
			}
			a.Status = "missing_at_source"
			missingSet[a.AgentID] = true
			missingList = append(missingList, a)
			_ = storage.PutJSON(st.Agents, id, a)
		}
		if len(missingSet) == 0 {
			return nil
		}
		for delID, raw := range st.Delegations {
			var d Delegation
			if json.Unmarshal(raw, &d) != nil {
				continue
			}
			if missingSet[d.AgentID] && d.Status == "active" {
				d.Status = "suspended_source_missing"
				d.RevokedAt = now
				suspendedList = append(suspendedList, d)
				_ = storage.PutJSON(st.Delegations, delID, d)
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, nil, err
	}

	humanSet := map[string]bool{}
	for _, a := range missingList {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "agent.missing_at_source",
			AgentID:     a.AgentID,
			ConnectorID: sourceID,
			Payload:     map[string]any{"vendor_id": a.VendorID, "action": "flagged_for_review"},
		})
	}
	for _, d := range suspendedList {
		humanSet[d.HumanID] = true
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "delegation.suspended",
			HumanID:     d.HumanID,
			AgentID:     d.AgentID,
			ConnectorID: sourceID,
			Payload:     map[string]any{"delegation_id": d.DelegationID, "reason": "agent_missing_at_source"},
		})
	}
	for h := range humanSet {
		affectedHumans = append(affectedHumans, h)
	}
	return len(missingList), len(suspendedList), affectedHumans, nil
}

// UpdateAgentSponsor associates or updates a validated sponsor email hint on an agent
// (used by operators to assign a named human email to held staged agents).
func (s *Service) UpdateAgentSponsor(ctx context.Context, actor, agentID, sponsorEmail string) (*Agent, error) {
	email := validSponsorEmail(sponsorEmail)
	if email == "" {
		return nil, errors.New("a valid sponsor email address is required")
	}
	var updated Agent
	err := s.store.Write(func(st *storage.StateSnapshot) error {
		if err := storage.GetJSON(st.Agents, agentID, &updated); err != nil {
			return fmt.Errorf("agent %q not found", agentID)
		}
		updated.SponsorHint = email
		return storage.PutJSON(st.Agents, agentID, updated)
	})
	if err != nil {
		return nil, err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType:   "agent.sponsor_updated",
		Actor:       actor,
		HumanID:     email,
		AgentID:     agentID,
		ConnectorID: updated.SourceID,
		Payload:     map[string]any{"sponsor_hint": email},
	})
	return &updated, nil
}

// GetAgent fetches an agent by ID.
func (s *Service) GetAgent(_ context.Context, agentID string) (*Agent, error) {
	var a Agent
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		return storage.GetJSON(st.Agents, agentID, &a)
	})
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListAgents returns all registered agents.
func (s *Service) ListAgents(_ context.Context) ([]Agent, error) {
	var out []Agent
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.Agents {
			var a Agent
			if err := json.Unmarshal(raw, &a); err == nil {
				out = append(out, a)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, err
}

// CreateStandingClass creates or updates a standing class.
func (s *Service) CreateStandingClass(ctx context.Context, actor string, sc StandingClass) (*StandingClass, error) {
	sc.ClassID = strings.TrimSpace(sc.ClassID)
	if sc.ClassID == "" {
		sc.ClassID = "sc-" + randomHex(4)
	}
	if strings.TrimSpace(sc.Name) == "" {
		return nil, errors.New("standing class name is required")
	}
	if sc.HeartbeatTTLSeconds <= 0 {
		return nil, errors.New("heartbeat_ttl_seconds must be > 0")
	}
	if sc.MaxGrantTTLSeconds <= 0 || sc.MaxGrantTTLSeconds > MaxAllowedGrantTTLSeconds {
		return nil, fmt.Errorf("max_grant_ttl_seconds must be between 1 and %d seconds", MaxAllowedGrantTTLSeconds)
	}
	if len(sc.RequiredSignalClasses) == 0 {
		sc.RequiredSignalClasses = []string{SignalClassIdPPresence}
	}
	for _, c := range sc.RequiredSignalClasses {
		if c != SignalClassIdPPresence && c != SignalClassPrivilegedVault && c != SignalClassOnCallRoster {
			return nil, fmt.Errorf("invalid signal class %q", c)
		}
	}
	if sc.AllowedScopes == nil {
		sc.AllowedScopes = []string{}
	}
	sc.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	sc.SigningProfile = crypto.SigningProfileDual
	sc.SignedEnvelope = nil
	if env, err := s.signDurableRecord(crypto.PayloadTypeStandingClassV1, sc); err == nil && env != nil {
		sc.SignedEnvelope = env
	}

	err := s.store.Write(func(st *storage.StateSnapshot) error {
		return storage.PutJSON(st.StandingClasses, sc.ClassID, sc)
	})
	if err != nil {
		return nil, err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType: "standing_class.configured",
		Actor:     actor,
		Payload: map[string]any{
			"class_id":                   sc.ClassID,
			"name":                       sc.Name,
			"description":                sc.Description,
			"heartbeat_ttl_seconds":      sc.HeartbeatTTLSeconds,
			"max_grant_ttl_seconds":      sc.MaxGrantTTLSeconds,
			"required_signal_classes":    sc.RequiredSignalClasses,
			"require_all_signal_classes": sc.RequireAllSignalClasses,
			"require_active_session":     sc.RequireActiveSession,
			"allowed_scopes":             sc.AllowedScopes,
		},
	})
	return &sc, nil
}

// GetStandingClass retrieves a standing class by ID.
func (s *Service) GetStandingClass(_ context.Context, classID string) (*StandingClass, error) {
	var sc StandingClass
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		return storage.GetJSON(st.StandingClasses, classID, &sc)
	})
	if err != nil {
		return nil, err
	}
	return &sc, nil
}

// GetEnforceLiveSession returns the global standing policy toggle:
// false (default) = Company Good Standing; true = Enforce Live Heartbeat ("on the wire").
func (s *Service) GetEnforceLiveSession() bool {
	var enforce bool
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		enforce = st.EnforceLiveSession
		return nil
	})
	return enforce
}

// SetEnforceLiveSession switches the control-plane standing policy between
// Company Good Standing (false, default) and Enforce Live Heartbeat (true, opt-in),
// recording an audited event in the WORM Evidence Log.
func (s *Service) SetEnforceLiveSession(ctx context.Context, actor string, enforce bool) error {
	if err := s.store.Write(func(st *storage.StateSnapshot) error {
		st.EnforceLiveSession = enforce
		return nil
	}); err != nil {
		return err
	}
	mode := "good_standing"
	if enforce {
		mode = "live_session"
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType: "standing_policy.mode_changed",
		Actor:     actor,
		Payload: map[string]any{
			"enforce_live_session": enforce,
			"mode":                 mode,
		},
	})
	return nil
}

// ListStandingClasses returns all configured standing classes.
func (s *Service) ListStandingClasses(_ context.Context) ([]StandingClass, error) {
	var out []StandingClass
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.StandingClasses {
			var sc StandingClass
			if err := json.Unmarshal(raw, &sc); err == nil {
				out = append(out, sc)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, err
}

// RegisterDelegation binds an agent to a distinct named human under a standing class.
// Enforces the core authority invariant: an agent claiming to act for itself, or an
// unregistered/revoked agent, is refused and logged to the Evidence Log.
func (s *Service) RegisterDelegation(ctx context.Context, actor string, d Delegation) (*Delegation, error) {
	d.AgentID = strings.TrimSpace(d.AgentID)
	d.HumanID = strings.TrimSpace(d.HumanID)
	d.RosterSourceID = strings.TrimSpace(d.RosterSourceID)
	d.RosterScheduleID = strings.TrimSpace(d.RosterScheduleID)
	d.RosterPosition = strings.TrimSpace(d.RosterPosition)
	d.StandingClassID = strings.TrimSpace(d.StandingClassID)

	refuse := func(reason string) (*Delegation, error) {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType: "delegation.refused",
			Actor:     actor,
			HumanID:   d.HumanID,
			AgentID:   d.AgentID,
			Payload:   map[string]any{"reason": reason},
		})
		return nil, errors.New(reason)
	}

	if d.AgentID == "" {
		return refuse("delegation refused: agent_id is required")
	}
	hasRoster := d.RosterSourceID != "" || d.RosterScheduleID != ""
	if hasRoster && d.HumanID != "" {
		return refuse("delegation refused: human_id and roster schedule designation are mutually exclusive")
	}
	if hasRoster {
		if d.RosterSourceID == "" || d.RosterScheduleID == "" {
			return refuse("delegation refused: both roster_source_id and roster_schedule_id are required")
		}
		if d.RosterPosition == "" {
			d.RosterPosition = "primary"
		}
	} else {
		if d.HumanID == "" {
			return refuse("delegation refused: named human_id or roster schedule is required")
		}
		if strings.EqualFold(d.AgentID, d.HumanID) {
			return refuse("delegation refused: agent cannot act for itself (distinct human required)")
		}
		if _, err := s.GetAgent(ctx, d.HumanID); err == nil {
			return refuse("delegation refused: human_id matches a registered agent (agent-to-agent self-authority forbidden)")
		}
	}

	agent, err := s.GetAgent(ctx, d.AgentID)
	if err != nil {
		return refuse("delegation refused: agent is not registered")
	}
	if agent.Status == "revoked" {
		return refuse("delegation refused: agent is revoked")
	}
	if agent.Status == "missing_at_source" {
		return refuse("delegation refused: agent is flagged missing at source and awaiting review")
	}
	// If agent is "staged" (discovered by connector sync), recording the delegation
	// is the operator confirmation that activates it.
	wasStaged := agent.Status == "staged"

	if d.StandingClassID == "" {
		if hasRoster {
			d.StandingClassID = "oncall-idp"
		} else {
			d.StandingClassID = "standard-idp"
		}
	}
	if _, err := s.GetStandingClass(ctx, d.StandingClassID); err != nil {
		return refuse(fmt.Sprintf("delegation refused: standing_class_id %q not found", d.StandingClassID))
	}

	if d.DelegationID == "" {
		d.DelegationID = "del_" + randomHex(8)
	}
	if d.Entitlements == nil {
		d.Entitlements = []string{}
	}
	d.Status = "active"
	d.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	d.SigningProfile = crypto.SigningProfileDual
	d.SignedEnvelope = nil
	if env, err := s.signDurableRecord(crypto.PayloadTypeDelegationV1, d); err == nil && env != nil {
		d.SignedEnvelope = env
	}

	err = s.store.Write(func(st *storage.StateSnapshot) error {
		if wasStaged {
			agent.Status = "active"
			if err := storage.PutJSON(st.Agents, agent.AgentID, agent); err != nil {
				return err
			}
		}
		return storage.PutJSON(st.Delegations, d.DelegationID, d)
	})
	if err != nil {
		return nil, err
	}
	if wasStaged {
		_, _ = s.log.Append(ctx, evidence.Record{
			EventType:   "agent.confirmed",
			Actor:       actor,
			HumanID:     d.HumanID,
			AgentID:     d.AgentID,
			ConnectorID: agent.SourceID,
			Payload:     map[string]any{"delegation_id": d.DelegationID},
		})
	}

	_, _ = s.log.Append(ctx, evidence.Record{
		EventType: "delegation.registered",
		Actor:     actor,
		HumanID:   d.HumanID,
		AgentID:   d.AgentID,
		Payload: map[string]any{
			"delegation_id":      d.DelegationID,
			"standing_class_id":  d.StandingClassID,
			"entitlements":       d.Entitlements,
			"roster_source_id":   d.RosterSourceID,
			"roster_schedule_id": d.RosterScheduleID,
			"roster_position":    d.RosterPosition,
		},
	})
	return &d, nil
}

// GetDelegation retrieves a delegation by ID.
func (s *Service) GetDelegation(_ context.Context, delegationID string) (*Delegation, error) {
	var d Delegation
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		return storage.GetJSON(st.Delegations, delegationID, &d)
	})
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// ListDelegations returns all delegations.
func (s *Service) ListDelegations(_ context.Context) ([]Delegation, error) {
	var out []Delegation
	err := s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.Delegations {
			var d Delegation
			if err := json.Unmarshal(raw, &d); err == nil {
				out = append(out, d)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, err
}

// RevokeDelegation revokes an active delegation and logs the revocation.
func (s *Service) RevokeDelegation(ctx context.Context, actor, delegationID, reason string) error {
	d, err := s.GetDelegation(ctx, delegationID)
	if err != nil {
		return err
	}
	d.Status = "revoked"
	d.RevokedAt = time.Now().UTC().Format(time.RFC3339)
	err = s.store.Write(func(st *storage.StateSnapshot) error {
		return storage.PutJSON(st.Delegations, delegationID, d)
	})
	if err != nil {
		return err
	}
	_, _ = s.log.Append(ctx, evidence.Record{
		EventType: "delegation.revoked",
		Actor:     actor,
		HumanID:   d.HumanID,
		AgentID:   d.AgentID,
		Payload:   map[string]any{"delegation_id": delegationID, "reason": reason},
	})
	return nil
}

// BulkBindResult summarizes an explicit operator bulk-confirmation of staged agents.
type BulkBindResult struct {
	Bound       int      `json:"bound"`
	HeldNoEmail int      `json:"held_no_email"`
	HeldAgents  []string `json:"held_agents"`
	Refused     int      `json:"refused"`
}

// BulkBindStagedWithEmail is an explicit operator action that confirms and binds all
// staged agents that have a valid email address in SponsorHint under standingClassID
// and entitlements. Any staged agent without a valid email is HELD in "staged" status
// (zero authority) for manual named-human assignment.
func (s *Service) BulkBindStagedWithEmail(ctx context.Context, actor, standingClassID string, entitlements []string) (*BulkBindResult, error) {
	if standingClassID == "" {
		standingClassID = "standard-idp"
	}
	if len(entitlements) == 0 {
		entitlements = []string{"read:tickets"}
	}
	agents, err := s.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	res := &BulkBindResult{HeldAgents: []string{}}
	for _, a := range agents {
		if a.Status != "staged" {
			continue
		}
		email := validSponsorEmail(a.SponsorHint)
		if email == "" {
			res.HeldNoEmail++
			res.HeldAgents = append(res.HeldAgents, a.AgentID)
			continue
		}
		_, err := s.RegisterDelegation(ctx, actor, Delegation{
			AgentID:         a.AgentID,
			HumanID:         email,
			StandingClassID: standingClassID,
			Entitlements:    entitlements,
		})
		if err != nil {
			res.Refused++
			continue
		}
		res.Bound++
	}
	return res, nil
}

func validSponsorEmail(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(addr.Address, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return ""
	}
	return strings.ToLower(addr.Address)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
