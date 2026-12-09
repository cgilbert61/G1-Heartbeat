package api

import (
	"net/http"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
)

const (
	demoStandingHuman      = "alice.chen@contoso.example"
	demoGoodStandingAgent  = "agent-overnight-good-standing"
	demoLiveSessionAgent   = "agent-wire-live-session"
)

// handleDemoStandingModes demonstrates G1 Heartbeat's default Company Good Standing mode
// side-by-side against the optional Live Session Presence ("on the wire") mode:
//  1. Registers & binds two agents to alice.chen@contoso.example:
//     - agent-overnight-good-standing -> "good-standing" (Default, RequireActiveSession=false)
//     - agent-wire-live-session       -> "live-session"  (Opt-In,  RequireActiveSession=true)
//  2. Ingests active IdP standing for Alice and mints one grant for each agent.
//  3. Simulates Alice logging off for the evening (session_revoked):
//     - The live-session (opt-in) grant dies immediately.
//     - The good-standing (default) grant stays ACTIVE because Alice is still in good company standing.
func (s *Server) handleDemoStandingModes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)

	// Ensure default classes exist
	_ = s.reg.EnsureDefaultStandingClass(ctx)

	// 1. Register both demo agents (idempotent if already present)
	_, _ = s.reg.RegisterAgent(ctx, p.OperatorID, registry.Agent{
		AgentID:     demoGoodStandingAgent,
		DisplayName: "Overnight Async Agent (Good Standing Default)",
	})
	_, _ = s.reg.RegisterAgent(ctx, p.OperatorID, registry.Agent{
		AgentID:     demoLiveSessionAgent,
		DisplayName: "On-The-Wire Agent (Live Session Opt-In)",
	})

	// Find or create active delegations for each agent
	dels, _ := s.reg.ListDelegations(ctx)
	var delGoodID, delLiveID string
	for _, d := range dels {
		if d.Status == "active" && d.AgentID == demoGoodStandingAgent && d.StandingClassID == "good-standing" {
			delGoodID = d.DelegationID
		}
		if d.Status == "active" && d.AgentID == demoLiveSessionAgent && d.StandingClassID == "live-session" {
			delLiveID = d.DelegationID
		}
	}
	if delGoodID == "" {
		d, err := s.reg.RegisterDelegation(ctx, p.OperatorID, registry.Delegation{
			AgentID:          demoGoodStandingAgent,
			HumanID:          demoStandingHuman,
			HumanDisplayName: "Alice Chen",
			StandingClassID:  "good-standing",
			Entitlements:     []string{"read:tickets", "write:tickets"},
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "bind good-standing agent: "+err.Error())
			return
		}
		delGoodID = d.DelegationID
	}
	if delLiveID == "" {
		d, err := s.reg.RegisterDelegation(ctx, p.OperatorID, registry.Delegation{
			AgentID:          demoLiveSessionAgent,
			HumanID:          demoStandingHuman,
			HumanDisplayName: "Alice Chen",
			StandingClassID:  "live-session",
			Entitlements:     []string{"read:tickets", "write:tickets"},
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "bind live-session agent: "+err.Error())
			return
		}
		delLiveID = d.DelegationID
	}

	// 2. Ingest active IdP standing & session for Alice
	_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-demo",
		VendorID:           "okta",
		HumanID:            demoStandingHuman,
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventPresenceFresh,
		TTLSeconds:         600,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_idp_good_standing_and_session",
	})

	// 3. Mint active grants for both agents
	gGood, err := s.gr.Mint(ctx, p.OperatorID, grants.MintRequest{
		DelegationID:    delGoodID,
		AgentID:         demoGoodStandingAgent,
		RequestedScopes: []string{"read:tickets"},
		TTLSeconds:      120,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mint good-standing grant: "+err.Error())
		return
	}
	gLive, err := s.gr.Mint(ctx, p.OperatorID, grants.MintRequest{
		DelegationID:    delLiveID,
		AgentID:         demoLiveSessionAgent,
		RequestedScopes: []string{"read:tickets"},
		TTLSeconds:      120,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "mint live-session grant: "+err.Error())
		return
	}

	// 4. Simulate Alice logging off for the evening (session_revoked):
	//    - live-session (opt-in) grant dies immediately
	//    - good-standing (default) grant survives because Alice is still in good company standing
	_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-demo",
		VendorID:           "okta",
		HumanID:            demoStandingHuman,
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventSessionRevoked,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_evening_logoff:session_revoked",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"demo":                      "standing_modes_logoff",
		"human_id":                  demoStandingHuman,
		"good_standing_grant_id":    gGood.GrantID,
		"good_standing_status":      "active (survived logoff — good company standing)",
		"live_session_grant_id":     gLive.GrantID,
		"live_session_status":       "died_heartbeat_loss (killed immediately on logoff)",
	})
}

// handleDemoOffboardHuman simulates the IdP offboarding Alice (loss of company good standing),
// immediately killing any remaining good-standing grants and blocking future mints.
func (s *Server) handleDemoOffboardHuman(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_, err := s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-demo",
		VendorID:           "okta",
		HumanID:            demoStandingHuman,
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventHumanOffboarded,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_idp_offboarded",
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"offboarded": true,
		"human_id":   demoStandingHuman,
		"message":    "Human offboarded in IdP — all good-standing grants killed immediately",
	})
}
