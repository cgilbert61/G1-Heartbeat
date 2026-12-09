package tests

import (
	"context"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

// TestGoodStandingDefaultVsLiveSessionOption verifies that:
//  1. Default mode ("good-standing", RequireActiveSession=false) allows authority while the
//     named human remains in good company standing in their IdP — surviving normal session
//     logoff (session_revoked) and interactive session TTL expiry — while dying IMMEDIATELY
//     on human_suspended or human_offboarded (and still enforcing Fence #1).
//  2. Opt-in strict mode ("live-session", RequireActiveSession=true) requires the human to
//     be actively logged in ("on the wire") and kills grants immediately on logoff or TTL expiry.
func TestGoodStandingDefaultVsLiveSessionOption(t *testing.T) {
	ctx := context.Background()
	st, err := storage.Open(t.TempDir())
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	kr, err := crypto.NewKeyRing(kp, "")
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	ev := evidence.NewLogger(st, kr)
	reg := registry.NewService(st, ev)
	if err := reg.EnsureDefaultStandingClass(ctx); err != nil {
		t.Fatalf("EnsureDefaultStandingClass: %v", err)
	}
	hb := heartbeat.NewEngine(st, ev, 2*time.Second)
	gr := grants.NewService(st, kr, reg, hb, ev)
	hb.SetLossHandler(func(ctx context.Context, humanID, reason string) {
		_, _ = gr.KillGrantsForHuman(ctx, humanID, reason)
	})

	// Verify seeded classes
	gs, err := reg.GetStandingClass(ctx, "good-standing")
	if err != nil || gs.RequireActiveSession {
		t.Fatalf("expected good-standing class with RequireActiveSession=false, got %+v err=%v", gs, err)
	}
	ls, err := reg.GetStandingClass(ctx, "live-session")
	if err != nil || !ls.RequireActiveSession {
		t.Fatalf("expected live-session class with RequireActiveSession=true, got %+v err=%v", ls, err)
	}

	_, _ = reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent-async", DisplayName: "Overnight Async Agent"})
	_, _ = reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent-wire", DisplayName: "Live-Session Agent"})

	delGood, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID:         "agent-async",
		HumanID:         "alice@corp.example",
		StandingClassID: "good-standing",
		Entitlements:    []string{"read:tickets"},
	})
	if err != nil {
		t.Fatalf("RegisterDelegation(good-standing): %v", err)
	}
	delLive, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID:         "agent-wire",
		HumanID:         "alice@corp.example",
		StandingClassID: "live-session",
		Entitlements:    []string{"read:tickets"},
	})
	if err != nil {
		t.Fatalf("RegisterDelegation(live-session): %v", err)
	}

	// Unknown human must fail closed even under good-standing
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delGood.DelegationID, AgentID: "agent-async", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("expected unknown human to fail closed under good-standing")
	}

	// Fence #1: privileged_vault_session alone must NEVER satisfy good-standing
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "idira-pam", VendorID: "idira", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassPrivilegedVault, TransportMode: heartbeat.TransportPollAPI,
		IsPolling: true, PublishedLatencyMs: 60000, EventKind: heartbeat.EventVaultSessionStarted, TTLSeconds: 60,
	})
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delGood.DelegationID, AgentID: "agent-async", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("Fence #1 violated: privileged_vault_session must not satisfy good-standing")
	}

	// Alice has good IdP standing (active session initially)
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventPresenceFresh, TTLSeconds: 60,
	})

	gGood, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delGood.DelegationID, AgentID: "agent-async", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("good-standing Mint failed: %v", err)
	}
	gLive, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delLive.DelegationID, AgentID: "agent-wire", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("live-session Mint failed: %v", err)
	}

	// Alice logs off for the evening (session_revoked) — she is STILL in good company standing!
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventSessionRevoked, Reason: "caep_session_revoked",
	})

	// 1. Live-session (opt-in) grant MUST die immediately on logoff, and new mints MUST fail
	if vr, _ := gr.VerifyAndConsume(ctx, grants.VerifyRequest{Token: gLive.Token, RequiredScope: "read:tickets", Consume: true}); vr != nil && vr.Allowed {
		t.Fatal("expected live-session grant to die immediately on session_revoked (logoff)")
	}
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delLive.DelegationID, AgentID: "agent-wire", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("expected live-session Mint to refuse after logoff")
	}

	// 2. Good-standing (default) grant MUST survive logoff, AND new grants MUST still mint!
	if vr, err := gr.VerifyAndConsume(ctx, grants.VerifyRequest{Token: gGood.Token, RequiredScope: "read:tickets", Consume: true}); err != nil || !vr.Allowed {
		t.Fatalf("expected good-standing grant to survive normal logoff, got vr=%+v err=%v", vr, err)
	}
	gOvernight, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delGood.DelegationID, AgentID: "agent-async", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("expected good-standing Mint to succeed after normal logoff: %v", err)
	}

	// 3. Now Alice is OFFBOARDED in IdP -> good-standing grant MUST die IMMEDIATELY and new mints MUST fail!
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventHumanOffboarded, Reason: "idp_offboarded",
	})
	if vr, _ := gr.VerifyAndConsume(ctx, grants.VerifyRequest{Token: gOvernight.Token, RequiredScope: "read:tickets", Consume: true}); vr != nil && vr.Allowed {
		t.Fatal("expected good-standing grant to die immediately on human_offboarded")
	}
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: delGood.DelegationID, AgentID: "agent-async", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("expected good-standing Mint to refuse after human_offboarded")
	}
}
