package tests

import (
	"context"
	"crypto/ed25519"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/api"
	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
	"github.com/cgilbert61/G1-Heartbeat/pkg/verifier"
)

// TestThreeQuestionAcceptance validates the core G1 Heartbeat acceptance criteria:
// Q1: Authority mints while the named human's heartbeat is fresh (dual-copy entitlement intersection).
// Q2: Authority dies within one TTL of the heartbeat stopping (passive TTL expiry & explicit CAEP revocation).
// Q3: Every mint, refusal, heartbeat loss, and authority death is in the signed WORM evidence log.
func TestThreeQuestionAcceptance(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	ring, err := crypto.NewKeyRing(kp, "")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	if err := reg.EnsureDefaultStandingClass(ctx); err != nil {
		t.Fatalf("seed standing class: %v", err)
	}
	// Spec #4: default standing class max grant TTL must be 120s (COMBINE default)
	sc, err := reg.GetStandingClass(ctx, "standard-idp")
	if err != nil || sc.MaxGrantTTLSeconds != 120 {
		t.Fatalf("expected standard-idp default max_grant_ttl_seconds=120, got %+v err=%v", sc, err)
	}

	hb := heartbeat.NewEngine(store, evLog, 2*time.Second)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	connMgr := connectors.NewManager(store, reg, hb, evLog, nil)
	authSvc := auth.NewService(store)

	ts := httptest.NewServer(api.NewServer(store, ring, reg, hb, gr, evLog, connMgr, authSvc, "test"))
	defer ts.Close()

	ver, err := verifier.New(verifier.Config{
		ServerURL: ts.URL,
		PublicKey: ring.Active().PublicKey,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}

	if _, err := reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent-01", DisplayName: "Agent 01"}); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	// Fence #4: self-delegation must be refused
	if _, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID: "agent-01", HumanID: "agent-01", StandingClassID: "standard-idp", Entitlements: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("expected self-delegation to be refused")
	}

	del, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID:          "agent-01",
		HumanID:          "alice@corp.example",
		HumanDisplayName: "Alice",
		StandingClassID:  "standard-idp",
		Entitlements:     []string{"read:tickets", "write:tickets"}, // registration ceiling
	})
	if err != nil {
		t.Fatalf("register delegation: %v", err)
	}

	// Fence #1: Privileged vault session (Idira / formerly CyberArk) must NEVER satisfy idp_presence
	if _, err := hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "idira-pam",
		VendorID:           "idira",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassPrivilegedVault,
		TransportMode:      heartbeat.TransportPollAPI,
		IsPolling:          true,
		PublishedLatencyMs: 60000,
		EventKind:          heartbeat.EventVaultSessionStarted,
		TTLSeconds:         120,
	}); err != nil {
		t.Fatalf("ingest vault signal: %v", err)
	}
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-01", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("expected grant mint to fail when only privileged_vault_session is fresh")
	}

	// Q1 + Spec #5: Fresh IdP presence with live entitlements ["read:tickets"] (narrower than registration ceiling)
	if _, err := hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventPresenceFresh,
		Entitlements:       []string{"read:tickets"}, // live set excludes write:tickets
		TTLSeconds:         1,
	}); err != nil {
		t.Fatalf("ingest idp heartbeat: %v", err)
	}

	// Requesting write:tickets must fail because live heartbeat set does not include it
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID:    del.DelegationID,
		AgentID:         "agent-01",
		RequestedScopes: []string{"write:tickets"},
	}); err == nil {
		t.Fatal("Spec #5: expected write:tickets to be refused when absent from live heartbeat entitlements")
	}

	g1, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID:    del.DelegationID,
		AgentID:         "agent-01",
		RequestedScopes: []string{"read:tickets", "write:tickets", "admin:root"},
		TTLSeconds:      60,
	})
	if err != nil {
		t.Fatalf("Q1 mint failed: %v", err)
	}
	if len(g1.AttenuatedScopes) != 1 || g1.AttenuatedScopes[0] != "read:tickets" {
		t.Fatalf("expected attenuated scopes [read:tickets], got %v", g1.AttenuatedScopes)
	}

	// Verifier allows single-use act
	dec, err := ver.VerifyAndConsume(ctx, g1.Token, "read:tickets")
	if err != nil || !dec.Allowed {
		t.Fatalf("Q1 verifier failed: %v", err)
	}
	// Replay of single-use grant must fail closed
	if _, err := ver.VerifyAndConsume(ctx, g1.Token, "read:tickets"); err == nil {
		t.Fatal("expected single-use replay to fail closed")
	}

	// Q2a: Passive TTL expiration kills in-flight grants within one TTL
	gInFlight, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID:    del.DelegationID,
		AgentID:         "agent-01",
		RequestedScopes: []string{"read:tickets"},
		TTLSeconds:      60,
	})
	if err != nil {
		t.Fatalf("mint in-flight grant: %v", err)
	}
	time.Sleep(1150 * time.Millisecond)
	expiredCount, err := hb.SweepExpired(ctx)
	if err != nil || expiredCount == 0 {
		t.Fatalf("expected heartbeat TTL sweep to expire Alice's heartbeat, count=%d err=%v", expiredCount, err)
	}
	if _, err := ver.VerifyAndConsume(ctx, gInFlight.Token, "read:tickets"); err == nil {
		t.Fatal("Q2a: expected in-flight grant to die within one TTL of heartbeat stopping")
	}
	if _, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-01", RequestedScopes: []string{"read:tickets"},
	}); err == nil {
		t.Fatal("Q2a: expected new mint to fail after heartbeat TTL expired")
	}

	// Q2b: Explicit CAEP session-revoked kills in-flight grants immediately
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventPresenceFresh,
		Entitlements: []string{"read:tickets"}, TTLSeconds: 60,
	})
	gRevoked, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-01", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("mint before revocation: %v", err)
	}
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventSessionRevoked, Reason: "caep_session_revoked",
	})
	if _, err := ver.VerifyAndConsume(ctx, gRevoked.Token, "read:tickets"); err == nil {
		t.Fatal("Q2b: expected in-flight grant to die immediately on session_revoked")
	}

	// Q3: Every mint, refusal, heartbeat loss, and authority death is in the signed WORM evidence log
	rep, err := evLog.VerifyChain(ctx)
	if err != nil || !rep.Valid {
		t.Fatalf("Q3 evidence chain verification failed: valid=%v reason=%s err=%v", rep.Valid, rep.FailureReason, err)
	}
	recs, err := evLog.List(ctx, evidence.QueryFilter{Limit: 500})
	if err != nil {
		t.Fatalf("list evidence: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.EventType] = true
	}
	for _, required := range []string{"delegation.refused", "delegation.registered", "heartbeat.received", "heartbeat.expired", "heartbeat.revoked", "grant.minted", "grant.refused", "grant.consumed", "grant.died"} {
		if !seen[required] {
			t.Fatalf("Q3: expected evidence event_type %q in log, got %v", required, seen)
		}
	}
}

// TestCrashRecoveryReplay validates Spec #10:
// The signed NDJSON evidence log is the write-ahead source of truth; deleting/corrupting
// state.json (simulating a crash) triggers deterministic replay on reopen and restores
// agents, delegations, live heartbeats, and active in-flight grants intact.
func TestCrashRecoveryReplay(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing-key.pem")

	store1, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("open store1: %v", err)
	}
	kp, err := crypto.LoadOrCreateKeyPair(keyPath)
	if err != nil {
		t.Fatalf("load/create key: %v", err)
	}
	ring1, err := crypto.NewKeyRing(kp, keyPath)
	if err != nil {
		t.Fatalf("keyring1: %v", err)
	}
	ev1 := evidence.NewLogger(store1, ring1)
	reg1 := registry.NewService(store1, ev1)
	_ = reg1.EnsureDefaultStandingClass(ctx)
	hb1 := heartbeat.NewEngine(store1, ev1, 5*time.Minute)
	gr1 := grants.NewService(store1, ring1, reg1, hb1, ev1)

	_, _ = reg1.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent-crash", DisplayName: "Crash Agent"})
	del, err := reg1.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID: "agent-crash", HumanID: "bob@corp.example", StandingClassID: "standard-idp", Entitlements: []string{"read:tickets"},
	})
	if err != nil {
		t.Fatalf("register delegation: %v", err)
	}
	_, _ = hb1.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "bob@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventPresenceFresh, TTLSeconds: 120,
	})
	minted, err := gr1.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-crash", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 120,
	})
	if err != nil {
		t.Fatalf("mint before crash: %v", err)
	}
	_ = store1.Close()

	// Simulate crash: delete state.json while signed evidence.ndjson WAL survives on disk
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatalf("remove state.json to simulate crash: %v", err)
	}

	// Reopen and replay WAL
	store2, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("reopen store2: %v", err)
	}
	defer store2.Close()
	if !store2.NeedsReplay() {
		t.Fatal("expected NeedsReplay()=true after state.json loss")
	}
	replayed, err := storage.ReplayEvidenceLog(store2)
	if err != nil || replayed == 0 {
		t.Fatalf("ReplayEvidenceLog failed: count=%d err=%v", replayed, err)
	}

	kp2, _ := crypto.LoadOrCreateKeyPair(keyPath)
	ring2, _ := crypto.NewKeyRing(kp2, keyPath)
	ev2 := evidence.NewLogger(store2, ring2)
	reg2 := registry.NewService(store2, ev2)
	hb2 := heartbeat.NewEngine(store2, ev2, 5*time.Minute)
	gr2 := grants.NewService(store2, ring2, reg2, hb2, ev2)

	// Verify cryptographic evidence chain survived intact
	rep, err := ev2.VerifyChain(ctx)
	if err != nil || !rep.Valid {
		t.Fatalf("evidence chain invalid after crash replay: %+v err=%v", rep, err)
	}
	// Verify in-flight grant minted before crash is still active and consumable after replay
	dec, err := gr2.VerifyAndConsume(ctx, grants.VerifyRequest{
		Token: minted.Token, RequiredScope: "read:tickets", Consume: true,
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected pre-crash grant to verify & consume after WAL replay, got dec=%+v err=%v", dec, err)
	}
}

// TestOverlappingKeyRotation validates Spec #8:
// Rotating the signing key publishes both the new active key and the retired-verifying
// old key so in-flight grants and historical WORM evidence segments continue to verify.
func TestOverlappingKeyRotation(t *testing.T) {
	ctx := context.Background()
	store, _ := storage.Open(":memory:")
	defer store.Close()

	kp1, _ := crypto.GenerateKeyPair()
	ring, _ := crypto.NewKeyRing(kp1, "")
	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	_ = reg.EnsureDefaultStandingClass(ctx)
	hb := heartbeat.NewEngine(store, evLog, 5*time.Minute)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	connMgr := connectors.NewManager(store, reg, hb, evLog, nil)
	authSvc := auth.NewService(store)

	ts := httptest.NewServer(api.NewServer(store, ring, reg, hb, gr, evLog, connMgr, authSvc, "test"))
	defer ts.Close()

	_, _ = reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent-rot", DisplayName: "Rot Agent"})
	del, _ := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID: "agent-rot", HumanID: "carol@corp.example", StandingClassID: "standard-idp", Entitlements: []string{"read:tickets"},
	})
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-prod", VendorID: "okta", HumanID: "carol@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventPresenceFresh, TTLSeconds: 120,
	})

	// Mint grant #1 under Key 1
	gOldKey, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-rot", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 120,
	})
	if err != nil {
		t.Fatalf("mint under key 1: %v", err)
	}

	// Rotate to Key 2 (overlapping publication)
	oldID, newID, err := ring.Rotate()
	if err != nil || oldID == newID {
		t.Fatalf("rotate key failed: old=%s new=%s err=%v", oldID, newID, err)
	}
	if len(ring.PublishedKeys()) != 2 {
		t.Fatalf("expected 2 overlapping published keys after rotation, got %d", len(ring.PublishedKeys()))
	}

	// Build verifier with both overlapping published keys
	pubMap := map[string]ed25519.PublicKey{}
	for _, entry := range ring.PublishedKeys() {
		pub, _ := crypto.ParsePublicKeyPEM([]byte(entry.PublicKeyPEM))
		pubMap[entry.KeyID] = pub
	}
	ver, err := verifier.New(verifier.Config{ServerURL: ts.URL, PublicKeys: pubMap})
	if err != nil {
		t.Fatalf("verifier with overlapping keys: %v", err)
	}

	// In-flight grant signed under Key 1 MUST still verify after rotation
	if dec, err := ver.VerifyAndConsume(ctx, gOldKey.Token, "read:tickets"); err != nil || !dec.Allowed {
		t.Fatalf("expected pre-rotation grant (key %s) to verify after rotation to %s: %v", oldID, newID, err)
	}

	// New grant signed under Key 2 MUST also verify
	gNewKey, err := gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID: del.DelegationID, AgentID: "agent-rot", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 120,
	})
	if err != nil {
		t.Fatalf("mint under key 2: %v", err)
	}
	if dec, err := ver.VerifyAndConsume(ctx, gNewKey.Token, "read:tickets"); err != nil || !dec.Allowed {
		t.Fatalf("expected post-rotation grant (key %s) to verify: %v", newID, err)
	}

	// Full evidence chain spanning BOTH Key 1 and Key 2 MUST verify cleanly
	rep, err := evLog.VerifyChain(ctx)
	if err != nil || !rep.Valid {
		t.Fatalf("expected multi-key evidence chain to verify: %+v err=%v", rep, err)
	}
}
