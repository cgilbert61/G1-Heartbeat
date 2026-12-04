package tests

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

type rosterStack struct {
	dir     string
	store   *storage.Store
	keys    *crypto.KeyRing
	ev      *evidence.Logger
	reg     *registry.Service
	hb      *heartbeat.Engine
	rost    *roster.Service
	gr      *grants.Service
	connMgr *connectors.Manager
}

func newRosterTestStack(t *testing.T) *rosterStack {
	t.Helper()
	dir := t.TempDir()
	st, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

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
	if err := reg.EnsureDefaultStandingClass(context.Background()); err != nil {
		t.Fatalf("EnsureDefaultStandingClass: %v", err)
	}
	hb := heartbeat.NewEngine(st, ev, 2*time.Second)
	rost := roster.NewService(st, kr, hb, ev)
	gr := grants.NewService(st, kr, reg, hb, ev)
	gr.SetRosterService(rost)
	rost.SetRelinquishHandler(func(ctx context.Context, sourceID, scheduleID, humanID, reason string) {
		_, _ = gr.KillGrantsForSchedule(ctx, sourceID, scheduleID, humanID, reason)
	})
	connMgr := connectors.NewManager(st, reg, hb, ev, nil)
	connMgr.SetRosterService(rost)

	return &rosterStack{
		dir: dir, store: st, keys: kr, ev: ev,
		reg: reg, hb: hb, rost: rost, gr: gr, connMgr: connMgr,
	}
}

func ingestIdP(t *testing.T, hb *heartbeat.Engine, humanID string, kind heartbeat.EventKind, ttlSec int) {
	t.Helper()
	_, err := hb.Ingest(context.Background(), heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            humanID,
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportWebhookPush,
		PublishedLatencyMs: 2500,
		EventKind:          kind,
		TTLSeconds:         ttlSec,
		OccurredAt:         time.Now().UTC(),
		Reason:             "test_idp_signal",
	})
	if err != nil {
		t.Fatalf("ingestIdP(%s, %s): %v", humanID, kind, err)
	}
}

// mockConnectorEnv creates an httptest.Server speaking the exact wire protocol of the
// requested roster vendor, supporting dynamic shift handoff via activeIdx (0=alice, 1=bob).
func mockConnectorEnv(t *testing.T, vendorID string, activeIdx *atomic.Int32, winStart, winEnd, nextEnd time.Time) (*httptest.Server, map[string]string) {
	t.Helper()
	tz := "America/New_York"
	schedID := "SCHED-" + strings.ToUpper(vendorID)
	schedName := "Primary SRE (" + vendorID + ")"

	aliceEmail := "alice.primary@acme.corp"
	bobEmail := "bob.secondary@acme.corp"
	carolEmail := "carol.manager@acme.corp"

	extraCfg := map[string]string{}
	if vendorID == "servicenow" {
		extraCfg = map[string]string{
			"table_name":       "u_acme_oncall_roster",
			"schedule_field":   "u_rota_id",
			"user_field":       "u_responder_email",
			"start_field":      "u_shift_start_utc",
			"end_field":        "u_shift_end_utc",
			"escalation_table": "u_acme_oncall_escalation",
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		idx := activeIdx.Load()
		curEmail, curName, curUID := aliceEmail, "Alice Primary", "U-ALICE"
		curStart, curEnd := winStart, winEnd
		if idx == 1 {
			curEmail, curName, curUID = bobEmail, "Bob Secondary", "U-BOB"
			curStart, curEnd = winEnd, nextEnd
		}

		switch vendorID {
		case "pagerduty":
			switch {
			case r.URL.Path == "/schedules":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedules": []map[string]any{
						{"id": schedID, "name": schedName, "time_zone": tz},
					},
				})
			case r.URL.Path == "/schedules/"+schedID:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedule": map[string]any{"id": schedID, "name": schedName, "time_zone": tz},
				})
			case r.URL.Path == "/oncalls":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"oncalls": []map[string]any{
						{
							"escalation_level": 1,
							"start":            curStart.UTC().Format(time.RFC3339),
							"end":              curEnd.UTC().Format(time.RFC3339),
							"user":             map[string]any{"id": curUID, "name": curName, "email": curEmail},
						},
						{
							"escalation_level": 2,
							"start":            curStart.UTC().Format(time.RFC3339),
							"end":              curEnd.UTC().Format(time.RFC3339),
							"user":             map[string]any{"id": "U-CAROL", "name": "Carol Manager", "email": carolEmail},
						},
					},
				})
			case r.URL.Path == "/escalation_policies":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"escalation_policies": []map[string]any{{
						"id": "EP1",
						"escalation_rules": []map[string]any{
							{"escalation_delay_in_minutes": 0, "targets": []map[string]any{{"id": curUID, "summary": curName, "email": curEmail}}},
							{"escalation_delay_in_minutes": 15, "targets": []map[string]any{{"id": "U-BOB", "summary": "Bob Secondary", "email": bobEmail}}},
							{"escalation_delay_in_minutes": 30, "targets": []map[string]any{{"id": "U-CAROL", "summary": "Carol Manager", "email": carolEmail}}},
						},
					}},
				})
			case strings.HasPrefix(r.URL.Path, "/users/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"email": curEmail}})
			default:
				http.NotFound(w, r)
			}

		case "incident_io":
			switch r.URL.Path {
			case "/v2/schedules":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedules": []map[string]any{{"id": schedID, "name": schedName, "timezone": tz}},
				})
			case "/v2/schedule_entries":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedule_name": schedName,
					"timezone":      tz,
					"schedule_entries": []map[string]any{{
						"start_at": curStart.UTC().Format(time.RFC3339),
						"end_at":   curEnd.UTC().Format(time.RFC3339),
						"layer":    1,
						"user":     map[string]any{"id": curUID, "name": curName, "email": curEmail},
					}},
				})
			case "/v2/escalation_paths":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"escalation_targets": []map[string]any{
						{"level": 1, "delay_minutes": 0, "id": curUID, "name": curName, "email": curEmail},
						{"level": 2, "delay_minutes": 15, "id": "U-BOB", "name": "Bob Secondary", "email": bobEmail},
						{"level": 3, "delay_minutes": 30, "id": "U-CAROL", "name": "Carol Manager", "email": carolEmail},
					},
				})
			default:
				http.NotFound(w, r)
			}

		case "rootly":
			switch {
			case r.URL.Path == "/v1/schedules":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]any{{"id": schedID, "attributes": map[string]any{"name": schedName, "time_zone": tz}}},
				})
			case r.URL.Path == "/v1/schedules/"+schedID+"/shifts":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schedule_name": schedName,
					"time_zone":     tz,
					"data": []map[string]any{{
						"id": "SH1",
						"attributes": map[string]any{
							"starts_at":  curStart.UTC().Format(time.RFC3339),
							"ends_at":    curEnd.UTC().Format(time.RFC3339),
							"position":   1,
							"user_id":    curUID,
							"user_name":  curName,
							"user_email": curEmail,
						},
					}},
				})
			case r.URL.Path == "/v1/escalation_policies":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]any{
						{"attributes": map[string]any{"position": 1, "delay_minutes": 0, "user_id": curUID, "user_name": curName, "user_email": curEmail}},
						{"attributes": map[string]any{"position": 2, "delay_minutes": 15, "user_id": "U-BOB", "user_name": "Bob Secondary", "user_email": bobEmail}},
						{"attributes": map[string]any{"position": 3, "delay_minutes": 30, "user_id": "U-CAROL", "user_name": "Carol Manager", "user_email": carolEmail}},
					},
				})
			default:
				http.NotFound(w, r)
			}

		case "firehydrant":
			switch {
			case r.URL.Path == "/v1/signals/schedules":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []map[string]any{{"id": schedID, "name": schedName, "time_zone": tz}},
				})
			case r.URL.Path == "/v1/signals/schedules/"+schedID+"/shifts":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":      schedName,
					"time_zone": tz,
					"shifts": []map[string]any{{
						"start_time": curStart.UTC().Format(time.RFC3339),
						"end_time":   curEnd.UTC().Format(time.RFC3339),
						"position":   1,
						"user":       map[string]any{"id": curUID, "name": curName, "email": curEmail},
					}},
				})
			case r.URL.Path == "/v1/signals/escalation_policies":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"steps": []map[string]any{
						{"position": 1, "timeout_minutes": 0, "user_id": curUID, "user_name": curName, "user_email": curEmail},
						{"position": 2, "timeout_minutes": 15, "user_id": "U-BOB", "user_name": "Bob Secondary", "user_email": bobEmail},
						{"position": 3, "timeout_minutes": 30, "user_id": "U-CAROL", "user_name": "Carol Manager", "user_email": carolEmail},
					},
				})
			default:
				http.NotFound(w, r)
			}

		case "servicenow":
			switch r.URL.Path {
			case "/api/now/table/u_acme_oncall_roster":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": []map[string]any{{
						"sys_id":            curUID,
						"u_rota_id":         schedID,
						"schedule_name":     schedName,
						"time_zone":         tz,
						"u_responder_email": curEmail,
						"user_name":         curName,
						"u_shift_start_utc": curStart.UTC().Format(time.RFC3339),
						"u_shift_end_utc":   curEnd.UTC().Format(time.RFC3339),
					}},
				})
			case "/api/now/table/u_acme_oncall_escalation":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": []map[string]any{
						{"sys_id": curUID, "u_rota_id": schedID, "u_responder_email": curEmail, "user_name": curName},
						{"sys_id": "U-BOB", "u_rota_id": schedID, "u_responder_email": bobEmail, "user_name": "Bob Secondary"},
						{"sys_id": "U-CAROL", "u_rota_id": schedID, "u_responder_email": carolEmail, "user_name": "Carol Manager"},
					},
				})
			default:
				http.NotFound(w, r)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, extraCfg
}

// TestAllFiveRosterConnectorsAcceptance verifies all 5 On-Call Roster Connectors
// (PagerDuty, incident.io, Rootly, FireHydrant, ServiceNow) end-to-end against
// every work-order acceptance requirement.
func TestAllFiveRosterConnectorsAcceptance(t *testing.T) {
	vendors := []string{"pagerduty", "incident_io", "rootly", "firehydrant", "servicenow"}
	ctx := context.Background()

	// Verify catalog invariants: 10 IdP/PAM + 5 Roster = 15 total, zero logos, nominative names.
	baseStack := newRosterTestStack(t)
	if len(baseStack.connMgr.Catalog()) != 10 {
		t.Fatalf("expected 10 IdP/PAM connectors in Catalog(), got %d", len(baseStack.connMgr.Catalog()))
	}
	if len(baseStack.connMgr.RosterCatalog()) != 5 {
		t.Fatalf("expected 5 roster connectors in RosterCatalog(), got %d", len(baseStack.connMgr.RosterCatalog()))
	}
	if len(baseStack.connMgr.AllCatalog()) != 15 {
		t.Fatalf("expected 15 total connectors in AllCatalog(), got %d", len(baseStack.connMgr.AllCatalog()))
	}
	for _, meta := range baseStack.connMgr.RosterCatalog() {
		if meta.SignalClass != registry.SignalClassOnCallRoster {
			t.Fatalf("roster connector %s has wrong signal_class %q", meta.VendorID, meta.SignalClass)
		}
		if strings.TrimSpace(meta.DisplayName) == "" || strings.HasPrefix(meta.DisplayName, "Works with ") {
			t.Fatalf("roster connector %s display_name must be a clean vendor name without 'Works with ', got %q", meta.VendorID, meta.DisplayName)
		}
	}

	// Verify ServiceNow refuses to run when instance table/field ExtraConfig is missing (never hard-coded).
	snowAdapter, ok := baseStack.connMgr.GetRosterAdapter("servicenow")
	if !ok {
		t.Fatal("servicenow roster adapter not registered")
	}
	if _, err := snowAdapter.ListSchedules(ctx, roster.AdapterConfig{SourceID: "snow-empty", VendorID: "servicenow", APIBaseURL: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("expected ServiceNow ListSchedules to fail when ExtraConfig table_name/schedule_field are missing")
	}

	// Run full acceptance matrix across all 5 roster connectors.
	for _, vendorID := range vendors {
		vendorID := vendorID
		t.Run(vendorID, func(t *testing.T) {
			st := newRosterTestStack(t)
			now := time.Now().UTC().Truncate(time.Second)
			winStart := now.Add(-10 * time.Minute)
			winEnd := now.Add(45 * time.Second) // short shift window to prove shift-clamping!
			nextEnd := now.Add(4 * time.Hour)

			var activeIdx atomic.Int32
			srv, extraCfg := mockConnectorEnv(t, vendorID, &activeIdx, winStart, winEnd, nextEnd)

			sourceID := "src-" + vendorID
			schedID := "SCHED-" + strings.ToUpper(vendorID)

			// 1. Configure connector -> auto-stages schedules with zero authority
			cfg := connectors.Config{
				SourceID:            sourceID,
				VendorID:            vendorID,
				Enabled:             true,
				APIBaseURL:          srv.URL,
				PollIntervalSeconds: 60,
				HeartbeatTTLSeconds: 300,
				ExtraConfig:         extraCfg,
			}
			if _, err := st.connMgr.UpsertConfig(ctx, "admin", cfg); err != nil {
				t.Fatalf("UpsertConfig(%s): %v", vendorID, err)
			}

			// Trigger synchronous sync so schedules and current shift are ingested deterministically
			if _, err := st.connMgr.SyncSource(ctx, sourceID); err != nil {
				t.Fatalf("SyncSource(%s): %v", vendorID, err)
			}

			scheds, err := st.rost.ListSchedules(ctx)
			if err != nil || len(scheds) != 1 {
				t.Fatalf("expected 1 staged schedule, got %d (err=%v)", len(scheds), err)
			}
			if scheds[0].Status != "staged" || scheds[0].ScheduleID != schedID {
				t.Fatalf("unexpected staged schedule: %+v", scheds[0])
			}

			// 2. Direct RosterAdapter checks: ResolveCurrent & EscalationOrder
			adapter, ok := st.connMgr.GetRosterAdapter(vendorID)
			if !ok {
				t.Fatalf("GetRosterAdapter(%s) missing", vendorID)
			}
			acfg := roster.AdapterConfig{
				SourceID:    sourceID,
				VendorID:    vendorID,
				APIBaseURL:  srv.URL,
				ExtraConfig: extraCfg,
			}
			cur, err := adapter.ResolveCurrent(ctx, acfg, schedID)
			if err != nil {
				t.Fatalf("ResolveCurrent(%s): %v", vendorID, err)
			}
			if cur.Position != "primary" || cur.Person.Email != "alice.primary@acme.corp" {
				t.Fatalf("ResolveCurrent primary mismatch: %+v", cur)
			}
			if cur.ScheduleTimezone != "America/New_York" {
				t.Fatalf("expected IANA timezone America/New_York, got %q", cur.ScheduleTimezone)
			}
			if !cur.WindowStart.Equal(winStart) || !cur.WindowEnd.Equal(winEnd) || !cur.NextHandoffAt.Equal(winEnd) {
				t.Fatalf("UTC window mismatch: start=%v end=%v handoff=%v (want %v / %v)", cur.WindowStart, cur.WindowEnd, cur.NextHandoffAt, winStart, winEnd)
			}
			if cur.WindowStart.Location() != time.UTC || cur.WindowEnd.Location() != time.UTC {
				t.Fatal("wire timestamps must be UTC")
			}

			chain, err := adapter.EscalationOrder(ctx, acfg, schedID)
			if err != nil {
				t.Fatalf("EscalationOrder(%s): %v", vendorID, err)
			}
			if len(chain) != 3 {
				t.Fatalf("expected 3 targets in EscalationOrder, got %d", len(chain))
			}
			if chain[0].Person.Email != "alice.primary@acme.corp" || chain[1].Person.Email != "bob.secondary@acme.corp" || chain[2].Person.Email != "carol.manager@acme.corp" {
				t.Fatalf("EscalationOrder sequence mismatch: %+v", chain)
			}

			// 3. Register agent + roster-backed delegation using default AND standing class ("oncall-idp")
			agentID := "agent:sre-responder-" + vendorID
			if _, err := st.reg.RegisterAgent(ctx, "admin", registry.Agent{
				AgentID:     agentID,
				DisplayName: "SRE Responder " + vendorID,
			}); err != nil {
				t.Fatalf("RegisterAgent: %v", err)
			}
			del, err := st.reg.RegisterDelegation(ctx, "admin", registry.Delegation{
				AgentID:          agentID,
				RosterSourceID:   sourceID,
				RosterScheduleID: schedID,
				RosterPosition:   "primary",
				StandingClassID:  "oncall-idp",
				Entitlements:     []string{"read:prod", "incident:mitigate"},
			})
			if err != nil {
				t.Fatalf("RegisterDelegation: %v", err)
			}
			if !del.IsRosterBacked() {
				t.Fatal("expected delegation to be roster-backed")
			}

			// Mutual exclusivity check: static human_id + roster_schedule_id must fail
			if _, err := st.reg.RegisterDelegation(ctx, "admin", registry.Delegation{
				AgentID:          agentID,
				HumanID:          "alice.primary@acme.corp",
				RosterSourceID:   sourceID,
				RosterScheduleID: schedID,
				StandingClassID:  "oncall-idp",
				Entitlements:     []string{"read:prod"},
			}); err == nil {
				t.Fatal("expected mutual exclusivity error when both human_id and roster_schedule_id are set")
			}

			// 4. Unmatched responder is unattached and refused
			if _, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    del.DelegationID,
				AgentID:         del.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      180,
			}); err == nil {
				t.Fatal("expected Mint to fail when Alice is unattached (no IdP identity)")
			}

			// 5. AND Conjunction proof: Alice known to IdP directory (or stale IdP) but NO fresh idp_presence -> refused under oncall-idp
			st.rost.RegisterKnownIdPHuman("alice.primary@acme.corp")
			if _, err := st.connMgr.SyncSource(ctx, sourceID); err != nil {
				t.Fatalf("SyncSource after RegisterKnownIdPHuman: %v", err)
			}
			if _, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    del.DelegationID,
				AgentID:         del.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      180,
			}); err == nil {
				t.Fatal("expected oncall-idp (AND) to refuse mint when idp_presence is missing")
			}

			// 6. Ingest fresh IdP presence for Alice -> Mint succeeds AND expiry is clamped to shift.window_end!
			ingestIdP(t, st.hb, "alice.primary@acme.corp", heartbeat.EventPresenceFresh, 600)
			aliceGrant, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    del.DelegationID,
				AgentID:         del.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      300, // exceeds 45s remaining shift window
			})
			if err != nil {
				t.Fatalf("Mint under oncall-idp with both signals fresh failed: %v", err)
			}
			if aliceGrant.HumanID != "alice.primary@acme.corp" {
				t.Fatalf("expected grant human alice.primary@acme.corp, got %q", aliceGrant.HumanID)
			}
			aliceExp, err := time.Parse(time.RFC3339Nano, aliceGrant.ExpiresAt)
			if err != nil {
				t.Fatalf("parse aliceGrant.ExpiresAt %q: %v", aliceGrant.ExpiresAt, err)
			}
			if aliceExp.After(winEnd) {
				t.Fatalf("shift-clamping violated: grant exp=%v > shift window_end=%v", aliceExp, winEnd)
			}

			// 7. Shift handoff: switch mock schedule to Bob, ingest Bob's IdP presence, re-sync
			ingestIdP(t, st.hb, "bob.secondary@acme.corp", heartbeat.EventPresenceFresh, 600)
			activeIdx.Store(1)
			if _, err := st.connMgr.SyncSource(ctx, sourceID); err != nil {
				t.Fatalf("SyncSource after handoff: %v", err)
			}

			// Alice's pre-handoff grant must be dead immediately after handoff
			if vr, _ := st.gr.VerifyAndConsume(ctx, grants.VerifyRequest{Token: aliceGrant.Token, RequiredScope: "read:prod"}); vr != nil && vr.Allowed {
				t.Fatal("expected Alice's grant to be rejected after shift handoff")
			}

			// New grant mints under Bob (incoming primary)
			bobGrant, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    del.DelegationID,
				AgentID:         del.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      120,
			})
			if err != nil {
				t.Fatalf("Mint for incoming responder Bob failed: %v", err)
			}
			if bobGrant.HumanID != "bob.secondary@acme.corp" {
				t.Fatalf("expected incoming grant human bob.secondary@acme.corp, got %q", bobGrant.HumanID)
			}

			// 8. IdP Wins Always: IdP offboards/suspends Bob while Bob is still on-call -> flagged stale_idp_revoked & refused
			ingestIdP(t, st.hb, "bob.secondary@acme.corp", heartbeat.EventHumanOffboarded, 0)
			if rec, err := st.rost.ResolveActiveForSchedule(ctx, sourceID, schedID, "primary"); err == nil || rec.Person.ResolutionStatus != roster.ResolutionStaleIdPRevoked {
				t.Fatalf("expected stale_idp_revoked for offboarded Bob, got rec=%+v err=%v", rec, err)
			}
			if _, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    del.DelegationID,
				AgentID:         del.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      60,
			}); err == nil {
				t.Fatal("expected Mint to refuse offboarded Bob (IdP wins always)")
			}

			// Even under explicit opt-in "oncall-only" standing class, offboarded/suspended Bob is STILL refused!
			optInAgent := "agent:optin-" + vendorID
			_, _ = st.reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: optInAgent, DisplayName: "OptIn " + vendorID})
			optInDel, err := st.reg.RegisterDelegation(ctx, "admin", registry.Delegation{
				AgentID:          optInAgent,
				RosterSourceID:   sourceID,
				RosterScheduleID: schedID,
				RosterPosition:   "primary",
				StandingClassID:  "oncall-only",
				Entitlements:     []string{"read:prod"},
			})
			if err != nil {
				t.Fatalf("RegisterDelegation(oncall-only): %v", err)
			}
			if _, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
				DelegationID:    optInDel.DelegationID,
				AgentID:         optInDel.AgentID,
				RequestedScopes: []string{"read:prod"},
				TTLSeconds:      60,
			}); err == nil {
				t.Fatal("expected oncall-only to still refuse IdP-offboarded responder")
			}

			// 9. Verify RFC 8417 SSF/CAEP-shaped signed SET payloads in WORM Evidence Log
			records, err := st.ev.List(ctx, evidence.QueryFilter{Limit: 500})
			if err != nil {
				t.Fatalf("ev.List: %v", err)
			}
			var sawAssumed, sawRelinquished bool
			for _, rec := range records {
				if rec.EventType == "roster.duty_assumed" || rec.EventType == "roster.duty_relinquished" {
					if rec.SignalClass != registry.SignalClassOnCallRoster {
						t.Fatalf("duty evidence record missing oncall_roster signal_class: %+v", rec)
					}
					setJWT, _ := rec.Payload["set_jwt"].(string)
					parts := strings.Split(setJWT, ".")
					if len(parts) != 3 {
						t.Fatalf("invalid signed SET JWT in %s: %q", rec.EventType, setJWT)
					}
					hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
					if err != nil {
						t.Fatalf("decode SET header: %v", err)
					}
					var hdr map[string]any
					_ = json.Unmarshal(hdrRaw, &hdr)
					if hdr["typ"] != "secevent+jwt" || hdr["alg"] != "EdDSA" {
						t.Fatalf("unexpected SET header: %+v", hdr)
					}
					if !crypto.VerifyBytes(st.keys.Active().PublicKey, []byte(parts[0]+"."+parts[1]), parts[2]) {
						t.Fatalf("SET EdDSA signature verification failed for %s", rec.EventType)
					}
					if rec.EventType == "roster.duty_assumed" {
						sawAssumed = true
					} else {
						sawRelinquished = true
					}
				}
			}
			if !sawAssumed || !sawRelinquished {
				t.Fatalf("expected both duty-assumed (%v) and duty-relinquished (%v) SET records in WORM log", sawAssumed, sawRelinquished)
			}

			// 10. Verify WORM log integrity & deterministic WAL crash-recovery replay
			rep, err := st.ev.VerifyChain(ctx)
			if err != nil || !rep.Valid {
				t.Fatalf("VerifyChain failed: %+v err=%v", rep, err)
			}
			// Clear in-memory roster maps and replay from WORM WAL
			_ = st.store.Write(func(snap *storage.StateSnapshot) error {
				snap.RosterSchedules = map[string]json.RawMessage{}
				snap.RosterStates = map[string]json.RawMessage{}
				return nil
			})
			replayed, err := storage.ReplayEvidenceLog(st.store)
			if err != nil || replayed == 0 {
				t.Fatalf("ReplayEvidenceLog: replayed=%d err=%v", replayed, err)
			}
			var schedCount, stateCount int
			_ = st.store.Read(func(snap *storage.StateSnapshot) error {
				schedCount = len(snap.RosterSchedules)
				stateCount = len(snap.RosterStates)
				return nil
			})
			if schedCount == 0 || stateCount == 0 {
				t.Fatalf("expected deterministic replay to rebuild roster schedules (%d) and states (%d)", schedCount, stateCount)
			}
		})
	}
}

// TestRosterMidShiftRemovalAndOptInOnCallOnly verifies unscheduled mid-shift removal
// immediately kills active grants, and verifies explicit opt-in "oncall-only" works
// when the responder is a known non-revoked IdP user without a fresh idp_presence heartbeat.
func TestRosterMidShiftRemovalAndOptInOnCallOnly(t *testing.T) {
	ctx := context.Background()
	st := newRosterTestStack(t)

	now := time.Now().UTC().Truncate(time.Second)
	st.rost.RegisterKnownIdPHuman("dana.oncall@acme.corp")

	rec := &roster.RosterRecord{
		ScheduleID:       "SCHED-INCIDENT",
		ScheduleName:     "Incident Commander",
		ScheduleTimezone: "UTC",
		Position:         "primary",
		Person: roster.RosterPerson{
			HumanID:     "dana.oncall@acme.corp",
			Email:       "dana.oncall@acme.corp",
			DisplayName: "Dana OnCall",
		},
		WindowStart:   now.Add(-5 * time.Minute),
		WindowEnd:     now.Add(1 * time.Hour),
		NextHandoffAt: now.Add(1 * time.Hour),
		Source: roster.RosterSource{
			VendorID:         "pagerduty",
			SourceID:         "pd-ic",
			NativeScheduleID: "SCHED-INCIDENT",
		},
	}
	if _, err := st.rost.ApplyRosterRecord(ctx, rec); err != nil {
		t.Fatalf("ApplyRosterRecord: %v", err)
	}

	if _, err := st.reg.RegisterAgent(ctx, "admin", registry.Agent{AgentID: "agent:ic-bot", DisplayName: "IC Bot"}); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	del, err := st.reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID:          "agent:ic-bot",
		RosterSourceID:   "pd-ic",
		RosterScheduleID: "SCHED-INCIDENT",
		RosterPosition:   "primary",
		StandingClassID:  "oncall-only",
		Entitlements:     []string{"incident:ack"},
	})
	if err != nil {
		t.Fatalf("RegisterDelegation: %v", err)
	}

	// Explicit opt-in oncall-only succeeds without idp_presence (since Dana is known & not revoked)
	g, err := st.gr.Mint(ctx, "admin", grants.MintRequest{
		DelegationID:    del.DelegationID,
		AgentID:         del.AgentID,
		RequestedScopes: []string{"incident:ack"},
		TTLSeconds:      60,
	})
	if err != nil {
		t.Fatalf("oncall-only Mint failed: %v", err)
	}

	// Unscheduled mid-shift removal -> duty-relinquished kills active grant immediately
	if err := st.rost.RelinquishSchedule(ctx, "pd-ic", "SCHED-INCIDENT", "primary", "mid_shift_removal"); err != nil {
		t.Fatalf("RelinquishSchedule: %v", err)
	}
	if vr, _ := st.gr.VerifyAndConsume(ctx, grants.VerifyRequest{Token: g.Token, RequiredScope: "incident:ack"}); vr != nil && vr.Allowed {
		t.Fatal("expected active grant to die immediately on mid-shift duty-relinquished")
	}

	// Suspended IdP user must also be flagged stale_idp_revoked and refused
	ingestIdP(t, st.hb, "dana.oncall@acme.corp", heartbeat.EventHumanSuspended, 0)
	res := st.rost.ResolvePerson(ctx, roster.RosterPerson{Email: "dana.oncall@acme.corp"})
	if res.ResolutionStatus != roster.ResolutionStaleIdPRevoked {
		t.Fatalf("expected stale_idp_revoked for suspended user, got %q", res.ResolutionStatus)
	}
}
