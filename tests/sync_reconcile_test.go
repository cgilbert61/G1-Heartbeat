package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
)

// TestAgentInventorySyncReconcileAndDemo validates Part A (paged/429 sync, staged zero-authority,
// delegation confirmation, missing-at-source suspension, failed-sync immutability, evidence counts,
// 100-agent Entra demo import + reset) and Part B (zero legal/preview notices in product metadata).
func TestAgentInventorySyncReconcileAndDemo(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	kp, _ := crypto.GenerateKeyPair()
	ring, _ := crypto.NewKeyRing(kp, "")
	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	_ = reg.EnsureDefaultStandingClass(ctx)
	hb := heartbeat.NewEngine(store, evLog, 5*time.Minute)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	mgr := connectors.NewManager(store, reg, hb, evLog, nil)
	mgr.SetSuspendHandler(func(ctx context.Context, humanID, reason string) {
		_, _ = gr.KillGrantsForHuman(ctx, humanID, reason)
	})

	// Part B: Verify zero legal-gate / private-preview notices in connector catalog metadata
	cat := mgr.Catalog()
	rawCat, _ := json.Marshal(cat)
	lowerCat := strings.ToLower(string(rawCat))
	for _, forbidden := range []string{"counsel gate", "legal_gate", "private preview", "freedom-to-operate", "unverified capability"} {
		if strings.Contains(lowerCat, forbidden) {
			t.Fatalf("Part B violated: product connector catalog contains forbidden legal/preview phrase %q", forbidden)
		}
	}

	// Verify agent_inventory tiers (full / partial / none)
	expectedTier := map[string]string{
		"okta": "full", "entra": "full", "sailpoint": "full",
		"ping": "partial", "saviynt": "partial", "ibm_verify": "partial", "idira": "partial", "delinea": "partial",
		"oracle": "none", "beyondtrust": "none",
	}
	for _, m := range cat {
		if want := expectedTier[m.VendorID]; m.AgentInventory != want {
			t.Fatalf("vendor %s: expected agent_inventory=%q, got %q", m.VendorID, want, m.AgentInventory)
		}
	}

	// Mock paged Entra Graph endpoint with HTTP 429 on first request + dynamic removal on phase 2
	var hit429 atomic.Int32
	var removeAgent2 atomic.Bool
	var failNext atomic.Bool
	var mockSrv *httptest.Server
	mockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failNext.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if hit429.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if r.URL.Query().Get("page") == "2" {
			vals := []map[string]any{}
			if !removeAgent2.Load() {
				vals = append(vals, map[string]any{"id": "ag-entra-2", "displayName": "Entra Agent 2", "sponsor": "bob@corp.example"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": vals})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value":           []map[string]any{{"id": "ag-entra-1", "displayName": "Entra Agent 1", "sponsor": "alice@corp.example"}},
			"@odata.nextLink": mockSrv.URL + "/v1.0/servicePrincipals?page=2",
		})
	}))
	defer mockSrv.Close()

	// Configure Entra source (auto-triggers async sync; also call SyncSource explicitly for deterministic check)
	_, err = mgr.UpsertConfig(ctx, "admin", connectors.Config{
		SourceID:                 "entra-prod",
		VendorID:                 "entra",
		Enabled:                  true,
		APIBaseURL:               mockSrv.URL,
		PollIntervalSeconds:      60,
		ReconcileIntervalSeconds: 300,
		HeartbeatTTLSeconds:      300,
	})
	if err != nil {
		t.Fatalf("upsert entra config: %v", err)
	}

	st, err := mgr.SyncSource(ctx, "entra-prod")
	if err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if st.PagesFetched != 2 || st.AgentsSeen != 2 {
		t.Fatalf("expected 2 pages / 2 agents seen, got %+v", st)
	}
	lastSuccess := st.LastSuccessAt

	// Verify agents landed staged with zero authority and sponsor hint
	ag2, err := reg.GetAgent(ctx, "ag-entra-2")
	if err != nil || ag2.Status != "staged" || ag2.SponsorHint != "bob@corp.example" {
		t.Fatalf("expected ag-entra-2 staged with sponsor hint, got %+v err=%v", ag2, err)
	}

	// Recording a delegation confirms ag-entra-2 (staged -> active)
	del, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID: "ag-entra-2", HumanID: "bob@corp.example", StandingClassID: "standard-idp", Entitlements: []string{"read:tickets"},
	})
	if err != nil {
		t.Fatalf("confirm delegation for staged agent: %v", err)
	}
	ag2After, _ := reg.GetAgent(ctx, "ag-entra-2")
	if ag2After.Status != "active" {
		t.Fatalf("expected recording delegation to confirm staged agent to active, got %q", ag2After.Status)
	}

	// Failed sync must change NOTHING and preserve LastSuccessAt
	failNext.Store(true)
	failSt, err := mgr.SyncSource(ctx, "entra-prod")
	if err == nil || failSt.State != "failed" || failSt.LastSuccessAt != lastSuccess {
		t.Fatalf("expected failed sync to preserve LastSuccessAt=%q, got %+v err=%v", lastSuccess, failSt, err)
	}
	if a, _ := reg.GetAgent(ctx, "ag-entra-2"); a.Status != "active" {
		t.Fatalf("failed sync must not alter agent status, got %q", a.Status)
	}
	failNext.Store(false)

	// Re-sync with ag-entra-2 gone at source -> flagged missing_at_source (never deleted) & delegation suspended
	removeAgent2.Store(true)
	st2, err := mgr.SyncSource(ctx, "entra-prod")
	if err != nil {
		t.Fatalf("reconcile sync failed: %v", err)
	}
	if st2.MissingFlagged != 1 || st2.DelegationsSuspended != 1 {
		t.Fatalf("expected 1 missing agent & 1 suspended delegation, got %+v", st2)
	}
	ag2Missing, err := reg.GetAgent(ctx, "ag-entra-2")
	if err != nil || ag2Missing.Status != "missing_at_source" {
		t.Fatalf("expected ag-entra-2 flagged missing_at_source (not deleted), got %+v err=%v", ag2Missing, err)
	}
	delSuspended, _ := reg.GetDelegation(ctx, del.DelegationID)
	if delSuspended.Status != "suspended_source_missing" {
		t.Fatalf("expected delegation suspended_source_missing, got %q", delSuspended.Status)
	}

	// Verify 100-agent Entra ID Demo Import + Reset endpoint end-to-end
	authSvc := auth.NewService(store)
	authSvc.RegisterAPIKey("admin-key", auth.Principal{OperatorID: "admin", Email: "admin@g1163rt.ai", Role: auth.RoleAdmin})
	ts := httptest.NewServer(api.NewServer(store, ring, reg, hb, gr, evLog, mgr, authSvc, "demo"))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/demo/import-entra", nil)
	req.Header.Set("Authorization", "Bearer admin-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("demo import failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Wait briefly for the 5-page background sync of 100 Entra agents to complete
	deadline := time.Now().Add(4 * time.Second)
	imported := 0
	for time.Now().Before(deadline) {
		list, _ := reg.ListAgents(ctx)
		imported = 0
		for _, a := range list {
			if a.SourceID == "entra-demo" && a.Status == "staged" {
				imported++
			}
		}
		if imported == 100 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if imported != 100 {
		t.Fatalf("expected 100 staged Entra demo agents, got %d", imported)
	}

	// Bulk Confirm & Bind All with Email: 90 with valid email bind, 10 without email are HELD in staged
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/delegations/bind-staged", strings.NewReader(`{"standing_class_id":"standard-idp","entitlements":["read:tickets"]}`))
	req.Header.Set("Authorization", "Bearer admin-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bulk bind staged failed: %v %v", resp, err)
	}
	var bindRes struct {
		Bound       int `json:"bound"`
		HeldNoEmail int `json:"held_no_email"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&bindRes)
	resp.Body.Close()
	// 90 demo agents with email + ag-entra-1 (still staged from earlier in test) = 91 bound; 10 demo agents without email held
	if bindRes.Bound != 91 || bindRes.HeldNoEmail != 10 {
		t.Fatalf("expected 91 bound and 10 held (no email), got %+v", bindRes)
	}

	// Operator assigns an email to a held agent (entra-agent-010) via PATCH /v1/agents/{id}/sponsor
	req, _ = http.NewRequest(http.MethodPatch, ts.URL+"/v1/agents/entra-agent-010/sponsor", strings.NewReader(`{"sponsor_hint":"shift.lead@contoso.example"}`))
	req.Header.Set("Authorization", "Bearer admin-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("assign sponsor email failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// Re-running bulk bind now binds entra-agent-010 and leaves 9 held
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/delegations/bind-staged", strings.NewReader(`{"standing_class_id":"standard-idp","entitlements":["read:tickets"]}`))
	req.Header.Set("Authorization", "Bearer admin-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("second bulk bind failed: %v %v", resp, err)
	}
	bindRes.Bound, bindRes.HeldNoEmail = 0, 0
	_ = json.NewDecoder(resp.Body).Decode(&bindRes)
	resp.Body.Close()
	if bindRes.Bound != 1 || bindRes.HeldNoEmail != 9 {
		t.Fatalf("expected 1 newly bound and 9 still held, got %+v", bindRes)
	}

	// Reset Demo must clear all stores, connectors, heartbeats, grants, and counters cleanly
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/demo/reset", nil)
	req.Header.Set("Authorization", "Bearer admin-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("demo reset failed: %v %v", resp, err)
	}
	resp.Body.Close()

	if ags, _ := reg.ListAgents(ctx); len(ags) != 0 {
		t.Fatalf("expected 0 agents after full demo reset, got %d", len(ags))
	}
	if dels, _ := reg.ListDelegations(ctx); len(dels) != 0 {
		t.Fatalf("expected 0 delegations after full demo reset, got %d", len(dels))
	}
	if hbs, _ := hb.List(ctx); len(hbs) != 0 {
		t.Fatalf("expected 0 heartbeats after full demo reset, got %d", len(hbs))
	}
	if cfgs, _ := mgr.ListConfigs(ctx); len(cfgs) != 0 {
		t.Fatalf("expected 0 connectors after full demo reset, got %d", len(cfgs))
	}
	if rep, err := evLog.VerifyChain(ctx); err != nil || !rep.Valid || rep.TotalRecords != 1 {
		t.Fatalf("expected fresh 1-record valid evidence chain after reset, got %+v err=%v", rep, err)
	}
}
