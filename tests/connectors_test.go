package tests

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/ssf"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

func makeTestSET(t *testing.T, iss, email, eventURI string) (string, *crypto.JWKS) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "secevent+jwt", "kid": "test-kid-1"})
	pay, _ := json.Marshal(map[string]any{
		"iss": iss,
		"jti": "set-jti-1",
		"iat": time.Now().UTC().Unix(),
		"events": map[string]any{
			eventURI: map[string]any{
				"subject": map[string]any{"format": "email", "email": email},
			},
		},
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig := ed25519.Sign(priv, []byte(signingInput))
	tok := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	jwks := &crypto.JWKS{
		Keys: []crypto.JWK{{
			Kty: "OKP",
			Crv: "Ed25519",
			Kid: "test-kid-1",
			X:   base64.RawURLEncoding.EncodeToString(pub),
		}},
	}
	return tok, jwks
}

// TestAllTenConnectorsContracts verifies metadata invariants (SignalClass, IsPolling,
// PublishedLatencyMs, nominative naming) and push/poll/CEF parsing across all 10 vendors.
func TestAllTenConnectorsContracts(t *testing.T) {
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
	hb := heartbeat.NewEngine(store, evLog, 2*time.Minute)
	mgr := connectors.NewManager(store, reg, hb, evLog, nil)

	cat := mgr.Catalog()
	if len(cat) != 10 {
		t.Fatalf("expected 10 vendor connectors in catalog, got %d", len(cat))
	}

	// Verify Fence #1, Fence #2, and LatencyBasis on all 10 catalog entries
	pamVendors := map[string]bool{"idira": true, "delinea": true, "beyondtrust": true}
	for _, meta := range cat {
		if meta.PublishedLatencyMs <= 0 {
			t.Fatalf("connector %s must publish positive latency", meta.VendorID)
		}
		if meta.LatencyBasis != "design_target" && meta.LatencyBasis != "poll_interval_bound" {
			t.Fatalf("connector %s must declare valid latency_basis, got %q", meta.VendorID, meta.LatencyBasis)
		}
		if pamVendors[meta.VendorID] && meta.SignalClass != registry.SignalClassPrivilegedVault {
			t.Fatalf("PAM vendor %s MUST declare signal_class=privileged_vault_session, got %s", meta.VendorID, meta.SignalClass)
		}
		if !pamVendors[meta.VendorID] && meta.SignalClass != registry.SignalClassIdPPresence {
			t.Fatalf("IdP vendor %s MUST declare signal_class=idp_presence, got %s", meta.VendorID, meta.SignalClass)
		}
		if meta.TransportMode == heartbeat.TransportPollAPI && !meta.IsPolling {
			t.Fatalf("poll_api vendor %s MUST set is_polling=true", meta.VendorID)
		}
	}

	// Phase 0: Okta SSF/CAEP push
	tok, jwks := makeTestSET(t, "https://tenant.okta.com", "alice@corp.example", ssf.EventCAEPSessionRevoked)
	oktaConn, _ := mgr.GetConnector("okta")
	evs, err := oktaConn.HandlePush(ctx, connectors.Config{SourceID: "okta-1", IssuerURL: "https://tenant.okta.com", InlineJWKS: jwks}, http.Header{}, []byte(tok))
	if err != nil || len(evs) != 1 || evs[0].EventKind != heartbeat.EventSessionRevoked {
		t.Fatalf("okta SSF push failed: evs=%+v err=%v", evs, err)
	}

	// Phase 1: SailPoint SSF/CAEP push
	spConn, _ := mgr.GetConnector("sailpoint")
	spTok, spJWKS := makeTestSET(t, "https://tenant.sailpoint.com", "bob@corp.example", ssf.EventRISCAccountDisabled)
	evs, err = spConn.HandlePush(ctx, connectors.Config{SourceID: "sp-1", IssuerURL: "https://tenant.sailpoint.com", InlineJWKS: spJWKS}, http.Header{}, []byte(spTok))
	if err != nil || len(evs) != 1 || evs[0].EventKind != heartbeat.EventHumanSuspended {
		t.Fatalf("sailpoint SSF push failed: evs=%+v err=%v", evs, err)
	}

	// Phase 1: Microsoft Entra ID polling + revokeSignInSessions
	entraMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{
					"id": "signin-1", "userPrincipalName": "carol@corp.example",
					"createdDateTime": time.Now().UTC().Format(time.RFC3339),
					"status":          map[string]any{"errorCode": 0},
				}},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer entraMock.Close()
	entraConn, _ := mgr.GetConnector("entra")
	evs, err = entraConn.Poll(ctx, connectors.Config{SourceID: "entra-1", APIBaseURL: entraMock.URL, PollIntervalSeconds: 60, HeartbeatTTLSeconds: 300}, time.Now().Add(-time.Minute))
	if err != nil || len(evs) != 1 || !evs[0].IsPolling || evs[0].HumanID != "carol@corp.example" {
		t.Fatalf("entra poll failed: evs=%+v err=%v", evs, err)
	}
	if err := entraConn.EnforceRevocation(ctx, connectors.Config{APIBaseURL: entraMock.URL}, "carol@corp.example"); err != nil {
		t.Fatalf("entra revokeSignInSessions failed: %v", err)
	}

	// Phase 2: Ping webhook
	pingConn, _ := mgr.GetConnector("ping")
	pingBody := `{"id":"act-1","recordedAt":"2026-12-03T18:00:00Z","action":{"type":"SESSION.REVOKED"},"actors":{"user":{"name":"dave@corp.example"}}}`
	evs, err = pingConn.HandlePush(ctx, connectors.Config{SourceID: "ping-1", HeartbeatTTLSeconds: 300}, http.Header{}, []byte(pingBody))
	if err != nil || len(evs) != 1 || evs[0].EventKind != heartbeat.EventSessionRevoked {
		t.Fatalf("ping webhook failed: evs=%+v err=%v", evs, err)
	}

	// Phase 2: Saviynt poll
	savMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"events": []map[string]any{{"id": "1", "username": "erin@corp.example", "action": "login", "timestamp": time.Now().UTC().Format(time.RFC3339)}}})
	}))
	defer savMock.Close()
	savConn, _ := mgr.GetConnector("saviynt")
	evs, err = savConn.Poll(ctx, connectors.Config{SourceID: "sav-1", APIBaseURL: savMock.URL, PollIntervalSeconds: 60, HeartbeatTTLSeconds: 300}, time.Now().Add(-time.Minute))
	if err != nil || len(evs) != 1 || !evs[0].IsPolling {
		t.Fatalf("saviynt poll failed: evs=%+v err=%v", evs, err)
	}

	// Phase 2: IBM Verify poll
	ibmMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"events": []map[string]any{{"id": "1", "event_type": "login", "time": time.Now().UnixMilli(), "data": map[string]any{"username": "frank@corp.example"}}}}})
	}))
	defer ibmMock.Close()
	ibmConn, _ := mgr.GetConnector("ibm_verify")
	evs, err = ibmConn.Poll(ctx, connectors.Config{SourceID: "ibm-1", APIBaseURL: ibmMock.URL, PollIntervalSeconds: 60, HeartbeatTTLSeconds: 300}, time.Now().Add(-time.Minute))
	if err != nil || len(evs) != 1 || !evs[0].IsPolling {
		t.Fatalf("ibm_verify poll failed: evs=%+v err=%v", evs, err)
	}

	// Phase 3: Oracle OCI IAM poll
	oraMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Resources": []map[string]any{{"id": "1", "eventId": "sso.login", "actorName": "grace@corp.example", "timestamp": time.Now().UTC().Format(time.RFC3339)}}})
	}))
	defer oraMock.Close()
	oraConn, _ := mgr.GetConnector("oracle")
	evs, err = oraConn.Poll(ctx, connectors.Config{SourceID: "ora-1", APIBaseURL: oraMock.URL, PollIntervalSeconds: 60, HeartbeatTTLSeconds: 300}, time.Now().Add(-time.Minute))
	if err != nil || len(evs) != 1 || !evs[0].IsPolling {
		t.Fatalf("oracle poll failed: evs=%+v err=%v", evs, err)
	}

	// Phase 3: Idira (formerly CyberArk) CEF (must be privileged_vault_session; "cyberark" alias supported)
	idiraConn, ok := mgr.GetConnector("idira")
	if !ok {
		t.Fatal("expected idira connector in registry")
	}
	if aliasConn, ok := mgr.GetConnector("cyberark"); !ok || aliasConn.Metadata().VendorID != "idira" {
		t.Fatal("expected cyberark alias to resolve to idira connector")
	}
	cef := `CEF:0|Idira|Vault|14.0|295|Vault Session Started|5|suser=heidi@corp.example externalId=id-99`
	evs, err = idiraConn.HandlePush(ctx, connectors.Config{SourceID: "idira-1", HeartbeatTTLSeconds: 300}, http.Header{}, []byte(cef))
	if err != nil || len(evs) != 1 || evs[0].SignalClass != registry.SignalClassPrivilegedVault {
		t.Fatalf("idira CEF failed: evs=%+v err=%v", evs, err)
	}

	// Phase 3: Delinea webhook (must be privileged_vault_session)
	delConn, _ := mgr.GetConnector("delinea")
	evs, err = delConn.HandlePush(ctx, connectors.Config{SourceID: "del-1", HeartbeatTTLSeconds: 300}, http.Header{}, []byte(`{"eventId":"d1","eventType":"SessionEnded","userName":"ivan@corp.example","timestamp":"2026-12-03T18:00:00Z"}`))
	if err != nil || len(evs) != 1 || evs[0].SignalClass != registry.SignalClassPrivilegedVault || evs[0].EventKind != heartbeat.EventVaultSessionEnded {
		t.Fatalf("delinea webhook failed: evs=%+v err=%v", evs, err)
	}

	// Phase 3: BeyondTrust poll (must be privileged_vault_session)
	btMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"SessionID": "bt-1", "UserName": "judy@corp.example", "State": "Active", "StartDate": time.Now().UTC().Format(time.RFC3339)}})
	}))
	defer btMock.Close()
	btConn, _ := mgr.GetConnector("beyondtrust")
	evs, err = btConn.Poll(ctx, connectors.Config{SourceID: "bt-1", APIBaseURL: btMock.URL, PollIntervalSeconds: 60, HeartbeatTTLSeconds: 300}, time.Now().Add(-time.Minute))
	if err != nil || len(evs) != 1 || evs[0].SignalClass != registry.SignalClassPrivilegedVault || !evs[0].IsPolling {
		t.Fatalf("beyondtrust poll failed: evs=%+v err=%v", evs, err)
	}
}
