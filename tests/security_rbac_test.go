package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestSecurityInvariants verifies:
// 1. Unauthenticated requests to sensitive routes return 401.
// 2. Auditor role attempting admin/operator mutations returns 403.
// 3. Connector configs reject raw plaintext secrets and redact env:// secret refs in responses.
// 4. SQLite WORM triggers block UPDATE/DELETE on evidence_log.
// 5. pkg/verifier fails closed when the server is unreachable.
func TestSecurityInvariants(t *testing.T) {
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
	hb := heartbeat.NewEngine(store, evLog, time.Minute)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	connMgr := connectors.NewManager(store, reg, hb, evLog, nil)
	authSvc := auth.NewService(store)
	authSvc.RegisterAPIKey("admin-secret-key", auth.Principal{OperatorID: "admin", Email: "admin@g1163rt.ai", Role: auth.RoleAdmin})
	authSvc.RegisterAPIKey("auditor-secret-key", auth.Principal{OperatorID: "auditor1", Email: "auditor@g1163rt.ai", Role: auth.RoleAuditor})

	ts := httptest.NewServer(api.NewServer(store, ring, reg, hb, gr, evLog, connMgr, authSvc, "core"))
	defer ts.Close()

	// 1. Unauthenticated -> 401
	resp, err := http.Get(ts.URL + "/v1/evidence")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /v1/evidence, got %v %v", resp, err)
	}
	resp.Body.Close()

	// 2. Auditor attempting admin route -> 403
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/connectors", strings.NewReader(`{"vendor_id":"okta","source_id":"okta-1"}`))
	req.Header.Set("Authorization", "Bearer auditor-secret-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor on POST /v1/connectors, got %d %v", resp.StatusCode, err)
	}
	resp.Body.Close()

	// 3a. Raw plaintext secret rejected (Fence #3)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/connectors", strings.NewReader(`{"vendor_id":"okta","source_id":"okta-1","secret_ref":"raw-plaintext-token"}`))
	req.Header.Set("Authorization", "Bearer admin-secret-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when passing non-env secret_ref, got %d %v", resp.StatusCode, err)
	}
	resp.Body.Close()

	// 3b. Valid env:// secret_ref accepted and strictly write-only in response
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/v1/connectors", bytes.NewBufferString(`{"vendor_id":"okta","source_id":"okta-1","enabled":true,"secret_ref":"env://OKTA_TOKEN"}`))
	req.Header.Set("Authorization", "Bearer admin-secret-key")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid env:// connector config, got %d %v", resp.StatusCode, err)
	}
	var saved map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&saved)
	resp.Body.Close()
	if saved["secret_configured"] != true {
		t.Fatalf("expected secret_configured=true, got %v", saved)
	}
	if _, leaked := saved["secret_ref"]; leaked {
		t.Fatalf("secret_ref must be write-only and omitted from response: %v", saved)
	}

	// 4. WORM store blocks UPDATE and DELETE on evidence_log
	if err := store.UpdateEvidence(1, json.RawMessage(`{"tampered":true}`)); err == nil {
		t.Fatal("expected WORM store to block UPDATE on evidence_log")
	}
	if err := store.DeleteEvidence(1); err == nil {
		t.Fatal("expected WORM store to block DELETE on evidence_log")
	}

	// 5. Fail-closed Verifier when server is unreachable
	ver, _ := verifier.New(verifier.Config{
		ServerURL:   "http://127.0.0.1:1", // closed port
		PublicKey:   ring.Active().PublicKey,
		HTTPTimeout: 200 * time.Millisecond,
	})
	if _, err := ver.VerifyAndConsume(ctx, "g1hb.invalid.sig", "read:tickets"); err == nil {
		t.Fatal("expected Verifier to fail closed")
	}
}
