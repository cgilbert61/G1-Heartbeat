package tests

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestStep0GoldenVectorFIPS204(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pk: %v", err)
	}
	pkHash := sha256.Sum256(pkBytes)
	const wantPK = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
	if hex.EncodeToString(pkHash[:]) != wantPK {
		t.Fatalf("pk sha256 mismatch: got %x want %s", pkHash, wantPK)
	}

	pae := crypto.DSSEPAE(
		"application/vnd.g1163rt.dual-signing-vector.v1+json",
		[]byte(`{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}`),
	)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, pae, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sigHash := sha256.Sum256(sig)
	const wantSig = "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
	if hex.EncodeToString(sigHash[:]) != wantSig {
		t.Fatalf("sig sha256 mismatch: got %x want %s", sigHash, wantSig)
	}
	if !mldsa65.Verify(pk, pae, nil, sig) {
		t.Fatal("golden vector verify failed")
	}
	if mldsa65.Verify(pk, pae, []byte("non-empty"), sig) {
		t.Fatal("non-empty ctx must fail verification")
	}
}

func TestHeartbeatDualSigningAllAcceptanceCriteria(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, "hb.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	kp, err := crypto.LoadOrCreateKeyPair(filepath.Join(dir, "signing-key.pem"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	ring, err := crypto.NewKeyRing(kp, filepath.Join(dir, "signing-key.pem"))
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	evLog := evidence.NewLogger(st, ring)
	reg := registry.NewService(st, evLog)
	if err := reg.EnsureDefaultStandingClass(ctx); err != nil {
		t.Fatalf("EnsureDefaultStandingClass: %v", err)
	}

	// Durable registry entry + delegation are dual-signed at issuance
	agent, err := reg.RegisterAgent(ctx, "admin", registry.Agent{
		AgentID:     "agent-pq-1",
		DisplayName: "PQ Agent",
	})
	if err != nil || agent.SignedEnvelope == nil {
		t.Fatalf("RegisterAgent failed or missing SignedEnvelope: err=%v", err)
	}
	res, err := reg.VerifyDurableRecord(*agent.SignedEnvelope, true)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("agent durable record not dual-verified: res=%+v err=%v", res, err)
	}

	del, err := reg.RegisterDelegation(ctx, "admin", registry.Delegation{
		AgentID:         agent.AgentID,
		HumanID:         "alice@corp.local",
		StandingClassID: "standard-idp",
		Entitlements:    []string{"read:*"},
	})
	if err != nil || del.SignedEnvelope == nil {
		t.Fatalf("RegisterDelegation failed or missing SignedEnvelope: err=%v", err)
	}
	res, err = reg.VerifyDurableRecord(*del.SignedEnvelope, true)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("delegation durable record not dual-verified: res=%+v err=%v", res, err)
	}

	// Tamper Ed25519 signature -> fails
	tamperedEd := *del.SignedEnvelope
	tamperedEd.Signatures = append([]crypto.DSSESignature(nil), del.SignedEnvelope.Signatures...)
	rawEd, _ := base64.StdEncoding.DecodeString(tamperedEd.Signatures[0].Sig)
	rawEd[0] ^= 0x01
	tamperedEd.Signatures[0].Sig = base64.StdEncoding.EncodeToString(rawEd)
	res, err = reg.VerifyDurableRecord(tamperedEd, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidEd25519 {
		t.Fatalf("expected dual-invalid-ed25519, got res=%+v err=%v", res, err)
	}

	// Tamper ML-DSA-65 signature -> fails
	tamperedPQ := *del.SignedEnvelope
	tamperedPQ.Signatures = append([]crypto.DSSESignature(nil), del.SignedEnvelope.Signatures...)
	rawPQ, _ := base64.StdEncoding.DecodeString(tamperedPQ.Signatures[1].Sig)
	rawPQ[0] ^= 0x01
	tamperedPQ.Signatures[1].Sig = base64.StdEncoding.EncodeToString(rawPQ)
	res, err = reg.VerifyDurableRecord(tamperedPQ, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidMLDSA {
		t.Fatalf("expected dual-invalid-mldsa, got res=%+v err=%v", res, err)
	}

	// Claiming dual without ML-DSA-65 fails closed
	missingPQ := *del.SignedEnvelope
	missingPQ.Signatures = []crypto.DSSESignature{del.SignedEnvelope.Signatures[0]}
	res, err = reg.VerifyDurableRecord(missingPQ, false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualMissingMLDSA {
		t.Fatalf("expected dual-missing-mldsa, got res=%+v err=%v", res, err)
	}

	// Legacy single-signed durable record verifies at single-verified; rejected with require_dual=true
	legacyEnv := ring.SignDSSELegacy(crypto.PayloadTypeDelegationV1, []byte(`{"delegation_id":"del-legacy"}`))
	res, err = reg.VerifyDurableRecord(legacyEnv, false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("expected single-verified, got res=%+v err=%v", res, err)
	}
	res, err = reg.VerifyDurableRecord(legacyEnv, true)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualRequired {
		t.Fatalf("expected dual-required, got res=%+v err=%v", res, err)
	}

	// Overlapping dual keypair rotation keeps pre-rotation durable records and WORM chain verifying
	if _, _, err := ring.Rotate(); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	res, err = reg.VerifyDurableRecord(*del.SignedEnvelope, true)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("pre-rotation delegation failed after Rotate: res=%+v err=%v", res, err)
	}
	rep, err := evLog.VerifyChain(ctx)
	if err != nil || !rep.Valid || rep.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("WORM VerifyChain failed after Rotate: rep=%+v err=%v", rep, err)
	}

	// Per-execution 15-minute grant tokens STAY Ed25519-only (header-size bar: < 1 KB, not ~4.4 KB ML-DSA-65)
	hb := heartbeat.NewEngine(st, evLog, 5*time.Minute)
	if _, err := hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            "alice@corp.local",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventPresenceFresh,
		Entitlements:       []string{"read:*"},
		TTLSeconds:         120,
	}); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	gr := grants.NewService(st, ring, reg, hb, evLog)
	g, err := gr.Mint(ctx, "agent-pq-1", grants.MintRequest{
		DelegationID:    del.DelegationID,
		AgentID:         agent.AgentID,
		RequestedScopes: []string{"read:*"},
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if len(g.Token) >= 1024 {
		t.Fatalf("expected compact Ed25519-only grant token (< 1024 bytes), got %d bytes", len(g.Token))
	}
}

func TestHeartbeatWORMMixedLegacyAndDualChain(t *testing.T) {
	ctx := context.Background()
	st, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	ring, err := crypto.NewKeyRing(kp, "")
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Manually append a legacy single-signed WORM record at seq 1
	legacyPayload := map[string]any{"legacy": true}
	payloadBytes, _ := json.Marshal(legacyPayload)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	legacyRec := evidence.Record{
		Seq:       1,
		EventID:   "evt_legacy_1",
		Timestamp: ts,
		EventType: "legacy.boot",
		Payload:   legacyPayload,
		PrevHash:  evidence.GenesisHash,
		KeyID:     kp.KeyID,
	}
	// Compute exact entry hash matching internal/evidence/log.go format
	rawHash := crypto.SHA256Hex([]byte(
		"1|evt_legacy_1|" + ts + "|legacy.boot|||||||" + string(payloadBytes) + "|" + evidence.GenesisHash,
	))
	legacyRec.EntryHash = rawHash
	legacyRec.Signature = kp.SignBytes([]byte(rawHash))
	if err := st.AppendEvidence(func(seq int64, _ json.RawMessage) (json.RawMessage, error) {
		b, err := json.Marshal(legacyRec)
		return json.RawMessage(b), err
	}); err != nil {
		t.Fatalf("AppendEvidence legacy: %v", err)
	}

	// Append dual-signed WORM entry at seq 2 via Logger
	evLog := evidence.NewLogger(st, ring)
	rec2, err := evLog.Append(ctx, evidence.Record{
		EventType: "dual.event",
		Payload:   map[string]any{"upgraded": true},
	})
	if err != nil || rec2.SigningProfile != crypto.SigningProfileDual || rec2.MLDSASignature == "" {
		t.Fatalf("dual WORM append failed: rec=%+v err=%v", rec2, err)
	}

	// Mixed chain verifies end-to-end with requireDual=false (reports single-verified because of legacy seq 1)
	rep, err := evidence.VerifyChainWithPolicy(ctx, st, ring, false)
	if err != nil || !rep.Valid || rep.TotalRecords != 2 || rep.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("mixed WORM chain verify failed: rep=%+v err=%v", rep, err)
	}

	// With requireDual=true, legacy entry is rejected with dual-required
	repStrict, err := evidence.VerifyChainWithPolicy(ctx, st, ring, true)
	if err != nil || repStrict.Valid || repStrict.SignatureBasis != crypto.SignatureBasisDualRequired {
		t.Fatalf("expected dual-required on mixed chain with requireDual=true, got rep=%+v err=%v", repStrict, err)
	}
}
