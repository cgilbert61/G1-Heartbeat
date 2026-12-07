package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Record is a single immutable, hash-chained, dual-signed (Ed25519 + ML-DSA-65) or legacy Ed25519 entry in the Evidence Log.
type Record struct {
	Seq            int64          `json:"seq"`
	EventID        string         `json:"event_id"`
	Timestamp      string         `json:"timestamp"`
	EventType      string         `json:"event_type"`
	Actor          string         `json:"actor,omitempty"`
	HumanID        string         `json:"human_id,omitempty"`
	AgentID        string         `json:"agent_id,omitempty"`
	GrantID        string         `json:"grant_id,omitempty"`
	ConnectorID    string         `json:"connector_id,omitempty"`
	SignalClass    string         `json:"signal_class,omitempty"`
	Payload        map[string]any `json:"payload"`
	PrevHash       string         `json:"prev_hash"`
	EntryHash      string         `json:"entry_hash"`
	SigningProfile string         `json:"signing_profile,omitempty"`
	Signature      string         `json:"signature"`
	KeyID          string         `json:"key_id"`
	MLDSAKeyID     string         `json:"mldsa_key_id,omitempty"`
	MLDSASignature string         `json:"mldsa_signature,omitempty"`
}

// Destination represents a configurable external evidence sink (NDJSON file or SIEM webhook).
type Destination struct {
	DestID      string `json:"dest_id"`
	Name        string `json:"name"`
	DestType    string `json:"dest_type"` // "ndjson_file" | "siem_webhook"
	Target      string `json:"target"`
	SecretRef   string `json:"secret_ref,omitempty"`
	SecretSet   bool   `json:"secret_configured"`
	Enabled     bool   `json:"enabled"`
	SentCount   int64  `json:"sent_count"`
	FailedCount int64  `json:"failed_count"`
	LastError   string `json:"last_error,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// VerificationReport summarizes cryptographic verification of the entire WORM log.
type VerificationReport struct {
	Valid          bool   `json:"valid"`
	SignatureBasis string `json:"signature_basis,omitempty"` // dual-verified, single-verified, or failure code
	TotalRecords   int64  `json:"total_records"`
	LastSeq        int64  `json:"last_seq"`
	LastEntryHash  string `json:"last_entry_hash"`
	KeyID          string `json:"key_id"`
	FailureReason  string `json:"failure_reason,omitempty"`
	FailedSeq      int64  `json:"failed_seq,omitempty"`
	VerifiedAt     string `json:"verified_at"`
}

// QueryFilter filters evidence log queries.
type QueryFilter struct {
	EventType string
	HumanID   string
	AgentID   string
	GrantID   string
	Limit     int
}

// Logger manages the append-only, signed Evidence Log and optional sinks.
type Logger struct {
	store      storage.Backend
	keys       *crypto.KeyRing
	httpClient *http.Client
}

// NewLogger creates an Evidence Log backed by the WORM storage.Backend and signed with keys.
func NewLogger(store storage.Backend, keys *crypto.KeyRing) *Logger {
	return &Logger{
		store: store,
		keys:  keys,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

// KeyRing returns the underlying dual-capable signing KeyRing.
func (l *Logger) KeyRing() *crypto.KeyRing {
	if l == nil {
		return nil
	}
	return l.keys
}

// Append atomically chains, dual-signs (Ed25519 + ML-DSA-65), and persists a new evidence record.
func (l *Logger) Append(ctx context.Context, rec Record) (*Record, error) {
	if rec.EventID == "" {
		rec.EventID = newEventID()
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	copiedPayload := make(map[string]any, len(rec.Payload)+1)
	for k, v := range rec.Payload {
		copiedPayload[k] = v
	}
	copiedPayload["signing_profile"] = crypto.SigningProfileDual
	rec.Payload = copiedPayload
	rec.SigningProfile = crypto.SigningProfileDual

	payloadBytes, err := json.Marshal(rec.Payload)
	if err != nil {
		return nil, fmt.Errorf("marshal evidence payload: %w", err)
	}

	err = l.store.AppendEvidence(func(seq int64, prevRaw json.RawMessage) (json.RawMessage, error) {
		prevHash := GenesisHash
		if len(prevRaw) > 0 {
			var prev Record
			if err := json.Unmarshal(prevRaw, &prev); err != nil {
				return nil, fmt.Errorf("decode previous evidence record: %w", err)
			}
			prevHash = prev.EntryHash
		}
		active := l.keys.Active()
		activePQ := l.keys.ActiveMLDSA()
		rec.Seq = seq
		rec.PrevHash = prevHash
		rec.KeyID = active.KeyID
		rec.EntryHash = computeEntryHash(rec, string(payloadBytes))
		rec.Signature = active.SignBytes([]byte(rec.EntryHash))
		if activePQ != nil {
			pqSig, sErr := activePQ.SignBytes([]byte(rec.EntryHash))
			if sErr != nil {
				return nil, fmt.Errorf("ml-dsa-65 sign evidence: %w", sErr)
			}
			rec.MLDSAKeyID = activePQ.KeyID
			rec.MLDSASignature = pqSig
		}
		raw, mErr := json.Marshal(rec)
		return json.RawMessage(raw), mErr
	})
	if err != nil {
		return nil, err
	}

	l.fanOut(ctx, rec)
	return &rec, nil
}

// List returns evidence records in reverse chronological order (newest first).
func (l *Logger) List(_ context.Context, f QueryFilter) ([]Record, error) {
	if f.Limit <= 0 || f.Limit > 2000 {
		f.Limit = 200
	}
	all := l.store.ReadEvidence()
	var out []Record
	for i := len(all) - 1; i >= 0 && len(out) < f.Limit; i-- {
		var r Record
		if err := json.Unmarshal(all[i], &r); err != nil {
			continue
		}
		if f.EventType != "" && r.EventType != f.EventType {
			continue
		}
		if f.HumanID != "" && r.HumanID != f.HumanID {
			continue
		}
		if f.AgentID != "" && r.AgentID != f.AgentID {
			continue
		}
		if f.GrantID != "" && r.GrantID != f.GrantID {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// Count returns the total number of records in the WORM evidence log without
// re-verifying every Ed25519 signature (used for fast dashboard overview polling;
// full cryptographic verification runs via VerifyChain / GET /v1/evidence/verify).
func (l *Logger) Count() int64 {
	return int64(len(l.store.ReadEvidence()))
}

// VerifyChain walks the entire WORM evidence log in ascending seq order and verifies
// SHA-256 hash linkage and Ed25519 signatures across active and retired-overlapping keys.
func (l *Logger) VerifyChain(ctx context.Context) (*VerificationReport, error) {
	return VerifyChainWithKeyRing(ctx, l.store, l.keys)
}

// VerifyChainWithKeyRing verifies the WORM evidence chain using all active and overlapping
// retired public keys in the KeyRing across mixed legacy + dual-signed entries.
func VerifyChainWithKeyRing(ctx context.Context, store storage.Backend, ring *crypto.KeyRing) (*VerificationReport, error) {
	return VerifyChainWithPolicy(ctx, store, ring, false)
}

// VerifyChainWithPolicy verifies the WORM evidence chain with optional requireDual enforcement.
func VerifyChainWithPolicy(_ context.Context, store storage.Backend, ring *crypto.KeyRing, requireDual bool) (*VerificationReport, error) {
	activeID := ""
	if ring != nil {
		activeID = ring.Active().KeyID
	}
	report := &VerificationReport{
		Valid:      true,
		KeyID:      activeID,
		VerifiedAt: time.Now().UTC().Format(time.RFC3339),
	}
	all := store.ReadEvidence()
	expectedPrev := GenesisHash
	chainBasis := ""
	for _, raw := range all {
		var r Record
		if err := json.Unmarshal(raw, &r); err != nil {
			report.Valid = false
			report.SignatureBasis = crypto.SignatureBasisSingleInvalid
			report.FailureReason = "corrupt evidence json: " + err.Error()
			return report, nil
		}
		report.TotalRecords++
		if r.PrevHash != expectedPrev {
			report.Valid = false
			report.FailedSeq = r.Seq
			report.FailureReason = fmt.Sprintf("prev_hash mismatch at seq %d", r.Seq)
			return report, nil
		}
		payloadBytes, _ := json.Marshal(r.Payload)
		recomputed := computeEntryHash(r, string(payloadBytes))
		if recomputed != r.EntryHash {
			report.Valid = false
			report.FailedSeq = r.Seq
			report.FailureReason = fmt.Sprintf("entry_hash tamper detected at seq %d", r.Seq)
			return report, nil
		}
		profile := ""
		if r.Payload != nil {
			if p, ok := r.Payload["signing_profile"].(string); ok {
				profile = p
			}
		}
		if profile == "" && r.SigningProfile != "" {
			profile = r.SigningProfile
		}
		if ring != nil {
			switch profile {
			case "":
				pub, ok := ring.PublicKeyByID(r.KeyID)
				if !ok || !crypto.VerifyBytes(pub, []byte(r.EntryHash), r.Signature) {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisSingleInvalid
					report.FailureReason = fmt.Sprintf("ed25519 signature invalid at seq %d", r.Seq)
					return report, nil
				}
				if requireDual {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisDualRequired
					report.FailureReason = fmt.Sprintf("require_dual policy enabled: legacy single-signed evidence at seq %d rejected", r.Seq)
					return report, nil
				}
				chainBasis = crypto.SignatureBasisSingleVerified

			case crypto.SigningProfileDual:
				if r.KeyID == "" || r.Signature == "" {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisDualMissingEd25519
					report.FailureReason = fmt.Sprintf("missing Ed25519 signature at seq %d", r.Seq)
					return report, nil
				}
				if r.MLDSAKeyID == "" || r.MLDSASignature == "" {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisDualMissingMLDSA
					report.FailureReason = fmt.Sprintf("missing ML-DSA-65 signature at seq %d", r.Seq)
					return report, nil
				}
				pub, ok := ring.PublicKeyByID(r.KeyID)
				if !ok || !crypto.VerifyBytes(pub, []byte(r.EntryHash), r.Signature) {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisDualInvalidEd25519
					report.FailureReason = fmt.Sprintf("ed25519 signature invalid at seq %d", r.Seq)
					return report, nil
				}
				pqPub, ok := ring.MLDSAPublicKeyByID(r.MLDSAKeyID)
				if !ok || !crypto.VerifyBytesMLDSA(pqPub, []byte(r.EntryHash), r.MLDSASignature) {
					report.Valid = false
					report.FailedSeq = r.Seq
					report.SignatureBasis = crypto.SignatureBasisDualInvalidMLDSA
					report.FailureReason = fmt.Sprintf("ml-dsa-65 signature invalid at seq %d", r.Seq)
					return report, nil
				}
				if chainBasis == "" {
					chainBasis = crypto.SignatureBasisDualVerified
				}

			default:
				report.Valid = false
				report.FailedSeq = r.Seq
				report.SignatureBasis = crypto.SignatureBasisUnsupportedProfile
				report.FailureReason = fmt.Sprintf("unsupported signing_profile %q at seq %d", profile, r.Seq)
				return report, nil
			}
		}
		expectedPrev = r.EntryHash
		report.LastSeq = r.Seq
		report.LastEntryHash = r.EntryHash
	}
	if chainBasis == "" && report.TotalRecords > 0 {
		chainBasis = crypto.SignatureBasisDualVerified
	}
	report.SignatureBasis = chainBasis
	return report, nil
}

// VerifyChainWithPublicKey verifies the WORM evidence chain using a single Ed25519 public key.
func VerifyChainWithPublicKey(_ context.Context, store storage.Backend, pub ed25519.PublicKey, expectedKeyID string) (*VerificationReport, error) {
	report := &VerificationReport{
		Valid:      true,
		KeyID:      expectedKeyID,
		VerifiedAt: time.Now().UTC().Format(time.RFC3339),
	}
	all := store.ReadEvidence()
	expectedPrev := GenesisHash
	for _, raw := range all {
		var r Record
		if err := json.Unmarshal(raw, &r); err != nil {
			report.Valid = false
			report.FailureReason = "corrupt evidence json: " + err.Error()
			return report, nil
		}
		report.TotalRecords++
		if r.PrevHash != expectedPrev {
			report.Valid = false
			report.FailedSeq = r.Seq
			report.FailureReason = fmt.Sprintf("prev_hash mismatch at seq %d", r.Seq)
			return report, nil
		}
		payloadBytes, _ := json.Marshal(r.Payload)
		recomputed := computeEntryHash(r, string(payloadBytes))
		if recomputed != r.EntryHash {
			report.Valid = false
			report.FailedSeq = r.Seq
			report.FailureReason = fmt.Sprintf("entry_hash tamper detected at seq %d", r.Seq)
			return report, nil
		}
		if pub != nil && !crypto.VerifyBytes(pub, []byte(r.EntryHash), r.Signature) {
			report.Valid = false
			report.FailedSeq = r.Seq
			report.FailureReason = fmt.Sprintf("ed25519 signature invalid at seq %d", r.Seq)
			return report, nil
		}
		expectedPrev = r.EntryHash
		report.LastSeq = r.Seq
		report.LastEntryHash = r.EntryHash
	}
	return report, nil
}

// AddDestination registers an external NDJSON file or SIEM webhook evidence sink.
func (l *Logger) AddDestination(_ context.Context, d Destination) (*Destination, error) {
	if d.DestID == "" {
		d.DestID = "sink-" + newEventID()[4:12]
	}
	if d.DestType != "ndjson_file" && d.DestType != "siem_webhook" {
		return nil, fmt.Errorf("invalid dest_type %q: must be ndjson_file or siem_webhook", d.DestType)
	}
	if strings.TrimSpace(d.Target) == "" {
		return nil, fmt.Errorf("destination target is required")
	}
	if d.CreatedAt == "" {
		d.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	err := l.store.Write(func(st *storage.StateSnapshot) error {
		return storage.PutJSON(st.EvidenceDestinations, d.DestID, d)
	})
	if err != nil {
		return nil, err
	}
	d.SecretSet = d.SecretRef != ""
	d.SecretRef = ""
	return &d, nil
}

// ListDestinations lists configured evidence destinations (redacting secret_ref values).
func (l *Logger) ListDestinations(_ context.Context) ([]Destination, error) {
	var out []Destination
	err := l.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.EvidenceDestinations {
			var d Destination
			if err := json.Unmarshal(raw, &d); err == nil {
				d.SecretSet = d.SecretRef != ""
				d.SecretRef = ""
				out = append(out, d)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, err
}

// DeleteDestination removes a configured evidence sink.
func (l *Logger) DeleteDestination(_ context.Context, destID string) error {
	return l.store.Write(func(st *storage.StateSnapshot) error {
		delete(st.EvidenceDestinations, destID)
		return nil
	})
}

func (l *Logger) fanOut(ctx context.Context, rec Record) {
	var sinks []Destination
	_ = l.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.EvidenceDestinations {
			var d Destination
			if err := json.Unmarshal(raw, &d); err == nil && d.Enabled {
				sinks = append(sinks, d)
			}
		}
		return nil
	})
	if len(sinks) == 0 {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	for _, s := range sinks {
		var sendErr error
		switch s.DestType {
		case "ndjson_file":
			sendErr = appendNDJSON(s.Target, line)
		case "siem_webhook":
			sendErr = l.postWebhook(ctx, s.Target, s.SecretRef, line)
		}
		_ = l.store.Write(func(st *storage.StateSnapshot) error {
			var cur Destination
			if err := storage.GetJSON(st.EvidenceDestinations, s.DestID, &cur); err != nil {
				return nil
			}
			if sendErr != nil {
				cur.FailedCount++
				cur.LastError = sendErr.Error()
			} else {
				cur.SentCount++
				cur.LastError = ""
			}
			return storage.PutJSON(st.EvidenceDestinations, s.DestID, cur)
		})
	}
}

func appendNDJSON(path string, line []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

func (l *Logger) postWebhook(ctx context.Context, url, secRef string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(secRef, "env://") {
		if token := os.Getenv(strings.TrimPrefix(secRef, "env://")); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	resp, err := l.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func computeEntryHash(r Record, payloadJSON string) string {
	canonical := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		r.Seq, r.EventID, r.Timestamp, r.EventType, r.Actor,
		r.HumanID, r.AgentID, r.GrantID, r.ConnectorID, r.SignalClass,
		payloadJSON, r.PrevHash,
	)
	return crypto.SHA256Hex([]byte(canonical))
}

func newEventID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}
