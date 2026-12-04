package verifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const tokenPrefix = "g1hb"

// Config configures the fail-closed G1 Heartbeat Verifier library.
// Supply either PublicKey (single key) or PublicKeys (map of kid -> Ed25519 public key
// for overlapping key rotation support).
type Config struct {
	ServerURL   string
	PublicKey   ed25519.PublicKey
	PublicKeys  map[string]ed25519.PublicKey
	APIKey      string
	HTTPTimeout time.Duration
	HTTPClient  *http.Client
}

// Claims mirrors the signed fields in a g1hb per-execution grant token.
type Claims struct {
	GrantID          string   `json:"jti"`
	DelegationID     string   `json:"delegation_id"`
	AgentID          string   `json:"agent_id"`
	HumanID          string   `json:"human_id"`
	AttenuatedScopes []string `json:"scopes"`
	SignalClass      string   `json:"signal_class"`
	SourceID         string   `json:"source_id"`
	SingleUse        bool     `json:"single_use"`
	IssuedAt         int64    `json:"iat"`
	ExpiresAt        int64    `json:"exp"`
	KeyID            string   `json:"kid"`
}

// Decision is returned on an allowed act.
type Decision struct {
	Allowed          bool     `json:"allowed"`
	GrantID          string   `json:"grant_id"`
	HumanID          string   `json:"human_id"`
	AgentID          string   `json:"agent_id"`
	AttenuatedScopes []string `json:"attenuated_scopes"`
	Reason           string   `json:"reason,omitempty"`
}

// DenyError is returned whenever the Verifier fails closed.
type DenyError struct {
	Reason string
	Cause  error
}

func (e *DenyError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("g1-heartbeat deny (fail-closed): %s: %v", e.Reason, e.Cause)
	}
	return fmt.Sprintf("g1-heartbeat deny (fail-closed): %s", e.Reason)
}

func (e *DenyError) Unwrap() error { return e.Cause }

// Verifier is the small fail-closed library an agent runtime or gateway calls
// at the moment of the act: no fresh heartbeat, no valid grant, no act.
type Verifier struct {
	serverURL string
	pubKey    ed25519.PublicKey
	pubKeys   map[string]ed25519.PublicKey
	apiKey    string
	client    *http.Client
}

// New constructs a fail-closed Verifier.
func New(cfg Config) (*Verifier, error) {
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, errors.New("verifier: ServerURL is required")
	}
	if len(cfg.PublicKey) != ed25519.PublicKeySize && len(cfg.PublicKeys) == 0 {
		return nil, errors.New("verifier: valid Ed25519 PublicKey or PublicKeys is required")
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	return &Verifier{
		serverURL: strings.TrimRight(cfg.ServerURL, "/"),
		pubKey:    cfg.PublicKey,
		pubKeys:   cfg.PublicKeys,
		apiKey:    cfg.APIKey,
		client:    client,
	}, nil
}

// VerifyOffline validates the Ed25519 signature (supporting overlapping rotated keys by kid),
// expiry, and requiredScope locally.
func (v *Verifier) VerifyOffline(token, requiredScope string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != tokenPrefix {
		return nil, &DenyError{Reason: "malformed grant token"}
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, &DenyError{Reason: "invalid signature encoding"}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, &DenyError{Reason: "invalid payload encoding", Cause: err}
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, &DenyError{Reason: "invalid claims json", Cause: err}
	}
	pub := v.pubKey
	if len(v.pubKeys) > 0 {
		if k, ok := v.pubKeys[c.KeyID]; ok {
			pub = k
		}
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, &DenyError{Reason: fmt.Sprintf("unknown signing key_id %q", c.KeyID)}
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, signingInput, sig) {
		return nil, &DenyError{Reason: "ed25519 signature verification failed"}
	}
	if time.Now().UTC().Unix() >= c.ExpiresAt {
		return nil, &DenyError{Reason: "grant token expired"}
	}
	if requiredScope != "" && !scopeCovered(c.AttenuatedScopes, requiredScope) {
		return nil, &DenyError{Reason: fmt.Sprintf("required scope %q not covered by grant", requiredScope)}
	}
	return &c, nil
}

// VerifyAndConsume performs local cryptographic verification AND calls the G1 Heartbeat
// server to enforce live heartbeat freshness and atomic single-use consumption.
// Strictly fail-closed on any network error, timeout, non-200 status, or server denial.
func (v *Verifier) VerifyAndConsume(ctx context.Context, token, requiredScope string) (*Decision, error) {
	if _, err := v.VerifyOffline(token, requiredScope); err != nil {
		return nil, err
	}

	reqBody, _ := json.Marshal(map[string]any{
		"token":          token,
		"required_scope": requiredScope,
		"consume":        true,
		"outcome":        "success",
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.serverURL+"/v1/grants/verify-and-consume", bytes.NewReader(reqBody))
	if err != nil {
		return nil, &DenyError{Reason: "build verify request failed", Cause: err}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if v.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+v.apiKey)
	}

	resp, err := v.client.Do(httpReq)
	if err != nil {
		return nil, &DenyError{Reason: "heartbeat server unreachable", Cause: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &DenyError{Reason: fmt.Sprintf("heartbeat server returned HTTP %d", resp.StatusCode)}
	}

	var dec Decision
	if err := json.NewDecoder(resp.Body).Decode(&dec); err != nil {
		return nil, &DenyError{Reason: "decode verify response failed", Cause: err}
	}
	if !dec.Allowed {
		reason := dec.Reason
		if reason == "" {
			reason = "grant denied by heartbeat server"
		}
		return nil, &DenyError{Reason: reason}
	}
	return &dec, nil
}

// HTTPMiddleware wraps an HTTP handler with fail-closed G1 Heartbeat grant enforcement.
// Expects the grant token in header "X-G1-Grant" or "Authorization: Bearer g1hb.<...>".
func (v *Verifier) HTTPMiddleware(requiredScope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := strings.TrimSpace(r.Header.Get("X-G1-Grant"))
			if token == "" {
				auth := strings.TrimSpace(r.Header.Get("Authorization"))
				if strings.HasPrefix(auth, "Bearer ") {
					token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
				}
			}
			if token == "" {
				http.Error(w, `{"error":"missing g1hb grant token (fail-closed)"}`, http.StatusUnauthorized)
				return
			}
			if _, err := v.VerifyAndConsume(r.Context(), token, requiredScope); err != nil {
				http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func scopeCovered(allowed []string, target string) bool {
	for _, a := range allowed {
		if a == "*" || a == target {
			return true
		}
		if strings.HasSuffix(a, ":*") {
			prefix := strings.TrimSuffix(a, "*")
			if strings.HasPrefix(target, prefix) {
				return true
			}
		}
	}
	return false
}
