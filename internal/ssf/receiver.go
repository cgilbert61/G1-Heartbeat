package ssf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
)

// Standard OpenID CAEP & RISC Event URIs (RFC 8417 Security Event Tokens).
const (
	EventCAEPSessionRevoked          = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventCAEPTokenClaimsChange       = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"
	EventCAEPCredentialChange        = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventCAEPAssuranceLevelChange    = "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
	EventCAEPDeviceComplianceChange  = "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"
	EventRISCAccountDisabled         = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	EventRISCAccountPurged           = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
	EventRISCSessionsRevoked         = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"
	EventRISCAccountCredentialChange = "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"
	EventSSFVerification             = "https://schemas.openid.net/secevent/ssf/event-type/verification"
)

// SETClaims represents an RFC 8417 Security Event Token payload.
type SETClaims struct {
	Iss    string                    `json:"iss"`
	Jti    string                    `json:"jti"`
	Iat    int64                     `json:"iat"`
	Aud    any                       `json:"aud,omitempty"`
	SubID  map[string]any            `json:"sub_id,omitempty"`
	Events map[string]map[string]any `json:"events"`
}

// Receiver verifies incoming SSF/CAEP/RISC Security Event Tokens (SETs)
// against transmitter JWKS and normalizes them into heartbeat.SignalEvents.
type Receiver struct {
	httpClient *http.Client
	mu         sync.RWMutex
	jwksCache  map[string]cachedJWKS
}

type cachedJWKS struct {
	jwks      crypto.JWKS
	fetchedAt time.Time
}

// NewReceiver creates an SSF/CAEP receiver.
func NewReceiver(httpClient *http.Client) *Receiver {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Receiver{
		httpClient: httpClient,
		jwksCache:  make(map[string]cachedJWKS),
	}
}

// ParseAndVerifySET verifies a compact SET JWT using jwks (or fetching from jwksURL if jwks is nil),
// checks issuer/audience if configured, and converts CAEP/RISC events into normalized SignalEvents.
func (r *Receiver) ParseAndVerifySET(
	ctx context.Context,
	rawToken string,
	jwksURL string,
	inlineJWKS *crypto.JWKS,
	expectedIssuer string,
	expectedAudience string,
	sourceID string,
	vendorID string,
	signalClass string,
	publishedLatencyMs int,
) ([]heartbeat.SignalEvent, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, errors.New("ssf: empty SET token")
	}

	var keys crypto.JWKS
	if inlineJWKS != nil && len(inlineJWKS.Keys) > 0 {
		keys = *inlineJWKS
	} else {
		var err error
		keys, err = r.fetchJWKS(ctx, jwksURL)
		if err != nil {
			return nil, fmt.Errorf("ssf: fetch jwks: %w", err)
		}
	}

	_, payload, err := crypto.VerifyCompactJWS(rawToken, keys)
	if err != nil {
		return nil, fmt.Errorf("ssf: verify SET signature: %w", err)
	}

	var claims SETClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("ssf: unmarshal SET claims: %w", err)
	}
	if expectedIssuer != "" && claims.Iss != expectedIssuer {
		return nil, fmt.Errorf("ssf: issuer mismatch: got %q want %q", claims.Iss, expectedIssuer)
	}
	if expectedAudience != "" && !audienceMatches(claims.Aud, expectedAudience) {
		return nil, fmt.Errorf("ssf: audience mismatch: expected %q", expectedAudience)
	}
	if len(claims.Events) == 0 {
		return nil, errors.New("ssf: SET contains no events")
	}
	if signalClass == "" {
		signalClass = registry.SignalClassIdPPresence
	}

	occurred := time.Now().UTC()
	if claims.Iat > 0 {
		occurred = time.Unix(claims.Iat, 0).UTC()
	}

	var out []heartbeat.SignalEvent
	for uri, evBody := range claims.Events {
		if uri == EventSSFVerification {
			// SSF stream verification event — valid, no human standing mutation.
			continue
		}
		humanID := extractSubject(evBody, claims.SubID)
		if humanID == "" {
			continue
		}
		kind, reason := mapEventURI(uri)
		if kind == "" {
			continue
		}
		out = append(out, heartbeat.SignalEvent{
			SourceID:           sourceID,
			VendorID:           vendorID,
			HumanID:            humanID,
			SignalClass:        signalClass,
			TransportMode:      heartbeat.TransportSSFCAEPPush,
			IsPolling:          false,
			PublishedLatencyMs: publishedLatencyMs,
			EventKind:          kind,
			OccurredAt:         occurred,
			RawEventID:         claims.Jti,
			Reason:             reason,
		})
	}
	return out, nil
}

func (r *Receiver) fetchJWKS(ctx context.Context, jwksURL string) (crypto.JWKS, error) {
	if jwksURL == "" {
		return crypto.JWKS{}, errors.New("jwks_url not configured")
	}
	r.mu.RLock()
	if c, ok := r.jwksCache[jwksURL]; ok && time.Since(c.fetchedAt) < 5*time.Minute {
		r.mu.RUnlock()
		return c.jwks, nil
	}
	r.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return crypto.JWKS{}, err
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return crypto.JWKS{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return crypto.JWKS{}, fmt.Errorf("jwks endpoint returned HTTP %d", resp.StatusCode)
	}
	var jwks crypto.JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return crypto.JWKS{}, err
	}
	r.mu.Lock()
	r.jwksCache[jwksURL] = cachedJWKS{jwks: jwks, fetchedAt: time.Now()}
	r.mu.Unlock()
	return jwks, nil
}

func mapEventURI(uri string) (heartbeat.EventKind, string) {
	switch uri {
	case EventCAEPSessionRevoked, EventRISCSessionsRevoked:
		return heartbeat.EventSessionRevoked, "caep_session_revoked"
	case EventRISCAccountDisabled:
		return heartbeat.EventHumanSuspended, "risc_account_disabled"
	case EventRISCAccountPurged:
		return heartbeat.EventHumanOffboarded, "risc_account_purged"
	case EventCAEPCredentialChange, EventRISCAccountCredentialChange, EventCAEPAssuranceLevelChange, EventCAEPDeviceComplianceChange:
		return heartbeat.EventSessionRevoked, "caep_security_standing_change"
	case EventCAEPTokenClaimsChange:
		return heartbeat.EventEntitlementsChanged, "caep_token_claims_change"
	default:
		return "", ""
	}
}

func extractSubject(evBody map[string]any, topSubID map[string]any) string {
	if evBody != nil {
		if sub, ok := evBody["subject"].(map[string]any); ok {
			if id := subjectFromMap(sub); id != "" {
				return id
			}
		}
	}
	if topSubID != nil {
		return subjectFromMap(topSubID)
	}
	return ""
}

func subjectFromMap(m map[string]any) string {
	for _, key := range []string{"email", "id", "sub", "user"} {
		if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	// Complex subject format: {"format": "complex", "user": {"email": "..."}}
	if nested, ok := m["user"].(map[string]any); ok {
		return subjectFromMap(nested)
	}
	return ""
}

func audienceMatches(aud any, expected string) bool {
	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}
