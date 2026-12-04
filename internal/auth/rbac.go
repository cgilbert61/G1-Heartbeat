package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleAuditor  = "auditor"
)

// Principal represents an authenticated operator or API key caller.
type Principal struct {
	OperatorID string `json:"operator_id"`
	Email      string `json:"email"`
	Role       string `json:"role"`
}

type operatorRecord struct {
	OperatorID   string `json:"operator_id"`
	Email        string `json:"email"`
	Role         string `json:"role"`
	PasswordHash string `json:"password_hash"`
	CreatedAt    string `json:"created_at"`
}

type sessionEntry struct {
	principal Principal
	expiresAt time.Time
}

type ctxKey struct{}

// Service manages operator authentication, session cookies, Bearer API keys, and RBAC.
type Service struct {
	store    storage.Backend
	mu       sync.RWMutex
	sessions map[string]sessionEntry
	apiKeys  map[string]Principal
}

// NewService creates an RBAC auth service.
func NewService(store storage.Backend) *Service {
	return &Service{
		store:    store,
		sessions: make(map[string]sessionEntry),
		apiKeys:  make(map[string]Principal),
	}
}

// RegisterAPIKey registers a runtime Bearer API key for a role.
func (s *Service) RegisterAPIKey(rawKey string, p Principal) {
	if strings.TrimSpace(rawKey) == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys[hashSecret(rawKey)] = p
}

// EnsureDefaultOperators seeds default institutional operator accounts if none exist.
func (s *Service) EnsureDefaultOperators(_ context.Context, adminPass, operatorPass, auditorPass string) error {
	hasAny := false
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		hasAny = len(st.Operators) > 0
		return nil
	})
	if hasAny {
		return nil
	}
	if adminPass == "" {
		adminPass = "g1-admin-local"
	}
	if operatorPass == "" {
		operatorPass = "g1-operator-local"
	}
	if auditorPass == "" {
		auditorPass = "g1-auditor-local"
	}
	defaults := []operatorRecord{
		{OperatorID: "admin", Email: "admin@g1163rt.ai", Role: RoleAdmin, PasswordHash: hashPassword("admin", adminPass)},
		{OperatorID: "operator1", Email: "ops@g1163rt.ai", Role: RoleOperator, PasswordHash: hashPassword("operator1", operatorPass)},
		{OperatorID: "auditor1", Email: "auditor@g1163rt.ai", Role: RoleAuditor, PasswordHash: hashPassword("auditor1", auditorPass)},
	}
	now := time.Now().UTC().Format(time.RFC3339)
	return s.store.Write(func(st *storage.StateSnapshot) error {
		for _, d := range defaults {
			d.CreatedAt = now
			if err := storage.PutJSON(st.Operators, d.OperatorID, d); err != nil {
				return err
			}
		}
		return nil
	})
}

// Login authenticates an operator by operator_id or email + password and issues a session token.
func (s *Service) Login(_ context.Context, identifier, password string) (string, *Principal, error) {
	var rec operatorRecord
	var found bool
	_ = s.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.Operators {
			var op operatorRecord
			if err := json.Unmarshal(raw, &op); err == nil {
				if op.OperatorID == identifier || op.Email == identifier {
					rec = op
					found = true
					return nil
				}
			}
		}
		return nil
	})
	if !found {
		return "", nil, errors.New("invalid credentials")
	}
	candidate := hashPassword(rec.OperatorID, password)
	if subtle.ConstantTimeCompare([]byte(rec.PasswordHash), []byte(candidate)) != 1 {
		return "", nil, errors.New("invalid credentials")
	}

	p := Principal{OperatorID: rec.OperatorID, Email: rec.Email, Role: rec.Role}
	tok := randomToken()
	s.mu.Lock()
	s.sessions[tok] = sessionEntry{
		principal: p,
		expiresAt: time.Now().UTC().Add(8 * time.Hour),
	}
	s.mu.Unlock()
	return tok, &p, nil
}

// Logout invalidates a session token.
func (s *Service) Logout(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

// Authenticate extracts and validates a Principal from the Authorization header or session cookie.
func (s *Service) Authenticate(r *http.Request) (*Principal, bool) {
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authz, "Bearer ") {
		raw := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if p, ok := s.lookupToken(raw); ok {
			return &p, true
		}
	}
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		if p, ok := s.lookupToken(key); ok {
			return &p, true
		}
	}
	if c, err := r.Cookie("g1_hb_session"); err == nil && c.Value != "" {
		if p, ok := s.lookupToken(c.Value); ok {
			return &p, true
		}
	}
	return nil, false
}

func (s *Service) lookupToken(raw string) (Principal, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sess, ok := s.sessions[raw]; ok && time.Now().UTC().Before(sess.expiresAt) {
		return sess.principal, true
	}
	if p, ok := s.apiKeys[hashSecret(raw)]; ok {
		return p, true
	}
	return Principal{}, false
}

// RequireRoles enforces 401 Unauthorized on unauthenticated requests and 403 Forbidden
// when the authenticated principal's role is not in allowedRoles.
func (s *Service) RequireRoles(allowedRoles []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.Authenticate(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}`))
			return
		}
		if len(allowedRoles) > 0 && !slices.Contains(allowedRoles, p.Role) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient role for this operation"}`))
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, p)
		next(w, r.WithContext(ctx))
	}
}

// FromContext returns the authenticated Principal from the request context.
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

func hashPassword(salt, pass string) string {
	h := sha256.Sum256([]byte("g1-heartbeat-v1:" + salt + ":" + pass))
	for i := 0; i < 10000; i++ {
		h = sha256.Sum256(h[:])
	}
	return hex.EncodeToString(h[:])
}

func hashSecret(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
