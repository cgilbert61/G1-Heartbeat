package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
	"github.com/cgilbert61/G1-Heartbeat/internal/ui"
)

// Server wires all five G1 Heartbeat components, the connector manager,
// roster service, RBAC auth, Prometheus metrics, and the embedded G1 UI into one HTTP mux.
type Server struct {
	store     storage.Backend
	keys      *crypto.KeyRing
	reg       *registry.Service
	hb        *heartbeat.Engine
	gr        *grants.Service
	ev        *evidence.Logger
	conns     *connectors.Manager
	rosterSvc *roster.Service
	auth      *auth.Service
	profile   string
	mux       *http.ServeMux
}

// NewServer creates the HTTP server handler.
func NewServer(
	store storage.Backend,
	keys *crypto.KeyRing,
	reg *registry.Service,
	hb *heartbeat.Engine,
	gr *grants.Service,
	ev *evidence.Logger,
	conns *connectors.Manager,
	authSvc *auth.Service,
	profile string,
) *Server {
	s := &Server{
		store:   store,
		keys:    keys,
		reg:     reg,
		hb:      hb,
		gr:      gr,
		ev:      ev,
		conns:   conns,
		auth:    authSvc,
		profile: profile,
		mux:     http.NewServeMux(),
	}
	s.routes()
	return s
}

// SetRosterService attaches the roster.Service for schedule & responder endpoints.
func (s *Server) SetRosterService(rs *roster.Service) {
	s.rosterSvc = rs
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Federal DevSecOps / OWASP ZAP HTTP security headers
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=(), usb=()")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	if strings.HasPrefix(r.URL.Path, "/v1/") {
		h.Set("Cache-Control", "no-store")
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	allRoles := []string{auth.RoleAdmin, auth.RoleOperator, auth.RoleAuditor}
	mutRoles := []string{auth.RoleAdmin, auth.RoleOperator}
	adminOnly := []string{auth.RoleAdmin}

	// Health, readiness, public keys & Prometheus metrics
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /v1/public-key", s.handlePublicKey)
	s.mux.HandleFunc("GET /v1/public-keys", s.handlePublicKeys)
	s.mux.HandleFunc("POST /v1/keys/rotate", s.auth.RequireRoles(adminOnly, s.handleRotateKey))

	// Auth endpoints
	s.mux.HandleFunc("POST /v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /v1/auth/me", s.auth.RequireRoles(allRoles, s.handleMe))

	// Overview telemetry for G1 Control Plane UI
	s.mux.HandleFunc("GET /v1/overview", s.auth.RequireRoles(allRoles, s.handleOverview))

	// Delegation Registry
	s.mux.HandleFunc("GET /v1/agents", s.auth.RequireRoles(allRoles, s.handleListAgents))
	s.mux.HandleFunc("POST /v1/agents", s.auth.RequireRoles(mutRoles, s.handleRegisterAgent))
	s.mux.HandleFunc("PATCH /v1/agents/{id}/sponsor", s.auth.RequireRoles(mutRoles, s.handleUpdateAgentSponsor))
	s.mux.HandleFunc("GET /v1/standing-classes", s.auth.RequireRoles(allRoles, s.handleListStandingClasses))
	s.mux.HandleFunc("POST /v1/standing-classes", s.auth.RequireRoles(adminOnly, s.handleCreateStandingClass))
	s.mux.HandleFunc("GET /v1/delegations", s.auth.RequireRoles(allRoles, s.handleListDelegations))
	s.mux.HandleFunc("POST /v1/delegations", s.auth.RequireRoles(mutRoles, s.handleRegisterDelegation))
	s.mux.HandleFunc("POST /v1/delegations/bind-staged", s.auth.RequireRoles(mutRoles, s.handleBulkBindStaged))
	s.mux.HandleFunc("POST /v1/delegations/{id}/revoke", s.auth.RequireRoles(mutRoles, s.handleRevokeDelegation))

	// Heartbeat Engine & Inbound Signals
	s.mux.HandleFunc("GET /v1/heartbeats", s.auth.RequireRoles(allRoles, s.handleListHeartbeats))
	s.mux.HandleFunc("POST /v1/heartbeats/ingest", s.auth.RequireRoles(mutRoles, s.handleIngestHeartbeat))
	s.mux.HandleFunc("POST /v1/signals/ssf/{vendor}", s.handleInboundSignal)
	s.mux.HandleFunc("POST /v1/signals/webhook/{vendor}", s.handleInboundSignal)
	s.mux.HandleFunc("POST /v1/signals/syslog/{vendor}", s.handleInboundSignal)

	// Connectors Catalog & Per-Source Config (10 IdP/PAM + 5 On-Call Roster)
	s.mux.HandleFunc("GET /v1/connectors/catalog", s.auth.RequireRoles(allRoles, s.handleConnectorCatalog))
	s.mux.HandleFunc("GET /v1/connectors", s.auth.RequireRoles(allRoles, s.handleListConnectors))
	s.mux.HandleFunc("POST /v1/connectors", s.auth.RequireRoles(adminOnly, s.handleUpsertConnector))
	s.mux.HandleFunc("POST /v1/connectors/{id}/sync", s.auth.RequireRoles(mutRoles, s.handleSyncConnector))
	s.mux.HandleFunc("DELETE /v1/connectors/{id}", s.auth.RequireRoles(adminOnly, s.handleDeleteConnector))

	// On-Call Roster Schedules & Live States
	s.mux.HandleFunc("GET /v1/roster/schedules", s.auth.RequireRoles(allRoles, s.handleListRosterSchedules))
	s.mux.HandleFunc("GET /v1/roster/states", s.auth.RequireRoles(allRoles, s.handleListRosterStates))

	// Interactive Demo: Mock Entra ID 100-agent paged import + Mock ServiceNow On-Call Table API + Reset Demo
	s.mux.HandleFunc("GET /v1/demo/mock-entra/v1.0/servicePrincipals", s.handleMockEntraAgents)
	s.mux.HandleFunc("GET /v1/demo/mock-servicenow/api/now/table/{table}", s.handleMockServiceNowTable)
	s.mux.HandleFunc("POST /v1/demo/import-entra", s.auth.RequireRoles(mutRoles, s.handleDemoImportEntra))
	s.mux.HandleFunc("POST /v1/demo/reset", s.auth.RequireRoles(mutRoles, s.handleDemoReset))

	// Grant Service & Verifier Endpoints
	s.mux.HandleFunc("GET /v1/grants", s.auth.RequireRoles(allRoles, s.handleListGrants))
	s.mux.HandleFunc("POST /v1/grants/mint", s.auth.RequireRoles(mutRoles, s.handleMintGrant))
	// Verifier calls verify-and-consume at the moment of the act (protected by grant signature + optional API key)
	s.mux.HandleFunc("POST /v1/grants/verify-and-consume", s.handleVerifyGrant)
	s.mux.HandleFunc("POST /v1/grants/{id}/revoke", s.auth.RequireRoles(mutRoles, s.handleRevokeGrant))
	s.mux.HandleFunc("POST /v1/grants/kill-all", s.auth.RequireRoles(mutRoles, s.handleKillAllGrants))

	// Evidence Log & Destinations
	s.mux.HandleFunc("GET /v1/evidence", s.auth.RequireRoles(allRoles, s.handleListEvidence))
	s.mux.HandleFunc("GET /v1/evidence/verify", s.auth.RequireRoles(allRoles, s.handleVerifyEvidence))
	s.mux.HandleFunc("GET /v1/evidence/export", s.auth.RequireRoles(allRoles, s.handleExportEvidence))
	s.mux.HandleFunc("GET /v1/evidence/destinations", s.auth.RequireRoles(allRoles, s.handleListDestinations))
	s.mux.HandleFunc("POST /v1/evidence/destinations", s.auth.RequireRoles(adminOnly, s.handleAddDestination))
	s.mux.HandleFunc("DELETE /v1/evidence/destinations/{id}", s.auth.RequireRoles(adminOnly, s.handleDeleteDestination))

	// Embedded G1 Institutional Console UI
	s.mux.Handle("/", ui.Handler())
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"service":     "g1-heartbeat",
		"profile":     s.profile,
		"key_id":      s.keys.Active().KeyID,
		"single_node": true,
		"time":        time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePublicKey(w http.ResponseWriter, _ *http.Request) {
	active := s.keys.Active()
	pemBytes, _ := active.PublicKeyPEM()
	writeJSON(w, http.StatusOK, map[string]any{
		"key_id":         active.KeyID,
		"algorithm":      "Ed25519",
		"public_key_pem": string(pemBytes),
	})
}

func (s *Server) handlePublicKeys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"active_key_id": s.keys.Active().KeyID,
		"keys":          s.keys.PublishedKeys(),
	})
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	oldID, newID, err := s.keys.Rotate()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p := auth.FromContext(r.Context())
	_, _ = s.ev.Append(r.Context(), evidence.Record{
		EventType: "key.rotated",
		Actor:     p.OperatorID,
		Payload: map[string]any{
			"previous_key_id": oldID,
			"active_key_id":   newID,
			"overlapping_pub": true,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"rotated":         true,
		"previous_key_id": oldID,
		"active_key_id":   newID,
		"published_keys":  s.keys.PublishedKeys(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	hbs, _ := s.hb.List(r.Context())
	grs, _ := s.gr.List(r.Context(), 500)
	freshHB, activeGr, diedGr := 0, 0, 0
	for _, h := range hbs {
		if h.Status == "fresh" {
			freshHB++
		}
	}
	for _, g := range grs {
		if g.Status == "active" {
			activeGr++
		} else if strings.HasPrefix(g.Status, "died_") {
			diedGr++
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP g1_heartbeat_fresh_humans Number of humans with a fresh heartbeat.\n")
	fmt.Fprintf(w, "# TYPE g1_heartbeat_fresh_humans gauge\ng1_heartbeat_fresh_humans %d\n", freshHB)
	fmt.Fprintf(w, "# HELP g1_heartbeat_active_grants Number of active in-flight grants.\n")
	fmt.Fprintf(w, "# TYPE g1_heartbeat_active_grants gauge\ng1_heartbeat_active_grants %d\n", activeGr)
	fmt.Fprintf(w, "# HELP g1_heartbeat_authority_deaths_total Total authority deaths recorded.\n")
	fmt.Fprintf(w, "# TYPE g1_heartbeat_authority_deaths_total counter\ng1_heartbeat_authority_deaths_total %d\n", diedGr)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	tok, p, err := s.auth.Login(r.Context(), body.Identifier, body.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "g1_hb_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   8 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "principal": p})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("g1_hb_session"); err == nil {
		s.auth.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "g1_hb_session", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, auth.FromContext(r.Context()))
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hbs, _ := s.hb.List(ctx)
	dels, _ := s.reg.ListDelegations(ctx)
	grs, _ := s.gr.List(ctx, 200)
	cfgs, _ := s.conns.ListConfigs(ctx)
	dests, _ := s.ev.ListDestinations(ctx)
	ver, _ := s.ev.VerifyChain(ctx)

	freshCount, activeGrants, diedGrants, activeDels, activeSinks := 0, 0, 0, 0, 0
	for _, h := range hbs {
		if h.Status == "fresh" {
			freshCount++
		}
	}
	for _, g := range grs {
		if g.Status == "active" {
			activeGrants++
		} else if strings.HasPrefix(g.Status, "died_") || g.Status == "revoked" {
			diedGrants++
		}
	}
	for _, d := range dels {
		if d.Status == "active" {
			activeDels++
		}
	}
	for _, d := range dests {
		if d.Enabled {
			activeSinks++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"key_id":                s.keys.Active().KeyID,
		"published_keys_count":  len(s.keys.PublishedKeys()),
		"profile":               s.profile,
		"fresh_heartbeats":      freshCount,
		"total_heartbeats":      len(hbs),
		"active_grants":         activeGrants,
		"authority_deaths":      diedGrants,
		"active_delegations":    activeDels,
		"configured_connectors": len(cfgs),
		"catalog_connectors":    len(s.conns.AllCatalog()),
		"active_sinks":          activeSinks,
		"evidence_valid":        ver != nil && ver.Valid,
		"evidence_total":        ver.TotalRecords,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.reg.ListAgents(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": list})
}

func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	var a registry.Agent
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	out, err := s.reg.RegisterAgent(r.Context(), p.OperatorID, a)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateAgentSponsor(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		SponsorHint string `json:"sponsor_hint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	out, err := s.reg.UpdateAgentSponsor(r.Context(), p.OperatorID, id, body.SponsorHint)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListStandingClasses(w http.ResponseWriter, r *http.Request) {
	list, err := s.reg.ListStandingClasses(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"standing_classes": list})
}

func (s *Server) handleCreateStandingClass(w http.ResponseWriter, r *http.Request) {
	var sc registry.StandingClass
	if err := json.NewDecoder(r.Body).Decode(&sc); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	out, err := s.reg.CreateStandingClass(r.Context(), p.OperatorID, sc)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleListDelegations(w http.ResponseWriter, r *http.Request) {
	list, err := s.reg.ListDelegations(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"delegations": list})
}

func (s *Server) handleRegisterDelegation(w http.ResponseWriter, r *http.Request) {
	var d registry.Delegation
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	out, err := s.reg.RegisterDelegation(r.Context(), p.OperatorID, d)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleBulkBindStaged(w http.ResponseWriter, r *http.Request) {
	var body struct {
		StandingClassID string   `json:"standing_class_id"`
		Entitlements    []string `json:"entitlements"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	p := auth.FromContext(r.Context())
	res, err := s.reg.BulkBindStagedWithEmail(r.Context(), p.OperatorID, body.StandingClassID, body.Entitlements)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRevokeDelegation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Reason == "" {
		body.Reason = "operator_revoked"
	}
	p := auth.FromContext(r.Context())
	if err := s.reg.RevokeDelegation(r.Context(), p.OperatorID, id, body.Reason); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "delegation_id": id})
}

func (s *Server) handleListHeartbeats(w http.ResponseWriter, r *http.Request) {
	list, err := s.hb.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"heartbeats": list})
}

func (s *Server) handleIngestHeartbeat(w http.ResponseWriter, r *http.Request) {
	var ev heartbeat.SignalEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	st, err := s.hb.Ingest(r.Context(), ev)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleInboundSignal(w http.ResponseWriter, r *http.Request) {
	vendor := r.PathValue("vendor")
	sourceID := r.URL.Query().Get("source_id")
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read body failed")
		return
	}
	n, err := s.conns.HandleInbound(r.Context(), vendor, sourceID, r.Header, body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "events_ingested": n, "vendor": vendor})
}

func (s *Server) handleConnectorCatalog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"catalog": s.conns.AllCatalog()})
}

func (s *Server) handleListRosterSchedules(w http.ResponseWriter, r *http.Request) {
	if s.rosterSvc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"schedules": []any{}})
		return
	}
	list, err := s.rosterSvc.ListSchedules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": list})
}

func (s *Server) handleListRosterStates(w http.ResponseWriter, r *http.Request) {
	if s.rosterSvc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"states": []any{}})
		return
	}
	list, err := s.rosterSvc.ListRosterStates(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"states": list})
}

// handleMockServiceNowTable serves a built-in ServiceNow Table API mock so operators can save
// and sync a realistic ServiceNow On-Call Roster demo configuration without external credentials.
func (s *Server) handleMockServiceNowTable(w http.ResponseWriter, r *http.Request) {
	table := strings.ToLower(r.PathValue("table"))
	query := r.URL.Query().Get("sysparm_query")
	now := time.Now().UTC().Truncate(time.Minute)
	winStart := now.Add(-1 * time.Hour).Format(time.RFC3339)
	winEnd := now.Add(7 * time.Hour).Format(time.RFC3339)

	if strings.Contains(table, "escalation") {
		writeJSON(w, http.StatusOK, map[string]any{
			"result": []map[string]any{
				{"sys_id": "snow-u-alice", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "alice.oncall@corp.example", "user_name": "Alice OnCall"},
				{"sys_id": "snow-u-bob", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "bob.secops@corp.example", "user_name": "Bob SecOps"},
				{"sys_id": "snow-u-carol", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "carol.lead@corp.example", "user_name": "Carol Lead"},
			},
		})
		return
	}

	rows := []map[string]any{
		{
			"sys_id":            "snow-shift-1",
			"u_rota_id":         "SNOW-SRE-PRIMARY",
			"schedule_name":     "Primary SRE Production On-Call",
			"time_zone":         "America/New_York",
			"u_responder_email": "alice.oncall@corp.example",
			"user_name":         "Alice OnCall",
			"u_shift_start_utc": winStart,
			"u_shift_end_utc":   winEnd,
		},
		{
			"sys_id":            "snow-shift-2",
			"u_rota_id":         "SNOW-SECOPS-PRIMARY",
			"schedule_name":     "SecOps Incident Commander",
			"time_zone":         "UTC",
			"u_responder_email": "bob.secops@corp.example",
			"user_name":         "Bob SecOps",
			"u_shift_start_utc": winStart,
			"u_shift_end_utc":   winEnd,
		},
	}

	if query != "" {
		var filtered []map[string]any
		for _, row := range rows {
			if id, ok := row["u_rota_id"].(string); ok && strings.Contains(query, id) {
				filtered = append(filtered, row)
			}
		}
		if len(filtered) > 0 {
			rows = filtered
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": rows})
}

func (s *Server) handleListConnectors(w http.ResponseWriter, r *http.Request) {
	list, err := s.conns.ListConfigs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connectors": list})
}

func (s *Server) handleUpsertConnector(w http.ResponseWriter, r *http.Request) {
	var cfg connectors.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	out, err := s.conns.UpsertConfig(r.Context(), p.OperatorID, cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSyncConnector(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "source_id is required")
		return
	}
	s.conns.TriggerSyncAsync(id)
	writeJSON(w, http.StatusAccepted, map[string]any{"sync_started": true, "source_id": id})
}

func (s *Server) handleDeleteConnector(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if err := s.conns.DeleteConfig(r.Context(), p.OperatorID, r.PathValue("id")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListGrants(w http.ResponseWriter, r *http.Request) {
	list, err := s.gr.List(r.Context(), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": list})
}

func (s *Server) handleMintGrant(w http.ResponseWriter, r *http.Request) {
	var req grants.MintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := auth.FromContext(r.Context())
	g, err := s.gr.Mint(r.Context(), p.OperatorID, req)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleVerifyGrant(w http.ResponseWriter, r *http.Request) {
	var req grants.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	resp, err := s.gr.VerifyAndConsume(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if err := s.gr.Revoke(r.Context(), p.OperatorID, r.PathValue("id"), "operator_revoked"); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleKillAllGrants(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	n, err := s.gr.KillAllActiveGrants(r.Context(), p.OperatorID, "emergency_operator_freeze")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"killed_grants": n})
}

func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.ev.List(r.Context(), evidence.QueryFilter{
		EventType: r.URL.Query().Get("event_type"),
		HumanID:   r.URL.Query().Get("human_id"),
		AgentID:   r.URL.Query().Get("agent_id"),
		GrantID:   r.URL.Query().Get("grant_id"),
		Limit:     limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": list})
}

func (s *Server) handleVerifyEvidence(w http.ResponseWriter, r *http.Request) {
	rep, err := s.ev.VerifyChain(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleExportEvidence(w http.ResponseWriter, r *http.Request) {
	list, err := s.ev.List(r.Context(), evidence.QueryFilter{Limit: 2000})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="g1-heartbeat-evidence.ndjson"`)
	for i := len(list) - 1; i >= 0; i-- {
		line, _ := json.Marshal(list[i])
		_, _ = w.Write(append(line, '\n'))
	}
}

func (s *Server) handleListDestinations(w http.ResponseWriter, r *http.Request) {
	list, err := s.ev.ListDestinations(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"destinations": list})
}

func (s *Server) handleAddDestination(w http.ResponseWriter, r *http.Request) {
	var d evidence.Destination
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	out, err := s.ev.AddDestination(r.Context(), d)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleDeleteDestination(w http.ResponseWriter, r *http.Request) {
	if err := s.ev.DeleteDestination(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}
