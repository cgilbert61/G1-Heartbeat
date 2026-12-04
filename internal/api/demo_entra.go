package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
)

const demoEntraSourceID = "entra-demo"

var demoSponsors = []string{
	"alice.chen@contoso.example",
	"marcus.patel@contoso.example",
	"elena.rodriguez@contoso.example",
	"david.kim@contoso.example",
	"priya.nair@contoso.example",
	"thomas.wright@contoso.example",
	"sara.alvarez@contoso.example",
	"jordan.brooks@contoso.example",
}

var demoRoles = []string{
	"SecOps Triage Agent",
	"Cloud FinOps Auditor",
	"IAM Access Reviewer",
	"PR Security Scanner",
	"Incident Comms Assistant",
	"Compliance Evidence Collector",
	"Vulnerability Patch Planner",
	"Helpdesk Ticket Router",
	"Data Loss Prevention Watcher",
	"SIEM Query Copilot",
}

// handleMockEntraAgents serves 100 realistic Entra Agent IDs across 5 pages (20/page)
// using Microsoft Graph @odata.nextLink pagination so the demo exercises the real
// paged background sync pipeline end-to-end.
func (s *Server) handleMockEntraAgents(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const pageSize = 20
	const total = 100
	startIdx := (page - 1) * pageSize
	if startIdx >= total {
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{}})
		return
	}
	endIdx := startIdx + pageSize
	if endIdx > total {
		endIdx = total
	}

	items := make([]map[string]any, 0, endIdx-startIdx)
	for i := startIdx; i < endIdx; i++ {
		num := i + 1
		role := demoRoles[i%len(demoRoles)]
		sponsor := demoSponsors[i%len(demoSponsors)]
		// Leave 10 of the 100 agents without a sponsor email to demonstrate hold-for-review
		if num%10 == 0 {
			sponsor = ""
		}
		items = append(items, map[string]any{
			"id":          fmt.Sprintf("entra-agent-%03d", num),
			"displayName": fmt.Sprintf("%s #%03d", role, num),
			"sponsor":     sponsor,
		})
	}

	resp := map[string]any{"value": items}
	if endIdx < total {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		resp["@odata.nextLink"] = fmt.Sprintf("%s://%s/v1/demo/mock-entra/v1.0/servicePrincipals?page=%d", scheme, r.Host, page+1)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleDemoImportEntra configures the entra-demo source against the local mock Graph
// endpoint and triggers the real non-blocking background inventory sync of 100 Entra ID agents.
func (s *Server) handleDemoImportEntra(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s/v1/demo/mock-entra", scheme, r.Host)
	cfg, err := s.conns.UpsertConfig(r.Context(), p.OperatorID, connectors.Config{
		SourceID:                 demoEntraSourceID,
		VendorID:                 "entra",
		DisplayName:              "Microsoft Entra ID (Demo)",
		Enabled:                  true,
		APIBaseURL:               baseURL,
		PollIntervalSeconds:      60,
		ReconcileIntervalSeconds: 300,
		HeartbeatTTLSeconds:      300,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"demo_started": true,
		"source_id":    demoEntraSourceID,
		"expected":     100,
		"connector":    cfg,
	})
}

// handleDemoReset performs a full reset of all control-plane stores, sync states,
// evidence log, and counters back to a clean initial state (preserving operator accounts
// so the active console session stays signed in, and re-seeding standard-idp).
func (s *Server) handleDemoReset(w http.ResponseWriter, r *http.Request) {
	s.conns.ResetSyncStates()
	s.demoSnowMu.Lock()
	s.demoSnowOverrides = make(map[string]string)
	s.demoSnowMu.Unlock()
	if s.store != nil {
		if err := s.store.ResetAll(true); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := s.reg.EnsureDefaultStandingClass(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reset":            true,
		"fresh_heartbeats": 0,
		"active_grants":    0,
		"authority_deaths": 0,
		"agents":           0,
		"delegations":      0,
		"connectors":       0,
	})
}
