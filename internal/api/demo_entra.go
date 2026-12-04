package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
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
		DisplayName:              "Works with Microsoft Entra ID (Demo)",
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

// handleDemoReset clears the demo-imported Entra connector, agents, delegations,
// heartbeats, and grants while recording demo.reset in the immutable WORM evidence log.
func (s *Server) handleDemoReset(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	_ = s.conns.DeleteConfig(r.Context(), p.OperatorID, demoEntraSourceID)

	removedAgents, removedDels, removedGrants := 0, 0, 0
	if s.store != nil {
		_ = s.store.Write(func(st *storage.StateSnapshot) error {
			for id, raw := range st.Agents {
				var a struct {
					SourceID string `json:"source_id"`
				}
				if json.Unmarshal(raw, &a) == nil && (a.SourceID == demoEntraSourceID || strings.HasPrefix(id, "entra-agent-")) {
					delete(st.Agents, id)
					removedAgents++
				}
			}
			for id, raw := range st.Delegations {
				var d struct {
					AgentID string `json:"agent_id"`
				}
				if json.Unmarshal(raw, &d) == nil && strings.HasPrefix(d.AgentID, "entra-agent-") {
					delete(st.Delegations, id)
					removedDels++
				}
			}
			for id, raw := range st.Grants {
				var g struct {
					AgentID string `json:"agent_id"`
				}
				if json.Unmarshal(raw, &g) == nil && strings.HasPrefix(g.AgentID, "entra-agent-") {
					delete(st.Grants, id)
					removedGrants++
				}
			}
			return nil
		})
	}

	_, _ = s.ev.Append(r.Context(), evidence.Record{
		EventType:   "demo.reset",
		Actor:       p.OperatorID,
		ConnectorID: demoEntraSourceID,
		Payload: map[string]any{
			"removed_agents":      removedAgents,
			"removed_delegations": removedDels,
			"removed_grants":      removedGrants,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"reset":               true,
		"removed_agents":      removedAgents,
		"removed_delegations": removedDels,
		"removed_grants":      removedGrants,
	})
}
