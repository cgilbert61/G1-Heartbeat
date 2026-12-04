package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
)

const demoServiceNowSourceID = "servicenow-oncall-demo"

// handleMockServiceNowTable serves a built-in ServiceNow Table API mock with 3 realistic
// schedules so operators can demo Entra ID + ServiceNow On-Call Roster end-to-end:
//   - SNOW-SRE-PRIMARY:    alice.chen@contoso.example (healthy: fresh idp_presence + oncall_roster)
//   - SNOW-SECOPS-PRIMARY: marcus.patel@contoso.example (issue: missing fresh idp_presence for AND policy)
//   - SNOW-LEGACY-ONCALL:  dave.former@contoso.example (issue: IdP offboarded -> stale_idp_revoked; IdP wins)
func (s *Server) handleMockServiceNowTable(w http.ResponseWriter, r *http.Request) {
	table := strings.ToLower(r.PathValue("table"))
	query := r.URL.Query().Get("sysparm_query")
	now := time.Now().UTC().Truncate(time.Minute)
	winStart := now.Add(-1 * time.Hour).Format(time.RFC3339)
	winEnd := now.Add(7 * time.Hour).Format(time.RFC3339)

	if strings.Contains(table, "escalation") {
		if strings.Contains(query, "SNOW-LEGACY-ONCALL") {
			writeJSON(w, http.StatusOK, map[string]any{
				"result": []map[string]any{
					{"sys_id": "snow-u-dave", "u_rota_id": "SNOW-LEGACY-ONCALL", "u_responder_email": "dave.former@contoso.example", "user_name": "Dave Former"},
					{"sys_id": "snow-u-elena", "u_rota_id": "SNOW-LEGACY-ONCALL", "u_responder_email": "elena.rodriguez@contoso.example", "user_name": "Elena Rodriguez"},
					{"sys_id": "snow-u-alice", "u_rota_id": "SNOW-LEGACY-ONCALL", "u_responder_email": "alice.chen@contoso.example", "user_name": "Alice Chen"},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"result": []map[string]any{
				{"sys_id": "snow-u-alice", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "alice.chen@contoso.example", "user_name": "Alice Chen"},
				{"sys_id": "snow-u-marcus", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "marcus.patel@contoso.example", "user_name": "Marcus Patel"},
				{"sys_id": "snow-u-elena", "u_rota_id": "SNOW-SRE-PRIMARY", "u_responder_email": "elena.rodriguez@contoso.example", "user_name": "Elena Rodriguez"},
			},
		})
		return
	}

	legacyResponder := "dave.former@contoso.example"
	legacyName := "Dave Former"
	s.demoSnowMu.RLock()
	if ov, ok := s.demoSnowOverrides["SNOW-LEGACY-ONCALL"]; ok && ov != "" {
		legacyResponder = ov
		legacyName = ov
	}
	s.demoSnowMu.RUnlock()

	rows := []map[string]any{
		{
			"sys_id":            "snow-shift-1",
			"u_rota_id":         "SNOW-SRE-PRIMARY",
			"schedule_name":     "Primary SRE Production On-Call",
			"time_zone":         "America/New_York",
			"u_responder_email": "alice.chen@contoso.example",
			"user_name":         "Alice Chen",
			"u_shift_start_utc": winStart,
			"u_shift_end_utc":   winEnd,
		},
		{
			"sys_id":            "snow-shift-2",
			"u_rota_id":         "SNOW-SECOPS-PRIMARY",
			"schedule_name":     "SecOps Incident Commander",
			"time_zone":         "UTC",
			"u_responder_email": "marcus.patel@contoso.example",
			"user_name":         "Marcus Patel",
			"u_shift_start_utc": winStart,
			"u_shift_end_utc":   winEnd,
		},
		{
			"sys_id":            "snow-shift-3",
			"u_rota_id":         "SNOW-LEGACY-ONCALL",
			"schedule_name":     "Legacy Payments On-Call",
			"time_zone":         "America/Chicago",
			"u_responder_email": legacyResponder,
			"user_name":         legacyName,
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

// handleDemoImportServiceNow configures the ServiceNow On-Call Roster demo source against
// the local mock Table API, seeds realistic IdP standing (1 healthy, 1 missing IdP heartbeat,
// 1 IdP-offboarded), syncs all 3 schedules, and maps any staged Entra agents that arrived
// with a missing human sponsor to the live ServiceNow on-call responders (kept staged until bound).
func (s *Server) handleDemoImportServiceNow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s/v1/demo/mock-servicenow", scheme, r.Host)

	// 1. Seed realistic IdP standing so the demo illustrates all 3 outcomes:
	//    - alice.chen@contoso.example: fresh IdP presence (passes oncall-idp AND policy)
	//    - marcus.patel@contoso.example: known IdP user, NO fresh idp_presence yet (issue #1)
	//    - dave.former@contoso.example: IdP offboarded -> stale_idp_revoked (issue #2, IdP wins!)
	//    - elena.rodriguez@contoso.example: healthy escalation failover target
	_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "entra-demo",
		VendorID:           "entra",
		HumanID:            "alice.chen@contoso.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportWebhookPush,
		PublishedLatencyMs: 1200,
		EventKind:          heartbeat.EventPresenceFresh,
		TTLSeconds:         600,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_idp_active",
	})
	_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "entra-demo",
		VendorID:           "entra",
		HumanID:            "elena.rodriguez@contoso.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportWebhookPush,
		PublishedLatencyMs: 1200,
		EventKind:          heartbeat.EventPresenceFresh,
		TTLSeconds:         600,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_idp_active",
	})
	_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "entra-demo",
		VendorID:           "entra",
		HumanID:            "dave.former@contoso.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportWebhookPush,
		PublishedLatencyMs: 1200,
		EventKind:          heartbeat.EventHumanOffboarded,
		OccurredAt:         time.Now().UTC(),
		Reason:             "demo_idp_offboarded",
	})
	if s.rosterSvc != nil {
		s.rosterSvc.RegisterKnownIdPHuman("marcus.patel@contoso.example")
	}

	// 2. Save ServiceNow On-Call connector config with instance-specific ExtraConfig
	cfg, err := s.conns.UpsertConfig(ctx, p.OperatorID, connectors.Config{
		SourceID:                 demoServiceNowSourceID,
		VendorID:                 "servicenow",
		DisplayName:              "ServiceNow (Demo)",
		Enabled:                  true,
		APIBaseURL:               baseURL,
		SecretRef:                "env://SERVICENOW_DEMO_TOKEN",
		PollIntervalSeconds:      60,
		ReconcileIntervalSeconds: 300,
		HeartbeatTTLSeconds:      300,
		ExtraConfig: map[string]string{
			"table_name":       "u_acme_oncall_roster",
			"schedule_field":   "u_rota_id",
			"user_field":       "u_responder_email",
			"start_field":      "u_shift_start_utc",
			"end_field":        "u_shift_end_utc",
			"escalation_table": "u_acme_oncall_escalation",
		},
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 3. Synchronously sync schedules & live shifts so they appear immediately
	_, _ = s.conns.SyncSource(ctx, demoServiceNowSourceID)

	// 4. Auto-map any staged agents with missing sponsor email to the live ServiceNow on-call responders
	//    (kept STAGED with zero authority so the operator can review issues and click Resolve/Bind)
	mapped := s.autoMapMissingAgentsToOnCall(ctx, p.OperatorID)

	writeJSON(w, http.StatusOK, map[string]any{
		"demo_synced":   true,
		"source_id":     demoServiceNowSourceID,
		"mapped_agents": mapped,
		"connector":     cfg,
	})
}

// autoMapMissingAgentsToOnCall assigns live ServiceNow on-call responder emails as sponsor_hint
// for any staged agents that arrived without a human owner (e.g., the 10 missing-human Entra agents).
// Agents remain STAGED (zero authority) until confirmed/bound.
func (s *Server) autoMapMissingAgentsToOnCall(ctx context.Context, actor string) int {
	if s.rosterSvc == nil {
		return 0
	}
	states, err := s.rosterSvc.ListRosterStates(ctx)
	if err != nil || len(states) == 0 {
		return 0
	}
	agents, err := s.reg.ListAgents(ctx)
	if err != nil {
		return 0
	}

	// Order schedules deterministically: healthy first (50%), missing-IdP (30%), revoked (20%)
	var healthy, needsIdP, revoked []roster.RosterRecord
	for _, st := range states {
		switch st.Person.ResolutionStatus {
		case roster.ResolutionStaleIdPRevoked:
			revoked = append(revoked, st)
		case roster.ResolutionResolved:
			if s.hb.GetIdPStanding(ctx, st.Person.HumanID) == "fresh" {
				healthy = append(healthy, st)
			} else {
				needsIdP = append(needsIdP, st)
			}
		}
	}

	var missing []registry.Agent
	for _, a := range agents {
		if a.Status == "staged" && !strings.Contains(a.SponsorHint, "@") {
			missing = append(missing, a)
		}
	}
	if len(missing) == 0 {
		return 0
	}

	mapped := 0
	for i, a := range missing {
		var chosen *roster.RosterRecord
		// Distribute across healthy, needsIdP, and revoked so all issue types show clearly in the demo
		switch {
		case len(revoked) > 0 && i >= len(missing)-2 && len(missing) >= 4:
			chosen = &revoked[i%len(revoked)]
		case len(needsIdP) > 0 && i >= len(missing)/2:
			chosen = &needsIdP[i%len(needsIdP)]
		case len(healthy) > 0:
			chosen = &healthy[i%len(healthy)]
		default:
			chosen = &states[i%len(states)]
		}
		if chosen != nil && chosen.Person.HumanID != "" {
			if _, err := s.reg.UpdateAgentSponsor(ctx, actor, a.AgentID, chosen.Person.HumanID); err == nil {
				mapped++
			}
		}
	}
	return mapped
}

// RosterIssue describes an actionable on-call roster / identity discrepancy surfaced in the UI
// with a 1-click resolution action.
type RosterIssue struct {
	ID              string   `json:"id"`
	Severity        string   `json:"severity"` // "error" | "warn" | "info"
	Code            string   `json:"code"`     // "stale_idp_revoked" | "missing_idp_presence" | "unattached" | "ready_to_bind"
	SourceID        string   `json:"source_id"`
	ScheduleID      string   `json:"schedule_id"`
	ScheduleName    string   `json:"schedule_name"`
	HumanID         string   `json:"human_id"`
	FallbackHumanID string   `json:"fallback_human_id,omitempty"`
	AffectedAgents  []string `json:"affected_agents"`
	Message         string   `json:"message"`
	ActionKind      string   `json:"action_kind"` // "failover_escalation" | "ingest_idp_fresh" | "bind_oncall_agents"
	ActionLabel     string   `json:"action_label"`
}

func (s *Server) handleListRosterIssues(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.rosterSvc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"issues": []any{}})
		return
	}
	states, err := s.rosterSvc.ListRosterStates(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	agents, _ := s.reg.ListAgents(ctx)
	stagedByHuman := map[string][]string{}
	for _, a := range agents {
		if a.Status == "staged" && a.SponsorHint != "" {
			h := strings.ToLower(strings.TrimSpace(a.SponsorHint))
			stagedByHuman[h] = append(stagedByHuman[h], a.AgentID)
		}
	}

	var issues []RosterIssue
	for _, st := range states {
		h := strings.ToLower(strings.TrimSpace(st.Person.HumanID))
		affected := stagedByHuman[h]
		switch {
		case st.Person.ResolutionStatus == roster.ResolutionStaleIdPRevoked:
			fallback := ""
			for _, esc := range st.EscalationOrder {
				if esc.Person.ResolutionStatus == roster.ResolutionResolved && !strings.EqualFold(esc.Person.HumanID, h) {
					fallback = esc.Person.HumanID
					break
				}
			}
			if fallback == "" {
				fallback = "elena.rodriguez@contoso.example"
			}
			issues = append(issues, RosterIssue{
				ID:              "issue:" + st.Source.SourceID + ":" + st.ScheduleID + ":revoked",
				Severity:        "error",
				Code:            "stale_idp_revoked",
				SourceID:        st.Source.SourceID,
				ScheduleID:      st.ScheduleID,
				ScheduleName:    st.ScheduleName,
				HumanID:         h,
				FallbackHumanID: fallback,
				AffectedAgents:  affected,
				Message:         fmt.Sprintf("On-call responder %s on %s is OFFBOARDED/SUSPENDED in IdP (stale_idp_revoked). IdP wins always — minting is blocked.", h, st.ScheduleID),
				ActionKind:      "failover_escalation",
				ActionLabel:     fmt.Sprintf("Failover to %s", fallback),
			})
		case st.Person.ResolutionStatus == roster.ResolutionUnattached:
			issues = append(issues, RosterIssue{
				ID:             "issue:" + st.Source.SourceID + ":" + st.ScheduleID + ":unattached",
				Severity:       "error",
				Code:           "unattached",
				SourceID:       st.Source.SourceID,
				ScheduleID:     st.ScheduleID,
				ScheduleName:   st.ScheduleName,
				HumanID:        h,
				AffectedAgents: affected,
				Message:        fmt.Sprintf("On-call responder %s on %s is unattached to any known IdP identity and cannot be bound.", h, st.ScheduleID),
				ActionKind:     "ingest_idp_fresh",
				ActionLabel:    fmt.Sprintf("Attach & Ingest IdP Presence (%s)", h),
			})
		case s.hb.GetIdPStanding(ctx, h) != "fresh":
			issues = append(issues, RosterIssue{
				ID:             "issue:" + st.Source.SourceID + ":" + st.ScheduleID + ":no_idp",
				Severity:       "warn",
				Code:           "missing_idp_presence",
				SourceID:       st.Source.SourceID,
				ScheduleID:     st.ScheduleID,
				ScheduleName:   st.ScheduleName,
				HumanID:        h,
				AffectedAgents: affected,
				Message:        fmt.Sprintf("On-call responder %s on %s has active oncall_roster duty but NO fresh idp_presence heartbeat (blocked by oncall-idp AND policy).", h, st.ScheduleID),
				ActionKind:     "ingest_idp_fresh",
				ActionLabel:    fmt.Sprintf("Ingest Fresh IdP Heartbeat (%s)", h),
			})
		case len(affected) > 0:
			issues = append(issues, RosterIssue{
				ID:             "issue:" + st.Source.SourceID + ":" + st.ScheduleID + ":ready",
				Severity:       "info",
				Code:           "ready_to_bind",
				SourceID:       st.Source.SourceID,
				ScheduleID:     st.ScheduleID,
				ScheduleName:   st.ScheduleName,
				HumanID:        h,
				AffectedAgents: affected,
				Message:        fmt.Sprintf("%d staged agent(s) mapped to healthy on-call responder %s (%s) — ready to confirm & bind under oncall-idp (AND).", len(affected), h, st.ScheduleID),
				ActionKind:     "bind_oncall_agents",
				ActionLabel:    fmt.Sprintf("Confirm & Bind %d Agent(s) to %s", len(affected), st.ScheduleID),
			})
		}
	}
	if issues == nil {
		issues = []RosterIssue{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"issues": issues})
}

func (s *Server) handleResolveRosterIssue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	var req struct {
		ActionKind      string `json:"action_kind"`
		SourceID        string `json:"source_id"`
		ScheduleID      string `json:"schedule_id"`
		HumanID         string `json:"human_id"`
		FallbackHumanID string `json:"fallback_human_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}

	switch req.ActionKind {
	case "ingest_idp_fresh":
		if req.HumanID == "" {
			writeErr(w, http.StatusBadRequest, "human_id is required")
			return
		}
		_, err := s.hb.Ingest(ctx, heartbeat.SignalEvent{
			SourceID:           "entra-demo",
			VendorID:           "entra",
			HumanID:            strings.ToLower(strings.TrimSpace(req.HumanID)),
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportWebhookPush,
			PublishedLatencyMs: 1200,
			EventKind:          heartbeat.EventPresenceFresh,
			TTLSeconds:         600,
			OccurredAt:         time.Now().UTC(),
			Reason:             "operator_resolved_idp_presence",
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resolved": true, "action": "ingest_idp_fresh", "human_id": req.HumanID})

	case "failover_escalation":
		if s.rosterSvc == nil || req.SourceID == "" || req.ScheduleID == "" || req.FallbackHumanID == "" {
			writeErr(w, http.StatusBadRequest, "source_id, schedule_id, and fallback_human_id are required")
			return
		}
		fallback := strings.ToLower(strings.TrimSpace(req.FallbackHumanID))
		// Ensure escalation target has fresh IdP presence
		_, _ = s.hb.Ingest(ctx, heartbeat.SignalEvent{
			SourceID:           "entra-demo",
			VendorID:           "entra",
			HumanID:            fallback,
			SignalClass:        registry.SignalClassIdPPresence,
			TransportMode:      heartbeat.TransportWebhookPush,
			PublishedLatencyMs: 1200,
			EventKind:          heartbeat.EventPresenceFresh,
			TTLSeconds:         600,
			OccurredAt:         time.Now().UTC(),
			Reason:             "escalation_failover_idp_fresh",
		})
		now := time.Now().UTC().Truncate(time.Second)
		_, err := s.rosterSvc.ApplyRosterRecord(ctx, &roster.RosterRecord{
			ScheduleID:       req.ScheduleID,
			ScheduleName:     req.ScheduleID + " (Escalation Failover)",
			ScheduleTimezone: "UTC",
			Position:         "primary",
			Person: roster.RosterPerson{
				HumanID:     fallback,
				Email:       fallback,
				DisplayName: fallback,
			},
			WindowStart:   now,
			WindowEnd:     now.Add(6 * time.Hour),
			NextHandoffAt: now.Add(6 * time.Hour),
			Source: roster.RosterSource{
				VendorID:         "servicenow",
				SourceID:         req.SourceID,
				NativeScheduleID: req.ScheduleID,
			},
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Persist failover in the built-in ServiceNow mock so subsequent background polls
		// keep the escalation target active until Reset Demo is pressed.
		s.demoSnowMu.Lock()
		if s.demoSnowOverrides == nil {
			s.demoSnowOverrides = make(map[string]string)
		}
		s.demoSnowOverrides[req.ScheduleID] = fallback
		s.demoSnowMu.Unlock()
		// Reassign any staged agents that were pointing at the revoked human to the escalation target
		reassigned := 0
		if agents, err := s.reg.ListAgents(ctx); err == nil {
			for _, a := range agents {
				if a.Status == "staged" && strings.EqualFold(strings.TrimSpace(a.SponsorHint), strings.TrimSpace(req.HumanID)) {
					if _, err := s.reg.UpdateAgentSponsor(ctx, p.OperatorID, a.AgentID, fallback); err == nil {
						reassigned++
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"resolved":          true,
			"action":            "failover_escalation",
			"schedule_id":       req.ScheduleID,
			"new_primary":       fallback,
			"reassigned_agents": reassigned,
		})

	case "bind_oncall_agents":
		if req.SourceID == "" || req.ScheduleID == "" || req.HumanID == "" {
			writeErr(w, http.StatusBadRequest, "source_id, schedule_id, and human_id are required")
			return
		}
		agents, err := s.reg.ListAgents(ctx)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		bound := 0
		for _, a := range agents {
			if a.Status == "staged" && strings.EqualFold(strings.TrimSpace(a.SponsorHint), strings.TrimSpace(req.HumanID)) {
				if _, err := s.reg.RegisterDelegation(ctx, p.OperatorID, registry.Delegation{
					AgentID:          a.AgentID,
					RosterSourceID:   req.SourceID,
					RosterScheduleID: req.ScheduleID,
					RosterPosition:   "primary",
					StandingClassID:  "oncall-idp",
					Entitlements:     []string{"read:tickets", "write:tickets", "incident:mitigate"},
				}); err == nil {
					bound++
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"resolved":     true,
			"action":       "bind_oncall_agents",
			"schedule_id":  req.ScheduleID,
			"bound_agents": bound,
		})

	default:
		writeErr(w, http.StatusBadRequest, "unsupported action_kind: "+req.ActionKind)
	}
}
