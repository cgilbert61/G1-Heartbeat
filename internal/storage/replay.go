package storage

import (
	"encoding/json"
	"time"
)

// ReplayEvidenceLog deterministically rebuilds the mutable state snapshot from the
// signed append-only NDJSON evidence log after a crash (missing or corrupt state.json).
func ReplayEvidenceLog(store Backend) (int, error) {
	all := store.ReadEvidence()
	replayed := 0
	err := store.Write(func(st *StateSnapshot) error {
		for _, raw := range all {
			var rec struct {
				Timestamp   string         `json:"timestamp"`
				EventType   string         `json:"event_type"`
				HumanID     string         `json:"human_id"`
				AgentID     string         `json:"agent_id"`
				GrantID     string         `json:"grant_id"`
				ConnectorID string         `json:"connector_id"`
				SignalClass string         `json:"signal_class"`
				Payload     map[string]any `json:"payload"`
			}
			if err := json.Unmarshal(raw, &rec); err != nil {
				continue
			}
			replayed++
			switch rec.EventType {
			case "agent.registered":
				_ = PutJSON(st.Agents, rec.AgentID, map[string]any{
					"agent_id":        rec.AgentID,
					"display_name":    strVal(rec.Payload, "display_name", rec.AgentID),
					"inventory_class": strVal(rec.Payload, "inventory_class", "manual"),
					"status":          "active",
					"created_at":      rec.Timestamp,
				})
			case "agent.staged":
				_ = PutJSON(st.Agents, rec.AgentID, map[string]any{
					"agent_id":        rec.AgentID,
					"display_name":    strVal(rec.Payload, "display_name", rec.AgentID),
					"source_id":       rec.ConnectorID,
					"vendor_id":       strVal(rec.Payload, "vendor_id", ""),
					"inventory_class": strVal(rec.Payload, "inventory_class", "agent"),
					"sponsor_hint":    strVal(rec.Payload, "sponsor_hint", ""),
					"status":          "staged",
					"last_synced_at":  rec.Timestamp,
					"created_at":      rec.Timestamp,
				})
			case "agent.confirmed":
				if prevRaw, ok := st.Agents[rec.AgentID]; ok {
					var m map[string]any
					if json.Unmarshal(prevRaw, &m) == nil {
						m["status"] = "active"
						_ = PutJSON(st.Agents, rec.AgentID, m)
					}
				}
			case "agent.missing_at_source":
				if prevRaw, ok := st.Agents[rec.AgentID]; ok {
					var m map[string]any
					if json.Unmarshal(prevRaw, &m) == nil {
						m["status"] = "missing_at_source"
						_ = PutJSON(st.Agents, rec.AgentID, m)
					}
				}
			case "delegation.suspended":
				delID := strVal(rec.Payload, "delegation_id", "")
				if rawDel, ok := st.Delegations[delID]; ok {
					var m map[string]any
					if json.Unmarshal(rawDel, &m) == nil {
						m["status"] = "suspended_source_missing"
						m["revoked_at"] = rec.Timestamp
						_ = PutJSON(st.Delegations, delID, m)
					}
				}
			case "standing_policy.mode_changed":
				st.EnforceLiveSession = boolVal(rec.Payload, "enforce_live_session")
			case "standing_class.configured":
				classID := strVal(rec.Payload, "class_id", "")
				if classID != "" {
					_ = PutJSON(st.StandingClasses, classID, map[string]any{
						"class_id":                   classID,
						"name":                       strVal(rec.Payload, "name", classID),
						"description":                strVal(rec.Payload, "description", ""),
						"heartbeat_ttl_seconds":      intVal(rec.Payload, "heartbeat_ttl_seconds", 300),
						"max_grant_ttl_seconds":      intVal(rec.Payload, "max_grant_ttl_seconds", 120),
						"required_signal_classes":    strSliceVal(rec.Payload, "required_signal_classes"),
						"require_all_signal_classes": boolVal(rec.Payload, "require_all_signal_classes"),
						"require_active_session":     boolVal(rec.Payload, "require_active_session"),
						"allowed_scopes":             strSliceVal(rec.Payload, "allowed_scopes"),
						"created_at":                 rec.Timestamp,
					})
				}
			case "delegation.registered":
				delID := strVal(rec.Payload, "delegation_id", "")
				if delID != "" {
					_ = PutJSON(st.Delegations, delID, map[string]any{
						"delegation_id":      delID,
						"agent_id":           rec.AgentID,
						"human_id":           rec.HumanID,
						"human_display_name": strVal(rec.Payload, "human_display_name", ""),
						"standing_class_id":  strVal(rec.Payload, "standing_class_id", "standard-idp"),
						"entitlements":       strSliceVal(rec.Payload, "entitlements"),
						"roster_source_id":   strVal(rec.Payload, "roster_source_id", ""),
						"roster_schedule_id": strVal(rec.Payload, "roster_schedule_id", ""),
						"roster_position":    strVal(rec.Payload, "roster_position", ""),
						"status":             "active",
						"created_at":         rec.Timestamp,
					})
				}
			case "roster.schedule_staged":
				schedID := strVal(rec.Payload, "schedule_id", "")
				if schedID != "" && rec.ConnectorID != "" {
					key := rec.ConnectorID + "\x00" + schedID
					_ = PutJSON(st.RosterSchedules, key, rec.Payload)
				}
			case "roster.duty_assumed":
				if rr, ok := rec.Payload["roster_record"].(map[string]any); ok {
					schedID := strVal(rr, "schedule_id", "")
					pos := strVal(rr, "position", "primary")
					if schedID != "" && rec.ConnectorID != "" {
						key := rec.ConnectorID + "\x00" + schedID + "\x00" + pos
						_ = PutJSON(st.RosterStates, key, rr)
					}
				}
			case "delegation.revoked":
				delID := strVal(rec.Payload, "delegation_id", "")
				if rawDel, ok := st.Delegations[delID]; ok {
					var m map[string]any
					if json.Unmarshal(rawDel, &m) == nil {
						m["status"] = "revoked"
						m["revoked_at"] = rec.Timestamp
						_ = PutJSON(st.Delegations, delID, m)
					}
				}
			case "heartbeat.received", "heartbeat.revoked":
				key := rec.HumanID + "\x00" + rec.ConnectorID
				ts, _ := time.Parse(time.RFC3339Nano, rec.Timestamp)
				exp, _ := time.Parse(time.RFC3339Nano, strVal(rec.Payload, "expires_at", rec.Timestamp))
				ents := strSliceVal(rec.Payload, "entitlements")
				if len(ents) == 0 {
					if prevRaw, ok := st.Heartbeats[key]; ok {
						var prev map[string]any
						if json.Unmarshal(prevRaw, &prev) == nil {
							ents = strSliceVal(prev, "entitlements")
						}
					}
				}
				_ = PutJSON(st.Heartbeats, key, map[string]any{
					"human_id":             rec.HumanID,
					"source_id":            rec.ConnectorID,
					"vendor_id":            strVal(rec.Payload, "vendor_id", ""),
					"signal_class":         rec.SignalClass,
					"transport_mode":       strVal(rec.Payload, "transport_mode", ""),
					"is_polling":           boolVal(rec.Payload, "is_polling"),
					"published_latency_ms": intVal(rec.Payload, "published_latency_ms", 0),
					"status":               strVal(rec.Payload, "status", "fresh"),
					"entitlements":         ents,
					"last_signal_at":       ts.UTC(),
					"expires_at":           exp.UTC(),
					"last_event_kind":      strVal(rec.Payload, "event_kind", ""),
				})
			case "heartbeat.expired":
				key := rec.HumanID + "\x00" + rec.ConnectorID
				if prevRaw, ok := st.Heartbeats[key]; ok {
					var m map[string]any
					if json.Unmarshal(prevRaw, &m) == nil {
						m["status"] = "stale"
						_ = PutJSON(st.Heartbeats, key, m)
					}
				}
			case "grant.minted":
				_ = PutJSON(st.Grants, rec.GrantID, map[string]any{
					"grant_id":          rec.GrantID,
					"delegation_id":     strVal(rec.Payload, "delegation_id", ""),
					"agent_id":          rec.AgentID,
					"human_id":          rec.HumanID,
					"attenuated_scopes": strSliceVal(rec.Payload, "attenuated_scopes"),
					"signal_class":      rec.SignalClass,
					"source_id":         rec.ConnectorID,
					"issued_at":         rec.Timestamp,
					"expires_at":        strVal(rec.Payload, "expires_at", ""),
					"status":            "active",
				})
			case "grant.consumed":
				if prevRaw, ok := st.Grants[rec.GrantID]; ok {
					var m map[string]any
					if json.Unmarshal(prevRaw, &m) == nil {
						m["status"] = strVal(rec.Payload, "status", "consumed_success")
						m["death_reason"] = "single_use_consumed"
						m["died_at"] = rec.Timestamp
						_ = PutJSON(st.Grants, rec.GrantID, m)
					}
				}
			case "grant.died":
				if prevRaw, ok := st.Grants[rec.GrantID]; ok {
					var m map[string]any
					if json.Unmarshal(prevRaw, &m) == nil {
						m["status"] = strVal(rec.Payload, "status", "died_heartbeat_loss")
						m["death_reason"] = strVal(rec.Payload, "reason", "")
						m["died_at"] = rec.Timestamp
						_ = PutJSON(st.Grants, rec.GrantID, m)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return replayed, store.MarkReplayed()
}

func strVal(m map[string]any, k, def string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return def
}

func boolVal(m map[string]any, k string) bool {
	if v, ok := m[k].(bool); ok {
		return v
	}
	return false
}

func intVal(m map[string]any, k string, def int) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return def
}

func strSliceVal(m map[string]any, k string) []string {
	raw, ok := m[k].([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
