package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
	"github.com/cgilbert61/G1-Heartbeat/internal/ssf"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

// Manager owns the catalog of all 10 identity/PAM connectors and 5 on-call roster connectors,
// persists per-source configs, routes inbound push/webhook/syslog payloads, schedules polling loops,
// and runs background agent inventory & roster sync/reconciliation.
type Manager struct {
	store       storage.Backend
	reg         *registry.Service
	hb          *heartbeat.Engine
	log         *evidence.Logger
	rosterSvc   *roster.Service
	ssfRecv     *ssf.Receiver
	httpClient  *http.Client
	connectors  map[string]Connector // 10 IdP/PAM connectors
	rosterConns map[string]Connector // 5 On-Call Roster connectors
	mu          sync.RWMutex
	syncMu      sync.Mutex
	lastPoll    map[string]time.Time
	syncStates  map[string]*SyncStatus
	onSuspend   func(ctx context.Context, humanID, reason string)
}

// NewManager registers all 10 identity/PAM connectors and 5 on-call roster connectors.
func NewManager(store storage.Backend, reg *registry.Service, hb *heartbeat.Engine, log *evidence.Logger, httpClient *http.Client) *Manager {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}
	ssfRecv := ssf.NewReceiver(httpClient)
	m := &Manager{
		store:       store,
		reg:         reg,
		hb:          hb,
		log:         log,
		ssfRecv:     ssfRecv,
		httpClient:  httpClient,
		connectors:  make(map[string]Connector),
		rosterConns: make(map[string]Connector),
		lastPoll:    make(map[string]time.Time),
		syncStates:  make(map[string]*SyncStatus),
	}

	all := []Connector{
		NewOktaConnector(ssfRecv, httpClient),
		NewSailPointConnector(ssfRecv, httpClient),
		NewEntraConnector(httpClient),
		NewPingConnector(httpClient),
		NewSaviyntConnector(ssfRecv, httpClient),
		NewIBMVerifyConnector(ssfRecv, httpClient),
		NewOracleConnector(httpClient),
		NewIdiraConnector(httpClient),
		NewDelineaConnector(ssfRecv, httpClient),
		NewBeyondTrustConnector(httpClient),
	}
	for _, c := range all {
		m.connectors[c.Metadata().VendorID] = c
	}

	rosters := []Connector{
		NewPagerDutyConnector(httpClient),
		NewIncidentIOConnector(httpClient),
		NewRootlyConnector(httpClient),
		NewFireHydrantConnector(httpClient),
		NewServiceNowConnector(httpClient),
	}
	for _, c := range rosters {
		m.rosterConns[c.Metadata().VendorID] = c
	}
	return m
}

// SetRosterService wires the roster.Service for auto-staging schedules and reconciling shifts.
func (m *Manager) SetRosterService(rs *roster.Service) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rosterSvc = rs
}

// SetSuspendHandler wires an optional callback (e.g., Grant Service's KillGrantsForHuman)
// when reconciliation suspends delegations for agents missing at the source.
func (m *Manager) SetSuspendHandler(fn func(ctx context.Context, humanID, reason string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSuspend = fn
}

// Catalog returns sorted metadata for all 10 vendor connectors.
func (m *Manager) Catalog() []Metadata {
	out := make([]Metadata, 0, len(m.connectors))
	for _, c := range m.connectors {
		out = append(out, c.Metadata())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Phase != out[j].Phase {
			return out[i].Phase < out[j].Phase
		}
		return out[i].VendorID < out[j].VendorID
	})
	return out
}

// RosterCatalog returns sorted metadata for all 5 on-call roster connectors.
func (m *Manager) RosterCatalog() []Metadata {
	out := make([]Metadata, 0, len(m.rosterConns))
	for _, c := range m.rosterConns {
		out = append(out, c.Metadata())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].VendorID < out[j].VendorID
	})
	return out
}

// AllCatalog returns all 15 connectors (10 IdP/PAM + 5 On-Call Roster).
func (m *Manager) AllCatalog() []Metadata {
	return append(m.Catalog(), m.RosterCatalog()...)
}

// GetConnector returns a vendor connector by vendor_id (accepts "cyberark" as alias for "idira").
func (m *Manager) GetConnector(vendorID string) (Connector, bool) {
	id := strings.ToLower(strings.TrimSpace(vendorID))
	if id == "cyberark" {
		id = "idira"
	}
	if c, ok := m.connectors[id]; ok {
		return c, true
	}
	c, ok := m.rosterConns[id]
	return c, ok
}

// GetRosterAdapter returns the RosterAdapter for a roster vendor_id.
func (m *Manager) GetRosterAdapter(vendorID string) (roster.RosterAdapter, bool) {
	c, ok := m.rosterConns[strings.ToLower(strings.TrimSpace(vendorID))]
	if !ok {
		return nil, false
	}
	a, ok := c.(roster.RosterAdapter)
	return a, ok
}

// UpsertConfig persists a per-source connector configuration (storing only non-secret
// metadata and write-only env:// references, never plaintext customer credentials)
// and automatically kicks off a non-blocking background inventory sync if supported.
func (m *Manager) UpsertConfig(ctx context.Context, actor string, cfg Config) (*Config, error) {
	cfg.VendorID = strings.ToLower(strings.TrimSpace(cfg.VendorID))
	if cfg.VendorID == "cyberark" {
		cfg.VendorID = "idira"
	}
	c, ok := m.GetConnector(cfg.VendorID)
	if !ok {
		return nil, fmt.Errorf("unknown vendor_id %q", cfg.VendorID)
	}
	if strings.TrimSpace(cfg.SourceID) == "" {
		cfg.SourceID = cfg.VendorID + "-default"
	}
	if strings.TrimSpace(cfg.DisplayName) == "" {
		cfg.DisplayName = c.Metadata().DisplayName
	}
	if cfg.PollIntervalSeconds <= 0 {
		cfg.PollIntervalSeconds = 60
	}
	if cfg.ReconcileIntervalSeconds <= 0 {
		cfg.ReconcileIntervalSeconds = 300
	}
	if cfg.HeartbeatTTLSeconds <= 0 {
		cfg.HeartbeatTTLSeconds = 300
	}
	if cfg.SecretRef != "" && !strings.HasPrefix(cfg.SecretRef, "env://") {
		return nil, errors.New("secret_ref must be an external env reference (env://VAR_NAME); G1 Heartbeat stores no customer credentials")
	}
	if cfg.WebhookSecretRef != "" && !strings.HasPrefix(cfg.WebhookSecretRef, "env://") {
		return nil, errors.New("webhook_secret_ref must be an external env reference (env://VAR_NAME)")
	}

	now := time.Now().UTC().Format(time.RFC3339)
	err := m.store.Write(func(st *storage.StateSnapshot) error {
		var prev Config
		if err := storage.GetJSON(st.ConnectorConfigs, cfg.SourceID, &prev); err == nil {
			if cfg.CreatedAt == "" {
				cfg.CreatedAt = prev.CreatedAt
			}
			if cfg.SecretRef == "" {
				cfg.SecretRef = prev.SecretRef
			}
			if cfg.WebhookSecretRef == "" {
				cfg.WebhookSecretRef = prev.WebhookSecretRef
			}
		}
		if cfg.CreatedAt == "" {
			cfg.CreatedAt = now
		}
		cfg.UpdatedAt = now
		return storage.PutJSON(st.ConnectorConfigs, cfg.SourceID, cfg)
	})
	if err != nil {
		return nil, err
	}

	meta := c.Metadata()
	_, _ = m.log.Append(ctx, evidence.Record{
		EventType:   "connector.configured",
		Actor:       actor,
		ConnectorID: cfg.SourceID,
		SignalClass: meta.SignalClass,
		Payload: map[string]any{
			"vendor_id":                  cfg.VendorID,
			"enabled":                    cfg.Enabled,
			"transport_mode":             meta.TransportMode,
			"is_polling":                 meta.IsPolling,
			"published_latency_ms":       meta.PublishedLatencyMs,
			"agent_inventory":            meta.AgentInventory,
			"poll_interval_seconds":      cfg.PollIntervalSeconds,
			"reconcile_interval_seconds": cfg.ReconcileIntervalSeconds,
		},
	})

	// Automatically kick off background sync without blocking config save:
	// - Roster connectors auto-load and stage their schedules
	// - Agent inventory connectors enumerate staged agents
	if cfg.Enabled && cfg.APIBaseURL != "" {
		if meta.SignalClass == registry.SignalClassOnCallRoster && m.rosterSvc != nil {
			m.TriggerSyncAsync(cfg.SourceID)
		} else if meta.AgentInventory != AgentInventoryNone && m.reg != nil {
			m.TriggerSyncAsync(cfg.SourceID)
		}
	}

	redacted := m.redactConfig(cfg)
	redacted.SyncStatus = m.GetSyncStatus(cfg)
	return redacted, nil
}

// TriggerSyncAsync launches a non-blocking background inventory sync job for sourceID.
func (m *Manager) TriggerSyncAsync(sourceID string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, _ = m.SyncSource(ctx, sourceID)
	}()
}

// SyncSource runs a full paged inventory sync & reconciliation for sourceID.
// Failed syncs change nothing (preserving existing staged/active agents, delegations,
// and LastSuccessAt). Every sync writes its counts to the Evidence Log.
func (m *Manager) SyncSource(ctx context.Context, sourceID string) (*SyncStatus, error) {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	cfg, err := m.loadRawConfig("", sourceID)
	if err != nil {
		return nil, fmt.Errorf("connector source %q not found", sourceID)
	}
	conn, ok := m.GetConnector(cfg.VendorID)
	if !ok {
		return nil, fmt.Errorf("unknown vendor %q", cfg.VendorID)
	}
	meta := conn.Metadata()
	// Roster connectors stage schedules and resolve current primary shifts
	if meta.SignalClass == registry.SignalClassOnCallRoster {
		return m.syncRosterLocked(ctx, cfg, conn)
	}
	if meta.AgentInventory == AgentInventoryNone {
		st := &SyncStatus{
			SourceID:       cfg.SourceID,
			VendorID:       cfg.VendorID,
			AgentInventory: meta.AgentInventory,
			State:          "unsupported",
		}
		m.setSyncStatus(cfg.SourceID, st)
		return st, nil
	}
	syncer, ok := conn.(InventorySyncer)
	if !ok {
		return nil, fmt.Errorf("connector %q does not implement InventorySyncer", cfg.VendorID)
	}

	start := time.Now().UTC()
	m.mu.Lock()
	prev := m.syncStates[cfg.SourceID]
	var prevLastSuccess string
	if prev != nil {
		prevLastSuccess = prev.LastSuccessAt
	}
	cur := &SyncStatus{
		SourceID:       cfg.SourceID,
		VendorID:       cfg.VendorID,
		AgentInventory: meta.AgentInventory,
		State:          "running",
		LastSuccessAt:  prevLastSuccess,
		LastAttemptAt:  start.Format(time.RFC3339),
	}
	m.syncStates[cfg.SourceID] = cur
	m.mu.Unlock()

	pagesFetched := 0
	onProgress := func(pages, seen int) {
		pagesFetched = pages
		m.mu.Lock()
		if st, ok := m.syncStates[cfg.SourceID]; ok {
			st.PagesFetched = pages
			st.AgentsSeen = seen
		}
		m.mu.Unlock()
	}

	discovered, syncErr := syncer.SyncAgents(ctx, cfg, onProgress)
	if syncErr != nil {
		// Failed sync changes NOTHING in registry/delegations; preserves LastSuccessAt
		m.mu.Lock()
		st := *cur
		st.State = "failed"
		st.LastError = syncErr.Error()
		st.LastSuccessAt = prevLastSuccess
		st.IsStale = computeStale(prevLastSuccess, cfg.ReconcileIntervalSeconds)
		m.syncStates[cfg.SourceID] = &st
		m.mu.Unlock()

		_, _ = m.log.Append(ctx, evidence.Record{
			EventType:   "connector.sync_failed",
			ConnectorID: cfg.SourceID,
			Payload: map[string]any{
				"vendor_id":       cfg.VendorID,
				"agent_inventory": meta.AgentInventory,
				"error":           syncErr.Error(),
				"duration_ms":     time.Since(start).Milliseconds(),
			},
		})
		return &st, syncErr
	}

	// Reconcile discovered inventory: stage new agents (zero authority, sponsor hint only),
	// flag missing agents for review and suspend their delegations (never silently deleted).
	seenIDs := make(map[string]bool, len(discovered))
	stagedAdded := 0
	for _, da := range discovered {
		if strings.TrimSpace(da.AgentID) == "" {
			continue
		}
		seenIDs[da.AgentID] = true
		added, err := m.reg.StageOrUpdateSyncedAgent(ctx, registry.Agent{
			AgentID:        da.AgentID,
			DisplayName:    da.DisplayName,
			SourceID:       cfg.SourceID,
			VendorID:       cfg.VendorID,
			InventoryClass: da.InventoryClass,
			SponsorHint:    da.SponsorHint,
		})
		if err == nil && added {
			stagedAdded++
		}
	}

	missingFlagged, suspendedDels, affectedHumans, _ := m.reg.ReconcileMissingForSource(ctx, cfg.SourceID, seenIDs)
	if len(affectedHumans) > 0 {
		m.mu.RLock()
		fn := m.onSuspend
		m.mu.RUnlock()
		if fn != nil {
			for _, h := range affectedHumans {
				fn(ctx, h, "agent_missing_at_source:"+cfg.SourceID)
			}
		}
	}

	doneAt := time.Now().UTC().Format(time.RFC3339)
	m.mu.Lock()
	final := &SyncStatus{
		SourceID:             cfg.SourceID,
		VendorID:             cfg.VendorID,
		AgentInventory:       meta.AgentInventory,
		State:                "succeeded",
		PagesFetched:         pagesFetched,
		AgentsSeen:           len(seenIDs),
		StagedAdded:          stagedAdded,
		MissingFlagged:       missingFlagged,
		DelegationsSuspended: suspendedDels,
		LastSuccessAt:        doneAt,
		LastAttemptAt:        start.Format(time.RFC3339),
		IsStale:              false,
	}
	m.syncStates[cfg.SourceID] = final
	m.mu.Unlock()

	_, _ = m.log.Append(ctx, evidence.Record{
		EventType:   "connector.sync_completed",
		ConnectorID: cfg.SourceID,
		Payload: map[string]any{
			"vendor_id":             cfg.VendorID,
			"agent_inventory":       meta.AgentInventory,
			"pages_fetched":         final.PagesFetched,
			"agents_seen":           final.AgentsSeen,
			"staged_added":          final.StagedAdded,
			"missing_flagged":       final.MissingFlagged,
			"delegations_suspended": final.DelegationsSuspended,
			"duration_ms":           time.Since(start).Milliseconds(),
		},
	})
	return final, nil
}

// syncRosterLocked discovers schedules from a RosterAdapter, stages them with zero authority,
// and resolves current primary shifts via rosterSvc.
func (m *Manager) syncRosterLocked(ctx context.Context, cfg Config, conn Connector) (*SyncStatus, error) {
	adapter, ok := conn.(roster.RosterAdapter)
	if !ok {
		return nil, fmt.Errorf("connector %q does not implement RosterAdapter", cfg.VendorID)
	}
	start := time.Now().UTC()
	acfg := toAdapterConfig(cfg)
	scheds, err := adapter.ListSchedules(ctx, acfg)
	if err != nil {
		st := &SyncStatus{
			SourceID:       cfg.SourceID,
			VendorID:       cfg.VendorID,
			AgentInventory: "roster",
			State:          "failed",
			LastAttemptAt:  start.Format(time.RFC3339),
			LastError:      err.Error(),
		}
		m.setSyncStatus(cfg.SourceID, st)
		return st, err
	}
	stagedAdded := 0
	if m.rosterSvc != nil {
		stagedAdded, _ = m.rosterSvc.StageSchedules(ctx, cfg.SourceID, cfg.VendorID, scheds)
		for _, sc := range scheds {
			if rec, rErr := adapter.ResolveCurrent(ctx, acfg, sc.ScheduleID); rErr == nil && rec != nil {
				_, _ = m.rosterSvc.ApplyRosterRecord(ctx, rec)
			}
		}
	}
	doneAt := time.Now().UTC().Format(time.RFC3339)
	final := &SyncStatus{
		SourceID:       cfg.SourceID,
		VendorID:       cfg.VendorID,
		AgentInventory: "roster",
		State:          "succeeded",
		PagesFetched:   1,
		AgentsSeen:     len(scheds),
		StagedAdded:    stagedAdded,
		LastSuccessAt:  doneAt,
		LastAttemptAt:  start.Format(time.RFC3339),
	}
	m.setSyncStatus(cfg.SourceID, final)
	_, _ = m.log.Append(ctx, evidence.Record{
		EventType:   "connector.sync_completed",
		ConnectorID: cfg.SourceID,
		SignalClass: registry.SignalClassOnCallRoster,
		Payload: map[string]any{
			"vendor_id":        cfg.VendorID,
			"schedules_seen":   len(scheds),
			"schedules_staged": stagedAdded,
			"duration_ms":      time.Since(start).Milliseconds(),
		},
	})
	return final, nil
}

// GetSyncStatus returns the current sync status for a configured source, dynamically
// marking it stale when LastSuccessAt exceeds ReconcileIntervalSeconds (same rule as a stale heartbeat).
func (m *Manager) GetSyncStatus(cfg Config) *SyncStatus {
	conn, ok := m.GetConnector(cfg.VendorID)
	inv := AgentInventoryNone
	isRoster := false
	if ok {
		inv = conn.Metadata().AgentInventory
		isRoster = conn.Metadata().SignalClass == registry.SignalClassOnCallRoster
	}
	if inv == AgentInventoryNone && !isRoster {
		return &SyncStatus{
			SourceID:       cfg.SourceID,
			VendorID:       cfg.VendorID,
			AgentInventory: AgentInventoryNone,
			State:          "unsupported",
		}
	}
	m.mu.RLock()
	st, exists := m.syncStates[cfg.SourceID]
	var cp SyncStatus
	if exists && st != nil {
		cp = *st
	} else {
		cp = SyncStatus{
			SourceID:       cfg.SourceID,
			VendorID:       cfg.VendorID,
			AgentInventory: inv,
			State:          "idle",
		}
	}
	m.mu.RUnlock()

	if cp.State != "running" && computeStale(cp.LastSuccessAt, cfg.ReconcileIntervalSeconds) {
		cp.IsStale = true
		if cp.State == "succeeded" {
			cp.State = "stale"
		}
	}
	return &cp
}

func computeStale(lastSuccessAt string, reconcileIntervalSec int) bool {
	if lastSuccessAt == "" {
		return false
	}
	if reconcileIntervalSec <= 0 {
		reconcileIntervalSec = 300
	}
	ts, err := time.Parse(time.RFC3339, lastSuccessAt)
	if err != nil {
		return false
	}
	return time.Since(ts) > time.Duration(reconcileIntervalSec)*time.Second
}

// ResetSyncStates clears all in-memory connector sync progress and poll timestamps.
func (m *Manager) ResetSyncStates() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncStates = make(map[string]*SyncStatus)
	m.lastPoll = make(map[string]time.Time)
}

func (m *Manager) setSyncStatus(sourceID string, st *SyncStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncStates[sourceID] = st
}

// ListConfigs returns all configured connector sources with secret refs redacted and live SyncStatus attached.
func (m *Manager) ListConfigs(_ context.Context) ([]Config, error) {
	var out []Config
	err := m.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.ConnectorConfigs {
			var cfg Config
			if err := json.Unmarshal(raw, &cfg); err == nil {
				r := m.redactConfig(cfg)
				r.SyncStatus = m.GetSyncStatus(cfg)
				out = append(out, *r)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].VendorID != out[j].VendorID {
			return out[i].VendorID < out[j].VendorID
		}
		return out[i].SourceID < out[j].SourceID
	})
	return out, err
}

// DeleteConfig deletes a configured connector source.
func (m *Manager) DeleteConfig(ctx context.Context, actor, sourceID string) error {
	err := m.store.Write(func(st *storage.StateSnapshot) error {
		delete(st.ConnectorConfigs, sourceID)
		return nil
	})
	if err == nil {
		m.mu.Lock()
		delete(m.syncStates, sourceID)
		m.mu.Unlock()
		_, _ = m.log.Append(ctx, evidence.Record{
			EventType:   "connector.deleted",
			Actor:       actor,
			ConnectorID: sourceID,
			Payload:     map[string]any{"source_id": sourceID},
		})
	}
	return err
}

// HandleInbound routes an inbound SSF/CAEP SET, webhook, or syslog/CEF payload to the
// matching vendor connector and ingests all resulting SignalEvents into the Heartbeat Engine.
func (m *Manager) HandleInbound(ctx context.Context, vendorID, sourceID string, headers http.Header, body []byte) (int, error) {
	conn, ok := m.GetConnector(vendorID)
	if !ok {
		return 0, fmt.Errorf("unknown vendor %q", vendorID)
	}
	cfg, err := m.loadRawConfig(vendorID, sourceID)
	if err != nil {
		cfg = Config{
			SourceID:            sourceID,
			VendorID:            vendorID,
			HeartbeatTTLSeconds: 300,
		}
		if cfg.SourceID == "" {
			cfg.SourceID = vendorID + "-default"
		}
	}
	events, err := conn.HandlePush(ctx, cfg, headers, body)
	if err != nil {
		return 0, err
	}
	for _, ev := range events {
		if _, err := m.hb.Ingest(ctx, ev); err != nil {
			return 0, err
		}
	}
	return len(events), nil
}

// StartPollers runs background signal polling AND periodic inventory reconciliation
// according to each configured connector's poll_interval_seconds and reconcile_interval_seconds.
func (m *Manager) StartPollers(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.runDuePolls(ctx)
				m.runDueReconciles(ctx)
			}
		}
	}()
}

func (m *Manager) runDueReconciles(ctx context.Context) {
	if m.reg == nil {
		return
	}
	var cfgs []Config
	_ = m.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.ConnectorConfigs {
			var cfg Config
			if err := json.Unmarshal(raw, &cfg); err == nil && cfg.Enabled && cfg.APIBaseURL != "" {
				cfgs = append(cfgs, cfg)
			}
		}
		return nil
	})
	for _, cfg := range cfgs {
		conn, ok := m.GetConnector(cfg.VendorID)
		if !ok || conn.Metadata().AgentInventory == AgentInventoryNone {
			continue
		}
		st := m.GetSyncStatus(cfg)
		if st.State == "running" {
			continue
		}
		if st.LastAttemptAt == "" || st.IsStale {
			m.TriggerSyncAsync(cfg.SourceID)
		}
	}
}

func (m *Manager) runDuePolls(ctx context.Context) {
	var cfgs []Config
	_ = m.store.Read(func(st *storage.StateSnapshot) error {
		for _, raw := range st.ConnectorConfigs {
			var cfg Config
			if err := json.Unmarshal(raw, &cfg); err == nil && cfg.Enabled {
				cfgs = append(cfgs, cfg)
			}
		}
		return nil
	})

	now := time.Now().UTC()
	for _, cfg := range cfgs {
		conn, ok := m.GetConnector(cfg.VendorID)
		if !ok || !conn.Metadata().SupportsPoll || cfg.APIBaseURL == "" {
			continue
		}
		m.mu.RLock()
		last := m.lastPoll[cfg.SourceID]
		m.mu.RUnlock()
		interval := time.Duration(cfg.PollIntervalSeconds) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		if !last.IsZero() && now.Sub(last) < interval {
			continue
		}
		since := last
		if since.IsZero() {
			since = now.Add(-5 * time.Minute)
		}
		events, err := conn.Poll(ctx, cfg, since)
		m.mu.Lock()
		m.lastPoll[cfg.SourceID] = now
		m.mu.Unlock()
		if err != nil {
			continue
		}
		for _, ev := range events {
			_, _ = m.hb.Ingest(ctx, ev)
		}
	}
}

func (m *Manager) loadRawConfig(vendorID, sourceID string) (Config, error) {
	var found Config
	var ok bool
	_ = m.store.Read(func(st *storage.StateSnapshot) error {
		if sourceID != "" {
			if err := storage.GetJSON(st.ConnectorConfigs, sourceID, &found); err == nil {
				ok = true
			}
			return nil
		}
		for _, raw := range st.ConnectorConfigs {
			var cfg Config
			if err := json.Unmarshal(raw, &cfg); err == nil && cfg.VendorID == vendorID && cfg.Enabled {
				found = cfg
				ok = true
				return nil
			}
		}
		return nil
	})
	if !ok {
		return Config{}, os.ErrNotExist
	}
	return found, nil
}

func (m *Manager) redactConfig(cfg Config) *Config {
	cp := cfg
	cp.SecretConfigured = cp.SecretRef != ""
	cp.WebhookConfigured = cp.WebhookSecretRef != ""
	cp.SecretRef = ""
	cp.WebhookSecretRef = ""
	return &cp
}
