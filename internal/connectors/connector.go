package connectors

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
)

const (
	AgentInventoryFull    = "full"
	AgentInventoryPartial = "partial"
	AgentInventoryNone    = "none"
)

// Metadata publishes each connector's technical capabilities directly from the connector:
// transport, latency, signal class, and agent inventory tier.
// No legal advisories or preview notices are carried in product metadata (docs only).
type Metadata struct {
	VendorID            string                  `json:"vendor_id"`
	DisplayName         string                  `json:"display_name"` // Nominative only ("Works with <Vendor>")
	Phase               int                     `json:"phase"`        // 0, 1, 2, or 3
	TransportMode       heartbeat.TransportMode `json:"transport_mode"`
	SignalClass         string                  `json:"signal_class"` // "idp_presence" | "privileged_vault_session"
	IsPolling           bool                    `json:"is_polling"`
	PublishedLatencyMs  int                     `json:"published_latency_ms"`
	LatencyBasis        string                  `json:"latency_basis"`        // "design_target" | "poll_interval_bound"
	AgentInventory      string                  `json:"agent_inventory"`      // "full" | "partial" | "none"
	AgentInventoryLabel string                  `json:"agent_inventory_label"`
	SupportsPush        bool                    `json:"supports_push"`
	SupportsPoll        bool                    `json:"supports_poll"`
	SupportsSyslog      bool                    `json:"supports_syslog"`
	SupportsEnforce     bool                    `json:"supports_enforce"`
	CapabilityNotes     string                  `json:"capability_notes"`
}

// Config holds non-secret per-source connector configuration.
// Per Fence #3, G1 Heartbeat stores no customer credentials; SecretRef and WebhookSecretRef
// hold external environment variable references (e.g., "env://ENTRA_GRAPH_TOKEN") and are
// strictly write-only in API responses.
type Config struct {
	SourceID                 string            `json:"source_id"`
	VendorID                 string            `json:"vendor_id"`
	DisplayName              string            `json:"display_name"`
	Enabled                  bool              `json:"enabled"`
	IssuerURL                string            `json:"issuer_url,omitempty"`
	JWKSURL                  string            `json:"jwks_url,omitempty"`
	APIBaseURL               string            `json:"api_base_url,omitempty"`
	Audience                 string            `json:"audience,omitempty"`
	PollIntervalSeconds      int               `json:"poll_interval_seconds"`
	ReconcileIntervalSeconds int               `json:"reconcile_interval_seconds"`
	HeartbeatTTLSeconds      int               `json:"heartbeat_ttl_seconds"`
	SecretRef                string            `json:"secret_ref,omitempty"`
	WebhookSecretRef         string            `json:"webhook_secret_ref,omitempty"`
	SecretConfigured         bool              `json:"secret_configured"`
	WebhookConfigured        bool              `json:"webhook_configured"`
	ExtraConfig              map[string]string `json:"extra_config,omitempty"`
	InlineJWKS               *crypto.JWKS      `json:"-"` // In-memory test hook only, never persisted
	SyncStatus               *SyncStatus       `json:"sync_status,omitempty"`
	CreatedAt                string            `json:"created_at,omitempty"`
	UpdatedAt                string            `json:"updated_at,omitempty"`
}

// DiscoveredAgent is a raw agent/account/workload enumerated from a vendor's published API.
type DiscoveredAgent struct {
	AgentID        string
	DisplayName    string
	InventoryClass string // "agent" | "account_or_workload"
	SponsorHint    string // Hint only — pre-fills operator delegation form, never binds automatically
}

// SyncStatus tracks background inventory sync progress, counts, last success, and staleness.
type SyncStatus struct {
	SourceID             string `json:"source_id"`
	VendorID             string `json:"vendor_id"`
	AgentInventory       string `json:"agent_inventory"`
	State                string `json:"state"` // "idle" | "running" | "succeeded" | "failed" | "stale" | "unsupported"
	PagesFetched         int    `json:"pages_fetched"`
	AgentsSeen           int    `json:"agents_seen"`
	StagedAdded          int    `json:"staged_added"`
	MissingFlagged       int    `json:"missing_flagged"`
	DelegationsSuspended int    `json:"delegations_suspended"`
	LastSuccessAt        string `json:"last_success_at,omitempty"`
	LastAttemptAt        string `json:"last_attempt_at,omitempty"`
	LastError            string `json:"last_error,omitempty"`
	IsStale              bool   `json:"is_stale"`
}

// Connector is implemented by each of the 10 vendor integrations.
type Connector interface {
	Metadata() Metadata
	HandlePush(ctx context.Context, cfg Config, headers http.Header, body []byte) ([]heartbeat.SignalEvent, error)
	Poll(ctx context.Context, cfg Config, since time.Time) ([]heartbeat.SignalEvent, error)
	EnforceRevocation(ctx context.Context, cfg Config, humanID string) error
}

// InventorySyncer is implemented by connectors whose AgentInventory is "full" or "partial".
type InventorySyncer interface {
	SyncAgents(ctx context.Context, cfg Config, onProgress func(pages, seen int)) ([]DiscoveredAgent, error)
}

// ResolveSecretRef resolves an "env://VAR_NAME" reference at runtime without persisting secrets.
func ResolveSecretRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "env://") {
		return os.Getenv(strings.TrimPrefix(ref, "env://"))
	}
	return ""
}
