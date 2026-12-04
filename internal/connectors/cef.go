package connectors

import (
	"strings"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
)

// ParseCEFLine parses a minimal ArcSight CEF syslog line used by CyberArk, Delinea,
// and BeyondTrust event forwarders:
// CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|key1=val1 key2=val2
func ParseCEFLine(line string) (name string, ext map[string]string) {
	ext = make(map[string]string)
	idx := strings.Index(line, "CEF:")
	if idx < 0 {
		return "", ext
	}
	parts := strings.SplitN(line[idx:], "|", 8)
	if len(parts) < 8 {
		return "", ext
	}
	name = strings.TrimSpace(parts[5])
	for _, tok := range strings.Fields(parts[7]) {
		if k, v, ok := strings.Cut(tok, "="); ok {
			ext[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return name, ext
}

// CEFToVaultSignal converts a CEF line from a PAM vendor into a SignalEvent strictly
// typed as privileged_vault_session (never idp_presence).
func CEFToVaultSignal(line, sourceID, vendorID string, latencyMs int, ttlSec int) (heartbeat.SignalEvent, bool) {
	name, ext := ParseCEFLine(line)
	if name == "" {
		return heartbeat.SignalEvent{}, false
	}
	human := ext["suser"]
	if human == "" {
		human = ext["duser"]
	}
	if human == "" {
		human = ext["suid"]
	}
	if human == "" {
		return heartbeat.SignalEvent{}, false
	}

	lower := strings.ToLower(name)
	kind := heartbeat.EventVaultSessionStarted
	if strings.Contains(lower, "end") || strings.Contains(lower, "close") || strings.Contains(lower, "terminate") || strings.Contains(lower, "logoff") || strings.Contains(lower, "revoke") {
		kind = heartbeat.EventVaultSessionEnded
	}

	return heartbeat.SignalEvent{
		SourceID:           sourceID,
		VendorID:           vendorID,
		HumanID:            human,
		SignalClass:        "privileged_vault_session",
		TransportMode:      heartbeat.TransportSyslogCEF,
		IsPolling:          false,
		PublishedLatencyMs: latencyMs,
		EventKind:          kind,
		TTLSeconds:         ttlSec,
		OccurredAt:         time.Now().UTC(),
		RawEventID:         ext["externalId"],
		Reason:             name,
	}, true
}
