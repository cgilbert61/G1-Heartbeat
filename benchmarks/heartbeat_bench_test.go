package benchmarks

import (
	"context"
	"testing"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
)

func BenchmarkGrantMintAndVerifyOffline(b *testing.B) {
	ctx := context.Background()
	store, err := storage.Open(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()

	kp, _ := crypto.GenerateKeyPair()
	ring, _ := crypto.NewKeyRing(kp, "")
	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	_ = reg.EnsureDefaultStandingClass(ctx)
	hb := heartbeat.NewEngine(store, evLog, 5*time.Minute)
	gr := grants.NewService(store, ring, reg, hb, evLog)

	_, _ = reg.RegisterAgent(ctx, "bench", registry.Agent{AgentID: "agent-bench", DisplayName: "Bench"})
	del, _ := reg.RegisterDelegation(ctx, "bench", registry.Delegation{
		AgentID: "agent-bench", HumanID: "alice@corp.example", StandingClassID: "standard-idp", Entitlements: []string{"read:tickets"},
	})
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID: "okta-bench", VendorID: "okta", HumanID: "alice@corp.example",
		SignalClass: registry.SignalClassIdPPresence, TransportMode: heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000, EventKind: heartbeat.EventPresenceFresh, TTLSeconds: 300,
	})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g, err := gr.Mint(ctx, "bench", grants.MintRequest{
			DelegationID: del.DelegationID, AgentID: "agent-bench", RequestedScopes: []string{"read:tickets"}, TTLSeconds: 60,
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := grants.VerifyTokenWithKeyRing(g.Token, ring); err != nil {
			b.Fatal(err)
		}
	}
}
