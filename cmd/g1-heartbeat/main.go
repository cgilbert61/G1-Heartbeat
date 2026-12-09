package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cgilbert61/G1-Heartbeat/internal/api"
	"github.com/cgilbert61/G1-Heartbeat/internal/auth"
	"github.com/cgilbert61/G1-Heartbeat/internal/connectors"
	"github.com/cgilbert61/G1-Heartbeat/internal/crypto"
	"github.com/cgilbert61/G1-Heartbeat/internal/evidence"
	"github.com/cgilbert61/G1-Heartbeat/internal/grants"
	"github.com/cgilbert61/G1-Heartbeat/internal/heartbeat"
	"github.com/cgilbert61/G1-Heartbeat/internal/registry"
	"github.com/cgilbert61/G1-Heartbeat/internal/roster"
	"github.com/cgilbert61/G1-Heartbeat/internal/storage"
	"github.com/cgilbert61/G1-Heartbeat/pkg/verifier"
)

const version = "1.0.0"

func main() {
	// Support global flags both before and after subcommands (G1 CLI invariant)
	subcmd, rest := parseSubcommand(os.Args[1:])
	switch subcmd {
	case "serve":
		runServe(rest)
	case "demo":
		runDemo()
	case "verify-log":
		runVerifyLog(rest)
	case "status":
		runStatus(rest)
	case "check-mode", "--check-mode":
		runCheckMode()
	case "version", "--version":
		fmt.Printf("g1-heartbeat v%s (G1163RT Security Labs, Apache-2.0)\n", version)
	case "help", "-h", "--help", "":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", subcmd)
		printUsage()
		os.Exit(2)
	}
}

func parseSubcommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "help", nil
	}
	known := map[string]bool{
		"serve": true, "demo": true, "verify-log": true,
		"status": true, "check-mode": true, "version": true, "help": true,
	}
	for i, a := range args {
		if a == "--check-mode" {
			return "check-mode", nil
		}
		if known[a] {
			rest := make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return a, rest
		}
	}
	return args[0], args[1:]
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", envOr("G1_LISTEN_ADDR", ":8080"), "HTTP listen address")
	dbPath := fs.String("db", envOr("G1_DB_PATH", "./data/g1-heartbeat.db"), "SQLite database path")
	keyPath := fs.String("key", envOr("G1_SIGNING_KEY_PATH", "./data/signing-key.pem"), "Ed25519 signing key path")
	profile := fs.String("profile", envOr("G1_PROFILE", "core"), "Runtime profile (core|demo)")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(*dbPath)
	must(err)
	defer store.Close()

	if store.NeedsReplay() {
		n, rErr := storage.ReplayEvidenceLog(store)
		must(rErr)
		fmt.Printf("G1 Heartbeat crash recovery: rebuilt state snapshot from %d signed WAL evidence records\n", n)
	}

	kp, err := crypto.LoadOrCreateKeyPair(*keyPath)
	must(err)
	ring, err := crypto.NewKeyRing(kp, *keyPath)
	must(err)

	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	must(reg.EnsureDefaultStandingClass(ctx))

	hb := heartbeat.NewEngine(store, evLog, 5*time.Minute)
	rosterSvc := roster.NewService(store, ring, hb, evLog)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	gr.SetRosterService(rosterSvc)
	connMgr := connectors.NewManager(store, reg, hb, evLog, nil)
	connMgr.SetRosterService(rosterSvc)
	connMgr.SetSuspendHandler(func(ctx context.Context, humanID, reason string) {
		_, _ = gr.KillGrantsForHuman(ctx, humanID, reason)
	})

	authSvc := auth.NewService(store)
	must(authSvc.EnsureDefaultOperators(
		ctx,
		os.Getenv("G1_ADMIN_PASSWORD"),
		os.Getenv("G1_OPERATOR_PASSWORD"),
		os.Getenv("G1_AUDITOR_PASSWORD"),
	))
	if k := os.Getenv("G1_ADMIN_API_KEY"); k != "" {
		authSvc.RegisterAPIKey(k, auth.Principal{OperatorID: "admin-key", Email: "admin@g1163rt.ai", Role: auth.RoleAdmin})
	}
	if k := os.Getenv("G1_OPERATOR_API_KEY"); k != "" {
		authSvc.RegisterAPIKey(k, auth.Principal{OperatorID: "operator-key", Email: "ops@g1163rt.ai", Role: auth.RoleOperator})
	}

	// Demo bootstrap is strictly gated behind BOTH G1_ENABLE_DEMO_BOOTSTRAP=true AND G1_PROFILE=demo
	if strings.EqualFold(os.Getenv("G1_ENABLE_DEMO_BOOTSTRAP"), "true") && strings.EqualFold(*profile, "demo") {
		seedDemoData(ctx, reg, hb)
	}

	hb.StartSweeper(ctx, time.Second)
	connMgr.StartPollers(ctx)

	apiSrv := api.NewServer(store, ring, reg, hb, gr, evLog, connMgr, authSvc, *profile)
	apiSrv.SetRosterService(rosterSvc)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           apiSrv,
		ReadHeaderTimeout: 5 * time.Second,
	}

	fmt.Printf("G1 Heartbeat v%s listening on %s (single-node, profile=%s, dir=%s, key=%s)\n", version, *addr, *profile, store.Dir(), ring.Active().KeyID)
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		must(err)
	}
}

// runDemo executes the self-contained Three-Question Acceptance Test end-to-end.
func runDemo() {
	ctx := context.Background()
	fmt.Println("=== G1 Heartbeat — Reproducible Three-Question Acceptance Demo ===")

	store, err := storage.Open(":memory:")
	must(err)
	defer store.Close()

	kp, err := crypto.GenerateKeyPair()
	must(err)
	ring, err := crypto.NewKeyRing(kp, "")
	must(err)

	evLog := evidence.NewLogger(store, ring)
	reg := registry.NewService(store, evLog)
	must(reg.EnsureDefaultStandingClass(ctx))

	hb := heartbeat.NewEngine(store, evLog, 3*time.Second)
	gr := grants.NewService(store, ring, reg, hb, evLog)
	connMgr := connectors.NewManager(store, reg, hb, evLog, nil)
	authSvc := auth.NewService(store)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	srv := &http.Server{Handler: api.NewServer(store, ring, reg, hb, gr, evLog, connMgr, authSvc, "demo")}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ver, err := verifier.New(verifier.Config{
		ServerURL: "http://" + ln.Addr().String(),
		PublicKey: ring.Active().PublicKey,
	})
	must(err)

	_, err = reg.RegisterAgent(ctx, "demo", registry.Agent{AgentID: "agent-ops-good-standing", DisplayName: "Overnight Ops Agent (Good Standing Default)"})
	must(err)
	_, err = reg.RegisterAgent(ctx, "demo", registry.Agent{AgentID: "agent-ops-live-session", DisplayName: "On-The-Wire Agent (Live Session Opt-In)"})
	must(err)
	delGood, err := reg.RegisterDelegation(ctx, "demo", registry.Delegation{
		AgentID:          "agent-ops-good-standing",
		HumanID:          "alice@corp.example",
		HumanDisplayName: "Alice",
		StandingClassID:  "good-standing",
		Entitlements:     []string{"read:tickets", "write:tickets"},
	})
	must(err)
	delLive, err := reg.RegisterDelegation(ctx, "demo", registry.Delegation{
		AgentID:          "agent-ops-live-session",
		HumanID:          "alice@corp.example",
		HumanDisplayName: "Alice",
		StandingClassID:  "live-session",
		Entitlements:     []string{"read:tickets", "write:tickets"},
	})
	must(err)

	// Q1: Authority mints while Alice is in good company standing (and logged in)
	_, err = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventPresenceFresh,
		TTLSeconds:         60,
	})
	must(err)

	g1, err := gr.Mint(ctx, "demo", grants.MintRequest{
		DelegationID:    delGood.DelegationID,
		AgentID:         "agent-ops-good-standing",
		RequestedScopes: []string{"read:tickets", "admin:delete_all"}, // admin:delete_all attenuated out
		TTLSeconds:      60,
	})
	must(err)
	dec, err := ver.VerifyAndConsume(ctx, g1.Token, "read:tickets")
	must(err)
	fmt.Printf("[Q1 PASS] Authority minted & verified under good-standing (grant=%s, attenuated=%v)\n", dec.GrantID, dec.AttenuatedScopes)

	// Mint in-flight grants for BOTH good-standing (default) and live-session (opt-in), then simulate evening logoff
	gGoodOvernight, err := gr.Mint(ctx, "demo", grants.MintRequest{
		DelegationID:    delGood.DelegationID,
		AgentID:         "agent-ops-good-standing",
		RequestedScopes: []string{"write:tickets"},
		TTLSeconds:      60,
	})
	must(err)
	gLiveWire, err := gr.Mint(ctx, "demo", grants.MintRequest{
		DelegationID:    delLive.DelegationID,
		AgentID:         "agent-ops-live-session",
		RequestedScopes: []string{"write:tickets"},
		TTLSeconds:      60,
	})
	must(err)

	_, err = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventSessionRevoked,
		Reason:             "caep_session_revoked",
	})
	must(err)

	if _, err := ver.VerifyAndConsume(ctx, gLiveWire.Token, "write:tickets"); err == nil {
		fmt.Fprintln(os.Stderr, "[Q2 FAIL] Opt-in live-session grant should have died on logoff")
		os.Exit(1)
	}
	if decGood, err := ver.VerifyAndConsume(ctx, gGoodOvernight.Token, "write:tickets"); err != nil || !decGood.Allowed {
		fmt.Fprintln(os.Stderr, "[Q2 FAIL] Default good-standing grant should have survived normal logoff")
		os.Exit(1)
	}
	fmt.Printf("[Q2a PASS] Evening logoff -> opt-in live-session grant %s died immediately; default good-standing grant %s survived\n", gLiveWire.GrantID, gGoodOvernight.GrantID)

	// Now offboard Alice in IdP -> loss of company good standing kills good-standing grants immediately
	gGoodBeforeOffboard, err := gr.Mint(ctx, "demo", grants.MintRequest{
		DelegationID:    delGood.DelegationID,
		AgentID:         "agent-ops-good-standing",
		RequestedScopes: []string{"read:tickets"},
		TTLSeconds:      60,
	})
	must(err)
	_, err = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-prod",
		VendorID:           "okta",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventHumanOffboarded,
		Reason:             "idp_offboarded",
	})
	must(err)
	if _, err := ver.VerifyAndConsume(ctx, gGoodBeforeOffboard.Token, "read:tickets"); err == nil {
		fmt.Fprintln(os.Stderr, "[Q2 FAIL] Good-standing grant should have died on human_offboarded")
		os.Exit(1)
	}
	if _, err := gr.Mint(ctx, "demo", grants.MintRequest{DelegationID: delGood.DelegationID, AgentID: "agent-ops-good-standing", RequestedScopes: []string{"read:tickets"}}); err == nil {
		fmt.Fprintln(os.Stderr, "[Q2 FAIL] New grant should not mint after human_offboarded")
		os.Exit(1)
	}
	fmt.Printf("[Q2b PASS] Human offboarded -> good-standing grant %s died immediately & new mints refused\n", gGoodBeforeOffboard.GrantID)

	// Q3: Every mint, refusal, heartbeat loss, and authority death is in the signed Evidence Log
	rep, err := evLog.VerifyChain(ctx)
	must(err)
	if !rep.Valid {
		fmt.Fprintf(os.Stderr, "[Q3 FAIL] Evidence chain invalid: %s\n", rep.FailureReason)
		os.Exit(1)
	}
	fmt.Printf("[Q3 PASS] Signed WORM Evidence Log verified (%d records, head=%s, key=%s)\n", rep.TotalRecords, rep.LastEntryHash[:16], rep.KeyID)
}

func runVerifyLog(args []string) {
	fs := flag.NewFlagSet("verify-log", flag.ExitOnError)
	dbPath := fs.String("db", envOr("G1_DB_PATH", "./data/g1-heartbeat.db"), "SQLite database path")
	keyPath := fs.String("key", envOr("G1_SIGNING_KEY_PATH", "./data/signing-key.pem"), "Ed25519 signing key path")
	_ = fs.Parse(args)

	store, err := storage.Open(*dbPath)
	must(err)
	defer store.Close()

	kp, err := crypto.LoadOrCreateKeyPair(*keyPath)
	must(err)
	ring, err := crypto.NewKeyRing(kp, *keyPath)
	must(err)

	rep, err := evidence.VerifyChainWithKeyRing(context.Background(), store, ring)
	must(err)
	enc, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(enc))
	if !rep.Valid {
		os.Exit(1)
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	url := fs.String("url", envOr("G1_HEARTBEAT_URL", "http://127.0.0.1:8080"), "G1 Heartbeat server URL")
	apiKey := fs.String("api-key", os.Getenv("G1_ADMIN_API_KEY"), "Operator API key")
	_ = fs.Parse(args)

	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*url, "/")+"/healthz", nil)
	must(err)
	if *apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+*apiKey)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	must(err)
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	enc, _ := json.MarshalIndent(body, "", "  ")
	fmt.Println(string(enc))
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}

func runCheckMode() {
	out := map[string]any{
		"service":               "g1-heartbeat",
		"version":               version,
		"profile":               envOr("G1_PROFILE", "core"),
		"demo_bootstrap_gated":  true,
		"demo_bootstrap_active": strings.EqualFold(os.Getenv("G1_ENABLE_DEMO_BOOTSTRAP"), "true") && strings.EqualFold(envOr("G1_PROFILE", "core"), "demo"),
		"db_path":               envOr("G1_DB_PATH", "./data/g1-heartbeat.db"),
		"single_static_binary":  true,
		"sidecars":              0,
	}
	enc, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(enc))
}

func seedDemoData(ctx context.Context, reg *registry.Service, hb *heartbeat.Engine) {
	_, _ = reg.RegisterAgent(ctx, "demo-bootstrap", registry.Agent{AgentID: "agent-triage-01", DisplayName: "Triage Agent 01"})
	_, _ = reg.RegisterDelegation(ctx, "demo-bootstrap", registry.Delegation{
		AgentID:          "agent-triage-01",
		HumanID:          "alice@corp.example",
		HumanDisplayName: "Alice (Demo)",
		StandingClassID:  "standard-idp",
		Entitlements:     []string{"read:tickets", "write:tickets"},
	})
	_, _ = hb.Ingest(ctx, heartbeat.SignalEvent{
		SourceID:           "okta-demo",
		VendorID:           "okta",
		HumanID:            "alice@corp.example",
		SignalClass:        registry.SignalClassIdPPresence,
		TransportMode:      heartbeat.TransportSSFCAEPPush,
		PublishedLatencyMs: 2000,
		EventKind:          heartbeat.EventPresenceFresh,
		TTLSeconds:         300,
	})
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`G1 Heartbeat — Agent Authority Management Module (G1163RT Security Labs, Apache 2.0)

Usage:
  g1-heartbeat serve [--addr :8080] [--db ./data/g1-heartbeat.db] [--key ./data/signing-key.pem]
  g1-heartbeat demo
  g1-heartbeat verify-log [--db ./data/g1-heartbeat.db] [--key ./data/signing-key.pem]
  g1-heartbeat status [--url http://127.0.0.1:8080] [--api-key <key>]
  g1-heartbeat check-mode
  g1-heartbeat version`)
}
