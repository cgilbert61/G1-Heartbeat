<p align="center">
  <img src="assets/g1_logo.jpg" alt="G1 Logo" width="110" />
</p>

# G1 Heartbeat — by G1163RT Security Labs

[![CI](https://github.com/cgilbert61/G1-Heartbeat/actions/workflows/ci.yml/badge.svg)](https://github.com/cgilbert61/G1-Heartbeat/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.24%2B%20static%20binary-informational.svg)](go.mod)
[![Sidecars](https://img.shields.io/badge/sidecars-0%20(single%20binary)-success.svg)](Dockerfile)
[![Signals](https://img.shields.io/badge/OpenID-SSF%20%2F%20CAEP%20%2F%20RISC-blue.svg)](docs/oncall_roster_events.md)
[![Community Profile](https://img.shields.io/badge/community%20standards-100%25%20green-success.svg)](CONTRIBUTING.md)

**A sponsor is a birth certificate. Heartbeat is a pulse (`v1.0.0`) — G1163RT Security Labs.**

G1 Heartbeat is an open-source (Apache 2.0) agent authority management module written in Go as a **single static binary with zero sidecars**. It plugs into a customer's existing identity platform and binds every AI agent's authority to a named human in **good company standing** (the default) — so agents can keep operating for asynchronous and overnight workflows without requiring the human to stay actively logged in on the wire. Grants are minted per execution, single-use, and attenuated to the intersection of the human's entitlements and the requested scope. When the human loses good standing (suspension, offboarding, entitlement removal, or delegation revocation), no new grants mint and anything in flight dies immediately.

> **Two Standing Modes (Configurable Per Standing Class):**
> - **Company Good Standing (`good-standing`, Default — `require_active_session: false`)**: Authority persists as long as the named human remains an active identity in good company standing in their existing IdP (Okta, Microsoft Entra ID, SailPoint, Ping, etc.). Normal interactive logoffs do not kill background agent work; suspension, offboarding, or entitlement removal kills authority immediately.
> - **Live Session Presence (`live-session`, Optional Opt-In — `require_active_session: true`)**: Strict "on the wire" mode for high-assurance workflows where the named human must be actively logged in with a fresh live IdP session — authority dies immediately on logoff, session revocation, or heartbeat TTL expiry.

1. **Delegation Registry (`internal/registry/`)** — Binds registered AI agents to distinct named humans (or dynamic on-call roster schedules) under configurable standing classes (`good-standing` by default, or opt-in `live-session` / `oncall-idp`); refuses self-delegation and standing agent authority.
2. **Heartbeat Engine (`internal/heartbeat/` + `internal/ssf/` + `internal/connectors/`)** — Ingests OpenID SSF/CAEP push streams first, vendor webhooks second, and labelled polling/syslog as fallback across 10 identity & PAM platforms plus 5 on-call roster connectors. Enforces strict isolation between `idp_presence`, `privileged_vault_session`, and `oncall_roster`.
3. **Grant Service (`internal/grants/`)** — Mints short-lived, single-use, scope-attenuated Ed25519 grants only while the bound human satisfies their standing class (`good-standing` by default, or opt-in `live-session`), with event-based death layered on top of clock expiry and shift-clamped expiry for on-call schedules.
4. **Fail-Closed Verifier (`pkg/verifier/`)** — Small Go library an agent runtime or gateway calls at the moment of the act: no valid standing, no valid grant, no act.
5. **WORM Signed Evidence Log & Embedded G1 UI (`internal/evidence/` + `internal/ui/`)** — Append-only pure-Go WORM NDJSON ledger (SHA-256 hash-chained + dual-signed: Ed25519 + ML-DSA-65 FIPS 204 via one vetted pure-Go dependency `github.com/cloudflare/circl`, tracked in the Syft SBOM; `CGO_ENABLED=0`, `FROM scratch` preserved) plus an embedded G1 Institutional Console (`//go:embed`). Per-execution 15-minute grant tokens remain Ed25519-only to preserve compact `Authorization: Bearer` header budgets. See [docs/dual_signing_contract.md](docs/dual_signing_contract.md).

---

## Visual Demonstration & Console Walkthrough

Full step-by-step operator and auditor runbook: **[docs/operator_workflows.md](docs/operator_workflows.md)**.

### 1. Live Heartbeats & Human Standing (`Tab 1`)
> Real-time per-human presence freshness (`FRESH` / `STALE` / `REVOKED`), live TTL countdowns, explicit `idp_presence` vs. `privileged_vault_session` signal-class isolation, and the 3-row G1 Institutional Control Plane header.

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-1-Heartbeats.png" alt="G1 Heartbeat - Live Heartbeats and Standing" width="100%" />
</p>

### 2. Agent Catalog, Bulk Confirm & Held-Agent Email Assignment (`Tab 2`)
> Imported agents land staged with zero authority. Clicking **Confirm & Bind All with Email** confirms all 90 agents with valid sponsor emails while holding the 10 agents without an email (`HELD (NO EMAIL)`) with inline editable sponsor email fields.

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-2-Catalog-BulkBind.png" alt="G1 Heartbeat - Agent Catalog and Bulk Confirm" width="100%" />
</p>

### 3. 10-Vendor Identity & PAM Connectors (`Tab 3`)
> Nominative vendor cards displaying honest transport modes (`ssf_caep_push`, `webhook_push`, `POLLING`), signal class, `agent_inventory` tier (`full` / `partial` / `none`), and live background sync progress (`SYNCED · 100 seen`).

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-3-Connectors.png" alt="G1 Heartbeat - 10 Vendor Connectors and Sync State" width="100%" />
</p>

### 4. Per-Execution, Scope-Attenuated Grant Minting (`Tab 4`)
> Mints single-use, short-TTL (120s default) Ed25519 grants attenuated to the intersection of human entitlements, standing class scopes, and requested scopes — while the bound human remains in good company standing (default) or holds an active live session (opt-in).

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-4-Grants.png" alt="G1 Heartbeat - Grant Minting and Ledger" width="100%" />
</p>

### 5. WORM Signed Evidence Vault & Chain Verification (`Tab 5`)
> Append-only SHA-256 hash-chained and Ed25519-signed evidence log with one-click cryptographic chain verification (`CHAIN VERIFIED`), NDJSON export, and configurable SIEM destinations.

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-5-Evidence.png" alt="G1 Heartbeat - WORM Evidence Vault Verification" width="100%" />
</p>

### 6. On-Call Roster Connectors & ServiceNow Table API Mapping (`Tab 3`)
> Dedicated 5-vendor On-Call Roster section (`PagerDuty`, `incident.io`, `Rootly`, `FireHydrant`, `ServiceNow`) with `signal_class: oncall_roster`, write-only `env://` secret refs, and dynamic ServiceNow `extra_config` Table API mapping (`table_name`, `schedule_field`, `user_field`, `start_field`, `end_field`, `escalation_table`).

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-6-OnCall-Roster-Connectors.png" alt="G1 Heartbeat - On-Call Roster Connectors and ServiceNow Configuration" width="100%" />
</p>

### 7. Entra ID + ServiceNow On-Call Resolution & 1-Click Fix (`Tab 2`)
> Missing-human Entra ID agents are automatically mapped to live ServiceNow on-call responders (staged with zero authority) and surfaced with 1-click resolution actions proving **IdP Wins Always** (`BLOCKED · IDP WINS` failover to escalation target) and **`oncall-idp` AND Conjunction** (`BLOCKED · AND POLICY`). Full walkthrough: **[docs/demo_walkthrough_entra_servicenow.md](docs/demo_walkthrough_entra_servicenow.md)**.

<p align="center">
  <img src="docs/assets/G1-Heartbeat-Demo-7-OnCall-Roster-Issues.png" alt="G1 Heartbeat - On-Call Roster Resolution and 1-Click Fix" width="100%" />
</p>

---

## Architectural Fences & Spec Invariants (Non-Negotiable)

- **Company Good Standing Default & Optional Live-Session Mode**: By default (`good-standing`, `require_active_session: false`), authority persists while the named human remains in active good company standing in their IdP and dies immediately on suspension, offboarding, or entitlement removal. Strict active-session presence (`live-session`, `require_active_session: true` — dying on logoff or session TTL expiry) is opt-in per standing class.
- **Signal Class Isolation**: Human identity-platform standing and presence (`idp_presence`) is strictly isolated from privileged-access vault sessions (`privileged_vault_session` — Idira (formerly CyberArk), Delinea, BeyondTrust) and on-call shift rosters (`oncall_roster`); a vault session is never silently substituted for `idp_presence`.
- **Honest Signal Latency**: Push latencies (`2000ms` for Okta/SailPoint SSF/CAEP, `5000ms` for webhooks) are labelled **design targets** until measured by a benchmark. Polling figures stand as **poll-interval bounds**, and polling is always labelled polling.
- **Dual-Copy Entitlement Intersection & TTL Policy**: At grant mint, G1 Heartbeat intersects **both** entitlement copies — the delegation's entitlements (registration ceiling) AND the heartbeat record's entitlements (live set) — plus standing class allowed scopes and requested scopes. Default grant TTL is **120 seconds** (COMBINE default); the **15-minute ceiling** (`900s`) is documented shift-change headroom claimed per standing class, never by habit.
- **Zero-Dependency WAL-First Single-Node Store**: v1 is strictly **one node, single-writer** (no HA implied in Kubernetes or Helm manifests), backed by a zero-dependency pure-Go `storage.Backend` interface. The signed append-only NDJSON evidence log (`evidence.ndjson`) is the write-ahead source of truth; `state.json` is a snapshot rebuilt deterministically by replay after a crash.
- **Overlapping Ed25519 Key Rotation**: G1 Heartbeat stores no customer credentials; its own Ed25519 signing keys are its only secret. Rotating keys (`POST /v1/keys/rotate`) publishes both the new active key and retired-verifying public keys at `GET /v1/public-keys` so in-flight grants and historical evidence log segments continue to verify until they age out.
- **Non-Negotiable Authority Model & Nominative Naming**: No integration ships in a form where an agent holds standing authority of its own. Vendor names are used nominatively; no vendor logos ship in this repository.

---

## Repository Layout

- `cmd/g1-heartbeat/` — Single static binary entrypoint (`serve`, `demo`, `verify-log`, `status`, `check-mode`)
- `pkg/verifier/` — Public fail-closed Go Verifier library and HTTP middleware for agent runtimes & gateways
- `internal/registry/` — Delegation registry, agent registration, and standing classes
- `internal/heartbeat/` — Per-human freshness engine, `SignalClass` isolation, and TTL expiration sweeper
- `internal/ssf/` — OpenID Shared Signals Framework (SSF 1.0) / CAEP / RISC Security Event Token (RFC 8417) receiver
- `internal/connectors/` — All 10 vendor connectors (Phases 0–3: Okta, SailPoint, Entra ID, Ping, Saviynt, IBM Verify, Oracle OCI IAM, Idira (formerly CyberArk), Delinea, BeyondTrust)
- `internal/grants/` — Per-execution, single-use, scope-attenuated Ed25519 grant minting & event-based death
- `internal/evidence/` — WORM SQLite append-only hash-chained & Ed25519-signed evidence log + NDJSON/SIEM sinks
- `internal/auth/` & `internal/api/` — Operator RBAC (`admin`, `operator`, `auditor`) and REST/Prometheus HTTP server
- `internal/ui/` — Embedded G1 Institutional Console (`//go:embed`, Light + WCAG 2.1 AA Dark mode)
- `schemas/` — Draft 2020-12 JSON Schemas (`grant.schema.json`, `evidence_record.schema.json`) and `CHANGELOG.md`
- `tests/` & `benchmarks/` — Three-Question Acceptance Test, 10-vendor contract tests, RBAC/WORM security tests, and Go benchmarks
- `deploy/helm/g1-heartbeat/` & `k8s/` & `Dockerfile` — Single-binary container, Kubernetes, and Helm manifests
- `docs/` — [Operator & Auditor Workflows](docs/operator_workflows.md), [Interactive Demo Walkthrough: Entra ID + ServiceNow On-Call](docs/demo_walkthrough_entra_servicenow.md), [On-Call Roster Duty Events](docs/oncall_roster_events.md), and [Federal DevSecOps Compliance Report](docs/federal_devsecops_compliance_report.md)

---

## Quickstart (Single Static Binary)

### 1. Build the Single Static Binary (`CGO_ENABLED=0`)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/g1-heartbeat ./cmd/g1-heartbeat
```

### 2. Run the Reproducible Three-Question Acceptance Demo

```bash
./bin/g1-heartbeat demo
```

### 3. Run the Full Test & Acceptance Suite

```bash
go vet ./...
go test -v -race ./...
go test -v -run TestThreeQuestionAcceptance ./tests/...
```

### 4. Launch the Server & Embedded G1 Console (`http://localhost:8080`)

```bash
./bin/g1-heartbeat serve --addr :8080
```

### 5. One-Click Docker Installers

- **Windows**: `install.bat`
- **Linux / macOS**: `chmod +x install.sh && ./install.sh`

---

## Operator Authentication & Default Local Accounts

All sensitive `/v1/*` operational, configuration, and audit export endpoints enforce `401 Unauthorized` / `403 Forbidden` via session cookies or Bearer API keys (`G1_ADMIN_API_KEY`, `G1_OPERATOR_API_KEY`).

| Operator ID | Email | Role | Default Local Password | Scope |
| :--- | :--- | :--- | :--- | :--- |
| **`admin`** | `admin@g1163rt.ai` | `admin` | `g1-admin-local` (override via `G1_ADMIN_PASSWORD`) | Full configuration, standing classes, connectors, sinks |
| **`operator1`** | `ops@g1163rt.ai` | `operator` | `g1-operator-local` (override via `G1_OPERATOR_PASSWORD`) | Agents, delegations, grant mint/revoke, emergency kill |
| **`auditor1`** | `auditor@g1163rt.ai` | `auditor` | `g1-auditor-local` (override via `G1_AUDITOR_PASSWORD`) | Read-only telemetry, evidence log & chain verification (`403` on mutations) |

---

## License & Community Standards

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).

- **[Contributing Guidelines](CONTRIBUTING.md)**
- **[Code of Conduct](CODE_OF_CONDUCT.md)**
- **[Security Policy](SECURITY.md)**
- **[Interactive Demo Walkthrough: Entra ID + ServiceNow On-Call](docs/demo_walkthrough_entra_servicenow.md)**
- **[On-Call Roster Duty Events (RFC 8417 SET Profile)](docs/oncall_roster_events.md)**
