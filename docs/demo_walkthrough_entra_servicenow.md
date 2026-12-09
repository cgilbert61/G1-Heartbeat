# Interactive Demo Walkthrough: Microsoft Entra ID + ServiceNow On-Call Roster

This walkthrough demonstrates how **G1 Heartbeat** combines **Identity Platform Agent Inventory** (Microsoft Entra ID) with **Dynamic On-Call Roster Authority** (ServiceNow Table API), enforcing:

- **Zero-authority staging** for discovered agents and schedules until explicitly confirmed.
- **IdP Wins, Always** — an offboarded or suspended human in the IdP is flagged `stale_idp_revoked` and refused even if the on-call roster still lists them on shift.
- **AND Conjunction (`oncall-idp`)** — requires **both** a fresh `oncall_roster` signal **and** a fresh `idp_presence` signal before minting.
- **Shift-Clamped Grant Expiry** — no grant outlives `min(requested_ttl, class_max_grant_ttl, heartbeat_expires_at, shift.window_end)`.
- **Cryptographic WORM Evidence** — every duty handoff, failover, mint, refusal, and authority death is recorded in the Ed25519-signed, hash-chained evidence log with RFC 8417 SSF/CAEP-shaped SET payloads.

---

## Prerequisites

Start the single-container `FROM scratch` G1 Heartbeat control plane:

```bash
docker compose --profile core up -d --build
```

Open **`http://localhost:8080`** in your browser and sign in with your local operator credentials. (If you previously loaded the UI, press `Ctrl+Shift+R` to hard-refresh.)

---

## Step 1 — Import 100 Microsoft Entra ID Agents

1. Click **`1. Demo: Import Entra ID Agents (100)`** in the top utility bar.
2. The console switches to **Tab 2 (`2. Delegations & Agent Catalog`)** and runs a real 5-page `@odata.nextLink` background sync against the built-in mock Graph API (`/v1/demo/mock-entra/v1.0/servicePrincipals`).
3. Inspect the **Agent Catalog** table:
   - **90 agents** land **`STAGED (ZERO AUTHORITY)`** with sponsor emails populated from Entra ID.
   - **10 agents** (`entra-agent-010`, `020`, `030`, …, `100`) arrive with **no human sponsor** and are flagged **`HELD (NO EMAIL)`** — they cannot be bulk-bound until a responsible human or on-call schedule is assigned.

---

## Step 2 — Sync ServiceNow On-Call Roster

1. Click **`2. Demo: Sync ServiceNow On-Call`** in the top utility bar.
2. G1 Heartbeat configures a **ServiceNow** roster connector (`servicenow-oncall-demo`) against the built-in Table API mock (`/v1/demo/mock-servicenow/api/now/table/{table}`) using customer-supplied `extra_config` (`table_name: u_acme_oncall_roster`, `schedule_field: u_rota_id`, `user_field: u_responder_email`, `start_field: u_shift_start_utc`, `end_field: u_shift_end_utc`, `escalation_table: u_acme_oncall_escalation`).
3. Three on-call schedules are staged automatically, and all **10 missing-human Entra agents** are mapped to the live ServiceNow on-call responders (kept **STAGED / zero authority** until confirmed):

| Schedule | Live On-Call Responder | Mapped Agents | Status & Policy Outcome |
|---|---|---|---|
| `SNOW-SRE-PRIMARY` | `alice.chen@contoso.example` | 5 agents | **`READY`** — Fresh `idp_presence` + fresh `oncall_roster` (passes `oncall-idp` AND policy). |
| `SNOW-SECOPS-PRIMARY` | `marcus.patel@contoso.example` | 3 agents | **`BLOCKED · AND POLICY`** — Active `oncall_roster`, but missing fresh `idp_presence` heartbeat. |
| `SNOW-LEGACY-ONCALL` | `dave.former@contoso.example` | 2 agents | **`BLOCKED · IDP WINS`** — Listed on-call in ServiceNow, but **offboarded in IdP** (`stale_idp_revoked`). |

---

## Step 3 — Resolve Highlighted Issues in One Click

### On-Call Roster Resolution & 1-Click Fix (`Tab 2`)

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-7-OnCall-Roster-Issues.png" alt="G1 Heartbeat - On-Call Roster Resolution and 1-Click Fix" width="100%" />
</p>

At the top of **Tab 2**, the **On-Call Roster Resolution & Highlighted Issues (1-Click Fix)** card displays each discrepancy alongside its affected agents:

1. **Resolve `BLOCKED · IDP WINS` (`SNOW-LEGACY-ONCALL`)**:
   - Click **`Failover to elena.rodriguez@contoso.example`**.
   - G1 Heartbeat rotates `SNOW-LEGACY-ONCALL` to the next healthy escalation target (`elena.rodriguez@contoso.example`), logs signed RFC 8417 `duty-relinquished` (Dave) and `duty-assumed` (Elena) SETs in the WORM Evidence Log, and updates the 2 affected agents automatically.
   - *(This failover is persisted in the ServiceNow mock across subsequent 60-second background polls until you click `Reset Demo`.)*
2. **Resolve `BLOCKED · AND POLICY` (`SNOW-SECOPS-PRIMARY`)**:
   - Click **`Ingest Fresh IdP Heartbeat (marcus.patel@contoso.example)`**.
   - Marcus now has both fresh `idp_presence` and fresh `oncall_roster`, turning the row green **`READY`**.
3. **Confirm & Bind all 10 Roster-Backed Agents**:
   - Click the **`Confirm & Bind ... Agent(s)`** button on each green **`READY`** row.
   - All 10 agents are bound as dynamic roster-backed delegations under **`oncall-idp`** (`oncall_roster AND idp_presence`), visible in the **Active, Suspended & Revoked Delegations** table with the purple `ROSTER` badge and signal policy pill.
4. *(Optional)* Click **`Confirm & Bind All with Email`** in the Agent Catalog header to confirm and bind the remaining 90 Entra ID agents with static sponsor emails under `standard-idp`.

---

## Step 4 — Demo: Company Good Standing (Default) vs. Live Session Presence (Opt-In)

1. Click **`3. Demo: Good Standing vs. Live Session`** in the top utility bar.
2. G1 Heartbeat registers two agents for `alice.chen@contoso.example`:
   - **`agent-overnight-good-standing`** bound under **`good-standing`** (*Default — `require_active_session: false`*)
   - **`agent-wire-live-session`** bound under **`live-session`** (*Opt-In — `require_active_session: true`*)
3. Both agents mint an active grant, and G1 Heartbeat then simulates **Alice logging off for the evening (`session_revoked`)**:
   - In **Tab 4 (`Grants & Verifier`)**, **`agent-wire-live-session`** (`live-session`) shows **`died_heartbeat_loss`** (killed immediately on logoff).
   - **`agent-overnight-good-standing`** (`good-standing`) remains **`ACTIVE`** because Alice is still an active employee in good company standing.
4. Click **`Now Offboard Alice in IdP (Kills Good-Standing Grant)`** in the banner at the top of Tab 4:
   - G1 Heartbeat ingests `human_offboarded` from the IdP — the remaining **`good-standing`** grant dies immediately and all future mints for Alice are refused.

---

## Step 5 — Inspect Every Control-Plane Tab

- **Tab 1 (`Heartbeats & Live Standing`)**: Observe both `idp_presence` and `oncall_roster` heartbeats ticking live with remaining TTL countdowns.
- **Tab 3 (`Connectors`)**:
  - View the visually separated **Identity & PAM Heartbeat Connectors (10 Vendors)** and **On-Call Roster Connectors (5 Vendors: PagerDuty, incident.io, Rootly, FireHydrant, ServiceNow)** sections.
  - Try selecting **ServiceNow** in the **Configure On-Call Roster Source** form (or clicking **`Load ServiceNow Demo Config`**) to inspect the 6 dynamic `extra_config` Table API fields.
  - View **Staged On-Call Schedules** and use **`Bind to Agent`** to bind any schedule manually in Tab 2.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-6-OnCall-Roster-Connectors.png" alt="G1 Heartbeat - On-Call Roster Connectors and ServiceNow Configuration" width="100%" />
</p>
- **Tab 4 (`Grants & Verifier`)**: Mint a single-use grant for one of the roster-backed delegations — its expiry is automatically clamped to `min(requested_ttl, class_max_grant_ttl, heartbeat_expires_at, shift.window_end)`.
- **Tab 5 (`Evidence & Audit`)**: Click **`Verify Hash Chain & Signatures`** to cryptographically verify all WORM records, including `roster.schedule_staged`, `roster.duty_assumed`, and `roster.duty_relinquished` RFC 8417 SET payloads.

---

## Step 5 — Reset for the Next Demo

Click **`Reset Demo`** in the top utility bar at any time to clear all stores, sync states, mock failover overrides, and the evidence log back to a clean baseline (keeping your active console session signed in).

---

## Related Documentation

- [On-Call Roster Duty Events (RFC 8417 SSF/CAEP SET Profile)](oncall_roster_events.md)
- [Operator Workflow Guide](operator_workflow.md)
- [Architecture Overview](architecture.md)
