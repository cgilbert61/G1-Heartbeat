# G1 Heartbeat — Operator & Auditor Workflows

**G1163RT Security Labs · Control Plane Runbook (`v1.0.0`)**

This guide walks through the end-to-end operational workflows in the **G1 Heartbeat** console (`http://localhost:8080`) so operators and auditors can onboard agents, bind humans, verify heartbeats, mint single-use grants, rotate keys, and diagnose any fail-closed refusal cleanly.

---

## Core Mental Model (3 Rules That Prevent 99% of Refusals)

1. **Exact `human_id` Match**: The `Named Human ID` on a heartbeat signal (Tab 1) must match the `Named Human ID` on the delegation (Tab 2) **character-for-character** (e.g., `alice.chen@contoso.example` ≠ `achen`).
2. **Exact `del_...` Delegation ID + Matching `agent_id`**: When minting a grant (Tab 4), use the exact generated `del_...` ID from Tab 2 and the exact `agent_id` bound to that delegation.
3. **Signal Class Isolation**: Default standing classes (`standard-idp`) require a **`FRESH`** **`idp_presence`** heartbeat. A `privileged_vault_session` signal (Idira, Delinea, BeyondTrust) is never silently substituted for `idp_presence`.

---

## Workflow 1 — Interactive 100-Agent Entra ID Demo & Full Reset

Use this workflow to demonstrate paged agent discovery, staged zero-authority onboarding, bulk binding, held-agent review, and full reset.

1. **Sign In**: Open `http://localhost:8080` and sign in as `admin` / `g1-admin-local`.
2. **Import 100 Entra ID Agents**: Click **`Demo: Import Entra ID Agents (100)`** in the top utility bar.
   - G1 Heartbeat configures `entra-demo` and runs a real 5-page (20/page) background sync.
   - On **Tab 3 → Connectors**, the `entra-demo` row shows live sync state (`SYNCED · 100 seen (+100 staged)`).
   - On **Tab 2 → Agent Catalog**, all 100 agents land **`STAGED (ZERO AUTHORITY)`** (or **`HELD (NO EMAIL)`** for the 10 agents without a sponsor email). Nothing binds automatically.
3. **Bulk Confirm & Bind (90 Bound / 10 Held)**:
   - On **Tab 2 → Agent Catalog**, verify the default Standing Class (`standard-idp`) and Entitlements (`read:tickets,write:tickets`) in the Delegation form above, then click **`Confirm & Bind All with Email`**.
   - Result: **90 agents** with valid sponsor emails transition `staged` → `active` with delegations recorded; **10 agents** without an email remain **`HELD (NO EMAIL)`** with zero authority.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-2-Catalog-BulkBind.png" alt="Agent Catalog Bulk Bind and Held Agents" width="100%" />
</p>
4. **Assign an Email to a Held Agent**:
   - In any **`HELD (NO EMAIL)`** row, type a valid email (e.g., `shift.lead@contoso.example`) into the inline **Sponsor Hint** box and click **`Save`**.
   - Click **`Confirm & Bind`** on that row (or click **`Confirm & Bind All with Email`** again) to activate it.
5. **Reset Everything**:
   - Click **`Reset Demo`** in the top utility bar. All tables (`agents`, `delegations`, `heartbeats`, `grants`, `connectors`), sync states, KPI counters, and the evidence log reset to a clean genesis state while keeping your admin session signed in.

---

## Workflow 2 — Full End-to-End Authority Lifecycle (Heartbeat → Grant → Death)

This proves the Three-Question Acceptance Test interactively in the UI.

### Step 1: Register & Bind an Agent (Tab 2)
1. Under **Register AI Agent**, enter `agent_id` (e.g., `agent-ops-01`) and `Display Name`, then click **Register Agent** *(or use a synced agent from the Agent Catalog)*.
2. Under **Bind Agent to Named Human**, enter:
   - **Registered Agent ID**: `agent-ops-01`
   - **Named Human ID**: `alice@corp.example`
   - **Standing Class**: `standard-idp`
   - **Entitlements**: `read:tickets,write:tickets`
3. Click **Create Delegation** and copy the generated **`del_...`** ID from the **Active, Suspended & Revoked Delegations** table.

### Step 2: Emit a Fresh Human Heartbeat (Tab 1)
1. Under **Emit Test / Manual Presence or Revocation Signal**, enter:
   - **Named Human ID**: `alice@corp.example` *(exact match to Step 1)*
   - **Source ID**: `okta-prod`
   - **Signal Class**: `idp_presence (Human IdP Session)`
   - **Event Kind**: `presence_fresh (Pulse)`
   - **TTL (Seconds)**: `180`
2. Click **Ingest Signal** and verify `alice@corp.example` appears with status **`FRESH`** and a live countdown.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-1-Heartbeats.png" alt="Live Fresh Human Heartbeat" width="100%" />
</p>

### Step 3: Mint a Per-Execution, Scope-Attenuated Grant (Tab 4)
1. Under **Mint Per-Execution, Single-Use, Scope-Attenuated Grant**, enter:
   - **Delegation ID**: `<paste del_... from Step 1>`
   - **Agent ID**: `agent-ops-01`
   - **Requested Scopes**: `read:tickets,admin:root` *(notice `admin:root` is automatically attenuated out)*
   - **TTL (Seconds)**: `120` *(COMBINE default)*
2. Click **Mint Grant**. The signed `g1hb.<claims>.<sig>` token is returned and the grant appears as **`active`** with `attenuated_scopes: ["read:tickets"]`.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-4-Grants.png" alt="Minted Per-Execution Grant" width="100%" />
</p>

### Step 4: Stop the Heartbeat & Prove Authority Death (Tab 1 → Tab 4 → Tab 5)
1. On **Tab 1**, emit **`session_revoked (Kill Authority)`** for `alice@corp.example` *(or wait for the TTL countdown to reach `0s`)*.
2. On **Tab 4**, confirm every active in-flight grant for `alice@corp.example` immediately transitions to **`died_heartbeat_loss`** — and attempting to mint a new grant is refused.
3. On **Tab 5 → Evidence Vault & Sinks**, click **`Verify Cryptographic Chain`** to confirm every mint, refusal, heartbeat loss, and authority death is intact and Ed25519-signed.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-5-Evidence.png" alt="Verified WORM Signed Evidence Chain" width="100%" />
</p>

---

## Workflow 3 — Connecting a Live Identity or PAM Platform (Tab 3)

1. Choose the vendor from the dropdown (all 10 platforms across Phases 0–3).
2. Enter a **Source ID** (e.g., `okta-prod`, `entra-prod`, `idira-pam`), **Issuer / Tenant URL**, and **JWKS / API Base URL**.
3. If the vendor API requires a token, pass an **environment variable reference only** (`env://VENDOR_API_TOKEN`) — G1 Heartbeat refuses plaintext secrets and never echoes secret refs back.
4. Set **Poll Interval (s)**, **Reconcile Interval (s)**, and **Heartbeat TTL (s)**, then click **`Save & Start Background Sync`**.
   - Connectors with `agent_inventory: full` (Okta, Entra, SailPoint) or `partial` (Ping, Saviynt, IBM Verify, Idira, Delinea) start a non-blocking paged background sync automatically.
   - Use **`Sync Now`** on the configured source row to reconcile on demand.
   - If a previously synced agent disappears at the source on re-sync, it is **never silently deleted** — it is flagged **`MISSING AT SOURCE`** and its active delegations are **`SUSPENDED (SOURCE MISSING)`** with in-flight grants killed.

<p align="center">
  <img src="assets/G1-Heartbeat-Demo-3-Connectors.png" alt="10 Vendor Connectors and Live Sync State" width="100%" />
</p>

---

## Workflow 4 — Emergency Freeze & Operator Key Rotation

- **Emergency Kill All Active Grants**: Click the restrained crimson **`Emergency Kill All Grants`** button in the top utility bar (`POST /v1/grants/kill-all`). Every active in-flight grant across all humans is immediately revoked and logged.
- **Overlapping Ed25519 Key Rotation**:
  ```bash
  curl -X POST http://localhost:8080/v1/keys/rotate \
    -H "Authorization: Bearer $G1_ADMIN_API_KEY"
  ```
  The new key becomes active immediately while the previous public key remains published at `GET /v1/public-keys` (`status: "retired_verifying"`) so in-flight grants and historical WORM evidence records continue to verify until they age out.

---

## Workflow 5 — Auditor Verification & Export (Tab 5 or CLI)

- **In the UI**: Sign in as `auditor1` / `g1-auditor-local` (read-only; `403` on all mutations), open **Tab 5 → Evidence Vault & Sinks**, click **`Verify Cryptographic Chain`**, and click **`Export NDJSON`** to download the full signed log.
- **Offline CLI Verification**:
  ```bash
  g1-heartbeat verify-log --db ./data --key ./data/signing-key.pem
  ```

---

## Workflow 6 — Troubleshooting Common Refusals (`grant.refused` / `delegation.refused`)

| Refusal Message | Cause | Fix |
| :--- | :--- | :--- |
| `delegation not found` | The `delegation_id` entered on Tab 4 does not exist (e.g., typing `test` instead of `del_...`). | Copy the exact `del_...` ID from **Tab 2 → Active Delegations**. |
| `agent_id does not match delegation` | The `agent_id` entered on Tab 4 belongs to a different delegation than the `del_...` ID. | Match the exact `agent_id` shown on that `del_...` row in Tab 2. |
| `no heartbeat signal recorded for human "<id>"` | No heartbeat exists for that exact `human_id` string. | Check exact spelling/email match between Tab 2 (`human_id`) and Tab 1 (`Named Human ID`), then emit `presence_fresh`. |
| `human "<id>" heartbeat is not fresh (status: stale / revoked)` | The human's heartbeat TTL expired or was revoked. | Re-emit `presence_fresh` (or wait for the next IdP signal) before minting. |
| `no fresh heartbeat in required signal classes [idp_presence]` | Only a `privileged_vault_session` (Idira/Delinea/BeyondTrust) is fresh, which is never substituted for `idp_presence`. | Emit/ingest a fresh `idp_presence` signal from the human's IdP. |
| `scope attenuation produced empty intersection` | Requested scopes had zero overlap with `delegation.entitlements` ∩ `heartbeat.entitlements` ∩ `standing_class.allowed_scopes`. | Request a scope permitted by all three (e.g., `read:tickets`). |
| `delegation refused: agent cannot act for itself` | `agent_id` and `human_id` were identical (or `human_id` matched a registered agent). | Bind the agent to a distinct named human principal. |
| `secret_ref must be an external env reference (env://VAR_NAME)` | A raw token was entered in a connector secret field. | Set the token in an environment variable and pass `env://MY_TOKEN`. |
