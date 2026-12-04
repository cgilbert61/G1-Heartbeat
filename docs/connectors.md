# G1 Heartbeat — Supported Platforms, Signal Classes & Gates

Vendor names are used **nominatively** (*"Works with \<Vendor\>"*) throughout G1 Heartbeat. No vendor logos ship in this repository.

## 10-Vendor Signal & Latency Matrix

> [!NOTE]
> **Latency Honesty**: Okta and SailPoint push latencies (`2000ms`) and webhook latencies (`5000ms`) are **design targets** until measured by a live benchmark. Polling figures stand as **poll-interval bounds** — the configured poll interval is the latency bound.

| Phase | Vendor (Nominative) | Transport Mode | Polling? | Published Latency | Latency Basis | Signal Class | Status / Notes & Gates |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | Works with Okta | `ssf_caep_push` (+ System Log poll fallback, Universal Logout) | No (Push) | `2000ms` | Design target | `idp_presence` | **Counsel Gate**: Okta Integration Network distribution terms must be cleared before any public release claims Okta support. Code ships with the `legal_gate` flag showing. |
| **Phase 1** | Works with SailPoint | `ssf_caep_push` | No (Push) | `2000ms` | Design target | `idp_presence` | Receiving-side enterprise add-on license caveat documented. SailPoint/Entro is an announced **intent-to-acquire** (June 2026), not completed. |
| **Phase 1** | Works with Microsoft Entra ID | `poll_api` (+ `revokeSignInSessions`) | **Yes (Polling)** | `60000ms` | Poll interval bound | `idp_presence` | No external CAEP transmitter documented; polling explicitly labelled. |
| **Phase 2** | Works with Ping Identity | `webhook_push` (+ Audit API fallback) | No (Webhook) | `5000ms` | Design target | `idp_presence` | Ping "Signals" is a risk SDK, not Shared Signals (SSF/CAEP). |
| **Phase 2** | Works with Saviynt | `poll_api` (+ optional CAEP hook) | **Yes (Polling)** | `60000ms` | Poll interval bound | `idp_presence` | **Unverified**: CAEP receiver appears in OpenID interop results without public documentation. |
| **Phase 2** | Works with IBM Verify | `poll_api` (+ SSF preview) | **Yes (Polling)** | `60000ms` | Poll interval bound | `idp_presence` | **Private Preview**: CAEP/RISC announced Nov 2026 as private preview; GA path is Verify Antenna / Events API pull. |
| **Phase 3** | Works with Oracle Identity / OCI IAM | `poll_api` | **Yes (Polling)** | `60000ms` | Poll interval bound | `idp_presence` | Oracle has no shipping agent product (Oct 2026 post describes agent identities in development). Connector polls OCI IAM audit signals; outward framing is **design partnership**. |
| **Phase 3** | Works with Idira (formerly CyberArk) | `poll_api` + `syslog_cef` | **Yes (Polling)** | `60000ms` | Poll interval bound | `privileged_vault_session` | Palo Alto Networks closed the CyberArk acquisition in Feb 2026; portfolio relaunched as **Idira** in May 2026. Strictly `privileged_vault_session` — never substituted for `idp_presence`. |
| **Phase 3** | Works with Delinea | `webhook_push` + `syslog_cef` | No (Webhook) | `5000ms` | Design target | `privileged_vault_session` | **Unverified**: Shared Signals appears in interop results without public documentation. Strictly `privileged_vault_session` — never substituted for `idp_presence`. |
| **Phase 3** | Works with BeyondTrust | `poll_api` + `syslog_cef` | **Yes (Polling)** | `60000ms` | Poll interval bound | `privileged_vault_session` | No Shared Signals, no revocation push. Strictly `privileged_vault_session` — never substituted for `idp_presence`. |

---

## Pre-Release Counsel & Naming Gates

The following gates are carried explicitly and must be cleared before any public release announcement:

1. **Okta Distribution Terms**: Counsel must clear whether the Okta Integration Network agreement lifts free-plan restrictions on open-source distribution before any public claim of Okta support. Code ships with the `legal_gate` flag visible.
2. **AffirmedID Patent Freedom-to-Operate**: Counsel freedom-to-operate review on AffirmedID's patent claims. While the mechanisms differ (device-and-process presence vs. IdP-signal-bound per-execution grant minting), it is formally reviewed by counsel rather than waved off.
3. **"G1 Heartbeat" Naming & Trademark Check**: Clearance check on the "G1 Heartbeat" name before the repository goes public.
