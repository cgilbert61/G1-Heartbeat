# On-Call Roster Duty Events (RFC 8417 SSF/CAEP SET Profile)

G1 Heartbeat records every on-call duty transition in its append-only, hash-chained WORM Evidence Log (`evidence.Record`) with an **RFC 8417 Security Event Token (SET)** signed using the active Ed25519 signing key (`alg: "EdDSA"`, `typ: "secevent+jwt"`, `kid: "<active-kid>"`).

This aligns G1 Heartbeat's on-call roster telemetry with the OpenID Shared Signals Framework (SSF) / Continuous Access Evaluation Profile (CAEP) wire shape while preserving zero-dependency, offline cryptographic verification via `/.well-known/jwks.json`.

---

## 1. Signal Class & Conjunction Policy

| Signal Class | Constant | Default Standing Policy |
|---|---|---|
| On-Call Roster | `oncall_roster` | `oncall-idp`: `["oncall_roster", "idp_presence"]` with `require_all_signal_classes: true` (**AND**) |
| Opt-in Roster Only | `oncall_roster` | `oncall-only`: `["oncall_roster"]` with `require_all_signal_classes: false` (explicit opt-in) |

**IdP Wins, Always:**
- Every roster responder is resolved to a known IdP human by lowercase email (default join key).
- Unmatched responders are flagged `unattached` and cannot be bound or minted.
- If the IdP reports a responder as `offboarded` or `suspended`, G1 Heartbeat flags the roster entry `stale_idp_revoked`, emits `duty-relinquished` (`reason: "idp_revoked_override"`), kills active grants immediately, and refuses new mints—even under `oncall-only`.

---

## 2. Event Type URIs

1. **Duty Assumed** (`evidence.Record.event_type = "roster.duty_assumed"`)
   - URI: `https://schemas.g1163rt.ai/secevent/heartbeat/event-type/duty-assumed`
   - Emitted when a resolved human assumes an on-call shift on a schedule/position (or rotates in at scheduled handoff).
2. **Duty Relinquished** (`evidence.Record.event_type = "roster.duty_relinquished"`)
   - URI: `https://schemas.g1163rt.ai/secevent/heartbeat/event-type/duty-relinquished`
   - Emitted when a human rotates off at scheduled handoff (`reason: "scheduled_handoff"`), is removed mid-shift (`reason: "mid_shift_removal"`), or is overridden by IdP offboarding/suspension (`reason: "idp_revoked_override"`).
   - Triggers immediate revocation of all active grants bound to that `(source_id, schedule_id)` and records an `oncall_roster` `session_revoked` signal.

---

## 3. Shift-Clamped Grant Expiry

When a roster-backed delegation mints a grant (`internal/grants/service.go`), expiry is clamped to:

```text
grant_expires_at = min(
    requested_ttl,
    standing_class.max_grant_ttl,
    heartbeat_expires_at,
    shift.window_end
)
```

No grant can outlive the on-call shift that minted it. At scheduled handoff, outgoing grants expire at or before `window_end`, and incoming grants mint under the incoming human only after their standing checks (including `idp_presence` under `oncall-idp`) pass.

---

## 4. RFC 8417 SET Payload Structure

Each `roster.duty_assumed` or `roster.duty_relinquished` WORM `evidence.Record` embeds:

- `payload.set_event_uri`: One of the two URIs above.
- `payload.set_jti`: Unique SET identifier (`set_<20-hex>`).
- `payload.set_jwt`: Compact JWS (`<b64url(header)>.<b64url(claims)>.<b64url(ed25519_sig)>`) with header `{"alg":"EdDSA","typ":"secevent+jwt","kid":"..."}`.
- `payload.set_claims`: Decoded RFC 8417 SET claims object:

```json
{
  "iss": "https://g1163rt.ai/g1-heartbeat",
  "jti": "set_9f4c2a1b8e7d6c5a4b3f",
  "iat": 1796401200,
  "sub_id": {
    "format": "email",
    "email": "alice.oncall@acme.corp"
  },
  "events": {
    "https://schemas.g1163rt.ai/secevent/heartbeat/event-type/duty-assumed": {
      "event_timestamp": 1796401200,
      "reason": "duty_assumed",
      "schedule_id": "PSCHED01",
      "schedule_name": "Primary SRE On-Call",
      "schedule_timezone": "America/New_York",
      "position": "primary",
      "window_start": "2026-12-04T13:00:00Z",
      "window_end": "2026-12-04T21:00:00Z",
      "next_handoff_at": "2026-12-04T21:00:00Z",
      "vendor_id": "pagerduty",
      "source_id": "pd-prod-1",
      "native_schedule_id": "PSCHED01"
    }
  }
}
```

### Wire Timestamp Rules
- All wire timestamps (`window_start`, `window_end`, `next_handoff_at`) are **UTC RFC 3339** (`Z` suffix).
- The schedule's native IANA timezone (e.g., `America/New_York`, `UTC`) is carried explicitly in `schedule_timezone`.

---

## 5. JSON Schema & Verification

The machine-readable Draft 2020-12 JSON Schema for the `evidence.Record.payload` of roster duty events is published at [`schemas/roster_duty_event.schema.json`](../schemas/roster_duty_event.schema.json).

Offline verifiers can validate `payload.set_jwt` against G1 Heartbeat's published `/.well-known/jwks.json` using standard Ed25519 (`OKP` / `Ed25519`) signature verification, and validate the surrounding WORM `evidence.Record` hash chain via `g1-heartbeat verify-log`.
