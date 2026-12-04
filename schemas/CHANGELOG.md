# Schema Changelog

## v1.1.0 (2026-12-04)
- Added `roster_duty_event.schema.json` (Draft 2020-12) for RFC 8417 SSF/CAEP-shaped signed SET payloads (`duty-assumed` and `duty-relinquished`) emitted by On-Call Roster Connectors (`signal_class: "oncall_roster"`).
- Documented wire payload and verification profile in `docs/oncall_roster_events.md`.

## v1.0.0 (2026-12-03)
- Initial Draft 2020-12 JSON Schemas for G1 Heartbeat (`grant.schema.json`, `evidence_record.schema.json`).
- Enforces explicit `signal_class` separation (`idp_presence` vs `privileged_vault_session`) and cryptographic hash-chain/Ed25519 signature fields.
