# Security Policy — G1 Heartbeat

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@g1163rt.ai**. Do not open public GitHub issues for suspected security defects.

## Architectural Security Fences

Every pull request and release must preserve these non-negotiable fences:
1. **Signal Class Isolation**: Privileged-access vault sessions (`privileged_vault_session`) are never silently substituted for human IdP presence (`idp_presence`).
2. **Honest Signal Latency**: Every connector publishes its real latency and explicitly labels polling as polling.
3. **No Stored Customer Credentials**: G1 Heartbeat is not an identity provider; its own Ed25519 signing keys are its only persisted secret. Connector secret references (`env://...`) are strictly write-only in API responses.
4. **Fail-Closed Verifier**: No fresh heartbeat, no valid grant, no act.
5. **WORM Evidence Log**: The embedded evidence ledger is append-only (`O_APPEND` NDJSON + WORM API guard), SHA-256 hash-chained, and Ed25519-signed.
