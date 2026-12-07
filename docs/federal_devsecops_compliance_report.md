# G1 Heartbeat — Empirical Federal DevSecOps Compliance Report

**Project**: G1 Heartbeat (`v1.0.0`, Apache-2.0) — G1163RT Security Labs  
**Assessment Date**: 2026-12-03  
**Target Artifact**: `g1-heartbeat-g1-heartbeat:latest` (`FROM scratch`, `CGO_ENABLED=0`, `USER 65532:65532`, one vetted pure-Go dependency: `github.com/cloudflare/circl` for FIPS 204 ML-DSA-65, tracked in the Syft SBOM)  
**Reporting Policy**: **Empirical-Only** — every status below reflects a command actually executed against the repository or running container.

---

## 1. Executed Federal DevSecOps Gate Summary

| Gate / Control Family | Tool & Container Image | Scope Scanned | Empirical Result | Findings |
| :--- | :--- | :--- | :--- | :--- |
| **Secrets Detection** | `zricethezav/gitleaks:latest` | Full repository (`384.09 KB`, `--no-git`, `.gitleaks.toml`) | **PASS** (exit `0`) | `0` secrets leaked |
| **SAST (Static Analysis)** | `returntocorp/semgrep:latest` (`v1.185.0`) + `go vet ./...` | Go source & connector secret-redaction rules (`.semgrep.yml`) | **PASS** (exit `0`) | `0` blocking findings |
| **IaC Security (Dockerfile & K8s)** | `bridgecrew/checkov:latest` (`v3.4.5`) | `Dockerfile`, `k8s/deployment.yaml`, `deploy/helm/` | **PASS** (exit `0`) | **Dockerfile**: `31 PASS / 0 FAIL` · **Kubernetes**: `91 PASS / 0 FAIL` |
| **IaC Misconfiguration** | `aquasec/trivy:0.69.3` (`trivy config`) | `Dockerfile`, `k8s/deployment.yaml` (`HIGH,CRITICAL`) | **PASS** (exit `0`) | `0` misconfigurations |
| **Container & Binary SCA / CVE** | `aquasec/trivy:0.69.3` (`trivy image`) | `g1-heartbeat-g1-heartbeat:latest` (`usr/local/bin/g1-heartbeat`) | **PASS** (exit `0`) | `0` HIGH/CRITICAL vulnerabilities |
| **SBOM Generation (EO 14028)** | `anchore/syft:latest` | `g1-heartbeat-g1-heartbeat:latest` | **PASS** (exit `0`) | CycloneDX JSON exported to `reports/sbom.cyclonedx.json` |
| **DAST (Dynamic Web & API Scan)** | `zaproxy/zap-stable:latest` (`zap-baseline.py`) | Live Docker container (`http://host.docker.internal:8080`, 11 URLs) | **PASS** (exit `0`) | `66 PASS / 0 FAIL` · `2` low/informational warnings (`[10049]`, `[10055]`) |
| **Functional, Security & Crash-Recovery Suite** | `go test -v ./...` | Acceptance (Q1–Q3), WAL Crash Replay, Overlapping Key Rotation, 10-Vendor Contracts, Agent Sync & Reconciliation, RBAC/WORM | **PASS** (exit `0`) | `6/6` test suites passed |

---

## 2. Remediations Applied & Re-Verified During This Run

1. **Container Non-Root & Secret-Env Hardening (`Dockerfile`)**:
   - Remediated Trivy `DS-0002` (HIGH), Trivy `DS-0031` (CRITICAL), and Checkov `CKV_DOCKER_2`/`CKV_DOCKER_3`: added `USER 65532:65532` with owned `/data` directory, moved `--key /data/signing-key.pem` from `ENV` to `CMD`, and added self-contained `HEALTHCHECK` using `/usr/local/bin/g1-heartbeat status`.
   - Re-verified: Trivy Config `0` findings; Checkov Dockerfile `31/31 PASS`.
2. **Kubernetes Pod & Network Hardening (`k8s/deployment.yaml`)**:
   - Remediated all 9 initial Checkov K8s findings (`CKV_K8S_10/11/12/13/15/38/40/43`, `CKV2_K8S_6`): added `automountServiceAccountToken: false`, `runAsUser: 65532`, `imagePullPolicy: Always`, CPU/memory `requests` and `limits`, pinned image digest format, and a `NetworkPolicy` (`g1-heartbeat-netpol`).
   - Re-verified: Checkov Kubernetes `91/91 PASS`.
3. **HTTP Security Headers (`internal/api/server.go`)**:
   - Remediated 5 OWASP ZAP baseline warnings (`[10020]`, `[10021]`, `[10038]`, `[10063]`, `[90004]`): added `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy`, `Permissions-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Referrer-Policy`, and `Cache-Control: no-store` on `/v1/*`.
   - Re-verified: OWASP ZAP improved from `62 PASS / 6 WARN` to `66 PASS / 0 FAIL / 2 WARN` (remaining 2 are low/informational: `Non-Storable Content` on authenticated routes and `CSP: script-src unsafe-inline` for inline event handlers).

---

## 3. Generated Machine-Readable Artifacts

- `reports/sbom.cyclonedx.json` — CycloneDX Software Bill of Materials
- `reports/zap_report.json` & `reports/zap_report.html` — OWASP ZAP DAST baseline reports
- `docs/federal_devsecops_compliance_report.md` & `reports/FEDERAL_DEVSECOPS_COMPLIANCE_REPORT.md` — This empirical report
