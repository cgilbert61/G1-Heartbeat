# G1 Heartbeat — Empirical Federal DevSecOps Compliance Report

See [docs/federal_devsecops_compliance_report.md](../docs/federal_devsecops_compliance_report.md) for the full report.

| Gate | Tool | Result | Summary |
| :--- | :--- | :--- | :--- |
| Secrets | `zricethezav/gitleaks:latest` | **PASS** | `0` leaks |
| SAST | `returntocorp/semgrep:latest` + `go vet` | **PASS** | `0` findings |
| IaC (Checkov) | `bridgecrew/checkov:latest` | **PASS** | `31/31` Dockerfile, `91/91` Kubernetes (`0` failed) |
| IaC (Trivy) | `aquasec/trivy:0.69.3` (`config`) | **PASS** | `0` misconfigurations |
| Container SCA | `aquasec/trivy:0.69.3` (`image`) | **PASS** | `0` HIGH/CRITICAL CVEs |
| SBOM | `anchore/syft:latest` | **PASS** | `reports/sbom.cyclonedx.json` |
| DAST | `zaproxy/zap-stable:latest` | **PASS** | `66 PASS / 0 FAIL / 2 low WARN` (`reports/zap_report.html`) |
| Go Test Suite | `go test -v ./...` | **PASS** | `6/6` suites passed |
