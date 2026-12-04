# Contributing to G1 Heartbeat

Thank you for contributing to **G1 Heartbeat** (G1163RT Security Labs).

## Development Setup

```bash
go mod tidy
go vet ./...
go test -v -race ./...
go test -v -run TestThreeQuestionAcceptance ./tests/...
```

## Non-Negotiable Architectural Invariants

1. **Single Static Binary, Zero Sidecars**: All functionality (including the G1 Institutional UI via `//go:embed`) must compile with `CGO_ENABLED=0` into one static Go binary.
2. **Non-Negotiable Authority Model**: No vendor connector may ship in a form where an AI agent holds standing authority of its own.
3. **Nominative Vendor References Only**: Refer to third-party vendors nominatively ("Works with \<Vendor\>"). Never commit vendor logos or trademarks.
4. **UI Design Standard**: All UI changes must comply with [docs/g1_ui_design_standard.md](docs/g1_ui_design_standard.md).
5. **Demo Bootstrap Gated**: Synthetic demo seeding must remain gated behind `G1_ENABLE_DEMO_BOOTSTRAP=true` AND `G1_PROFILE=demo`.
