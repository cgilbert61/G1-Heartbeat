## Summary

## Architectural Fence Checklist
- [ ] Signal class isolation preserved (`privileged_vault_session` never substituted for `idp_presence`)
- [ ] Connector latency & polling honesty preserved
- [ ] No customer credentials stored; secret refs strictly write-only
- [ ] No vendor logos added; vendor names used nominatively only
- [ ] `go test -race ./...` and `TestThreeQuestionAcceptance` pass
