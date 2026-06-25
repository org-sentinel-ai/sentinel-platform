# Contributing to Sentinel

Thank you for your interest in Sentinel. This document defines the boundaries within which contributions are welcome.

## Non-goals

The following items are **not in the backlog by design**. Every quarter the pressure to add them grows; every quarter we hold the line. If you are considering a change that touches one of these areas, please open a discussion first.

| Item | Rationale |
|---|---|
| Windows agent | Not before $20M ARR. Our wedge is Linux K8s + eBPF. |
| Container image scanning | Customers keep Trivy/Grype. We do not compete on their axis. |
| Posture / compliance scanning | Customers keep Wiz/Aqua. We are runtime-first, not CSPM-first. |
| IaC scanning | Customers keep Checkov. Infrastructure-as-code is out of scope. |
| Secrets scanning | Customers keep Gitleaks/TruffleHog. Secret detection is a saturated category. |
| SIEM connectors v1 | Splunk integration is a 12-month rathole. We emit structured alerts (Slack, webhook); SIEM routing is a partner concern. |
| Sell to SOC analysts | We sell to platform engineering + AppSec. SOC is a different buyer with different tooling. |
| Per-CVE / per-package / per-finding pricing | Punishes customers for large dependency trees; we charge per node. |
| Compete on CVE count | We catch what OSV misses (capability drift, logic drift), not the same CVEs faster. |

> Every "no" defends the wedge. Every "yes" here makes us look more like Aqua and less like the thing we should be.

For a parallel list of out-of-scope technical items, see:
- [CLAUDE.md - "What NOT to add"](CLAUDE.md)
- [STRATEGY.md §8 - the discipline list](STRATEGY.md), and [VISION.md](VISION.md) for the expansion that *is* in scope (and why it reuses the wedge rather than diluting it).

## Developer Certificate of Origin

By contributing to this project, you agree to the [Developer Certificate of Origin (DCO)](https://developercertificate.org/):

> We require that every contribution include a `Signed-off-by:` line in the commit message, certifying that you have the right to submit the code under the Apache-2.0 license.

## Local dev loop

```bash
make dev                                 # bring up the compose stack
make ast-test safe-pin-test forensics-test
cd ast-engine && go test ./... -count=1
cd safe-pin-bot && pnpm test
cd forensics && pytest
```

## Style

- Go: `golangci-lint run ./...`, formatted with `gofmt`.
- Python: ruff/black; tests with pytest.
- Node: ESLint flat config; tests with `node --test`.
- Rust: `cargo fmt`, `cargo clippy -- -D warnings`.

## Filing issues

Use the GitHub issue templates. For security issues see
[SECURITY.md](https://github.com/sentinel-ai/sentinel/blob/main/SECURITY.md).
