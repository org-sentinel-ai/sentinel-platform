---
sidebar_position: 8
---

# Contributing

Sentinel is structured as a multi-agent project: each top-level
directory has a single owner agent. Boundaries are enforced.

| Directory               | Owner   | Stack            |
| ----------------------- | ------- | ---------------- |
| `agent/`                | ALPHA   | Rust + eBPF      |
| `control-plane/`        | BRAVO   | Go               |
| `dashboard/`            | CHARLIE | Next.js          |
| `ast-engine/`           | DELTA   | Go               |
| `safe-pin-bot/`         | DELTA   | Node             |
| `forensics/`            | DELTA   | Python (FastAPI) |
| `corpus/`               | DELTA   | mixed            |
| `docs/`                 | DELTA   | Docusaurus       |
| `.github/workflows/`    | DELTA   | YAML             |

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
[SECURITY.md](https://github.com/org-sentinel-ai/sentinel-platform/blob/main/SECURITY.md).
