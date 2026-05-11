# ast-engine

Sentinel's Universal AST & Logic Engine. A Go HTTP service that:

- Parses lockfiles from PyPI (`uv.lock`, `poetry.lock`, `requirements.txt`)
  and NPM (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` v1 + berry)
  into a normalised `DepTree`.
- Fetches package source from PyPI / npm.org registries on demand and
  caches it under `AST_CACHE_DIR`.
- Runs a regex-based capability classifier over each package source tree
  and returns a `CapabilitySet` (`NETWORK_EGRESS`, `FILE_WRITE`,
  `PROCESS_SPAWN`, `CRYPTO_PRIMITIVE`, `ENV_READ`, `DYNAMIC_EVAL`).
- Suggests legitimate package names for suspected typosquats via
  Levenshtein-distance lookup against a bundled top-100 popular-packages
  list (refresh nightly in production).

## HTTP API

- `GET /healthz` – liveness probe.
- `GET /v1/capabilities?ecosystem=pypi&name=requests&version=2.31.0` –
  returns `{capabilities, scanned_at, source}`. Triggers a fetch + scan
  on cache miss.
- `GET /v1/safe-version?ecosystem=pypi&name=pyymal` – returns
  `{suggestions: [{name, distance}, ...]}` for nearest-neighbour
  typosquat targets.

## Configuration

| Env var          | Default                       | Purpose                       |
| ---------------- | ----------------------------- | ----------------------------- |
| `AST_LISTEN_ADDR`| `:8081`                       | HTTP listen address           |
| `AST_CACHE_DIR`  | `/var/cache/sentinel/ast`     | Unpacked-package cache root   |

## Run locally

```bash
cd ast-engine
go test ./...
go run ./cmd/server
curl 'http://localhost:8081/v1/safe-version?ecosystem=pypi&name=pyymal'
```

## Architecture

```
+--------------+        +--------------+         +--------------+
| HTTP handler | ---->  | registry     |  ---->  | local cache  |
|              |        | fetcher      |         | (tar/zip)    |
+--------------+        +--------------+         +--------------+
        |                                                ^
        v                                                |
+--------------+        +--------------+                 |
| typosquat    |        | capabilities | <---------------+
| (Levenshtein)|        | (regex rules)|
+--------------+        +--------------+
```

The capability classifier uses byte-level regexes today. The Week 4
follow-up swaps this for tree-sitter call-graph analysis; the
`Classifier` interface is stable.
