# ast-engine

Sentinel's Universal AST & Logic Engine. A Go HTTP service that:

- Parses lockfiles across five ecosystems into a normalised `DepTree`:

  | Ecosystem | Filenames | Capability classifier |
  | --------- | --------- | --------------------- |
  | `pypi`    | `uv.lock`, `poetry.lock`, `requirements.txt`, `requirements.in` | yes |
  | `npm`     | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 + berry) | yes |
  | `gomod`   | `go.mod`, `go.sum` | stub (lockfile-only) |
  | `maven`   | `pom.xml` (top-level deps + one level of `<dependencyManagement>`) | stub (lockfile-only) |
  | `cargo`   | `Cargo.lock` (v3/v4 TOML) | stub (lockfile-only) |

  The `gomod`, `maven`, and `cargo` parsers handle lockfile extraction
  only — source-level capability classification (tree-sitter call graphs)
  remains deferred for these ecosystems and is intentionally stubbed.

- Fetches package source from PyPI / npm.org registries on demand and
  caches it under `AST_CACHE_DIR`.
- Runs a regex-based capability classifier over each PyPI / NPM package
  source tree and returns a `CapabilitySet` (`NETWORK_EGRESS`,
  `FILE_WRITE`, `PROCESS_SPAWN`, `CRYPTO_PRIMITIVE`, `ENV_READ`,
  `DYNAMIC_EVAL`).
- Suggests legitimate package names for suspected typosquats via
  Levenshtein-distance lookup against a bundled top-100 popular-packages
  list (refresh nightly in production).

## HTTP API

- `GET /healthz` – liveness probe.
- `GET /v1/capabilities?ecosystem=pypi&name=requests&version=2.31.0` –
  returns `{capabilities, scanned_at, source}`. Triggers a fetch + scan
  on cache miss. Only `pypi` and `npm` ecosystems are supported here;
  `gomod`, `maven`, and `cargo` return an empty capability set
  (classification is intentionally stubbed for those ecosystems).
- `GET /v1/safe-version?ecosystem=pypi&name=pyymal` – returns
  `{suggestions: [{name, distance}, ...]}` for nearest-neighbour
  typosquat targets.
- `POST /v1/lockfile/parse?ecosystem=gomod|maven|cargo|pypi|npm[&filename=…]`
  – body is the raw lockfile bytes. Returns the normalised `DepTree`
  JSON (`{ecosystem, nodes, edges}`). When `ecosystem` is omitted, the
  dispatcher falls back to filename-based detection.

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
