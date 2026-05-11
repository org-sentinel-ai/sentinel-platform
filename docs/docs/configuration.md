---
sidebar_position: 5
---

# Configuration

## Control plane

| Env var                       | Default                                                   | Notes                                |
| ----------------------------- | --------------------------------------------------------- | ------------------------------------ |
| `SENTINEL_DATABASE_URL`       | `postgres://sentinel:sentinel@postgres:5432/sentinel`     | Postgres DSN                         |
| `SENTINEL_GRPC_ADDR`          | `0.0.0.0:50051`                                           | gRPC listen address                  |
| `SENTINEL_HTTP_ADDR`          | `0.0.0.0:8080`                                            | REST listen address                  |
| `SENTINEL_LOG_LEVEL`          | `info`                                                    | `debug`, `info`, `warn`, `error`     |
| `SENTINEL_SLACK_WEBHOOK_URL`  | unset                                                     | Optional; enables Slack notifier     |

## AST engine

| Env var          | Default                       |
| ---------------- | ----------------------------- |
| `AST_LISTEN_ADDR`| `:8081`                       |
| `AST_CACHE_DIR`  | `/var/cache/sentinel/ast`     |

## Safe-Pin Bot

| Env var                | Required | Notes                                          |
| ---------------------- | -------- | ---------------------------------------------- |
| `GH_APP_ID`            | yes      | GitHub App numeric ID                          |
| `GH_APP_PRIVATE_KEY`   | yes      | PEM contents; `\n` allowed for env injection   |
| `GH_APP_WEBHOOK_SECRET`| later    | Webhook HMAC validation (planned)              |
| `PORT`                 | no       | Default `3002`                                 |

## Forensics

| Env var                  | Default                          |
| ------------------------ | -------------------------------- |
| `ANTHROPIC_API_KEY`      | unset (template fallback)        |
| `FORENSICS_MODEL`        | `claude-sonnet-4-6`              |
| `ANONYMIZER_HMAC_KEY`    | `sentinel-dev-anonymizer`        |
| `MAX_SPEND_USD_PER_DAY`  | `50`                             |
| `COST_DB_PATH`           | `/var/lib/sentinel/cost.sqlite`  |
| `AUDIT_DIR`              | `/var/lib/sentinel/audit`        |
| `MINIO_ENDPOINT`         | unset                            |
| `AUDIT_BUCKET`           | `sentinel-audit`                 |
