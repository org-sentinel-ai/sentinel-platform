# forensics

Sentinel's Tier-2 LLM service.

## What it does

On every alert the control-plane considers serious enough for Tier-2,
it posts an `AlertEnvelope` to `POST /v1/incidents`. This service:

1. **Anonymises** the envelope (IPs collapsed to CIDR/HMAC, package
   names HMAC-SHA256'd, pods to UUID v5, env values stripped).
2. **Calls Claude Sonnet 4.6** with prompt caching enabled on the long
   system prompt + few-shot examples.
3. **Validates** the structured JSON response against Pydantic models;
   on failure it issues up to 2 corrective retries.
4. **Tracks spend** per `tenant_id` in a local SQLite. Beyond
   `MAX_SPEND_USD_PER_DAY` (default $50) it returns a deterministic
   template response without calling Claude.
5. **Audit-logs** every Claude call (request hash, response hash,
   tenant id, cost) to a local append-only JSONL file and, when
   reachable, mirrors to a MinIO bucket with Object Lock.

## Endpoints

| Method | Path             | Purpose                                         |
| ------ | ---------------- | ----------------------------------------------- |
| GET    | `/healthz`       | Liveness probe                                  |
| POST   | `/v1/anonymize`  | Run the scrubber standalone (debug)             |
| POST   | `/v1/incidents`  | Full post-mortem + safe-pin + slack-card flow   |

The response shape of `/v1/incidents` is:

```json
{
  "post_mortem_md": "# Post-mortem ...",
  "safe_pin_patch": {
    "ecosystem": "pypi",
    "offending_package": "...",
    "offending_version": "...",
    "safe_version": "...",
    "rationale": "..."
  },
  "slack_card": {
    "text": "fallback text",
    "severity": "CRITICAL",
    "blocks": [...Slack Block Kit blocks...]
  }
}
```

## Configuration

| Env var                    | Default                         | Purpose                                |
| -------------------------- | ------------------------------- | -------------------------------------- |
| `ANTHROPIC_API_KEY`        | unset → degraded template       | Claude credential                      |
| `FORENSICS_MODEL`          | `claude-sonnet-4-6`             | Override model id                      |
| `ANONYMIZER_HMAC_KEY`      | `sentinel-dev-anonymizer`       | Per-tenant scrub key                   |
| `MAX_SPEND_USD_PER_DAY`    | `50`                            | Hard-cutoff per tenant                 |
| `COST_DB_PATH`             | `/var/lib/sentinel/cost.sqlite` | Spend tracker                          |
| `AUDIT_DIR`                | `/var/lib/sentinel/audit`       | Local append-only audit                |
| `MINIO_ENDPOINT`           | unset                           | Optional MinIO replication target      |
| `MINIO_ACCESS_KEY`         | `sentinel`                      | MinIO creds                            |
| `MINIO_SECRET_KEY`         | `sentinel123`                   | MinIO creds                            |
| `AUDIT_BUCKET`             | `sentinel-audit`                | MinIO bucket                           |

## Run locally

```bash
cd forensics
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest                         # no API key required; tests are fully mocked
uvicorn app.main:app --port 8082
```

To exercise against the real Anthropic API:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
uvicorn app.main:app --port 8082
curl -sX POST localhost:8082/v1/incidents -H 'content-type: application/json' \
  -d @demo-alert.json | jq
```
