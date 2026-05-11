# SaaS Control Plane

The SaaS control plane is the multi-tenant, externally hosted component of Sentinel.
It complements the single-tenant **in-cluster control plane** (`control-plane/`)
by providing:

- **Tenant isolation** — every request is scoped to a customer workspace.
- **Centralised UI & alerts** — dashboards and alert streams are served from the
  SaaS plane rather than from inside every cluster.
- **Privacy-preserving forensics** — raw telemetry is anonymised (IPs, package
  names, pod names) before it leaves the customer cluster. The SaaS plane only
  ever sees hashed / scrubbed data.
- **Billing & metering** — usage events are recorded per tenant (Stripe
  integration deferred).

## Architecture split

```
┌─────────────────────────────────────────────────────────────┐
│                     Customer cluster                        │
│  ┌──────────┐     ┌──────────────────┐                     │
│  │  Agent   │────▶│ In-cluster CP    │                     │
│  └──────────┘     │ (control-plane/) │                     │
│                   └────────┬─────────┘                     │
│                            │ anonymised events              │
└────────────────────────────┼───────────────────────────────┘
                             │ HTTPS
┌────────────────────────────┼───────────────────────────────┐
│                     SaaS control plane                      │
│  ┌─────────────────────────▼─────────┐                     │
│  │  saas-control-plane               │                     │
│  │  • tenant middleware              │                     │
│  │  • anonymiser proxy               │                     │
│  │  • billing stub                   │                     │
│  └───────────────────────────────────┘                     │
│                            │                               │
│                            ▼                               │
│                     Tier-2 LLM (stubbed)                   │
└─────────────────────────────────────────────────────────────┘
```

### Data flow

1. The **agent** emits raw kernel events to the **in-cluster control plane**.
2. The in-cluster plane runs novelty / drift detection and decides whether an
   alert should be escalated.
3. If `SENTINEL_SAAS_URL` is configured, the in-cluster plane **anonymises**
   the event (IPs → CIDR class or `PUBLIC_<hash>`, package names → HMAC,
   pod/service names → deterministic UUID v5) and forwards it to the SaaS
   `/api/v1/telemetry` endpoint.
4. The SaaS plane receives the batch, re-anonymises with a **tenant-scoped
   HMAC key**, logs the scrubbed payload, and (in production) forwards to the
   Tier-2 LLM for forensics.
5. The LLM response is stored per-tenant and surfaced in the SaaS dashboard.

## Privacy boundary

The SaaS plane **MUST NOT** receive:
- Raw IP addresses
- Plaintext package names
- Pod or service names

All sensitive fields are replaced with deterministic tokens so that the LLM can
still correlate events across time without leaking customer data.

## Development

```bash
cd saas-control-plane
go mod tidy
go build ./...

# Run tests
go test ./...
```

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `SENTINEL_HTTP_ADDR` | `:8083` | HTTP listen address |
| `SENTINEL_DATABASE_URL` | `postgres://sentinel:sentinel@localhost:5432/sentinel?sslmode=disable` | Postgres DSN |
| `SENTINEL_MIGRATIONS_PATH` | `./migrations` | Migrate source |
| `SENTINEL_LLM_URL` | `""` | Tier-2 LLM base URL (empty = stub mode) |
| `SENTINEL_JWT_SECRET` | `""` | HMAC secret for JWT tenant extraction |

## API

- `GET /health` — public health check (includes DB connectivity).
- `POST /api/v1/telemetry` — ingest anonymised telemetry from in-cluster CP.
- `POST /api/v1/tenants` — create tenant.
- `GET /api/v1/tenants` — list tenants.
- `GET /api/v1/tenants/{tenant_id}` — get tenant.
- `PUT /api/v1/tenants/{tenant_id}` — update tenant.
- `DELETE /api/v1/tenants/{tenant_id}` — delete tenant.
- `POST /api/v1/billing/record` — record a usage event (stub).

All `/api/v1/*` routes require `X-Sentinel-Tenant-ID` header or a valid
`Authorization: Bearer <jwt>` with `tenant_id` claim.
