# Control Plane API Examples

All endpoints below are served on the HTTP listener (default `:8080`). The
control plane also exposes gRPC on `:50051` (`ControlPlane.WatchPolicies` for
agent streaming).

Set `BASE=http://localhost:8080` for the snippets that follow.

---

## 1. Policies

### Create / upsert a policy

```bash
curl -sS -X POST "$BASE/api/v1/policies" \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-User: founder" \
  -d '{
    "apiVersion": "sentinel.ai/v1",
    "kind": "SentinelPolicy",
    "metadata": { "name": "block-imds", "namespace": "prod" },
    "spec": {
      "match": { "dstCidr": "169.254.169.254/32" },
      "action": "block",
      "reason": "IMDS hardening",
      "expiresAt": "2030-01-01T00:00:00Z"
    }
  }'
```

### List

```bash
curl -sS "$BASE/api/v1/policies"
```

### Delete

```bash
curl -sS -X DELETE "$BASE/api/v1/policies/block-imds" \
  -H "X-Sentinel-User: founder"
```

### Hot-reload

Drop a YAML file under `/etc/sentinel/policies/` (configurable via
`SENTINEL_POLICIES_DIR`). The watcher will pick it up, validate it, persist
it, and broadcast a `PolicyUpdate` to any agents subscribed via the gRPC
`ControlPlane.WatchPolicies` stream.

```yaml
apiVersion: sentinel.ai/v1
kind: SentinelPolicy
metadata:
  name: deny-ssh
spec:
  match: { dstPort: 22 }
  action: block
  reason: no outbound SSH from prod
```

---

## 2. Suppressions

### Create

```bash
curl -sS -X POST "$BASE/api/v1/suppressions" \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-User: founder" \
  -d '{
    "scope": "package",
    "value": "requests",
    "reason": "internal allowlist",
    "created_by": "founder"
  }'
```

### List / Delete

```bash
curl -sS "$BASE/api/v1/suppressions"
curl -sS -X DELETE "$BASE/api/v1/suppressions/<rule_id>" -H "X-Sentinel-User: founder"
```

A suppressed alert is **not** dropped — it is persisted with severity
downgraded to `INFO` and Slack notification is skipped.

---

## 3. Audit log

```bash
curl -sS "$BASE/api/v1/audit?since=2025-05-01T00:00:00Z&actor=founder&limit=100"
```

---

## 4. Service graph

### Topology

```bash
curl -sS "$BASE/api/v1/graph/services"
```

### Blast radius

```bash
curl -sS "$BASE/api/v1/graph/blast-radius?from=payments&depth=5"
```

Nodes carry a `label` of `"compromised"` for the source and
`"runtime-reachable"` for everything traversed via observed edges.

---

## 5. OTLP/HTTP ingest

The control plane is an OTLP receiver — point any OpenTelemetry SDK at it:

```bash
# OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://localhost:8080/v1/traces
curl -sS -X POST "$BASE/v1/traces" \
  -H "Content-Type: application/x-protobuf" \
  --data-binary @trace.pb
```

The HTTP receiver also accepts `application/json` (OTLP/HTTP+JSON). Spans are
mined for `peer.service`, `rpc.system=grpc`, `messaging.system=kafka`,
`db.system`, and `http.url` to derive service edges, which are coalesced and
flushed to `service_edges` every minute.

---

## 6. Analytics (ClickHouse)

Requires `CLICKHOUSE_ADDR` to be set. When unset the endpoints return 404.

### Time-series event counts

```bash
curl -sS "$BASE/api/v1/analytics/time-series" \
  -G \
  -d "from=2025-05-10T00:00:00Z" \
  -d "to=2025-05-11T00:00:00Z" \
  -d "service_name=payments" \
  -d "namespace=prod" \
  -d "interval_min=5"
```

### Top packages by event volume

```bash
curl -sS "$BASE/api/v1/analytics/top-packages?limit=10"
```

---

## 7. Health

```bash
curl -sS "$BASE/health"
```

---

## 8. What-If Simulator

### Run a simulation

```bash
curl -sS -X POST "$BASE/api/v1/simulate" \
  -H "Content-Type: application/json" \
  -d '{
    "target_node": "payments",
    "policy_action": "BLOCK",
    "duration_hours": 2
  }'
```

Response includes an `id` and the full `result` with broken, degraded, and surviving paths.

### Retrieve a cached result

```bash
curl -sS "$BASE/api/v1/simulate/<simulation_id>"
```

Cached results expire after 1 hour.
