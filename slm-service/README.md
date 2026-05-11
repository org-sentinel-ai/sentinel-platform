# Sentinel Tier-1 SLM Inference Service

A lightweight, CPU-only FastAPI service that provides sub-5 ms advisory
classifications for the Sentinel eBPF agent.  It is designed to run
**inside the VPC** so that no telemetry leaves the cluster for Tier-1
verdicts.

## Model download & fallback behaviour

On first `/v1/classify` request the service attempts to download and load
a small ONNX model from the HuggingFace Hub (default:
`distilbert-base-uncased-finetuned-sst-2-english`).  This proves the
inference plumbing works end-to-end.

If **any** of the following occur, the service transparently falls back
to a deterministic rule-based stub classifier:

* No outbound internet access (HF Hub unreachable).
* `torch` / `onnxruntime` / `optimum` import failure (e.g. CPU-only
  wheels missing on exotic architecture).
* The requested `SLM_MODEL_ID` does not exist or is corrupt.

The stub uses the same feature schema and returns scores in `[0, 1]` with
labels `BENIGN | UNCERTAIN | SUSPICIOUS`.  It is fully offline and
suitable for CI, air-gapped environments, and local development.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `SLM_MODEL_ID` | `distilbert-base-uncased-finetuned-sst-2-english` | HuggingFace model to load. |
| `PORT` | `8084` | HTTP listen port (overridden by uvicorn CMD in Dockerfile). |

## API

### `GET /healthz`

```json
{
  "status": "ok",
  "model_type": "stub",
  "model_id": "distilbert-base-uncased-finetuned-sst-2-english"
}
```

### `POST /v1/classify`

Request:

```json
{
  "freshness_days": 0,
  "struct_hash": "deadbeef...",
  "dst_class": "metadata",
  "syscall_trigram": "open-read-connect"
}
```

Response:

```json
{
  "score": 0.95,
  "label": "SUSPICIOUS",
  "latency_ms": 0.42
}
```

## Running locally

```bash
cd slm-service
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn cmd.server.main:app --reload --port 8084
```

## Testing

```bash
cd slm-service
pytest tests/
```

All tests exercise the stub path and require **no network**.

## Docker

```bash
docker build -t sentinel-slm .
docker run -p 8084:8084 sentinel-slm
```
