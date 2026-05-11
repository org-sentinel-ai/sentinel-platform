# ---------------------------------------------------------------------------
# Build stage — compile Python wheels with build dependencies.
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential libgomp1 \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# ---------------------------------------------------------------------------
# Runtime stage — copy installed packages, keep image small.
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

WORKDIR /app

# onnxruntime needs libgomp1 at runtime.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /root/.local /root/.local
ENV PATH=/root/.local/bin:$PATH

COPY internal/ ./internal/
COPY cmd/ ./cmd/

EXPOSE 8084

CMD ["uvicorn", "cmd.server.main:app", "--host", "0.0.0.0", "--port", "8084"]
