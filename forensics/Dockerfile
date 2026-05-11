FROM python:3.12-slim AS base
WORKDIR /app

# Install build deps for cryptography wheels; remove after install to
# keep the final image small.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && apt-get purge -y --auto-remove build-essential

COPY app/ ./app/
RUN mkdir -p /var/lib/sentinel /var/lib/sentinel/audit \
 && chmod -R 0777 /var/lib/sentinel

EXPOSE 8082
ENV AUDIT_DIR=/var/lib/sentinel/audit \
    COST_DB_PATH=/var/lib/sentinel/cost.sqlite

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8082"]
