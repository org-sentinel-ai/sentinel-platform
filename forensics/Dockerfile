FROM python:3.12-slim AS base
WORKDIR /app

# Install build deps for cryptography wheels (removed after pip install)
# plus the runtime native libs WeasyPrint needs (Pango/Cairo/GDK-PixBuf),
# which must stay in the final image so /v1/reports/pdf works.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libpango-1.0-0 \
      libpangoft2-1.0-0 \
      libcairo2 \
      libgdk-pixbuf-2.0-0 \
      libffi-dev \
      shared-mime-info \
      fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && apt-get purge -y --auto-remove build-essential

COPY app/ ./app/
COPY templates/ ./templates/
RUN mkdir -p /var/lib/sentinel /var/lib/sentinel/audit \
 && chmod -R 0777 /var/lib/sentinel

EXPOSE 8082
ENV AUDIT_DIR=/var/lib/sentinel/audit \
    COST_DB_PATH=/var/lib/sentinel/cost.sqlite

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8082"]
